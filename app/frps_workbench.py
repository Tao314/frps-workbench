#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""frps 工作台 v0.1.0

单文件、Python 3 标准库零依赖的 Web 管理台：
- 汇总本机 frps 的客户端与隧道（调 frps 自带 API）
- 在页面内通过反代网关打开 HTTP 隧道
- 查看 frps systemd 状态/日志、重启 frps
- 只读展示回填参数（凭据永不显示明文）

所有敏感配置从环境变量/环境文件读，代码内不含任何真实凭据。
"""

import base64
import hashlib
import hmac
import html
import http.client
import json
import os
import re
import secrets
import select
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

APP_VERSION = "0.1.0"

DEFAULT_USER = "allen314"
DEFAULT_PASSWORD = "allen314"
SESSION_TTL = 24 * 3600
PBKDF2_ROUNDS = 200_000

PROXY_TYPES = ["tcp", "udp", "http", "https", "stcp", "sudp", "tcpmux"]

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}


# ---------------------------------------------------------------- 配置

class Instance:
    """一个 frps 实例（v1 只有本机一个；结构上支持多实例）。"""

    def __init__(self, name, api_base, api_user, api_password, tunnel_host=None):
        self.name = name
        self.api_base = api_base.rstrip("/")
        self.api_user = api_user
        self.api_password = api_password
        if tunnel_host is None:
            tunnel_host = urlparse(self.api_base).hostname or "127.0.0.1"
        self.tunnel_host = tunnel_host


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.state_path = env.get("WB_STATE_PATH", "/etc/frps-workbench/state.json")
        self.host = env.get("WB_HOST", "127.0.0.1")
        self.port = int(env.get("WB_PORT", "17940"))
        self.public_host = env.get("WB_PUBLIC_HOST", "frps.tao314.top")
        self.frps_toml_path = env.get("WB_FRPS_TOML", "/etc/frps-workbench/frps.toml")
        self.mock_systemd = env.get("WB_MOCK_SYSTEMD", "") == "1"
        self.frps_unit = env.get("WB_FRPS_UNIT", "frps")
        self.instances = self._load_instances(env)

    @staticmethod
    def _load_instances(env):
        raw = env.get("FRPS_INSTANCES_JSON", "")
        instances = []
        if raw:
            try:
                for item in json.loads(raw):
                    instances.append(Instance(
                        item.get("name", "frps"),
                        item["api_base"],
                        item.get("api_user", ""),
                        item.get("api_password", ""),
                        item.get("tunnel_host"),
                    ))
            except Exception:
                instances = []
        if not instances:
            instances.append(Instance(
                env.get("FRPS_INSTANCE_NAME", "本机 frps"),
                env.get("FRPS_API_BASE", "http://127.0.0.1:6443"),
                env.get("FRPS_API_USER", ""),
                env.get("FRPS_API_PASSWORD", ""),
            ))
        return instances


# ---------------------------------------------------------------- 密码与状态

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ROUNDS
    ).hex()
    return salt, digest


def verify_password(password, salt, expected):
    _, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected)


class StateStore:
    """state.json：用户（哈希密码）+ 会话。线程安全、原子写。"""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.data = self._load()

    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if "user" in data and "sessions" in data:
                    return data
            except Exception:
                pass
        salt, digest = hash_password(DEFAULT_PASSWORD)
        data = {
            "user": {
                "username": DEFAULT_USER,
                "salt": salt,
                "pw_hash": digest,
                "must_change": True,
            },
            "sessions": {},
        }
        self._save(data)
        return data

    def _save(self, data=None):
        data = self.data if data is None else data
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    # 会话
    def create_session(self, username):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.data["sessions"][token] = {
                "username": username,
                "expires": time.time() + SESSION_TTL,
            }
            self._prune_locked()
            self._save()
        return token

    def get_session(self, token):
        if not token:
            return None
        with self.lock:
            sess = self.data["sessions"].get(token)
            if not sess:
                return None
            if sess["expires"] < time.time():
                del self.data["sessions"][token]
                self._save()
                return None
            return sess

    def drop_session(self, token):
        with self.lock:
            self.data["sessions"].pop(token, None)
            self._save()

    def _prune_locked(self):
        now = time.time()
        dead = [t for t, s in self.data["sessions"].items() if s["expires"] < now]
        for t in dead:
            del self.data["sessions"][t]

    # 用户
    def check_login(self, username, password):
        user = self.data["user"]
        if username != user["username"]:
            return False
        return verify_password(password, user["salt"], user["pw_hash"])

    def set_password(self, new_password):
        salt, digest = hash_password(new_password)
        with self.lock:
            self.data["user"]["salt"] = salt
            self.data["user"]["pw_hash"] = digest
            self.data["user"]["must_change"] = False
            self._save()

    @property
    def must_change(self):
        return bool(self.data["user"].get("must_change"))

    @property
    def username(self):
        return self.data["user"]["username"]


# ---------------------------------------------------------------- frps API 客户端

class FrpsClient:
    """按实例封装的 frps API 客户端（Basic Auth，只读）。"""

    def __init__(self, instance):
        self.instance = instance

    def _get_json(self, path):
        parsed = urlparse(self.instance.api_base)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=8)
        headers = {}
        if self.instance.api_user:
            raw = "%s:%s" % (self.instance.api_user, self.instance.api_password)
            headers["Authorization"] = "Basic " + base64.b64encode(raw.encode()).decode()
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise RuntimeError("frps API %s 返回 %s" % (path, resp.status))
            return json.loads(body.decode("utf-8"))
        finally:
            conn.close()

    def serverinfo(self):
        return self._get_json("/api/serverinfo")

    def proxies(self):
        """合并各类型隧道；某类型接口失败/为空则跳过。"""
        result = []
        for ptype in PROXY_TYPES:
            try:
                data = self._get_json("/api/proxy/" + ptype)
            except Exception:
                continue
            for raw in (data or {}).get("proxies") or []:
                result.append(normalize_proxy(raw, ptype))
        return result


def normalize_proxy(raw, ptype):
    conf = raw.get("conf") or {}
    client_info = raw.get("clientInfo") or {}
    return {
        "name": raw.get("name") or conf.get("name") or "",
        "type": conf.get("type") or ptype,
        "remote_port": conf.get("remotePort"),
        "local_ip": conf.get("localIP") or "",
        "client_id": raw.get("clientID") or "",
        "client_ip": client_info.get("ip") or "",
        "client_version": client_info.get("version") or "",
        "client_hostname": client_info.get("hostname") or "",
        "today_in": raw.get("todayTrafficIn") or 0,
        "today_out": raw.get("todayTrafficOut") or 0,
        "cur_conns": raw.get("curConns") or 0,
        "status": raw.get("status") or "",
        "last_start": raw.get("lastStartTime") or "",
        "last_close": raw.get("lastCloseTime") or "",
    }


def group_clients(proxies):
    """按 clientID 分组，组内隧道按远程端口排序。"""
    groups = {}
    for proxy in proxies:
        key = proxy["client_id"] or "(unknown)"
        group = groups.setdefault(key, {
            "client_id": proxy["client_id"],
            "client_ip": proxy["client_ip"],
            "client_version": proxy["client_version"],
            "client_hostname": proxy["client_hostname"],
            "proxies": [],
        })
        for field in ("client_ip", "client_version", "client_hostname"):
            if not group[field] and proxy[field]:
                group[field] = proxy[field]
        group["proxies"].append(proxy)
    for group in groups.values():
        group["proxies"].sort(key=lambda p: (p["remote_port"] is None, p["remote_port"] or 0))
    return sorted(groups.values(), key=lambda g: g["client_id"])


def fmt_bytes(num):
    num = float(num or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024 or unit == "TB":
            return "%.1f %s" % (num, unit) if unit != "B" else "%d B" % num
        num /= 1024.0
    return "%.1f TB" % num


# ---------------------------------------------------------------- 网关纯函数

def tunnel_prefix(port):
    return "/tunnel/%d" % int(port)


def strip_tunnel_prefix(path, port):
    """把 /tunnel/<port>/rest 剥成 /rest；恰好等于前缀时返回 /。"""
    prefix = tunnel_prefix(port)
    if path == prefix:
        return "/"
    if path.startswith(prefix + "/"):
        return path[len(prefix):]
    return path


def rewrite_location(location, port, tunnel_host="127.0.0.1"):
    """把后端跳转目标改写回网关前缀下。

    - 根相对 /x            -> /tunnel/<port>/x
    - 绝对 URL 且端口==隧道端口 -> 前缀 + 其路径（忽略原 host）
    - 其他（外站绝对地址、无端口绝对地址、相对路径）原样
    """
    prefix = tunnel_prefix(port)
    if not location:
        return location
    if location.startswith("//"):
        return location
    if location.startswith("/"):
        return prefix + location
    parsed = urlparse(location)
    if parsed.scheme in ("http", "https") and parsed.port == int(port):
        new = prefix + (parsed.path or "/")
        if parsed.query:
            new += "?" + parsed.query
        if parsed.fragment:
            new += "#" + parsed.fragment
        return new
    return location


def rewrite_set_cookie(cookie, port):
    """Set-Cookie 的 Path 改写到网关前缀下；无 Path 时补 Path=<前缀>/。"""
    prefix = tunnel_prefix(port)
    parts = [p.strip() for p in cookie.split(";")]
    if not parts:
        return cookie
    out = [parts[0]]
    has_path = False
    for attr in parts[1:]:
        if attr.lower().startswith("path="):
            has_path = True
            old = attr[5:]
            if old.startswith(prefix):
                out.append(attr)
            elif old.startswith("/"):
                out.append("Path=" + prefix + old)
            else:
                out.append("Path=" + prefix + "/" + old)
        else:
            out.append(attr)
    if not has_path:
        out.append("Path=" + prefix + "/")
    return "; ".join(out)


def filter_csp(value):
    """去掉 CSP 中阻止 iframe 嵌入的 frame-ancestors 指令；空了返回 None。"""
    if value is None:
        return None
    kept = []
    for directive in value.split(";"):
        directive = directive.strip()
        if not directive:
            continue
        if directive.split(None, 1)[0].lower() == "frame-ancestors":
            continue
        kept.append(directive)
    if not kept:
        return None
    return "; ".join(kept)


def is_upgrade_request(headers):
    upgrade = headers.get("Upgrade") or ""
    connection = headers.get("Connection") or ""
    return bool(upgrade) and "upgrade" in connection.lower()


def is_ssh_proxy(proxy):
    """按隧道名判断 SSH 类隧道（名字含 ssh，不分大小写）。"""
    return "ssh" in (proxy.get("name") or "").lower()


def ssh_command(port, public_host):
    return "ssh -p %d user@%s" % (int(port), public_host)


def classify_response_head(data):
    """给网关嗅探定性：ssh / http / other / partial（字节不够判断）/ unknown（无数据）。"""
    if not data:
        return "unknown"
    if data.startswith(b"SSH-"):
        return "ssh"
    if data.startswith(b"HTTP/"):
        return "http"
    if b"SSH-".startswith(data) or b"HTTP/".startswith(data):
        return "partial"
    return "other"


def sniff_response_head(sock, timeout=2.0):
    """窥探（MSG_PEEK，不消费）后端响应开头，给非 HTTP 后端兜底。

    返回 ssh / http / other / unknown。unknown 表示在超时内没拿到
    足够信息，交给后续正常 HTTP 流程处理（慢后端不受影响）。
    """
    sock.settimeout(timeout)
    deadline = time.time() + timeout
    while True:
        try:
            data = sock.recv(64, socket.MSG_PEEK)
        except (socket.timeout, OSError):
            return "unknown"
        kind = classify_response_head(data)
        if kind != "partial":
            return kind
        remaining = deadline - time.time()
        if remaining <= 0:
            return "unknown"
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            return "unknown"


def ssh_notice_body(port, public_host):
    cmd = ssh_command(port, public_host)
    return ("<div class='card'><h2>这条隧道是 SSH 服务</h2>"
            "<p>隧道 %d 的后端是 SSH 服务，不是网页，不能在浏览器里打开。</p>"
            "<p>请在终端里用这条命令连接：</p>"
            "<p><code>%s</code></p>"
            "<p class='muted'>把命令里的 user 换成实际登录账号。</p></div>"
            % (int(port), html.escape(cmd)))


def non_http_notice_body(port):
    return ("<div class='card'><h2>无法在浏览器打开</h2>"
            "<p>后端没有返回网页内容，这条隧道可能不是 HTTP 服务（隧道 %d）。</p>"
            "<p class='muted'>如果它是 SSH 或其他协议的服务，请用对应的客户端连接。</p></div>"
            % int(port))


# ---------------------------------------------------------------- frps.toml 只读解析

def parse_frps_toml(path):
    """只提取展示需要的键；token 只返回是否设置与长度，绝不返回明文。"""
    info = {"exists": False}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except Exception:
        return info
    info["exists"] = True

    def grab(key):
        match = re.search(r'(?m)^\s*%s\s*=\s*("([^"]*)"|\S+)' % re.escape(key), text)
        if not match:
            return None
        return match.group(2) if match.group(2) is not None else match.group(1)

    info["bind_addr"] = grab("bindAddr") or ""
    info["bind_port"] = grab("bindPort") or ""
    info["vhost_http_port"] = grab("vhostHTTPPort") or ""
    info["vhost_https_port"] = grab("vhostHTTPSPort") or ""
    info["auth_method"] = grab("auth.method") or ""
    token = grab("auth.token")
    info["token_set"] = bool(token)
    info["token_len"] = len(token) if token else 0
    info["webserver_addr"] = grab("webServer.addr") or ""
    info["webserver_port"] = grab("webServer.port") or ""
    info["webserver_user"] = grab("webServer.user") or ""
    info["webserver_password_set"] = bool(grab("webServer.password"))
    return info


# ---------------------------------------------------------------- systemd

def run_cmd(argv):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        return done.returncode == 0, (done.stdout or "") + (done.stderr or "")
    except Exception as exc:  # 命令不存在等
        return False, str(exc)


class Systemd:
    def __init__(self, config):
        self.config = config

    def is_active(self):
        if self.config.mock_systemd:
            return "active (mock)"
        ok, out = run_cmd(["systemctl", "is-active", self.config.frps_unit])
        return out.strip() or ("active" if ok else "unknown")

    def restart(self):
        if self.config.mock_systemd:
            return True, "mock: systemctl restart %s（已跳过）" % self.config.frps_unit
        return run_cmd(["systemctl", "restart", self.config.frps_unit])

    def recent_logs(self, lines=100):
        if self.config.mock_systemd:
            return "(mock) 无日志"
        ok, out = run_cmd(["journalctl", "-u", self.config.frps_unit,
                           "-n", str(lines), "--no-pager"])
        return out if ok or out else "(读取日志失败)"


# ---------------------------------------------------------------- 页面

CSS = """
* { box-sizing: border-box; }
body { margin:0; font-family: -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background:#F5F6F8; color:#344054; font-size:14px; }
a { color:#2563EB; text-decoration:none; }
.topbar { background:#fff; border-bottom:1px solid #EAECF0; padding:10px 20px;
  display:flex; align-items:center; gap:16px; }
.topbar .brand { font-size:16px; font-weight:600; color:#344054; }
.topbar nav a { margin-right:14px; color:#344054; }
.topbar .spacer { flex:1; }
.wrap { max-width:1080px; margin:20px auto; padding:0 16px; }
.card { background:#fff; border:1px solid #EAECF0; border-radius:12px; padding:16px; margin-bottom:12px; }
.card h2 { font-size:16px; margin:0 0 12px; }
.card h3 { font-size:14px; margin:14px 0 8px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:7px 8px; border-bottom:1px solid #EAECF0; }
th { color:#667085; font-weight:500; }
.btn { display:inline-block; background:#2563EB; color:#fff; border:none; border-radius:8px;
  padding:7px 14px; font-size:13px; cursor:pointer; }
.btn.secondary { background:#fff; color:#344054; border:1px solid #EAECF0; }
.btn.danger { background:#DC2626; }
input[type=text], input[type=password] { width:100%; padding:8px 10px; border:1px solid #EAECF0;
  border-radius:8px; font-size:14px; margin:6px 0 12px; }
.muted { color:#667085; font-size:12px; }
.err { color:#DC2626; }
.ok { color:#07845B; }
.login-box { max-width:360px; margin:80px auto; }
pre.log { background:#101828; color:#D0D5DD; padding:12px; border-radius:8px; overflow:auto;
  font-size:12px; max-height:420px; white-space:pre-wrap; }
code { background:#F2F4F7; border:1px solid #EAECF0; border-radius:6px; padding:1px 6px; font-size:12px; }
.tag { display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px; background:#EEF4FF; color:#2563EB; }
.tag.off { background:#FEF3F2; color:#DC2626; }
iframe.tunnel { width:100%; height:calc(100vh - 130px); border:1px solid #EAECF0; border-radius:12px; background:#fff; }
.kv { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; }
.kv .item { background:#F9FAFB; border-radius:8px; padding:10px 12px; }
.kv .item .k { color:#667085; font-size:12px; }
.kv .item .v { font-size:16px; font-weight:600; margin-top:2px; }
"""


def page(title, body, user=None):
    nav = ""
    if user:
        nav = ("<nav><a href='/'>总览</a><a href='/manage'>frps 管控</a>"
               "<a href='/config'>配置</a></nav><div class='spacer'></div>"
               "<span class='muted'>%s</span>"
               "<form method='post' action='/logout' style='display:inline'>"
               "<button class='btn secondary' type='submit'>退出</button></form>"
               % html.escape(user))
    return ("<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>%s · frps 工作台</title><style>%s</style></head><body>"
            "<div class='topbar'><span class='brand'>frps 工作台</span>%s</div>"
            "<div class='wrap'>%s</div></body></html>"
            % (html.escape(title), CSS, nav, body)).encode("utf-8")


# ---------------------------------------------------------------- HTTP 处理

class Workbench:
    def __init__(self, config):
        self.config = config
        self.store = StateStore(config.state_path)
        self.systemd = Systemd(config)
        self.clients = [FrpsClient(inst) for inst in config.instances]


class Handler(BaseHTTPRequestHandler):
    server_version = "FrpsWorkbench/" + APP_VERSION
    protocol_version = "HTTP/1.1"

    # --- 基础设施
    @property
    def wb(self):
        return self.server.wb

    def log_message(self, fmt, *args):  # 静默默认日志
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, body, content_type="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location):
        self._send(302, "", extra=[("Location", location)])

    def _read_form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}

    def _session(self):
        cookie = self.headers.get("Cookie") or ""
        token = None
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("wb_session="):
                token = part[len("wb_session="):]
        if token:
            return token, self.wb.store.get_session(token)
        return None, None

    def _require_login(self):
        """返回 session；未登录/需改密时已发出跳转并返回 None。"""
        _, sess = self._session()
        if not sess:
            self._redirect("/login")
            return None
        if self.wb.store.must_change and self.path.split("?")[0] not in (
                "/change-password", "/logout"):
            self._redirect("/change-password")
            return None
        return sess

    # --- 路由
    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def do_PATCH(self):
        self._dispatch()

    def _dispatch(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/tunnel/"):
            if not self._require_login():
                return
            self._handle_tunnel(parsed)
            return
        handler = {
            ("GET", "/login"): self._login_page,
            ("POST", "/login"): self._login_submit,
            ("POST", "/logout"): self._logout,
            ("GET", "/change-password"): self._change_pw_page,
            ("POST", "/change-password"): self._change_pw_submit,
            ("GET", "/"): self._overview,
            ("GET", "/manage"): self._manage_page,
            ("POST", "/manage/restart"): self._manage_restart,
            ("GET", "/config"): self._config_page,
        }.get((self.command, path))
        if handler is not None:
            handler()
            return
        if self.command == "GET" and path.startswith("/view/"):
            if not self._require_login():
                return
            self._view_page(path)
            return
        self._send(404, page("404", "<div class='card'>页面不存在</div>"))

    # --- 登录/改密
    def _login_page(self):
        _, sess = self._session()
        if sess and not self.wb.store.must_change:
            self._redirect("/")
            return
        body = ("<div class='card login-box'><h2>登录</h2>"
                "<form method='post' action='/login'>"
                "<label>账号</label><input type='text' name='username' autocomplete='username'>"
                "<label>密码</label><input type='password' name='password' autocomplete='current-password'>"
                "<button class='btn' type='submit' style='width:100%%'>登录</button>"
                "</form><p class='muted'>frps 工作台 v%s</p></div>" % APP_VERSION)
        self._send(200, page("登录", body))

    def _login_submit(self):
        form = self._read_form()
        if self.wb.store.check_login(form.get("username", ""), form.get("password", "")):
            token = self.wb.store.create_session(self.wb.store.username)
            cookie = "wb_session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (
                token, SESSION_TTL)
            target = "/change-password" if self.wb.store.must_change else "/"
            self._send(302, "", extra=[("Location", target), ("Set-Cookie", cookie)])
            return
        body = ("<div class='card login-box'><h2>登录</h2>"
                "<p class='err'>账号或密码不正确</p>"
                "<form method='post' action='/login'>"
                "<label>账号</label><input type='text' name='username'>"
                "<label>密码</label><input type='password' name='password'>"
                "<button class='btn' type='submit' style='width:100%'>登录</button>"
                "</form></div>")
        self._send(200, page("登录", body))

    def _logout(self):
        token, _ = self._session()
        if token:
            self.wb.store.drop_session(token)
        self._send(302, "", extra=[
            ("Location", "/login"),
            ("Set-Cookie", "wb_session=; Path=/; HttpOnly; Max-Age=0"),
        ])

    def _change_pw_page(self):
        _, sess = self._session()
        if not sess:
            self._redirect("/login")
            return
        forced = "<p class='err'>首次登录必须先修改密码。</p>" if self.wb.store.must_change else ""
        body = ("<div class='card login-box'><h2>修改密码</h2>%s"
                "<form method='post' action='/change-password'>"
                "<label>新密码</label><input type='password' name='new_password'>"
                "<label>再输一次</label><input type='password' name='confirm'>"
                "<button class='btn' type='submit' style='width:100%%'>保存</button>"
                "</form></div>" % forced)
        self._send(200, page("修改密码", body, user=sess["username"]))

    def _change_pw_submit(self):
        _, sess = self._session()
        if not sess:
            self._redirect("/login")
            return
        form = self._read_form()
        new_pw, confirm = form.get("new_password", ""), form.get("confirm", "")
        if len(new_pw) < 6 or new_pw != confirm:
            body = ("<div class='card login-box'><h2>修改密码</h2>"
                    "<p class='err'>密码至少 6 位，且两次输入要一致。</p>"
                    "<a href='/change-password'>返回</a></div>")
            self._send(200, page("修改密码", body, user=sess["username"]))
            return
        self.wb.store.set_password(new_pw)
        self._redirect("/")

    # --- 总览
    def _overview(self):
        sess = self._require_login()
        if not sess:
            return
        cards = []
        for client in self.wb.clients:
            inst = client.instance
            try:
                info = client.serverinfo()
                err = None
            except Exception as exc:
                info, err = None, str(exc)
            try:
                proxies = client.proxies()
            except Exception:
                proxies = []
            if err:
                cards.append("<div class='card'><h2>%s</h2>"
                             "<p class='err'>frps API 连接失败：%s</p></div>"
                             % (html.escape(inst.name), html.escape(err)))
                continue
            groups = group_clients(proxies)
            kv = ("<div class='kv'>"
                  "<div class='item'><div class='k'>frps 版本</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>控制端口</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>在线客户端</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>隧道总数</div><div class='v'>%d</div></div>"
                  "<div class='item'><div class='k'>当前连接</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>累计流量 入/出</div><div class='v'>%s / %s</div></div>"
                  "</div>" % (
                      html.escape(str(info.get("version", "-"))),
                      html.escape(str(info.get("bindPort", "-"))),
                      html.escape(str(info.get("clientCounts", len(groups)))),
                      len(proxies),
                      html.escape(str(info.get("curConns", 0))),
                      fmt_bytes(info.get("totalTrafficIn")),
                      fmt_bytes(info.get("totalTrafficOut"))))
            rows = []
            for proxy in sorted(proxies, key=lambda p: (p["remote_port"] is None,
                                                        p["remote_port"] or 0)):
                status = ("<span class='tag'>在线</span>" if proxy["status"] == "online"
                          else "<span class='tag off'>%s</span>" % html.escape(proxy["status"] or "离线"))
                open_btn = ""
                if proxy["remote_port"] and is_ssh_proxy(proxy):
                    cmd = ssh_command(proxy["remote_port"], self.wb.config.public_host)
                    open_btn = ("<span class='tag'>SSH</span> <code>%s</code> "
                                "<button class='btn secondary' type='button' "
                                "onclick=\"navigator.clipboard.writeText('%s')\">复制</button> "
                                "<span class='muted'>把 user 换成实际账号</span>"
                                % (html.escape(cmd), cmd))
                elif proxy["remote_port"]:
                    open_btn = ("<a class='btn secondary' href='/view/%d'>在工作台打开</a> "
                                "<a class='btn secondary' target='_blank' href='/tunnel/%d/'>新标签打开</a>"
                                % (proxy["remote_port"], proxy["remote_port"]))
                rows.append(
                    "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s / %s</td><td>%d</td>"
                    "<td>%s</td><td>%s</td><td>%s</td></tr>" % (
                        html.escape(proxy["name"]), html.escape(proxy["type"]),
                        proxy["remote_port"] if proxy["remote_port"] else "-",
                        fmt_bytes(proxy["today_in"]), fmt_bytes(proxy["today_out"]),
                        proxy["cur_conns"], status,
                        html.escape(proxy["last_start"] or "-"), open_btn))
            table = ("<h3>隧道</h3><table><tr><th>名称</th><th>类型</th><th>远程端口</th>"
                     "<th>今日流量 入/出</th><th>连接</th><th>状态</th><th>上次启动</th><th></th></tr>"
                     + "".join(rows) + "</table>")
            client_rows = []
            for group in groups:
                client_rows.append(
                    "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d 条</td></tr>" % (
                        html.escape(group["client_id"][:12] or "-"),
                        html.escape(group["client_ip"] or "-"),
                        html.escape(group["client_version"] or "-"),
                        html.escape(group["client_hostname"] or "-"),
                        len(group["proxies"])))
            ctable = ("<h3>客户端（按 clientID 分组）</h3><table><tr><th>clientID</th>"
                      "<th>IP</th><th>frpc 版本</th><th>主机名</th><th>隧道</th></tr>"
                      + "".join(client_rows) + "</table>")
            cards.append("<div class='card'><h2>%s</h2>%s%s%s</div>"
                         % (html.escape(inst.name), kv, ctable, table))
        self._send(200, page("总览", "".join(cards), user=sess["username"]))

    # --- 内嵌视图
    def _view_page(self, path):
        match = re.match(r"^/view/(\d+)$", path)
        if not match:
            self._send(404, page("404", "<div class='card'>页面不存在</div>"))
            return
        port = int(match.group(1))
        body = ("<div class='card'><h2>隧道 %d "
                "<a class='btn' style='float:right' target='_blank' href='/tunnel/%d/'>全屏（新标签）</a></h2>"
                "<iframe class='tunnel' src='/tunnel/%d/'></iframe></div>" % (port, port, port))
        sess = self._session()[1]
        self._send(200, page("隧道 %d" % port, body, user=sess["username"] if sess else None))

    # --- 管控
    def _manage_page(self):
        sess = self._require_login()
        if not sess:
            return
        status = self.wb.systemd.is_active()
        logs = self.wb.systemd.recent_logs(100)
        body = ("<div class='card'><h2>frps 管控</h2>"
                "<p>systemd 服务 <b>%s</b> 状态：<b>%s</b></p>"
                "<form method='post' action='/manage/restart' "
                "onsubmit=\"return confirm('确认重启 frps？所有隧道会短暂断开。')\">"
                "<input type='hidden' name='confirm' value='1'>"
                "<button class='btn danger' type='submit'>重启 frps</button></form></div>"
                "<div class='card'><h2>最近日志（100 行）</h2>"
                "<pre class='log'>%s</pre></div>"
                % (html.escape(self.wb.config.frps_unit), html.escape(status),
                   html.escape(logs)))
        self._send(200, page("frps 管控", body, user=sess["username"]))

    def _manage_restart(self):
        sess = self._require_login()
        if not sess:
            return
        form = self._read_form()
        if form.get("confirm") != "1":
            self._send(400, page("参数错误", "<div class='card'>缺少二次确认参数。</div>",
                                 user=sess["username"]))
            return
        ok, out = self.wb.systemd.restart()
        cls = "ok" if ok else "err"
        body = ("<div class='card'><h2>frps 管控</h2>"
                "<p class='%s'>%s</p><pre class='log'>%s</pre>"
                "<a class='btn' href='/manage'>返回</a></div>"
                % (cls, "重启命令已执行" if ok else "重启失败",
                   html.escape(out or "")))
        self._send(200, page("frps 管控", body, user=sess["username"]))

    # --- 配置页
    def _config_page(self):
        sess = self._require_login()
        if not sess:
            return
        info = parse_frps_toml(self.wb.config.frps_toml_path)
        if not info["exists"]:
            inner = "<p class='err'>未找到 frps 配置文件：%s</p>" % html.escape(
                self.wb.config.frps_toml_path)
        else:
            token_txt = ("已设置（长度 %d，仅显示掩码 ********）" % info["token_len"]
                         if info["token_set"] else "未设置")
            rows = [
                ("控制地址 / 端口", "%s : %s" % (info["bind_addr"] or "-", info["bind_port"] or "-")),
                ("vhost HTTP / HTTPS 端口", "%s / %s" % (info["vhost_http_port"] or "-",
                                                         info["vhost_https_port"] or "-")),
                ("认证方式", info["auth_method"] or "-"),
                ("auth.token", token_txt),
                ("webServer 地址 / 端口", "%s : %s" % (info["webserver_addr"] or "-",
                                                       info["webserver_port"] or "-")),
                ("webServer 用户", info["webserver_user"] or "-"),
                ("webServer 密码", "已设置（不显示）" if info["webserver_password_set"] else "未设置"),
            ]
            inner = "<table>" + "".join(
                "<tr><th style='width:220px'>%s</th><td>%s</td></tr>"
                % (html.escape(k), html.escape(v)) for k, v in rows) + "</table>"
        api_rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                html.escape(inst.name), html.escape(inst.api_base),
                "已配置" if inst.api_user else "未配置")
            for inst in self.wb.config.instances)
        body = ("<div class='card'><h2>当前回填参数（只读）</h2>%s"
                "<p class='muted'>凭据只存放在服务器环境文件中，页面永不显示明文。</p></div>"
                "<div class='card'><h2>frps 实例</h2><table><tr><th>名称</th>"
                "<th>API 地址</th><th>API 凭据</th></tr>%s</table></div>"
                % (inner, api_rows))
        self._send(200, page("配置", body, user=sess["username"]))

    # --- 反代网关
    def _handle_tunnel(self, parsed):
        match = re.match(r"^/tunnel/(\d+)(/.*)?$", parsed.path)
        if not match:
            self._send(404, "not found", "text/plain; charset=utf-8")
            return
        port = int(match.group(1))
        instance = self.wb.clients[0].instance
        target_host = instance.tunnel_host
        upstream_path = strip_tunnel_prefix(parsed.path, port)
        if parsed.query:
            upstream_path += "?" + parsed.query
        if is_upgrade_request(self.headers):
            self._tunnel_upgrade(port, target_host, upstream_path)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {}
        for key, value in self.headers.items():
            low = key.lower()
            if low in HOP_BY_HOP or low in ("host", "content-length"):
                continue
            headers[key] = value
        headers["Host"] = "%s:%d" % (target_host, port)
        conn = http.client.HTTPConnection(target_host, port, timeout=15)
        try:
            sock = socket.create_connection((target_host, port), timeout=15)
            conn.sock = sock
            conn.request(self.command, upstream_path, body=body, headers=headers)
            kind = sniff_response_head(sock, timeout=2.0)
            if kind == "ssh":
                self._send(502, page("SSH 隧道",
                                     ssh_notice_body(port,
                                                     self.wb.config.public_host)))
                return
            if kind == "other":
                self._send(502, page("无法打开", non_http_notice_body(port)))
                return
            sock.settimeout(15)
            resp = conn.getresponse()
            resp_body = resp.read()
        except Exception as exc:
            self._send(502, page("隧道不可达",
                                 "<div class='card'><p class='err'>连接隧道 %d 失败：%s</p></div>"
                                 % (port, html.escape(str(exc)))))
            return
        finally:
            conn.close()
        self.send_response(resp.status, resp.reason)
        sent_length = False
        for key, value in resp.getheaders():
            low = key.lower()
            if low in HOP_BY_HOP or low == "content-length":
                continue
            if low == "x-frame-options":
                continue
            if low == "content-security-policy":
                value = filter_csp(value)
                if value is None:
                    continue
            elif low == "location":
                value = rewrite_location(value, port, target_host)
            elif low == "set-cookie":
                value = rewrite_set_cookie(value, port)
            self.send_header(key, value)
        if self.command == "HEAD":
            self.send_header("Content-Length", str(len(resp_body)))
        else:
            self.send_header("Content-Length", str(len(resp_body)))
            sent_length = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp_body)

    def _tunnel_upgrade(self, port, target_host, upstream_path):
        """WebSocket 等 Upgrade 请求：原始 TCP 双向转发。"""
        try:
            upstream = socket.create_connection((target_host, port), timeout=15)
        except Exception as exc:
            self._send(502, "bad gateway: %s" % exc, "text/plain; charset=utf-8")
            return
        lines = ["%s %s %s" % (self.command, upstream_path, self.request_version)]
        for key, value in self.headers.items():
            if key.lower() == "host":
                value = "%s:%d" % (target_host, port)
            lines.append("%s: %s" % (key, value))
        upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1"))
        client = self.connection
        self.close_connection = True

        def pump(src, dst):
            try:
                while True:
                    readable, _, _ = select.select([src], [], [], 60)
                    if not readable:
                        break
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except Exception:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        threads = [
            threading.Thread(target=pump, args=(client, upstream), daemon=True),
            threading.Thread(target=pump, args=(upstream, client), daemon=True),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3600)


def create_server(config, host=None, port=None):
    server = ThreadingHTTPServer((host or config.host, port or config.port), Handler)
    server.wb = Workbench(config)
    server.daemon_threads = True
    return server


def main():
    config = Config()
    server = create_server(config)
    sys.stderr.write("frps-workbench %s listening on %s:%d\n"
                     % (APP_VERSION, config.host, config.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
