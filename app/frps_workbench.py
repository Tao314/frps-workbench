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
from urllib.parse import urlparse, parse_qs, quote, unquote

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
    """按实例封装的 frps API 客户端（Basic Auth，只读）。

    优先用 v2 API（/api/v2/*，客户端详情齐全）；v2 整体失败时回退 v1。
    """

    V2_TTL = 5  # v2 快照缓存秒数，避免每个页面请求都打三件套

    def __init__(self, instance):
        self.instance = instance
        self._v2_at = 0.0
        self._v2_data = None  # (info, proxies)；整体失败为 False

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

    def _fetch_v2(self):
        """拉 v2 三件套并组装 (info, proxies)；任一失败整体回退（返回 None）。"""
        now = time.time()
        if self._v2_data is not None and now - self._v2_at < self.V2_TTL:
            return self._v2_data or None
        try:
            info = build_v2_info(unwrap_v2(self._get_json("/api/v2/system/info")))
            clients_raw = unwrap_v2(self._get_json("/api/v2/clients")) or {}
            clients = {}
            for item in clients_raw.get("items") or []:
                client = normalize_v2_client(item)
                if client["client_id"]:
                    clients[client["client_id"]] = client
            proxies_raw = unwrap_v2(
                self._get_json("/api/v2/proxies?page=1&pageSize=200")) or {}
            proxies = [normalize_v2_proxy(item, clients)
                       for item in proxies_raw.get("items") or []]
            self._v2_data = (info, proxies)
        except Exception:
            self._v2_data = False
        self._v2_at = now
        return self._v2_data or None

    def serverinfo(self):
        v2 = self._fetch_v2()
        if v2:
            return v2[0]
        return self._get_json("/api/serverinfo")

    def proxies(self):
        v2 = self._fetch_v2()
        if v2:
            return v2[1]
        return self._proxies_v1()

    def _proxies_v1(self):
        """v1：合并各类型隧道；某类型接口失败/为空则跳过。"""
        result = []
        for ptype in PROXY_TYPES:
            try:
                data = self._get_json("/api/proxy/" + ptype)
            except Exception:
                continue
            for raw in (data or {}).get("proxies") or []:
                result.append(normalize_proxy(raw, ptype))
        return result


def unwrap_v2(payload):
    """v2 响应带 data 信封时取 data；没有信封就原样返回。"""
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        return payload["data"]
    return payload


def fmt_unix_time(ts):
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return ""
    if ts <= 0:
        return ""
    return time.strftime("%m-%d %H:%M:%S", time.localtime(ts))


def build_v2_info(data):
    """把 v2 /system/info 组装成与 v1 serverinfo 同名的键，供页面共用。"""
    data = data or {}
    config = data.get("config") or {}
    status = data.get("status") or {}
    return {
        "version": data.get("version") or "",
        "bindPort": config.get("bindPort"),
        "vhostHTTPPort": config.get("vhostHTTPPort"),
        "vhostHTTPSPort": config.get("vhostHTTPSPort"),
        "maxPoolCount": config.get("maxPoolCount"),
        "clientCounts": status.get("clientCounts"),
        "curConns": status.get("curConns"),
        "totalTrafficIn": status.get("totalTrafficIn"),
        "totalTrafficOut": status.get("totalTrafficOut"),
        "proxyTypeCount": status.get("proxyTypeCount") or {},
    }


def normalize_v2_client(item):
    item = item or {}
    return {
        "client_id": item.get("clientID") or "",
        "client_ip": item.get("clientIP") or "",
        "client_version": item.get("version") or "",
        "client_hostname": item.get("hostname") or "",
        "client_user": item.get("user") or "",
        "client_online": bool(item.get("online")),
        "client_since": fmt_unix_time(
            item.get("lastConnectedAt") or item.get("firstConnectedAt")),
        "client_first_seen": fmt_unix_time(item.get("firstConnectedAt")),
    }


def normalize_v2_proxy(item, clients_by_id):
    item = item or {}
    spec = item.get("spec") or {}
    ptype = spec.get("type") or ""
    sub = spec.get(ptype) or {} if ptype else {}
    status = item.get("status") or {}
    phase = status.get("phase") or ""
    client = (clients_by_id or {}).get(item.get("clientID") or "") or {}
    return {
        "name": item.get("name") or "",
        "type": ptype,
        "remote_port": sub.get("remotePort"),
        "local_ip": "",
        "client_id": item.get("clientID") or "",
        "client_ip": client.get("client_ip") or "",
        "client_version": client.get("client_version") or "",
        "client_hostname": client.get("client_hostname") or "",
        "client_user": client.get("client_user") or item.get("user") or "",
        "client_online": client.get("client_online"),
        "client_since": client.get("client_since") or "",
        "client_first_seen": client.get("client_first_seen") or "",
        "today_in": status.get("todayTrafficIn") or 0,
        "today_out": status.get("todayTrafficOut") or 0,
        "cur_conns": status.get("curConns") or 0,
        "status": "online" if phase in ("running", "online") else phase,
        "last_start": fmt_unix_time(status.get("lastStartAt")),
        "last_close": fmt_unix_time(status.get("lastCloseAt")),
    }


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
        "client_user": "",
        "client_online": None,
        "client_since": "",
        "client_first_seen": "",
        "today_in": raw.get("todayTrafficIn") or 0,
        "today_out": raw.get("todayTrafficOut") or 0,
        "cur_conns": raw.get("curConns") or 0,
        "status": raw.get("status") or "",
        "last_start": raw.get("lastStartTime") or "",
        "last_close": raw.get("lastCloseTime") or "",
    }


def client_display_name(names, client_id):
    """客户端显示名：隧道名的公共前缀（到最后一个 - 为止），无则 clientID 前 8 位。"""
    names = [n for n in names if n]
    if names:
        prefix = names[0]
        for name in names[1:]:
            i = 0
            while i < len(prefix) and i < len(name) and prefix[i] == name[i]:
                i += 1
            prefix = prefix[:i]
        if "-" in prefix:
            disp = prefix[:prefix.rindex("-")].strip("-")
            if disp:
                return disp
    return (client_id or "")[:8] or "-"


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
            "client_user": proxy.get("client_user") or "",
            "client_online": False,
            "client_since": proxy.get("client_since") or "",
            "client_first_seen": proxy.get("client_first_seen") or "",
            "proxies": [],
        })
        for field in ("client_ip", "client_version", "client_hostname",
                      "client_user", "client_since", "client_first_seen"):
            if not group[field] and proxy.get(field):
                group[field] = proxy[field]
        online = proxy.get("client_online")
        if online is None:
            online = proxy.get("status") == "online"
        group["client_online"] = group["client_online"] or bool(online)
        group["proxies"].append(proxy)
    for group in groups.values():
        group["proxies"].sort(key=lambda p: (p["remote_port"] is None, p["remote_port"] or 0))
        group["display_name"] = client_display_name(
            [p["name"] for p in group["proxies"]], group["client_id"])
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


def resolve_backend_path(doc_path, rel):
    """把相对引用按后端文档路径解析成后端绝对路径（.. 不越过根）。"""
    if rel.startswith("/"):
        raw = rel
    else:
        base = doc_path or "/"
        if not base.endswith("/"):
            base = base.rsplit("/", 1)[0] + "/"
        raw = base + rel
    parts = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    out = "/" + "/".join(parts)
    if raw.endswith("/") and not out.endswith("/"):
        out += "/"
    return out


_URL_ATTRS = (b"href", b"src", b"action", b"formaction", b"background",
              b"poster", b"data", b"cite", b"longdesc")
_ATTR_RE = re.compile(
    rb"(?i)\b(" + b"|".join(_URL_ATTRS) + rb")(\s*=\s*)"
    rb"(\"[^\"]*\"|'[^']*'|[^\s>]+)")
_SRCSET_RE = re.compile(rb"(?i)\b(srcset)(\s*=\s*)(\"[^\"]*\"|'[^']*')")
_CSS_URL_RE = re.compile(rb"url\(\s*([\"']?)(.*?)\1\s*\)")
_SCRIPT_RE = re.compile(rb"(?is)(<script\b[^>]*>)(.*?)(</script\s*>)")
_JS_STR_RE = re.compile(
    rb"([\"'])((?:/(?!/))[A-Za-z0-9_\-.~%+]+(?:/[A-Za-z0-9_\-.~%+]*)+"
    rb"(?:\?[A-Za-z0-9_\-.~%=&+]*)?)\1")
_META_TAG_RE = re.compile(rb"(?is)<meta\b[^>]*>")
_META_URL_RE = re.compile(rb"(?i)(url\s*=\s*)(/[^\"'>\s;]+)")


def rewrite_html_urls(body, port, doc_path="/"):
    """把后端 HTML 里会逃出网关前缀的 URL 改写回 /tunnel/<port>/ 下。

    经实测（中兴光猫登录页）有三类逃逸：
    - 属性里的绝对路径（href="/img/favicon.ico"）落到工作台根路径 404；
    - 内联 <style>/style 里的 url(../img/...) 按文档 URL 解析会爬到前缀之上 404；
    - <script> 字符串里的绝对路径（如登录前取 token 的 AJAX 地址）落到根路径
      404，回调不触发 -> 表单根本不提交、登录不了。
    相对引用（不带 ..）在前缀下本来就能对上，不动；协议相对 // 与
    http(s):/data:/# 开头的也不动；已带前缀的不重复加。
    只处理字节级 ASCII 路径，不解码正文，非 HTML 内容不要传进来。
    """
    prefix = tunnel_prefix(port).encode()

    def prefixed(val):
        if val.startswith(prefix + b"/") or val == prefix:
            return val
        return prefix + val

    def attr_sub(m):
        raw = m.group(3)
        if raw[:1] in (b'"', b"'"):
            quote, val = raw[:1], raw[1:-1]
        else:
            quote, val = b"", raw
        if val.startswith(b"/") and not val.startswith(b"//"):
            val = prefixed(val)
        return m.group(1) + m.group(2) + quote + val + quote

    def srcset_sub(m):
        raw = m.group(3)
        quote, val = raw[:1], raw[1:-1]
        cands = []
        for cand in val.split(b","):
            cand = cand.strip()
            if not cand:
                continue
            bits = cand.split(None, 1)
            url = bits[0]
            if url.startswith(b"/") and not url.startswith(b"//"):
                url = prefixed(url)
            cands.append(url + (b" " + bits[1] if len(bits) > 1 else b""))
        return m.group(1) + m.group(2) + quote + b", ".join(cands) + quote

    def css_url_sub(m):
        quote, val = m.group(1), m.group(2).strip()
        if not val or val.startswith((b"data:", b"http:", b"https:", b"//", b"#")):
            return m.group(0)
        if val.startswith(prefix + b"/"):
            return m.group(0)
        if val.startswith(b"/"):
            new = prefixed(val)
        else:
            new = prefixed(resolve_backend_path(
                doc_path, val.decode("utf-8", "replace")).encode())
        return b"url(" + quote + new + quote + b")"

    def script_sub(m):
        def js_str_sub(sm):
            val = sm.group(2)
            if val.startswith(prefix + b"/"):
                return sm.group(0)
            return sm.group(1) + prefix + val + sm.group(1)
        return m.group(1) + _JS_STR_RE.sub(js_str_sub, m.group(2)) + m.group(3)

    def meta_sub(m):
        tag = m.group(0)
        if b"refresh" not in tag.lower():
            return tag
        return _META_URL_RE.sub(
            lambda mm: mm.group(1) + prefixed(mm.group(2)), tag)

    body = _ATTR_RE.sub(attr_sub, body)
    body = _SRCSET_RE.sub(srcset_sub, body)
    body = _CSS_URL_RE.sub(css_url_sub, body)
    body = _SCRIPT_RE.sub(script_sub, body)
    body = _META_TAG_RE.sub(meta_sub, body)
    return body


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
html, body { overflow-x:hidden; overflow-x:clip; }
body { margin:0; font-family: -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background:#F5F6F8; color:#344054; font-size:14px; }
a { color:#2563EB; text-decoration:none; }
.topbar { background:#fff; border-bottom:1px solid #EAECF0; padding:10px 20px;
  display:flex; align-items:center; gap:16px; }
.topbar .brand { font-size:16px; font-weight:600; color:#344054; }
.topbar nav a { margin-right:14px; color:#344054; }
.topbar .spacer { flex:1; }
.wrap { max-width:1080px; margin:20px auto; padding:0 16px; }
.card { background:#fff; border:1px solid #EAECF0; border-radius:12px; padding:16px; margin-bottom:12px; overflow:hidden; }
.card h2 { font-size:16px; margin:0 0 12px; }
.card h3 { font-size:14px; margin:14px 0 8px; }
.tbl-wrap { overflow-x:auto; -webkit-overflow-scrolling:touch; max-width:100%; }
table { width:100%; border-collapse:collapse; font-size:12px; }
table.tbl { min-width:660px; }
table.tbl.fit { min-width:0; }
th, td { text-align:left; padding:6px 4px; border-bottom:1px solid #EAECF0; }
th { color:#667085; font-weight:500; white-space:nowrap; }
td.nw { white-space:nowrap; }
.btn { display:inline-block; background:#2563EB; color:#fff; border:none; border-radius:8px;
  padding:7px 14px; font-size:13px; cursor:pointer; }
.btn.secondary { background:#fff; color:#344054; border:1px solid #EAECF0; }
.btn.sm { padding:4px 8px; font-size:12px; border-radius:6px; }
.ops { display:inline-flex; align-items:center; gap:4px; flex-wrap:nowrap; }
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
.tag { display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px; background:#EEF4FF; color:#2563EB; white-space:nowrap; }
.tag.off { background:#FEF3F2; color:#DC2626; }
iframe.tunnel { width:100%; height:calc(100vh - 130px); border:1px solid #EAECF0; border-radius:12px; background:#fff; }
.layout { display:flex; align-items:flex-start; max-width:1320px; margin:0 auto; }
.sidebar { flex:0 0 224px; width:224px; padding:16px 4px 16px 16px; position:sticky; top:0;
  display:flex; flex-direction:column; gap:4px; }
.sidebar .mi { display:flex; align-items:center; gap:8px; padding:8px 10px; border-radius:8px; color:#344054; }
.sidebar .mi:hover { background:#EEF4FF; }
.sidebar .mi.active { background:#EEF4FF; color:#2563EB; font-weight:600; }
.sidebar .mi .dot { flex:0 0 8px; width:8px; height:8px; border-radius:50%; background:#98A2B3; }
.sidebar .mi .dot.on { background:#07845B; }
.sidebar .mi-name { font-size:14px; white-space:nowrap; }
.sidebar .mi-count { margin-left:auto; font-size:11px; color:#667085; background:#F2F4F7;
  border-radius:999px; padding:0 6px; line-height:1.7; font-weight:400; }
.chips { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
.chips .mi { display:flex; align-items:center; gap:8px; padding:8px 10px; border-radius:8px;
  color:#344054; background:#F9FAFB; border:1px solid #EAECF0; }
.chips .mi:hover { background:#EEF4FF; }
.chips .mi .dot { flex:0 0 8px; width:8px; height:8px; border-radius:50%; background:#98A2B3; }
.chips .mi .dot.on { background:#07845B; }
.chips .mi-name { font-size:14px; white-space:nowrap; }
.chips .mi-count { font-size:11px; color:#667085; background:#F2F4F7;
  border-radius:999px; padding:0 6px; line-height:1.7; }
.main { flex:1; min-width:0; padding:16px; }
@media (max-width: 760px) {
  .layout { flex-direction:column; }
  .sidebar { flex:none; width:100%; flex-direction:row; overflow-x:auto; padding:8px; position:static; }
  .sidebar .mi { white-space:nowrap; flex:0 0 auto; }
  .main { width:100%; padding:8px; }
}
.kv { display:grid; grid-template-columns:repeat(2,1fr); gap:8px; }
.kv .item { background:#F9FAFB; border-radius:8px; padding:6px 8px; }
.kv .item .k { color:#667085; font-size:11px; }
.kv .item .v { font-size:15px; font-weight:600; margin-top:1px; line-height:1.25; }
@media (min-width: 760px) {
  .kv { grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; }
}
"""


def page(title, body, user=None, menu=None):
    top = ""
    if user:
        top = ("<div class='spacer'></div>"
               "<span class='muted'>%s</span>"
               "<form method='post' action='/logout' style='display:inline'>"
               "<button class='btn secondary' type='submit'>退出</button></form>"
               % html.escape(user))
    if user and menu is not None:
        content = ("<div class='layout'><aside class='sidebar'>%s</aside>"
                   "<main class='main'>%s</main></div>" % (menu, body))
    else:
        content = "<div class='wrap'>%s</div>" % body
    return ("<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>%s · frps 工作台</title><style>%s</style></head><body>"
            "<div class='topbar'><span class='brand'>frps 工作台</span>%s</div>"
            "%s</body></html>"
            % (html.escape(title), CSS, top, content)).encode("utf-8")


# ---------------------------------------------------------------- HTTP 处理

class Workbench:
    SNAP_TTL = 5  # 快照缓存秒数（菜单/总览/详情共用，避免重复打 frps API）

    def __init__(self, config):
        self.config = config
        self.store = StateStore(config.state_path)
        self.systemd = Systemd(config)
        self.clients = [FrpsClient(inst) for inst in config.instances]
        self._snap = None
        self._snap_at = 0.0

    def snapshot(self):
        """每个实例一份 {client, info, err, proxies, groups}，带短缓存。"""
        now = time.time()
        if self._snap is not None and now - self._snap_at < self.SNAP_TTL:
            return self._snap
        snaps = []
        for client in self.clients:
            try:
                info = client.serverinfo()
                err = None
            except Exception as exc:
                info, err = None, str(exc)
            try:
                proxies = client.proxies()
            except Exception:
                proxies = []
            snaps.append({
                "client": client, "info": info, "err": err,
                "proxies": proxies, "groups": group_clients(proxies),
            })
        self._snap = snaps
        self._snap_at = now
        return snaps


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
        if self.command == "GET" and path.startswith("/client/"):
            if not self._require_login():
                return
            self._client_page(path)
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

    # --- 菜单与共用渲染
    @staticmethod
    def _client_chip(group, active=False):
        """客户端入口 chip：状态点 + 名称 + 隧道数徽标（不带 IP）。
        菜单与总览卡片顶部共用同一份渲染，保证两处样式一致。"""
        dot = "on" if group["client_online"] else "off"
        return ("<a class='mi%s' href='/client/%s'>"
                "<span class='dot %s'></span>"
                "<span class='mi-name'>%s</span>"
                "<span class='mi-count'>%d</span></a>" % (
                    " active" if active else "",
                    quote(group["client_id"], safe=""), dot,
                    html.escape(group["display_name"]),
                    len(group["proxies"])))

    def _menu_html(self, active=""):
        items = ["<a class='mi%s' href='/'>总览</a>"
                 % (" active" if active == "overview" else "")]
        for snap in self.wb.snapshot():
            for group in snap["groups"]:
                items.append(self._client_chip(
                    group, active == "client:" + group["client_id"]))
        items.append("<a class='mi%s' href='/manage'>frps 管控</a>"
                     % (" active" if active == "manage" else ""))
        items.append("<a class='mi%s' href='/config'>配置</a>"
                     % (" active" if active == "config" else ""))
        return "".join(items)

    def _render(self, title, body, sess, active=""):
        return page(title, body, user=sess["username"],
                    menu=self._menu_html(active))

    def _proxy_row(self, proxy):
        status = ("<span class='tag'>在线</span>" if proxy["status"] == "online"
                  else "<span class='tag off'>%s</span>" % html.escape(proxy["status"] or "离线"))
        open_btn = ""
        if proxy["remote_port"] and is_ssh_proxy(proxy):
            cmd = ssh_command(proxy["remote_port"], self.wb.config.public_host)
            open_btn = ("<span class='ops'><span class='tag'>SSH</span> <code>%s</code> "
                        "<button class='btn sm secondary' type='button' "
                        "onclick=\"navigator.clipboard.writeText('%s')\">复制</button></span> "
                        "<span class='muted'>把 user 换成实际账号</span>"
                        % (html.escape(cmd), cmd))
        elif proxy["remote_port"]:
            open_btn = ("<span class='ops'>"
                        "<a class='btn sm secondary' href='/view/%d'>在工作台打开</a>"
                        "<a class='btn sm secondary' target='_blank' href='/tunnel/%d/'>新标签打开</a>"
                        "</span>"
                        % (proxy["remote_port"], proxy["remote_port"]))
        return ("<tr><td class='nw'>%s</td><td class='nw'>%s</td><td class='nw'>%s</td>"
                "<td class='nw'>%s / %s</td><td class='nw'>%d</td>"
                "<td class='nw'>%s</td><td class='nw'>%s</td><td>%s</td></tr>" % (
                    html.escape(proxy["name"]), html.escape(proxy["type"]),
                    proxy["remote_port"] if proxy["remote_port"] else "-",
                    fmt_bytes(proxy["today_in"]), fmt_bytes(proxy["today_out"]),
                    proxy["cur_conns"], status,
                    html.escape(proxy["last_start"] or "-"), open_btn))

    def _proxy_table(self, proxies, heading="隧道"):
        rows = [self._proxy_row(p) for p in sorted(
            proxies, key=lambda p: (p["remote_port"] is None, p["remote_port"] or 0))]
        return ("<h3>%s</h3><div class='tbl-wrap'><table class='tbl'><tr><th>名称</th><th>类型</th><th>远程端口</th>"
                "<th>今日流量 入/出</th><th>连接</th><th>状态</th><th>上次启动</th><th></th></tr>"
                % html.escape(heading)
                + "".join(rows) + "</table></div>")

    # --- 总览
    def _overview(self):
        sess = self._require_login()
        if not sess:
            return
        cards = []
        for snap in self.wb.snapshot():
            inst = snap["client"].instance
            info, err = snap["info"], snap["err"]
            proxies, groups = snap["proxies"], snap["groups"]
            if err:
                cards.append("<div class='card'><h2>%s</h2>"
                             "<p class='err'>frps API 连接失败：%s</p></div>"
                             % (html.escape(inst.name), html.escape(err)))
                continue
            ptc = info.get("proxyTypeCount") or {}
            ptc_text = " · ".join("%s×%s" % (k, ptc[k]) for k in sorted(ptc)) or "-"
            kv = ("<div class='kv stats'>"
                  "<div class='item'><div class='k'>frps 版本</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>控制端口</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>在线客户端</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>隧道总数</div><div class='v'>%d</div></div>"
                  "<div class='item'><div class='k'>隧道类型</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>当前连接</div><div class='v'>%s</div></div>"
                  "<div class='item'><div class='k'>累计流量 入/出</div><div class='v'>%s / %s</div></div>"
                  "</div>" % (
                      html.escape(str(info.get("version", "-"))),
                      html.escape(str(info.get("bindPort", "-"))),
                      html.escape(str(info.get("clientCounts", len(groups)))),
                      len(proxies),
                      html.escape(ptc_text),
                      html.escape(str(info.get("curConns", 0))),
                      fmt_bytes(info.get("totalTrafficIn")),
                      fmt_bytes(info.get("totalTrafficOut"))))
            # 总览只留统计卡：隧道在各客户端详情页看，这里不再重复渲染
            # 隧道表（同一信息只出现一次）。但客户端入口除菜单外，在卡片
            # 顶部、统计网格上方再放一排 chip（手机菜单要横滑会被截断，
            # 这里换行排满、不用横滑，几个客户端一眼全看到）。
            entries = ""
            if groups:
                entries = ("<div class='chips'>%s</div>" % "".join(
                    self._client_chip(g) for g in groups))
            cards.append("<div class='card'><h2>%s</h2>%s%s</div>"
                         % (html.escape(inst.name), entries, kv))
        self._send(200, self._render("总览", "".join(cards), sess, active="overview"))

    # --- 客户端详情
    def _client_page(self, path):
        sess = self._session()[1]
        client_id = unquote(path[len("/client/"):])
        target = None
        for snap in self.wb.snapshot():
            for group in snap["groups"]:
                if group["client_id"] == client_id:
                    target = group
                    break
            if target is not None:
                break
        if target is None:
            self._send(404, self._render(
                "客户端不存在",
                "<div class='card'>找不到这个客户端（可能已离线）。</div>", sess))
            return
        today_in = sum(p["today_in"] for p in target["proxies"])
        today_out = sum(p["today_out"] for p in target["proxies"])
        status_tag = ("<span class='tag'>在线</span>" if target["client_online"]
                      else "<span class='tag off'>离线</span>")
        kv = ("<div class='kv stats'>"
              "<div class='item'><div class='k'>IP</div><div class='v'>%s</div></div>"
              "<div class='item'><div class='k'>frpc 版本</div><div class='v'>%s</div></div>"
              "<div class='item'><div class='k'>主机名</div><div class='v'>%s</div></div>"
              "<div class='item'><div class='k'>上线时间</div><div class='v'>%s</div></div>"
              "<div class='item'><div class='k'>在线状态</div><div class='v'>%s</div></div>"
              "<div class='item'><div class='k'>隧道数</div><div class='v'>%d</div></div>"
              "<div class='item'><div class='k'>今日流量 入</div><div class='v'>%s</div></div>"
              "<div class='item'><div class='k'>今日流量 出</div><div class='v'>%s</div></div>"
              "</div>" % (
                  html.escape(target["client_ip"] or "-"),
                  html.escape(target["client_version"] or "-"),
                  html.escape(target["client_hostname"] or "—"),
                  html.escape(target["client_since"] or "-"),
                  status_tag,
                  len(target["proxies"]),
                  fmt_bytes(today_in),
                  fmt_bytes(today_out)))
        body = ("<div class='card'><h2>客户端 %s</h2>"
                "<p class='muted'>clientID %s</p>%s%s</div>" % (
                    html.escape(target["display_name"]),
                    html.escape(target["client_id"] or "-"), kv,
                    self._proxy_table(target["proxies"])))
        self._send(200, self._render("客户端 " + target["display_name"], body,
                                     sess, active="client:" + client_id))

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
        self._send(200, self._render("隧道 %d" % port, body, sess))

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
        self._send(200, self._render("frps 管控", body, sess, active="manage"))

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
        self._send(200, self._render("frps 管控", body, sess, active="manage"))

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
            inner = "<div class='tbl-wrap'><table class='tbl fit'>" + "".join(
                "<tr><th style='width:220px'>%s</th><td>%s</td></tr>"
                % (html.escape(k), html.escape(v)) for k, v in rows) + "</table></div>"
        api_rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                html.escape(inst.name), html.escape(inst.api_base),
                "已配置" if inst.api_user else "未配置")
            for inst in self.wb.config.instances)
        body = ("<div class='card'><h2>当前回填参数（只读）</h2>%s"
                "<p class='muted'>凭据只存放在服务器环境文件中，页面永不显示明文。</p></div>"
                "<div class='card'><h2>frps 实例</h2><div class='tbl-wrap'>"
                "<table class='tbl fit'><tr><th>名称</th>"
                "<th>API 地址</th><th>API 凭据</th></tr>%s</table></div></div>"
                % (inner, api_rows))
        self._send(200, self._render("配置", body, sess, active="config"))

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
            if low in HOP_BY_HOP or low in ("host", "content-length",
                                            "accept-encoding"):
                continue
            headers[key] = value
        headers["Host"] = "%s:%d" % (target_host, port)
        # 只要 identity 响应：HTML 要做 URL 重写，压缩过的正文改不了
        headers["Accept-Encoding"] = "identity"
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
        # HTML 正文里的绝对路径 / ../ 引用会逃出网关前缀（资源 404、登录
        # token 接口 404），改写回前缀下；只对无压缩的 text/html 做，
        # 其他类型与压缩响应原样透传。改写后正文变了，ETag/Content-MD5
        # 一并丢弃，Content-Length 本来就会按下发字节数重算。
        rewritten = False
        ctype = (resp.getheader("Content-Type") or "").lower()
        cenc = (resp.getheader("Content-Encoding") or "").lower()
        if (self.command != "HEAD" and resp_body and "text/html" in ctype
                and cenc in ("", "identity")):
            new_body = rewrite_html_urls(
                resp_body, port, upstream_path.split("?", 1)[0])
            if new_body != resp_body:
                resp_body = new_body
                rewritten = True
        self.send_response(resp.status, resp.reason)
        sent_length = False
        for key, value in resp.getheaders():
            low = key.lower()
            if low in HOP_BY_HOP or low == "content-length":
                continue
            if rewritten and low in ("etag", "content-md5"):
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
