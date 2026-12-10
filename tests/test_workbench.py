# -*- coding: utf-8 -*-
"""frps 工作台单元 + 端到端测试（全部假数据，不含任何真实凭据/IP/隧道名）。"""

import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "frps_workbench.py")
spec = importlib.util.spec_from_file_location("frps_workbench", APP_PATH)
wb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wb)


# ---------------------------------------------------------------- 纯函数

class PureFunctionTests(unittest.TestCase):
    def test_css_overflow_guards(self):
        # 参考 VPNGate 控制台：页面级 overflow-x:clip 兜底，横滚只发生在表格 wrap 内
        self.assertIn("overflow-x:clip", wb.CSS)
        self.assertIn(".tbl-wrap", wb.CSS)
        self.assertIn("overflow-x:auto", wb.CSS)
        self.assertIn("min-width:660px", wb.CSS)

    def test_strip_prefix(self):
        self.assertEqual(wb.strip_tunnel_prefix("/tunnel/6302/cgi-bin/luci", 6302),
                         "/cgi-bin/luci")
        self.assertEqual(wb.strip_tunnel_prefix("/tunnel/6302", 6302), "/")
        self.assertEqual(wb.strip_tunnel_prefix("/tunnel/6302/", 6302), "/")
        self.assertEqual(wb.strip_tunnel_prefix("/other", 6302), "/other")

    def test_rewrite_location_root_relative(self):
        self.assertEqual(wb.rewrite_location("/home", 6302), "/tunnel/6302/home")
        self.assertEqual(wb.rewrite_location("/", 6302), "/tunnel/6302/")

    def test_rewrite_location_absolute_same_port(self):
        self.assertEqual(
            wb.rewrite_location("http://127.0.0.1:6302/home?a=1", 6302),
            "/tunnel/6302/home?a=1")
        self.assertEqual(
            wb.rewrite_location("http://example-host:6302/x", 6302),
            "/tunnel/6302/x")

    def test_rewrite_location_untouched(self):
        self.assertEqual(wb.rewrite_location("http://other.example:9999/x", 6302),
                         "http://other.example:9999/x")
        self.assertEqual(wb.rewrite_location("relative/page", 6302), "relative/page")
        self.assertEqual(wb.rewrite_location("//cdn.example/x", 6302), "//cdn.example/x")
        self.assertEqual(wb.rewrite_location("", 6302), "")

    def test_rewrite_set_cookie(self):
        self.assertEqual(
            wb.rewrite_set_cookie("sid=abc; Path=/; HttpOnly", 6302),
            "sid=abc; Path=/tunnel/6302/; HttpOnly")
        self.assertEqual(
            wb.rewrite_set_cookie("sid=abc; Path=/cgi-bin; HttpOnly", 6302),
            "sid=abc; Path=/tunnel/6302/cgi-bin; HttpOnly")
        self.assertEqual(
            wb.rewrite_set_cookie("sid=abc; HttpOnly", 6302),
            "sid=abc; HttpOnly; Path=/tunnel/6302/")

    def test_resolve_backend_path(self):
        self.assertEqual(wb.resolve_backend_path("/", "../img/a.png"), "/img/a.png")
        self.assertEqual(wb.resolve_backend_path("/sub/page.html", "../img/a.png"),
                         "/img/a.png")
        self.assertEqual(wb.resolve_backend_path("/sub/page.html", "img/a.png"),
                         "/sub/img/a.png")
        self.assertEqual(wb.resolve_backend_path("/sub/", "./a.png"), "/sub/a.png")
        self.assertEqual(wb.resolve_backend_path("/", "/img/a.png"), "/img/a.png")

    def test_rewrite_html_urls(self):
        html = (b'<link href="/img/favicon.ico">'
                b'<link href="css/login.css">'
                b'<a href="//cdn.example/x">y</a>'
                b'<a href="https://ext.example/x">z</a>'
                b'<img src="/img/logo.png">'
                b'<form action="/login"></form>'
                b'<style>.a{background:url(../img/bg.gif)}'
                b'.b{background:url(data:image/png;base64,AA)}'
                b'.c{background:url(/img/c.png)}</style>'
                b'<script>var u="/function_module/login/token.lua";'
                b'var v="/tunnel/6101/img/logo.png";'
                b'var w="/a";</script>')
        out = wb.rewrite_html_urls(html, 6101, "/")
        # 属性绝对路径加前缀；普通相对/协议相对/外站绝对不动
        self.assertIn(b'href="/tunnel/6101/img/favicon.ico"', out)
        self.assertIn(b'href="css/login.css"', out)
        self.assertIn(b'href="//cdn.example/x"', out)
        self.assertIn(b'href="https://ext.example/x"', out)
        self.assertIn(b'src="/tunnel/6101/img/logo.png"', out)
        self.assertIn(b'action="/tunnel/6101/login"', out)
        # 内联样式 url()：../ 按后端文档路径解析后加前缀；data: 不动
        self.assertIn(b'url(/tunnel/6101/img/bg.gif)', out)
        self.assertIn(b'url(/tunnel/6101/img/c.png)', out)
        self.assertIn(b'url(data:image/png;base64,AA)', out)
        # 脚本字符串里的绝对路径（登录 token 接口那类）加前缀；
        # 已带前缀的不重复加；单个短路径 "/a" 不动（避免误伤普通字符串）
        self.assertIn(b'"/tunnel/6101/function_module/login/token.lua"', out)
        self.assertIn(b'"/tunnel/6101/img/logo.png"', out)
        self.assertIn(b'"/a"', out)
        self.assertNotIn(b'/tunnel/6101/tunnel', out)

    def test_filter_csp(self):
        self.assertEqual(
            wb.filter_csp("default-src 'self'; frame-ancestors 'none'"),
            "default-src 'self'")
        self.assertIsNone(wb.filter_csp("frame-ancestors 'none'"))
        self.assertIsNone(wb.filter_csp(None))

    def test_password_hash(self):
        salt, digest = wb.hash_password("secret-1")
        self.assertTrue(wb.verify_password("secret-1", salt, digest))
        self.assertFalse(wb.verify_password("wrong", salt, digest))

    def test_normalize_and_group(self):
        raw = {
            "name": "demo-web", "clientID": "cid-1",
            "conf": {"type": "tcp", "remotePort": 18080, "localIP": "127.0.0.1"},
            "todayTrafficIn": 100, "todayTrafficOut": 200, "curConns": 1,
            "status": "online", "lastStartTime": "01-01 00:00:00",
            "clientInfo": {"ip": "192.0.2.10", "version": "0.1.0", "hostname": "demo"},
        }
        proxy = wb.normalize_proxy(raw, "tcp")
        self.assertEqual(proxy["remote_port"], 18080)
        groups = wb.group_clients([proxy])
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["client_ip"], "192.0.2.10")
        self.assertEqual(len(groups[0]["proxies"]), 1)

    def test_is_ssh_proxy(self):
        self.assertTrue(wb.is_ssh_proxy({"name": "HOME-ROUTER-SSH"}))
        self.assertTrue(wb.is_ssh_proxy({"name": "demo-ssh-tunnel"}))
        self.assertTrue(wb.is_ssh_proxy({"name": "Ssh-Mixed"}))
        self.assertFalse(wb.is_ssh_proxy({"name": "demo-web"}))
        self.assertFalse(wb.is_ssh_proxy({"name": ""}))
        self.assertFalse(wb.is_ssh_proxy({}))

    def test_ssh_command(self):
        self.assertEqual(wb.ssh_command(6322, "frps.tao314.top"),
                         "ssh -p 6322 user@frps.tao314.top")
        self.assertEqual(wb.ssh_command(6222, "frp.example.com"),
                         "ssh -p 6222 user@frp.example.com")

    def test_classify_response_head(self):
        self.assertEqual(wb.classify_response_head(b"SSH-2.0-dropbear\r\n"), "ssh")
        self.assertEqual(wb.classify_response_head(b"HTTP/1.1 200 OK\r\n"), "http")
        self.assertEqual(wb.classify_response_head(b"HT"), "partial")
        self.assertEqual(wb.classify_response_head(b"SSH"), "partial")
        self.assertEqual(wb.classify_response_head(b"\x16\x03\x01\x00\x2a"), "other")
        self.assertEqual(wb.classify_response_head(b""), "unknown")

    def test_parse_toml_masks_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "frps.toml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('bindPort = 5443\nvhostHTTPPort = 8888\n'
                         'auth.method = "token"\nauth.token = "fake-token-123"\n'
                         'webServer.addr = "127.0.0.1"\nwebServer.port = 6443\n'
                         'webServer.user = "demo"\nwebServer.password = "fake-pw"\n')
            info = wb.parse_frps_toml(path)
        self.assertTrue(info["exists"])
        self.assertEqual(info["bind_port"], "5443")
        self.assertTrue(info["token_set"])
        self.assertEqual(info["token_len"], len("fake-token-123"))
        self.assertNotIn("fake-token-123", json.dumps(info))
        self.assertNotIn("fake-pw", json.dumps(info))

    def test_v2_info_mapping(self):
        info = wb.build_v2_info({
            "version": "0.72.0",
            "config": {"bindPort": 5443, "vhostHTTPPort": 8888,
                       "vhostHTTPSPort": 7443, "maxPoolCount": 5},
            "status": {"totalTrafficIn": 10, "totalTrafficOut": 20,
                       "curConns": 3, "clientCounts": 2,
                       "proxyTypeCount": {"tcp": 19}}})
        self.assertEqual(info["version"], "0.72.0")
        self.assertEqual(info["bindPort"], 5443)
        self.assertEqual(info["clientCounts"], 2)
        self.assertEqual(info["curConns"], 3)
        self.assertEqual(info["totalTrafficIn"], 10)
        self.assertEqual(info["proxyTypeCount"], {"tcp": 19})

    def test_v2_proxy_links_client(self):
        client = wb.normalize_v2_client({
            "clientID": "cid-a", "user": "demo", "version": "0.72.0",
            "hostname": "host-a", "clientIP": "203.0.113.10",
            "firstConnectedAt": FAKE_FIRST_TS, "lastConnectedAt": FAKE_LAST_TS,
            "online": True})
        self.assertEqual(client["client_since"], wb.fmt_unix_time(FAKE_LAST_TS))
        proxy = wb.normalize_v2_proxy({
            "name": "demo-web", "clientID": "cid-a",
            "spec": {"type": "tcp", "tcp": {"remotePort": 18080}},
            "status": {"phase": "running", "todayTrafficIn": 100,
                       "todayTrafficOut": 200, "curConns": 1,
                       "lastStartAt": FAKE_LAST_TS, "lastCloseAt": 0}},
            {"cid-a": client})
        self.assertEqual(proxy["remote_port"], 18080)
        self.assertEqual(proxy["client_ip"], "203.0.113.10")
        self.assertEqual(proxy["client_version"], "0.72.0")
        self.assertEqual(proxy["client_hostname"], "host-a")
        self.assertEqual(proxy["status"], "online")
        self.assertEqual(proxy["last_start"], wb.fmt_unix_time(FAKE_LAST_TS))
        groups = wb.group_clients([proxy])
        self.assertEqual(groups[0]["client_ip"], "203.0.113.10")
        self.assertTrue(groups[0]["client_online"])
        self.assertEqual(groups[0]["client_since"], wb.fmt_unix_time(FAKE_LAST_TS))

    def test_v2_udp_proxy_remote_port(self):
        proxy = wb.normalize_v2_proxy({
            "name": "demo-dns", "clientID": "cid-a",
            "spec": {"type": "udp", "udp": {"remotePort": 15353}},
            "status": {"phase": "running"}}, {})
        self.assertEqual(proxy["type"], "udp")
        self.assertEqual(proxy["remote_port"], 15353)
        self.assertEqual(proxy["client_ip"], "")

    def test_display_name(self):
        self.assertEqual(
            wb.client_display_name(["LP-AC2100", "LP-OpenWRT"], "abcdef123456"), "LP")
        self.assertEqual(
            wb.client_display_name(["SH-AC2100", "SH-AC2100-SSH"], "abcdef123456"), "SH")
        self.assertEqual(
            wb.client_display_name(["foo", "bar"], "1234567890abcdef"), "12345678")
        self.assertEqual(wb.client_display_name([], "1234567890abcdef"), "12345678")


class V2ClientTests(unittest.TestCase):
    """FrpsClient：v2 可用时走 v2 关联客户端信息；v2 整体失败回退 v1。"""

    def _start_api(self, serve_v2):
        backend = ThreadingHTTPServer(("127.0.0.1", 0), FakeBackendHandler)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        self.addCleanup(backend.shutdown)
        api = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_fake_api_handler(backend.server_address[1], serve_v2=serve_v2))
        threading.Thread(target=api.serve_forever, daemon=True).start()
        self.addCleanup(api.shutdown)
        inst = wb.Instance("fake", "http://127.0.0.1:%d" % api.server_address[1],
                           "demo-user", "demo-pass")
        return wb.FrpsClient(inst), backend.server_address[1]

    def test_v2_preferred(self):
        client, backend_port = self._start_api(serve_v2=True)
        info = client.serverinfo()
        self.assertEqual(info["version"], "0.72.0")
        self.assertEqual(info["proxyTypeCount"], {"tcp": 3})
        proxies = {p["name"]: p for p in client.proxies()}
        self.assertEqual(proxies["demo-web"]["remote_port"], backend_port)
        self.assertEqual(proxies["demo-web"]["client_ip"], "203.0.113.10")
        self.assertEqual(proxies["demo-web"]["client_version"], "0.72.0")
        self.assertEqual(proxies["demo-web"]["client_hostname"], "demo-host")
        self.assertEqual(proxies["other-web"]["client_hostname"], "")

    def test_v2_failure_falls_back_to_v1(self):
        client, _ = self._start_api(serve_v2=False)
        info = client.serverinfo()
        self.assertEqual(info["version"], "0.72.0")
        proxies = {p["name"]: p for p in client.proxies()}
        self.assertIn("demo-web", proxies)
        # v1 假数据没有 clientInfo，正是原缺失场景：回退不报错、字段为空
        self.assertEqual(proxies["demo-web"]["client_ip"], "")


# ---------------------------------------------------------------- 假服务

class FakeBackendHandler(BaseHTTPRequestHandler):
    """模拟 LuCI 类后端：根路径服务、根相对跳转、Set-Cookie、X-Frame-Options。"""

    def log_message(self, *args):
        pass

    def _reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    PAGE_HTML = (
        b"<html><head>"
        b"<link rel='shortcut icon' href=\"/img/favicon.ico\">"
        b"<link rel='stylesheet' href=\"css/login.css\">"
        b"<style>.t{background:url(../img/login_title.gif)}"
        b".u{background:url(\"/img/abs.png\")}</style>"
        b"</head><body>"
        b"<img src=\"/img/logo.png\""
        b" srcset=\"/img/logo.png 1x, img/logo2.png 2x\">"
        b"<div style=\"background:url(../img/bg.png)\"></div>"
        b"<form method=\"post\" action=\"/login\">"
        b"<input name=\"Username\"></form>"
        b"<script>var tokenUrl = \"/api/token.lua\";</script>"
        b"</body></html>")
    PNG_BYTES = b"\x89PNG\r\n\x1a\nFAKEPNG"

    def do_GET(self):
        if self.path == "/":
            self._reply(200, b"<html>fake backend home</html>", [
                ("Content-Type", "text/html"),
                ("X-Frame-Options", "DENY"),
                ("Content-Security-Policy", "frame-ancestors 'none'"),
                ("Set-Cookie", "sid=fake; Path=/; HttpOnly"),
            ])
        elif self.path == "/page":
            self._reply(200, self.PAGE_HTML, [
                ("Content-Type", "text/html; charset=utf-8"),
                ("ETag", '"fake-etag"'),
            ])
        elif self.path == "/img/logo.png":
            self._reply(200, self.PNG_BYTES, [("Content-Type", "image/png")])
        elif self.path == "/api/token.lua":
            self._reply(200, b"tok123", [("Content-Type", "text/plain")])
        elif self.path == "/redir":
            self._reply(302, b"", [("Location", "/home")])
        elif self.path == "/absredir":
            port = self.server.server_address[1]
            self._reply(302, b"", [("Location", "http://127.0.0.1:%d/home" % port)])
        elif self.path == "/home":
            self._reply(200, b"home page", [("Content-Type", "text/plain")])
        else:
            self._reply(404, b"nope")

    def do_POST(self):
        if self.path == "/login":
            length = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(length) if length else b""
            self._reply(200, b"login reached: " + data,
                        [("Content-Type", "text/plain")])
        else:
            self._reply(404, b"nope")


class FakeSshServer:
    """假 SSH 后端：接受连接后立刻发送 SSH 横幅，从不说 HTTP。"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stopped = False

    def start(self):
        threading.Thread(target=self._serve, daemon=True).start()
        return self

    def _serve(self):
        while not self._stopped:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _handle(conn):
        try:
            conn.sendall(b"SSH-2.0-dropbear_2020.81\r\n")
            conn.settimeout(5)
            try:
                while conn.recv(4096):
                    pass
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stopped = True
        try:
            self.sock.close()
        except OSError:
            pass


FAKE_FIRST_TS = 1765000000
FAKE_LAST_TS = 1765000600


def make_fake_api_handler(backend_port, ssh_port=None, serve_v2=True):
    class FakeApiHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, obj):
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _v2_item(self, name, client_id, port, today_in=0, today_out=0):
            return {
                "name": name, "user": "demo", "clientID": client_id,
                "spec": {"type": "tcp", "tcp": {
                    "remotePort": port,
                    "transport": {"useEncryption": True, "useCompression": True}}},
                "status": {"phase": "running", "todayTrafficIn": today_in,
                           "todayTrafficOut": today_out, "curConns": 1,
                           "lastStartAt": FAKE_LAST_TS, "lastCloseAt": 0},
            }

        def _v2(self):
            if self.path == "/api/v2/system/info":
                self._json({"data": {
                    "version": "0.72.0",
                    "config": {"bindPort": 5443, "vhostHTTPPort": 8888,
                               "vhostHTTPSPort": 7443, "maxPoolCount": 5},
                    "status": {"totalTrafficIn": 2048, "totalTrafficOut": 4096,
                               "curConns": 1, "clientCounts": 2,
                               "proxyTypeCount": {"tcp": 3}}}})
                return True
            if self.path == "/api/v2/clients":
                self._json({"data": {"total": 2, "items": [
                    {"key": "k1", "user": "demo", "clientID": "cid-demo",
                     "runID": "run-demo", "version": "0.72.0",
                     "hostname": "demo-host", "clientIP": "203.0.113.10",
                     "firstConnectedAt": FAKE_FIRST_TS,
                     "lastConnectedAt": FAKE_LAST_TS, "online": True},
                    {"key": "k2", "user": "other", "clientID": "cid-other",
                     "runID": "run-other", "version": "0.60.0",
                     "hostname": "", "clientIP": "203.0.113.20",
                     "firstConnectedAt": FAKE_FIRST_TS,
                     "lastConnectedAt": FAKE_LAST_TS, "online": True},
                ]}})
                return True
            if self.path.startswith("/api/v2/proxies"):
                items = [self._v2_item("demo-web", "cid-demo", backend_port, 100, 200)]
                if ssh_port:
                    items.append(self._v2_item("demo-ssh", "cid-demo", ssh_port))
                items.append(self._v2_item("other-web", "cid-other", backend_port, 5, 6))
                self._json({"data": {"total": len(items), "items": items}})
                return True
            return False

        def do_GET(self):
            if serve_v2 and self._v2():
                return
            if self.path == "/api/serverinfo":
                self._json({"version": "0.72.0", "bindPort": 5443,
                            "vhostHTTPPort": 8888, "vhostHTTPSPort": 7443,
                            "clientCounts": 1, "curConns": 1,
                            "totalTrafficIn": 2048, "totalTrafficOut": 4096})
            elif self.path == "/api/proxy/tcp":
                proxies = [{
                    "name": "demo-web", "clientID": "cid-demo",
                    "conf": {"name": "demo-web", "type": "tcp",
                             "remotePort": backend_port, "localIP": "127.0.0.1"},
                    "todayTrafficIn": 100, "todayTrafficOut": 200,
                    "curConns": 1, "status": "online",
                    "lastStartTime": "12-10 10:00:00", "lastCloseTime": "",
                }]
                if ssh_port:
                    proxies.append({
                        "name": "demo-ssh", "clientID": "cid-demo",
                        "conf": {"name": "demo-ssh", "type": "tcp",
                                 "remotePort": ssh_port, "localIP": "127.0.0.1"},
                        "todayTrafficIn": 0, "todayTrafficOut": 0,
                        "curConns": 0, "status": "online",
                        "lastStartTime": "12-10 10:00:00", "lastCloseTime": "",
                    })
                self._json({"proxies": proxies})
            elif self.path.startswith("/api/proxy/"):
                self._json({"proxies": []})
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    return FakeApiHandler


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend = ThreadingHTTPServer(("127.0.0.1", 0), FakeBackendHandler)
        cls.backend_port = cls.backend.server_address[1]
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()

        cls.ssh_server = FakeSshServer().start()
        cls.ssh_port = cls.ssh_server.port

        cls.api = ThreadingHTTPServer(("127.0.0.1", 0),
                                      make_fake_api_handler(cls.backend_port,
                                                            cls.ssh_port))
        cls.api_port = cls.api.server_address[1]
        threading.Thread(target=cls.api.serve_forever, daemon=True).start()

        cls.tmp = tempfile.TemporaryDirectory()
        env = {
            "WB_STATE_PATH": os.path.join(cls.tmp.name, "state.json"),
            "WB_MOCK_SYSTEMD": "1",
            "WB_FRPS_TOML": os.path.join(cls.tmp.name, "frps.toml"),
            "FRPS_API_BASE": "http://127.0.0.1:%d" % cls.api_port,
            "FRPS_API_USER": "demo-user",
            "FRPS_API_PASSWORD": "demo-pass",
        }
        with open(env["WB_FRPS_TOML"], "w", encoding="utf-8") as fh:
            fh.write('bindPort = 5443\nauth.method = "token"\n'
                     'auth.token = "fake-token-xyz"\n'
                     'webServer.addr = "127.0.0.1"\nwebServer.port = 6443\n')
        cls.server = wb.create_server(wb.Config(env), host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.api.shutdown()
        cls.backend.shutdown()
        cls.ssh_server.close()
        cls.tmp.cleanup()

    # 小客户端（手动管理 Cookie）
    def req(self, method, path, form=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        body = None
        if form is not None:
            body = "&".join("%s=%s" % (k, v) for k, v in form.items())
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        headers_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers_out, data

    def login_cookie(self):
        status, headers, _ = self.req("POST", "/login", form={
            "username": wb.DEFAULT_USER, "password": wb.DEFAULT_PASSWORD})
        self.assertEqual(status, 302)
        return headers["set-cookie"].split(";")[0]

    def test_full_flow(self):
        # 未登录访问总览 -> 跳登录
        status, headers, _ = self.req("GET", "/")
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/login")

        # 登录（初始密码）-> 强制改密
        cookie = self.login_cookie()
        status, headers, _ = self.req("GET", "/", cookie=cookie)
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/change-password")

        # 改密
        status, headers, _ = self.req("POST", "/change-password", form={
            "new_password": "new-pass-123", "confirm": "new-pass-123"}, cookie=cookie)
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/")

        # 总览只留「本机 frps」统计卡：客户端表和全部隧道表已删除
        # （客户端在菜单里、隧道在各客户端详情页看，同一信息只出现一次）
        status, _, body = self.req("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("kv stats", text)  # 统计区紧凑网格还在
        self.assertIn("0.72.0", text)    # frps 版本在统计卡里
        self.assertNotIn("客户端（按 clientID 分组）", text)
        self.assertNotIn("demo-web", text)
        self.assertNotIn("demo-ssh", text)
        self.assertNotIn("other-web", text)
        self.assertNotIn("203.0.113.10", text)  # 客户端 IP 只在详情页/菜单外
        self.assertNotIn("class='tbl-wrap'", text)
        self.assertNotIn("<table class='tbl'>", text)

        # 左侧菜单里有客户端项（显示名取隧道名公共前缀 demo）
        self.assertIn("/client/cid-demo", text)
        self.assertIn("/client/cid-other", text)

        # 菜单项已简化为单行 chip：只有状态点+名称+隧道数徽标，不带 IP
        # （IP 只出现在客户端详情页，菜单片段里不许有）
        menu = text.split("<aside class='sidebar'>", 1)[1].split("</aside>", 1)[0]
        self.assertNotIn("203.0.113.10", menu)
        self.assertNotIn("203.0.113.20", menu)
        self.assertNotIn("mi-sub", menu)
        self.assertIn(">demo</span>", menu)
        self.assertIn(">other</span>", menu)
        self.assertIn("<span class='mi-count'>2</span>", menu)  # demo 两条隧道
        self.assertIn("<span class='mi-count'>1</span>", menu)  # other 一条

        # 总览卡片顶部、统计网格上方还有一排客户端入口 chip（与菜单同款，
        # 方便手机上不用横滑菜单就能进客户端）：顺序断言入口区在统计区之前，
        # 全部 fixture 客户端链接齐全，且只放名称+隧道数、不带 IP
        chips_at = text.find("class='chips'")
        stats_at = text.find("kv stats")
        self.assertTrue(0 <= chips_at < stats_at)
        chips_html = text[chips_at:stats_at]
        self.assertIn("/client/cid-demo", chips_html)
        self.assertIn("/client/cid-other", chips_html)
        self.assertIn(">demo</span>", chips_html)
        self.assertIn(">other</span>", chips_html)
        self.assertNotIn("203.0.113.10", chips_html)
        self.assertNotIn("203.0.113.20", chips_html)

        # 客户端详情页：只列自己的隧道，信息卡字段齐全
        status, _, body = self.req("GET", "/client/cid-demo", cookie=cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("demo-web", text)
        self.assertIn("demo-ssh", text)
        self.assertIn(str(self.backend_port), text)
        self.assertIn("203.0.113.10", text)
        self.assertIn("demo-host", text)
        self.assertNotIn("other-web", text)
        # 详情页隧道表同样包在 tbl-wrap 里（表格在卡片内横滚、页面不横滚）；
        # 操作按钮是并排小按钮（ops + btn sm），不上下堆叠
        self.assertIn("class='tbl-wrap'", text)
        self.assertIn("<table class='tbl'>", text)
        self.assertIn("class='ops'", text)
        self.assertIn("btn sm secondary", text)
        # SSH 类隧道：徽标 + 可复制命令，不给「打开」按钮
        self.assertIn("ssh -p %d user@frps.tao314.top" % self.ssh_port, text)
        self.assertNotIn("/view/%d" % self.ssh_port, text)
        self.assertNotIn("/tunnel/%d/" % self.ssh_port, text)

        # 另一个客户端：不串隧道；主机名为空显示 —
        status, _, body = self.req("GET", "/client/cid-other", cookie=cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("other-web", text)
        self.assertIn("203.0.113.20", text)
        self.assertIn("—", text)
        self.assertNotIn("demo-web", text)

        # 不存在的客户端 -> 404
        status, _, _ = self.req("GET", "/client/cid-nope", cookie=cookie)
        self.assertEqual(status, 404)

        # 内嵌视图页
        status, _, body = self.req("GET", "/view/%d" % self.backend_port, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("/tunnel/%d/" % self.backend_port, body.decode())

        # 网关：打开假后端首页（XFO/CSP 已剥、Cookie 已改写）
        status, headers, body = self.req(
            "GET", "/tunnel/%d/" % self.backend_port, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn(b"fake backend home", body)
        self.assertNotIn("x-frame-options", headers)
        self.assertNotIn("content-security-policy", headers)
        self.assertIn("/tunnel/%d/" % self.backend_port, headers.get("set-cookie", ""))

        # 网关：根相对跳转改写
        status, headers, _ = self.req(
            "GET", "/tunnel/%d/redir" % self.backend_port, cookie=cookie)
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/tunnel/%d/home" % self.backend_port)

        # 网关：绝对跳转改写
        status, headers, _ = self.req(
            "GET", "/tunnel/%d/absredir" % self.backend_port, cookie=cookie)
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/tunnel/%d/home" % self.backend_port)

        # 网关：HTML 里逃出前缀的 URL 全部改写回来（光猫登录页实测三类）
        prefix = "/tunnel/%d" % self.backend_port
        status, headers, body = self.req(
            "GET", prefix + "/page", cookie=cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn('href="%s/img/favicon.ico"' % prefix, text)
        self.assertIn('href="css/login.css"', text)  # 普通相对引用不误改
        self.assertIn("url(%s/img/login_title.gif)" % prefix, text)
        self.assertIn('url("%s/img/abs.png")' % prefix, text)
        self.assertIn("url(%s/img/bg.png)" % prefix, text)
        self.assertIn('src="%s/img/logo.png"' % prefix, text)
        self.assertIn('srcset="%s/img/logo.png 1x, img/logo2.png 2x"' % prefix,
                      text)
        self.assertIn('action="%s/login"' % prefix, text)
        self.assertIn('"%s/api/token.lua"' % prefix, text)
        self.assertNotIn("etag", headers)  # 正文改写后 ETag 必须丢弃

        # 按改写后的路径经网关真能拿到图片字节
        status, _, body = self.req(
            "GET", prefix + "/img/logo.png", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(body, FakeBackendHandler.PNG_BYTES)

        # 表单提交经网关能到达后端并拿到后端响应（登录链路）
        status, _, body = self.req(
            "POST", prefix + "/login",
            form={"Username": "tester", "action": "login"}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn(b"login reached", body)
        self.assertIn(b"tester", body)

        # 网关：SSH 后端 -> 友好页（给命令、不转发 SSH 横幅乱码）
        status, _, body = self.req(
            "GET", "/tunnel/%d/" % self.ssh_port, cookie=cookie)
        self.assertIn(status, (200, 502))
        text = body.decode()
        self.assertIn("SSH", text)
        self.assertIn("ssh -p %d" % self.ssh_port, text)
        self.assertNotIn("dropbear", text)

        # 配置页：token 只显示长度、不显示明文
        status, _, body = self.req("GET", "/config", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertNotIn("fake-token-xyz", body.decode())
        self.assertIn("5443", body.decode())
        # 配置页的表也包在 tbl-wrap 里（fit 变体不设最小宽）
        self.assertIn("class='tbl-wrap'", body.decode())
        self.assertIn("<table class='tbl fit'>", body.decode())

        # 管控页（mock systemd）
        status, _, body = self.req("GET", "/manage", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("mock", body.decode())

        # 重启需二次确认参数
        status, _, _ = self.req("POST", "/manage/restart", form={}, cookie=cookie)
        self.assertEqual(status, 400)
        status, _, body = self.req("POST", "/manage/restart",
                                   form={"confirm": "1"}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("mock", body.decode())

        # 旧密码失效、新密码可登录
        status, _, _ = self.req("POST", "/login", form={
            "username": wb.DEFAULT_USER, "password": wb.DEFAULT_PASSWORD})
        self.assertEqual(status, 200)  # 登录页带错误提示
        status, headers, _ = self.req("POST", "/login", form={
            "username": wb.DEFAULT_USER, "password": "new-pass-123"})
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/")


class PageRenderTests(unittest.TestCase):
    """回归：GET 渲染登录页/改密页（曾因模板字面 % 与 % 格式化冲突而断连）。

    独立服务实例 + 独立状态文件，不依赖 EndToEndTests 的执行顺序与改密副作用。
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        env = {
            "WB_STATE_PATH": os.path.join(cls.tmp.name, "state.json"),
            "WB_MOCK_SYSTEMD": "1",
            "WB_FRPS_TOML": os.path.join(cls.tmp.name, "frps.toml"),
            "FRPS_API_BASE": "http://127.0.0.1:1",
            "FRPS_API_USER": "demo-user",
            "FRPS_API_PASSWORD": "demo-pass",
        }
        with open(env["WB_FRPS_TOML"], "w", encoding="utf-8") as fh:
            fh.write('bindPort = 5443\n')
        # create_server 里 port=0 会被 `port or config.port` 吞掉回落到默认端口，
        # 且 EndToEndTests 的 server 只 shutdown 不 close、仍占着默认端口，
        # 故这里先向内核要一个真空闲端口再显式传入，避免 Address already in use。
        import socket as _socket
        _sock = _socket.socket()
        _sock.bind(("127.0.0.1", 0))
        free_port = _sock.getsockname()[1]
        _sock.close()
        cls.server = wb.create_server(wb.Config(env), host="127.0.0.1", port=free_port)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def req(self, method, path, form=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        body = None
        if form is not None:
            body = "&".join("%s=%s" % (k, v) for k, v in form.items())
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        headers_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers_out, data

    def test_login_page_renders(self):
        status, _, body = self.req("GET", "/login")
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("登录", text)
        self.assertIn("frps 工作台 v%s" % wb.APP_VERSION, text)
        self.assertIn("width:100%", text)

    def test_change_password_page_renders(self):
        status, headers, _ = self.req("POST", "/login", form={
            "username": wb.DEFAULT_USER, "password": wb.DEFAULT_PASSWORD})
        self.assertEqual(status, 302)
        cookie = headers["set-cookie"].split(";")[0]
        status, _, body = self.req("GET", "/change-password", cookie=cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("修改密码", text)
        self.assertIn("首次登录必须先修改密码", text)
        self.assertIn("width:100%", text)


if __name__ == "__main__":
    unittest.main()
