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

    def do_GET(self):
        if self.path == "/":
            self._reply(200, b"<html>fake backend home</html>", [
                ("Content-Type", "text/html"),
                ("X-Frame-Options", "DENY"),
                ("Content-Security-Policy", "frame-ancestors 'none'"),
                ("Set-Cookie", "sid=fake; Path=/; HttpOnly"),
            ])
        elif self.path == "/redir":
            self._reply(302, b"", [("Location", "/home")])
        elif self.path == "/absredir":
            port = self.server.server_address[1]
            self._reply(302, b"", [("Location", "http://127.0.0.1:%d/home" % port)])
        elif self.path == "/home":
            self._reply(200, b"home page", [("Content-Type", "text/plain")])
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


def make_fake_api_handler(backend_port, ssh_port=None):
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

        def do_GET(self):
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

        # 总览有假数据
        status, _, body = self.req("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("demo-web", text)
        self.assertIn("0.72.0", text)
        self.assertIn(str(self.backend_port), text)

        # SSH 类隧道：徽标 + 可复制命令，不给「打开」按钮
        self.assertIn("demo-ssh", text)
        self.assertIn("ssh -p %d user@frps.tao314.top" % self.ssh_port, text)
        self.assertNotIn("/view/%d" % self.ssh_port, text)
        self.assertNotIn("/tunnel/%d/" % self.ssh_port, text)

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
