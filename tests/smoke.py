# -*- coding: utf-8 -*-
"""本地冒烟：起假 frps API + 假后端 + 工作台，走一遍关键路径并打印结果。

用法：python3 tests/smoke.py（退出码 0 = 全部通过）
全部假数据，不含任何真实凭据/IP/隧道名。
"""
import http.client
import importlib.util
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(__file__))
from test_workbench import FakeBackendHandler, FakeSshServer, make_fake_api_handler  # noqa: E402

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "frps_workbench.py")
spec = importlib.util.spec_from_file_location("frps_workbench", APP_PATH)
wb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wb)

FAILURES = []


def check(name, cond, extra=""):
    print("%s %s %s" % ("PASS" if cond else "FAIL", name, extra))
    if not cond:
        FAILURES.append(name)


def main():
    backend = ThreadingHTTPServer(("127.0.0.1", 0), FakeBackendHandler)
    backend_port = backend.server_address[1]
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    ssh_server = FakeSshServer().start()
    ssh_port = ssh_server.port
    api = ThreadingHTTPServer(("127.0.0.1", 0),
                              make_fake_api_handler(backend_port, ssh_port))
    threading.Thread(target=api.serve_forever, daemon=True).start()

    tmp = tempfile.mkdtemp()
    toml_path = os.path.join(tmp, "frps.toml")
    with open(toml_path, "w", encoding="utf-8") as fh:
        fh.write('bindPort = 5443\nauth.token = "smoke-fake-token"\n')
    env = {
        "WB_STATE_PATH": os.path.join(tmp, "state.json"),
        "WB_MOCK_SYSTEMD": "1",
        "WB_FRPS_TOML": toml_path,
        "FRPS_API_BASE": "http://127.0.0.1:%d" % api.server_address[1],
        "FRPS_API_USER": "smoke-user",
        "FRPS_API_PASSWORD": "smoke-pass",
    }
    server = wb.create_server(wb.Config(env), host="127.0.0.1", port=0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def req(method, path, form=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers, body = {}, None
        if form is not None:
            body = "&".join("%s=%s" % kv for kv in form.items())
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, out, data

    # 先真 GET 一次登录页渲染（原先只 POST /login，走的是 submit 路径，
    # 没抓到 _login_page 的 % 格式化断连 bug，故补此项）
    status, _, body = req("GET", "/login")
    check("login page renders", status == 200 and "登录".encode() in body
          and b"width:100%" in body)

    status, headers, _ = req("POST", "/login", form={
        "username": wb.DEFAULT_USER, "password": wb.DEFAULT_PASSWORD})
    check("login redirects", status == 302 and headers.get("location") == "/change-password")
    cookie = headers["set-cookie"].split(";")[0]

    status, headers, _ = req("POST", "/change-password", form={
        "new_password": "smoke-pass-1", "confirm": "smoke-pass-1"}, cookie=cookie)
    check("change password", status == 302 and headers.get("location") == "/")

    status, _, body = req("GET", "/", cookie=cookie)
    check("overview slimmed (stats only, no client/proxy tables)",
          status == 200 and b"kv stats" in body
          and b"demo-web" not in body and b"demo-ssh" not in body
          and b"other-web" not in body
          and b"203.0.113.10" not in body
          and b"class='tbl-wrap'" not in body)
    check("menu lists clients",
          b"/client/cid-demo" in body and b"/client/cid-other" in body)
    chips_at = body.find(b"class='chips'")
    stats_at = body.find(b"kv stats")
    chips_html = body[chips_at:stats_at] if 0 <= chips_at < stats_at else b""
    check("overview card-top client entries (before stats, no ip)",
          chips_html != b""
          and b"/client/cid-demo" in chips_html
          and b"/client/cid-other" in chips_html
          and b"203.0.113.10" not in chips_html
          and b"203.0.113.20" not in chips_html)
    sidebar = body.split(b"<aside class='sidebar'>", 1)[1].split(b"</aside>", 1)[0]
    check("menu items simplified (no ip, count badge)",
          b"203.0.113.10" not in sidebar and b"203.0.113.20" not in sidebar
          and b"mi-sub" not in sidebar and b"mi-count" in sidebar)

    status, _, body = req("GET", "/client/cid-demo", cookie=cookie)
    check("client detail page",
          status == 200 and b"demo-web" in body and b"demo-host" in body
          and b"203.0.113.10" in body
          and b"other-web" not in body)
    check("client detail marks ssh tunnel",
          b"demo-ssh" in body
          and ("ssh -p %d user@frps.tao314.top" % ssh_port).encode() in body
          and ("/view/%d" % ssh_port).encode() not in body)
    check("client detail tables wrapped (no page overflow)",
          b"class='tbl-wrap'" in body and b"<table class='tbl'>" in body
          and b"overflow-x:clip" in body and b"class='ops'" in body)
    status, _, body = req("GET", "/client/cid-other", cookie=cookie)
    check("client detail empty hostname shows dash",
          status == 200 and b"other-web" in body and "—".encode() in body)
    status, headers, body = req("GET", "/tunnel/%d/" % backend_port, cookie=cookie)
    check("gateway serves backend", status == 200 and b"fake backend home" in body)
    check("gateway strips X-Frame-Options", "x-frame-options" not in headers)
    check("gateway rewrites cookie path",
          ("/tunnel/%d/" % backend_port) in headers.get("set-cookie", ""))

    status, headers, _ = req("GET", "/tunnel/%d/redir" % backend_port, cookie=cookie)
    check("gateway rewrites redirect",
          status == 302 and headers.get("location") == "/tunnel/%d/home" % backend_port)

    status, _, body = req("GET", "/tunnel/%d/page" % backend_port, cookie=cookie)
    check("gateway rewrites html urls (abs path/../ style/script string)",
          status == 200
          and ("/tunnel/%d/img/logo.png" % backend_port).encode() in body
          and ("/tunnel/%d/img/login_title.gif" % backend_port).encode() in body
          and ("/tunnel/%d/api/token.lua" % backend_port).encode() in body
          and b'href="css/login.css"' in body)
    status, _, body = req("GET", "/tunnel/%d/img/logo.png" % backend_port,
                          cookie=cookie)
    check("gateway serves rewritten asset bytes",
          status == 200 and body == FakeBackendHandler.PNG_BYTES)
    status, _, body = req("POST", "/tunnel/%d/login" % backend_port,
                          form={"Username": "smoke", "action": "login"},
                          cookie=cookie)
    check("gateway form post reaches backend",
          status == 200 and b"login reached" in body and b"smoke" in body)

    status, _, body = req("GET", "/tunnel/%d/" % ssh_port, cookie=cookie)
    check("gateway ssh friendly page",
          status in (200, 502) and b"SSH" in body
          and ("ssh -p %d" % ssh_port).encode() in body
          and b"dropbear" not in body)

    server.shutdown()
    api.shutdown()
    backend.shutdown()
    ssh_server.close()
    print("SMOKE %s (%d failures)" % ("OK" if not FAILURES else "FAILED", len(FAILURES)))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
