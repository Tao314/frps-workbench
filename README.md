# frps 工作台

自部署 frps 的 Web 管理台：汇总 frps 的客户端与隧道，在页面内直接打开 HTTP 隧道，
并提供 frps 的状态/日志/重启与只读配置展示。接管 cc2 上原 Docker 版 frps
（snowdreamtech/frps，frp 0.72.0），不用 Docker，官方二进制 + systemd 部署。

- 技术：Python 3 标准库单文件（`app/frps_workbench.py`，零 pip 依赖），
  ThreadingHTTPServer；状态存 `/etc/frps-workbench/state.json`。
- 登录：单用户，初始账号/密码均为 `allen314`，首登强制改密（pbkdf2 哈希），
  会话 Cookie 24 小时。
- 数据：调本机 frps API（`http://127.0.0.1:6443`，Basic Auth，凭据从环境文件读）。
- 打开隧道：反代网关 `/tunnel/<远程端口>/...` 同机转发到 frps 代理口，
  做路径剥离、跳转与 Cookie Path 改写，剥除阻止 iframe 嵌入的响应头，
  支持 WebSocket Upgrade 原始转发；隧道行提供「在工作台打开」（内嵌视图）
  与「新标签打开」。
- 安全：工作台只绑 127.0.0.1（默认端口 17940），对外由反代出 HTTPS；
  frps webServer 接管后只绑 127.0.0.1:6443；仓库内不含任何真实凭据，
  token 在页面上只显示是否设置与长度。

## 部署（cc2）

1. 官方 frps 0.72.0 二进制放到 `/usr/local/bin/frps`
2. `sudo bash deploy/install.sh`（建 /opt/frps-workbench、/etc/frps-workbench，
   装 frps.service 与 frps-workbench.service 两个 unit）
3. 回填 `/etc/frps-workbench/frps.toml`（模板 `deploy/frps.toml.example`：
   bindPort 5443、vhost 8888/7443、token、webServer 127.0.0.1:6443）
   与 `/etc/frps-workbench/frps.env`（工作台的 frps API 凭据）
4. 停掉 Docker 版 frps 容器 → `systemctl start frps frps-workbench`
5. 验证：全部 frpc 与隧道自动重连，工作台可打开隧道

## 回滚

`systemctl stop frps frps-workbench`，重新启动 Docker 版 frps 容器即恢复原状
（容器只停不删，保留一周）。

## 本地测试

```bash
python3 -m unittest discover -s tests -v
python3 tests/smoke.py
```

## 版本

### v0.1.0（2026-12-10）
- 首版：登录/首登改密、总览（frps 信息+客户端分组+隧道表）、
  页面内打开 HTTP 隧道（反代网关+内嵌视图）、frps 管控（状态/日志/重启）、
  只读配置页、多 frps 实例结构预留
- 部署件：install.sh + frps.toml 模板（参数照 Docker 版盘点回填，
  webServer 改绑 127.0.0.1:6443）
- 发布前小修：修登录页/改密页模板字面 `%`（width:100%）与 `%` 格式化冲突
  导致 GET 渲染断连的 bug；补 GET /login、/change-password 渲染回归测试，
  smoke 增加登录页 GET 渲染检查
- 发布前小修：SSH 类隧道（名字含 SSH）列表层不再给「打开」按钮，改为 SSH
  徽标 + 可复制的 `ssh -p <端口> user@<WB_PUBLIC_HOST>` 命令（`WB_PUBLIC_HOST`
  默认 frps.tao314.top）；网关层增加响应开头嗅探，SSH/非 HTTP 后端返回
  友好提示页，不再把 SSH 横幅等乱码当网页转发
