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
- 数据改走 frps v2 API（system/info、clients、proxies 三件套按 clientID
  关联）：客户端 IP、frpc 版本、主机名、上线时间全部显示，隧道行带所属
  客户端信息；总览统计补总流量入/出与隧道类型分布；v2 整体失败自动回退 v1
- 客户端做成左侧菜单（窄屏折到顶部横排）：菜单项为总览 + 各客户端
  （显示名取隧道名公共前缀，带在线状态点与隧道数）+ 管控 + 配置；
  新增客户端详情页 /client/<clientID>（信息卡 + 该客户端的隧道表）
- 总览与详情页的统计区改紧凑网格（手机 2 列、桌面 4–5 列，内边距与
  数字字号收紧，卡片高度约减半），不再一项一整行大卡
- 发布前小修：表格在手机上撑破页面修复（参考 VPNGate 控制台）——页面级
  overflow-x:clip 兜底，全站表格包 .tbl-wrap 内横滚，数据表 min-width
  660px、12px 字号、单元格 6px 4px、关键列 nowrap，「在线」徽标不再被
  挤成竖排；操作列两个按钮改并排小按钮，SSH 命令行同理紧凑
- 发布前小修：客户端菜单项简化为单行 chip（状态点 + 名称 + 隧道数小
  徽标），去掉菜单里的 IP 显示（IP 仍在总览客户端表与详情页）；手机
  横排菜单项不收缩、不截断
- 总览页瘦身：去掉总览上的「客户端（按 clientID 分组）」表和全部隧道
  表，总览只保留「本机 frps」统计卡——客户端已做成菜单、隧道在各客户
  端详情页看，同一信息只出现一次（客户端 IP 等信息也随之只在详情页）
- 总览卡片顶部加客户端入口：统计网格上方一排与菜单同款的 chip（状态
  点 + 名称 + 隧道数，不带 IP），手机上换行排满、不用横滑不截断，几个
  客户端一眼全看到；菜单保持不动
- 发布前小修：网关对后端 HTML 做 URL 重写——属性/srcset/内联样式 url()
  /脚本字符串里逃出网关前缀的绝对路径与 ../ 引用全部改写回
  /tunnel/<port>/ 下（中兴光猫登录页实测：裂图是内联样式 ../img 逃逸，
  登录不了是取 token 的 AJAX 绝对路径 404、表单根本没提交）；改写后
  丢弃 ETag/Content-MD5，网关请求后端时只要 identity 响应保证可改写，
  非 HTML 与压缩响应原样透传
