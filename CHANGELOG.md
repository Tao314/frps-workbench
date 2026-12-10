# 演变页（CHANGELOG）

## v0.1.0（2026-12-10）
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
