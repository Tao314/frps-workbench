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
