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
