#!/bin/bash
# frps 工作台部署脚本（在 cc2 上以 root 运行）
# 前提：官方 frps 0.72.0 二进制已放到 /usr/local/bin/frps；
#       真实凭据写在本机 /etc/frps-workbench/frps.env 与 frps.toml（不进仓库）。
set -euo pipefail

APP_DIR=/opt/frps-workbench
CONF_DIR=/etc/frps-workbench
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> 安装工作台代码到 $APP_DIR"
mkdir -p "$APP_DIR" "$CONF_DIR"
cp "$REPO_DIR/app/frps_workbench.py" "$APP_DIR/frps_workbench.py"
chmod 755 "$APP_DIR/frps_workbench.py"

if [ ! -f "$CONF_DIR/frps.env" ]; then
  echo "==> 生成 $CONF_DIR/frps.env（请随后填入真实值）"
  cat > "$CONF_DIR/frps.env" <<'EOF'
# 工作台环境文件（真实凭据只存这里，chmod 600）
WB_HOST=127.0.0.1
WB_PORT=17940
WB_STATE_PATH=/etc/frps-workbench/state.json
WB_FRPS_TOML=/etc/frps-workbench/frps.toml
FRPS_API_BASE=http://127.0.0.1:6443
FRPS_API_USER=<frps Dashboard/API 用户>
FRPS_API_PASSWORD=<frps Dashboard/API 密码>
EOF
fi
chmod 600 "$CONF_DIR/frps.env"

if [ ! -f "$CONF_DIR/frps.toml" ]; then
  echo "==> frps.toml 不存在：从模板复制后请回填 token 与 webServer 凭据"
  cp "$REPO_DIR/deploy/frps.toml.example" "$CONF_DIR/frps.toml"
fi
chmod 600 "$CONF_DIR/frps.toml"

echo "==> 写 systemd unit：frps.service"
cat > /etc/systemd/system/frps.service <<'EOF'
[Unit]
Description=frps (self-hosted, replaces Docker frps)
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/frps -c /etc/frps-workbench/frps.toml
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

echo "==> 写 systemd unit：frps-workbench.service"
cat > /etc/systemd/system/frps-workbench.service <<'EOF'
[Unit]
Description=frps workbench (web console)
After=network.target frps.service
Wants=frps.service

[Service]
Type=simple
EnvironmentFile=/etc/frps-workbench/frps.env
ExecStart=/usr/bin/python3 /opt/frps-workbench/frps_workbench.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable frps.service frps-workbench.service

cat <<'EOF'

部署文件就绪。接管顺序（勿跳步）：
  1. 回填 /etc/frps-workbench/frps.toml 与 frps.env 的真实值
  2. Tristan 停掉 Docker 版 frps 容器
  3. systemctl start frps frps-workbench
  4. 验证：frpc 客户端与全部隧道自动重连、工作台经反代可打开
回滚：systemctl stop frps frps-workbench 后重新启动 Docker 版 frps 容器。
EOF
