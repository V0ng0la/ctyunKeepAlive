#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "请使用 root 运行：sudo ./scripts/install.sh" >&2
    exit 1
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
APP_DIR=/opt/ctyun-keepalive
CONFIG_DIR=/etc/ctyun-keepalive
SERVICE_USER=ctyunkeepalive

if ! command -v python3 >/dev/null 2>&1; then
    echo "未找到 python3。Debian/Ubuntu 请先安装 python3、python3-venv、ca-certificates。" >&2
    exit 1
fi

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/ctyun-keepalive --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -m 0755 "$APP_DIR" "$CONFIG_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 \
    /var/lib/ctyun-keepalive /run/ctyun-keepalive

python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/venv/bin/python" -m pip install "$PROJECT_DIR"

if [ ! -f "$CONFIG_DIR/config.json" ]; then
    install -o root -g root -m 0644 "$PROJECT_DIR/config.example.json" "$CONFIG_DIR/config.json"
fi
if [ ! -f "$CONFIG_DIR/credentials.env" ]; then
    install -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0600 \
        "$PROJECT_DIR/credentials.example.env" "$CONFIG_DIR/credentials.env"
fi

install -o root -g root -m 0644 \
    "$PROJECT_DIR/deploy/ctyun-keepalive.service" \
    /etc/systemd/system/ctyun-keepalive.service
systemctl daemon-reload

echo "安装完成。"
echo "1. 编辑 $CONFIG_DIR/credentials.env"
echo "2. 运行：sudo -u $SERVICE_USER $APP_DIR/venv/bin/ctyun-keepalive auth"
echo "3. 运行：sudo systemctl enable --now ctyun-keepalive"
