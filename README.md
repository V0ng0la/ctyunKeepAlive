# 天翼云电脑 Linux 保活客户端


## 安装

```bash
sudo apt update
sudo apt install -y python3 python3-venv ca-certificates
git clone https://github.com/V0ng0la/ctyunKeepAlive.git
cd ctyunKeepAlive
sudo sh ./scripts/install.sh
```

安装脚本不会自动启动服务。先编辑凭据：

```bash
sudoedit /etc/ctyun-keepalive/credentials.env
sudo chmod 600 /etc/ctyun-keepalive/credentials.env
sudo chown ctyunkeepalive:ctyunkeepalive /etc/ctyun-keepalive/credentials.env
```

## 首次认证

```bash
sudo -u ctyunkeepalive /opt/ctyun-keepalive/venv/bin/ctyun-keepalive auth
```

命令会把验证码保存为：

```text
/var/lib/ctyun-keepalive/captcha-login.png
/var/lib/ctyun-keepalive/captcha-sms.png
```

可通过 `scp` 复制图片后在 SSH 终端输入验证码。命令会区分登录短信二次验证和新设备
绑定：登录二次验证会在收到短信后直接完成登录；只有新设备绑定成功后，才会再要求
输入一张新的登录图片验证码，以取得完整会话。
认证结果、Cookie、签名密钥和稳定 `deviceCode` 以 0600 权限保存在
`/var/lib/ctyun-keepalive/`，不要上传或分享。

## 诊断与启动

先执行一次短连接诊断：

```bash
sudo -u ctyunkeepalive /opt/ctyun-keepalive/venv/bin/ctyun-keepalive probe --seconds 5
```

诊断会选择桌面列表第一项，并可能因为 `auto_wake=true` 触发该云电脑启动。确认结果后：

```bash
sudo systemctl enable --now ctyun-keepalive
sudo systemctl status ctyun-keepalive
journalctl -u ctyun-keepalive -f
```

查看脱敏状态：

```bash
sudo -u ctyunkeepalive /opt/ctyun-keepalive/venv/bin/ctyun-keepalive status
```

状态为 `AUTH_REQUIRED` 时，重新运行 `auth`，然后执行：

```bash
sudo systemctl restart ctyun-keepalive
```

## 配置

默认配置位于 `/etc/ctyun-keepalive/config.json`：

```json
{
  "desktop_selection": "first",
  "auto_wake": true,
  "keepalive_seconds": 60,
  "wake_max_attempts_per_hour": 6,
  "protocol_trace": false
}
```

- 第一版固定选择列表第一台桌面；顺序变化会写入明显警告。
- 自动唤醒只调用已经确认的 `connect` 流程，不会猜测其他开机接口。
- `protocol_trace=true` 只记录方向、长度、前四字节和 SHA-256，不保存原始 Token、
  证书或帧内容。追踪文件权限为 0600。

## 开发与测试

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[test]'
pytest
```

所有默认测试使用模拟 HTTP/WebSocket 或虚拟数据，不连接真实账号。真实 24 小时验收
需要用户主动执行，且必须观察云电脑计费、并发连接和服务端风控策略。
