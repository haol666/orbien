# ORBIEN v3.11.0-fork.1

内部加固版（fork of orbien v3.10.0）：单 token → 每客户端独立凭据 + 服务端权威策略 + 时间窗。

## 破坏性变更

- **认证协议变更**：Login / NewDataConn 消息新增 `token` 字段，token 在 TLS 通道内直传，服务端常数时间比对。
- **服务端与客户端必须同时升级**：旧客户端连接新服务端会被 `authorization failed` 拒绝，反之亦然。
- **空 token 不再被接受**（上游 v3.10.0 存在空 token 匿名登录路径，已修复）。

## 新能力

- **每客户端独立 token**：`[[clients]]` 支持 `token` 或 `tokenSha256`（摘要存储，配置文件不落明文）。
- **服务端权威策略**：登录响应内嵌 `policy`（`features = ["policy"]`），客户端据此决定注册哪些隧道；策略不在客户端配置里，无法被客户端绕过。
- **默认拒绝**：`[[clients]]` 默认 `enabled = false`、空 `window` = 注册了但不开放。
- **端口由服务端固定**：`[[clients.tunnels]]` 绑定 name → port/protocol；客户端端口不符会被策略改写，客户端可写 `remotePort = 0` 完全依赖下发。
- **时间窗**：`always` / `08:00-20:00` / `Mon-Fri 09:00-18:00` / `weekdays` / `weekend`，支持跨夜 `22:00-02:00`；按服务端本地时区。到点自动开/关隧道，服务端另有 30 秒周期扫描强制关闭超窗隧道。
- **审计**：认证成功、策略拒绝注册均记录客户端名与用户名。

## 服务端配置示例

```toml
[[clients]]
name = "laptop-a"
token = "SOME_LONG_RANDOM_TOKEN"
enabled = true
window = ["always"]

[[clients.tunnels]]
name = "ssh"
port = 19022
protocol = "tcp"
enabled = true
window = ["Mon-Fri 09:00-18:00"]

[[clients]]
name = "nas-b"
tokenSha256 = "<sha256 hex>"      # echo -n '<token>' | sha256sum
enabled = true
window = ["weekdays 08:00-20:00"]
protocols = ["tcp"]

[[clients.tunnels]]
name = "ssh"
port = 19023
protocol = "tcp"
enabled = true
```

完整示例见 `conf/orbien-server-full.toml`。

## 客户端配置（极简）

```toml
serverAddr = "your-server:9527"
user = "laptop-a"

[auth]
token = "SOME_LONG_RANDOM_TOKEN"

[[tunnels]]
name = "ssh"
protocol = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 0        # 0 = 端口由服务端策略下发
```

客户端只保留凭据与本地服务映射；隧道名、端口、开关状态、开放时间全部以服务端策略为准。

## 兼容性

- `[auth] token`（旧共享 token）保留为「任意用户名、无策略（unrestricted）」入口，启动时打印告警。迁移期可用，稳定后建议删除。
- 连接到没有策略字段的旧服务端时，客户端按 unrestricted 处理（行为同 v3.10.0）。

## 升级步骤

1. 服务端换二进制/镜像，更新 `server.toml`（加 `[[clients]]`）。
2. 所有客户端换二进制，更新配置（token + `remotePort = 0` 可选）。
3. 先升级服务端再升级客户端会短暂不可用；二者需在同一次维护窗口内完成。

## 已知限制

- 服务端对 tcp 隧道内容不可见：注册信息只含隧道名/协议/远端端口/带宽，`service` 与 `plugin`（如 socks5）配置留在客户端，服务端无法区分隧道承载的协议。
- 时间窗按服务端本地时区计算，不随客户端时区变化。
- 策略经由登录响应下发、30 秒周期同步；窗口切换最多有 30 秒延迟。
