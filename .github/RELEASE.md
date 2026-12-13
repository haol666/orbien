# ORBIEN v3.12.0-fork.1

在 3.11.0-fork.1 基础上补齐**向后兼容**与**客户端自动升级**：升级过程不断通道，新旧版本可混跑，客户端可自动跟进服务端发布的新版本。

## 兼容性（本次不再有破坏性变更）

- **旧客户端（v3.10.0）可直连新服务端**：Login 只带 HMAC `auth_digest` 时，服务端用 `[auth] token` 走 v3.10.0 原校验路径（含时间戳容差与重放缓存），登录成功并记审计日志；数据连接同样支持 digest 校验。
- **新客户端可直连旧服务端**：Login 同时携带 `token` 与 `auth_digest`，旧服务端按 digest 校验；`LoginResp` 新增字段均为可选，旧服务端不返回时客户端按无策略（unrestricted）处理。
- **升级顺序不再强制**：可以先换服务端、旧客户端继续跑；也可以先换部分客户端。

## 新增：客户端自动升级

- 服务端 `[update]` 读取 JSON manifest（见 `conf/update-manifest.example.json`），按客户端 `os/arch` 选出目标版本与下载地址，随 `LoginResp.update` 下发；版本不新于客户端时不发送。
- 客户端在**注册隧道之前**检查并应用升级：下载（仅 HTTPS，可用 `ORBIEN_UPDATE_INSECURE=1` 放行 http 实验）→ SHA-256 校验 → 解压取 `orbien` → `--version` 自检 → 备份为 `<exe>.old` → 原子替换 → 以原参数重启。升级发生在隧道建立前，**不会中断已有通道**。
- 关闭方式：客户端 `[update] auto = false`，或环境变量 `ORBIEN_NO_AUTO_UPDATE=1`；服务端 manifest 里 `required = true` 可强制。

## 配置

服务端：

```toml
[update]
enabled = true
manifest = "./update-manifest.json"
```

客户端（默认开启）：

```toml
[update]
auto = true
# dir = "/opt/orbien"   # 暂存目录，默认与二进制同目录
```

manifest：

```json
{
  "version": "3.12.0-fork.1",
  "required": false,
  "assets": {
    "linux_amd64": { "url": "https://.../orbien_3.12.0-fork.1_linux_amd64_gnu.tar.gz", "sha256": "…" },
    "linux_arm64": { "url": "…", "sha256": "…" },
    "any":        { "url": "…", "sha256": "…" }
  }
}
```

## 3.11.0-fork.1 已有的能力

- 每客户端独立 token（`token` / `tokenSha256`），常数时间比对。
- 服务端权威策略：默认拒绝、端口固定、协议白名单、时间窗（含跨夜），30 秒周期强制收敛。
- 策略随登录响应内嵌下发，无额外往返。

## 已知限制

- 自动升级只处理客户端自身二进制；服务端升级仍走镜像/二进制替换。
- Windows 下运行中的 exe 无法被替换，升级会中止并保持旧进程运行（需人工替换）。
- 服务端对 tcp 隧道内容不可见；`plugin`（如 socks5）配置留在客户端。
- 时间窗按服务端本地时区计算。
