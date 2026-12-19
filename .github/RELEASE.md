# ORBIEN v3.13.1-fork.1

仪表盘补「令牌管理」入口：侧边栏新增「令牌管理」（/clients.html），客户端列表页右上角也加了「+ 令牌管理」按钮——此前管理页只能靠 URL 直达，SPA 里没有入口。功能与 3.13.0 相同。

在 3.12.0-fork.1 基础上新增 **Dashboard Token/策略管理**：在 Web 页面创建客户端、生成 token、绑定隧道端口，并一键产出完整客户端配置文件，全部改动热生效。

## 新增：WebUI 客户端管理（`/clients`）

- **创建客户端**：填名称（user）、开放时间窗、隧道（name → 端口/协议），提交即生成 64 位十六进制强随机 token（只展示一次）。
- **完整客户端配置生成**：`GET /api/v1/policies/{name}/config?server=host:port&tls=true` 返回可直接落盘的 `orbien.toml`（含 token、TLS、隧道端口自动回填、`[update] auto`）。页面支持修改服务端地址/SNI/TLS 后复制或下载。
- **Token 轮换 / 停用 / 删除**：一键操作，**立即生效**——对应客户端的在线会话被踢下线（秒级自动重连），停用/删除后该机无法再登录，换 token 后需更新该机配置才能上线。
- **存储**：managed 客户端落在可写 JSON store（`[policy].store`，建议挂载独立目录如 `/data`），与 server.toml 静态 `[[clients]]` 合并生效；静态条目在页面只读展示。
- **热生效**：每次变更后服务端在内存重建 AuthTable 与策略表，**无需重启**；新登录立即生效。变更前做完整校验（名称字符集、窗口语法、端口跨客户端唯一性）。

### 服务端配置

```toml
[policy]
store = "/data/clients.json"   # 可写路径；留空则页面管理关闭（仅只读展示）
```

容器需把该目录以读写挂载（conf 目录仍可只读）。

### API 一览（Basic Auth）

| 方法/路径 | 作用 |
|---|---|
| `GET /api/v1/policies` | 列出静态+managed 客户端 |
| `POST /api/v1/policies` | 创建（返回 token，仅此一次） |
| `PUT /api/v1/policies/{name}` | 更新（窗口/隧道/启停） |
| `DELETE /api/v1/policies/{name}` | 删除 |
| `POST /api/v1/policies/{name}/token` | 重置 token |
| `GET /api/v1/policies/{name}/config` | 生成完整客户端 orbien.toml |

管理页：`https://<server>:8020/clients`（免 npm 构建的单文件页面，随二进制内嵌发布）。

## 兼容性（继承 3.12，无破坏性变更）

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

## 3.11.0-fork.1 已有的能力（策略体系）

- 每客户端独立 token（`token` / `tokenSha256`），常数时间比对。
- 服务端权威策略：默认拒绝、端口固定、协议白名单、时间窗（含跨夜），30 秒周期强制收敛。
- 策略随登录响应内嵌下发，无额外往返。

## 已知限制

- 自动升级只处理客户端自身二进制；服务端升级仍走镜像/二进制替换。
- Windows 下运行中的 exe 无法被替换，升级会中止并保持旧进程运行（需人工替换）。
- 服务端对 tcp 隧道内容不可见；`plugin`（如 socks5）配置留在客户端。
- 时间窗按服务端本地时区计算。
