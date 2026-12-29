# Qoder plugin for CLIProxyAPI

面向 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 的独立 Qoder 原生插件（动态库），把 Qoder 国内版（`qoder.com.cn`）与国际版（`qoder.sh` / `qoder.com`）接入 CPA 的统一网关与账号池，并提供一个带**每日自动签到**、**额度/积分用量**与**模型/调度配置**的总控制面板。

## 功能特性

- **双区支持**：同一插件同时管理国内版（CN）与国际版（Global）凭证，接口/签名/OpenAPI token 按区域自动切换。
- **两个 OAuth 登录入口（cpa-workbuddy 风格）**：管理中心 OAuth 页显示 **Qoder国内**（identifier `qoder`）与 **Qoder国际**（identifier `qoder-ai`）两张插件卡片；`auth.identifier` 返回 `identifiers / credential_providers / entries`，所有凭证仍归属 provider `qoder`。
- **两种登录方式**：
  - **浏览器授权（OAuth 设备流）**：PKCE S256 + nonce，自动轮询完成，无需手动复制回调；点击 **Qoder国内 / Qoder国际** 卡片时 `auth.login.start` 直接返回 Qoder 官方授权链接（`qoder.com.cn` / `qoder.com`），浏览器直接进入 Qoder 授权页，不经过任何插件中转页；面板内也可选择区域授权。
  - **PAT 导入**：支持单条/批量（每行一个）、`cn:` / `global:` 前缀以及 `{"pat":"...","region":"cn"}` JSON；导入时通过 jobToken 向 Qoder 校验并读取账号信息。
- **协议兼容**：插件执行器声明 `openai` 输入/输出格式，由 CPA 内置翻译器自动兼容：
  - OpenAI Chat Completions（`/v1/chat/completions`）
  - Anthropic Messages（`/v1/messages`，Claude Code）
  - OpenAI Responses（`/v1/responses`，Codex CLI）
  - 支持流式/非流式、思考内容（`reasoning_content`）与工具调用（`tool_calls`）。
- **动态模型目录 + 区域前缀**：拉取模型列表时从 Qoder 获取并缓存到凭证的 `qoder_model_catalog`；对外模型名直接使用 Qoder 显示名（保留大小写，显示名中的空格替换为 `-`，如 `Qwen3.8-Max` 保持 `Qwen3.8-Max`、`Step 5` 变为 `Step-5`），并默认按账号区域加前缀：国内 `qoder/Qwen3.8-Max`、国际 `qoder-ai/Qwen3.8-Max`（`cn_model_prefix` / `intl_model_prefix` 可分别关闭）。请求时兼容显示名、大小写变体与上游原始 Key。面板展示调用名、显示名、上游 Key 与计费倍率。
- **Qoder 控制面板**（仿 WorkBuddy 控制面板布局）：
  - 概览与凭证：剩余总积分进度、凭证池状态（在线/国内/国际）、今日签到 `x / y`、下次自动签到时间；账号卡片展示区域、认证方式、套餐、标准/加购/组织额度条、重置时间、签到状态与单账号操作；支持国内/国际筛选、搜索、一键签到与刷新额度。
  - 用量与积分统计：总览指标 + 账号明细表（总额度/已用/剩余/使用率/重置时间/今日签到）。
  - 模型与调度配置：自动签到调度状态、`config.yaml` 配置片段、已缓存模型目录（调用名 / 显示名 / 上游 Key / 倍率）。
- **每日自动签到**：按配置的本地时间对全部未禁用凭证执行 Qoder 活动积分领取（幂等：已签账号返回「今日已签到」）；若一轮全部失败，15 分钟后自动重试；状态持久化在 CPA 认证目录的 `.qoder-panel-state.json`。
- **签到活动接口**：`GET /sash/api/v1/me/campaigns` 读取活动，对 `CLAIMABLE` 的 `CLAIM_BENEFIT` 活动逐个 `POST .../claim`。
- **CPA 配额卡片**：实现 `quota.identifier / quota.describe / quota.fetch / quota.reset`，可在 CPA 通用额度卡片展示剩余/已用/总额度。
- **错误与冷却**：
  - 网关排队/并发拒绝（业务码 `10605`）→ 映射 `429` 并携带 `Retry-After`（供 CPA 按提示冷却）。
  - 会话过期/鉴权失败（401/403、「code 105」）→ `401`，触发 CPA 刷新或故障转移；
  - 其他上游状态原样透传（含 `430` 客户端版本过低、`5xx`）；SSE 流内错误也会被识别并上报。
- **代理支持**：所有请求按 CPA 规则选择代理：凭证 `proxy_url` → 全局 `proxy-url` → 环境变量 `HTTPS_PROXY`/`HTTP_PROXY`。
- **安全细节**：错误信息脱敏（`userId`/`traceId` 等字段替换）+ 截断；不记录密钥；面板静态页使用按脚本哈希计算的 CSP，仅允许同源请求与自身脚本。

## 环境要求

- CLIProxyAPI 7.2.151 或更高（基于插件 SDK v7.2.151，RPC schema 5）
- Go 1.27.5 或更高
- 可用的 C 编译器（CGO，生成 `c-shared` 动态库）
- 支持平台：Windows amd64、Linux amd64/arm64、macOS amd64/arm64

## 构建

```bash
go test ./...
go vet ./...
CGO_ENABLED=1 go build -trimpath -buildmode=c-shared \
  -ldflags "-X main.pluginVersion=0.1.0" \
  -o package/cpa-qoder.dll ./cmd/qoder-plugin
sha256sum package/cpa-qoder.dll > package/cpa-qoder.dll.sha256
```

- Windows 使用 `package/cpa-qoder.dll`；Linux 使用 `cpa-qoder.so`；macOS 使用 `cpa-qoder.dylib`。
- **文件名决定插件 ID**：插件 ID 固定为 `cpa-qoder`（`plugins.configs` 的键、资源路由前缀 `/v0/resource/plugins/cpa-qoder/...` 都依赖它），因此动态库必须命名为 `cpa-qoder.*`。Provider 名保持 `qoder`。
- `main.pluginVersion` 默认 `dev`，发布时通过 `-ldflags` 注入。

## 安装

1. 停止 CLIProxyAPI，备份现有插件目录与 `config.yaml`。
2. 将 `cpa-qoder.dll`（或对应平台文件）放入 `<plugins.dir>/<os>/<arch>`（例如 `plugins/windows/amd64`）或 `<plugins.dir>`。
3. 在 `config.yaml` 中启用：

```yaml
plugins:
  enabled: true
  dir: plugins
  configs:
    cpa-qoder:
      enabled: true
      priority: 1
      auto_checkin: true        # 是否每日自动签到，默认 true
      checkin_time: "09:00"     # 本地时间 HH:MM，默认 09:00
      cn_model_prefix: true     # 国内模型 ID 加 qoder/ 前缀，默认 true
      intl_model_prefix: true   # 国际模型 ID 加 qoder-ai/ 前缀，默认 true
      # login_base_url: http://127.0.0.1:8317   # 可选，见下方说明
```

4. 启动 CLIProxyAPI，日志中应出现 `plugin registered plugin_id=cpa-qoder plugin_name=Qoder version=<version>`。
5. 在管理中心侧栏「插件」中打开 **Qoder 控制面板**，或直接访问 `/v0/resource/plugins/cpa-qoder/panel`。

### 配置项

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `login_base_url` | string | 空 | 插件登录页（`/v0/resource/plugins/cpa-qoder/login`，手动兜底/PAT 登录用）链接使用的 origin（仅 scheme+host）。为空时返回相对路径，由管理中心按自身 origin 解析；供 EasyCLIProxyAPI 等外部客户端打开时设置，例如 `http://127.0.0.1:8317`。OAuth 卡片返回的是 Qoder 官方完整链接，不受此项影响。 |
| `auto_checkin` | bool | `true` | 是否启用每日自动签到调度。 |
| `checkin_time` | string | `"09:00"` | 每日自动签到时间，本地时区 `HH:MM`（24 小时制）。 |
| `cn_model_prefix` | bool | `true` | 国内（CN）凭证的模型是否加 `qoder/` 前缀；关闭后直接暴露 `Qwen3.8-Max` 这类显示名模型名，带前缀的请求仍向后兼容。 |
| `intl_model_prefix` | bool | `true` | 国际（Global）凭证的模型是否加 `qoder-ai/` 前缀；关闭后直接暴露显示名模型名，带前缀的请求仍向后兼容。 |
| `enabled` / `priority` | - | - | 由 CPA 处理。 |

> 配置放在 CPA 重启/重载时生效；`login_base_url` 需为 `http(s)://host[:port]`，带路径、查询串或用户信息会被忽略并记录日志。

## 添加账号

### 方式一：控制面板「添加凭证」

1. 打开 **Qoder 控制面板** → 右上角「＋ 添加凭证」。
2. **PAT 导入**：选择区域（自动/国内/国际），粘贴 PAT（每行一个，可混合国内/国际），点击「校验并导入」。支持：
   - 裸 PAT（默认国内）
   - `global:PAT` / `intl:PAT` / `cn:PAT`
   - JSON：`{"pat":"...","region":"cn"}`（也兼容 `api_key` / `personal_token`）
   PAT 在 Qoder 控制台 → 设置 → API Token 创建。
3. **浏览器授权**：选择区域，点击「打开授权页面」，在打开的 Qoder 官方授权页完成登录；页面会自动轮询直到凭证写入 CPA（约 1.5 秒一次，最多约 2 分钟）。若浏览器拦截弹窗，可点击对话框中的备用链接。

### 方式二：管理中心 OAuth 页面的「Qoder国内 / Qoder国际」入口（直接跳 Qoder）

新版 CPA 管理中心 OAuth 页会在插件分组下显示两张卡片：

- **Qoder国内**：`auth.login.start` 收到 provider `qoder`，立即生成国内版设备授权 ticket，并**直接返回 Qoder 官方授权链接**（`https://qoder.com.cn/device/selectAccounts?...`）。
- **Qoder国际**：`auth.login.start` 收到 provider `qoder-ai`，立即生成国际版设备授权 ticket，并**直接返回 Qoder 官方授权链接**（`https://qoder.com/device/selectAccounts?...`）。

点开卡片给出的链接后浏览器直接进入 Qoder 授权页完成登录；CPA 轮询 `/v0/management/get-auth-status` 时，插件在 `auth.login.poll` 中用 ticket（nonce + verifier）向 Qoder 轮询设备 token，授权完成后自动保存凭证。整个过程没有插件中转页面。`auth.login.start` 响应包含 `Provider`（`qoder` / `qoder-ai`）、`Metadata.region` 以及兜底用的 `Metadata.login_page`；对应的管理路由为 `/v0/management/qoder-auth-url` 与 `/v0/management/qoder-ai-auth-url`。

> 插件登录页 `/v0/resource/plugins/cpa-qoder/login?state=...&region=cn|global` 仍保留作为手动兜底（例如浏览器拦截弹窗时手动打开 `Metadata.login_page`，或用于 PAT 导入），但 OAuth 卡片和面板的浏览器授权都不会再跳到该页面。

### 凭证文件

凭证以标准 CPA Authentication File 保存在认证目录，主要字段：

```json
{
  "type": "qoder",
  "auth_method": "pat",          // pat | oauth
  "region": "cn",                // cn | global
  "uid": "qoder-xxxxxxxxxxxx",
  "nickname": "...",
  "email": "...",
  "plan": "Free",
  "pat": "...",                  // PAT 凭证
  "access_token": "...",         // OAuth 凭证
  "refresh_token": "...",
  "expires_at": "2026-12-31T00:00:00Z",
  "qoder_model_catalog": [{"key":"auto","name":"Auto","credits":"1x"}],
  "proxy_url": "",               // 可选，单凭证代理
  "note": "",
  "priority": 0,
  "weight": 0,
  "disabled": false,
  "auth_kind": "oauth"
}
```

- PAT 凭证长期有效；OAuth 凭证的 `access_token`/`refresh_token` 由 CPA 调度 `auth.refresh`（临近过期前 10 分钟）调用 `/api/v1/deviceToken/refresh` 自动轮换。
- 会话缓存：PAT 的 COSY jobToken 在临近过期前 5 分钟自动刷新或重新换取；同一凭证的多个请求复用同一会话与设备指纹（按 PAT/UID 稳定派生）。
- 重复导入同一账号会按稳定文件名覆盖更新（`qoder-<method>-<identity>.json`）。

### 通过 CPA 使用模型

模型列表通过 `model.for_auth` 按账号动态注册。对外模型名 = **区域前缀** + **Qoder 显示名**（保留原大小写；显示名中的空白替换为 `-`）：

- 国内（CN）凭证：`qoder/<显示名>`，例如 `qoder/Qwen3.8-Max`
- 国际（Global）凭证：`qoder-ai/<显示名>`，例如 `qoder-ai/Qwen3.8-Max`
- 前缀默认开启，可分别用 `cn_model_prefix: false` / `intl_model_prefix: false` 关闭；关闭后对外直接暴露显示名（`Qwen3.8-Max`），带前缀的写法仍然兼容。
- 区域前缀同时用于账号路由：带 `qoder/` 前缀的模型只会由国内账号承接，带 `qoder-ai/` 的只会由国际账号承接；把另一区域的前缀发给某账号会在执行器侧直接返回 `400`。

| 上游 Key | 显示名称 | 国内调用名 | 国际调用名 |
| --- | --- | --- | --- |
| `qmodel_38max` | Qwen3.8-Max | `qoder/Qwen3.8-Max` | `qoder-ai/Qwen3.8-Max` |
| `qfmodel` | Qwen3.8-Flash | `qoder/Qwen3.8-Flash` | `qoder-ai/Qwen3.8-Flash` |
| `jmodel` | Step 5 | `qoder/Step-5` | `qoder-ai/Step-5` |
| `gmodel_latest` | GLM-5.4 | `qoder/GLM-5.4` | `qoder-ai/GLM-5.4` |
| `gfmodel` | GLM-5.3-Flash | `qoder/GLM-5.3-Flash` | `qoder-ai/GLM-5.3-Flash` |
| `kmodel_latest` | Kimi-K3.1-Pro | `qoder/Kimi-K3.1-Pro` | `qoder-ai/Kimi-K3.1-Pro` |
| `dmodel` | DeepSeek-V4-Pro | `qoder/DeepSeek-V4-Pro` | `qoder-ai/DeepSeek-V4-Pro` |
| `dfmodel` | DeepSeek-Flash | `qoder/DeepSeek-Flash` | `qoder-ai/DeepSeek-Flash` |
| `mmodel_latest` | MiniMax-M4 | `qoder/MiniMax-M4` | `qoder-ai/MiniMax-M4` |

前缀之后（前缀关闭时则直接使用）以下写法均可，大小写不敏感：

1. 显示名 / 调用名（推荐）：`Qwen3.8-Max`、`Step-5`（或 `Step 5`）
2. 上游原始 Key：`qmodel_38max`、`jmodel`

执行器按凭证区域校验并去掉自身前缀（跨区前缀或空模型名返回 `400`），再用凭证缓存的 `qoder_model_catalog`（字段为空时自动实时拉取一次）把显示名/Key 反查回 Qoder 上游 Key 发请求；若两个模型显示名重复，后一个自动回退为上游 Key 以保证唯一。响应中的 `model` 字段回显去掉区域前缀后的请求模型名。模型调用名、显示名、上游 Key 与倍率可在控制面板「模型与调度配置」查看。

调用示例（国际账号）：

```bash
curl http://127.0.0.1:8317/v1/chat/completions \
  -H "Authorization: Bearer $CPA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"qoder-ai/Qwen3.8-Max","messages":[{"role":"user","content":"你好"}],"stream":false}'
```

## Qoder 控制面板

### 页面与路由

| 路由 | 鉴权 | 说明 |
| --- | --- | --- |
| `GET /v0/resource/plugins/cpa-qoder/panel` | 无（静态壳） | 控制面板单页应用（CSP 哈希校验，仅允许自身脚本与同源请求）。 |
| `GET /v0/resource/plugins/cpa-qoder/login` | 无（静态壳） | 手动兜底登录页（接受 `?state=` 与可选的 `?region=cn|global`，带 region 时自动锁定区域）；OAuth 卡片已直接跳转 Qoder 授权页，不再经过此页。 |
| `GET /v0/management/plugins/qoder/view` | 管理密钥 | 控制面板数据 JSON。参数：`refresh=all|<auth_index>|<file_name>` 强制刷新额度与签到探测（5 秒内节流）；`probe=0` 跳过签到状态探测；默认读 60 秒缓存。 |
| `POST /v0/management/plugins/qoder/checkin` | 管理密钥 | 立即签到。Body：`{"all":true}` 或 `{"auth_index":"..."}` / `{"file_name":"..."}`。 |
| `POST /v0/management/plugins/qoder/connect` | 管理密钥 | 登录提交：`{"state","method":"oauth|pat","region":"cn|global","pat":"..."}`。OAuth 返回 `{"status":"authorization_required","url":"..."}`；PAT 校验通过后返回 `{"status":"connected"}`。 |
| `GET /v0/management/plugins/qoder/status` | 管理密钥 | 插件状态与配置摘要。 |

面板数据包含：「剩余总积分 / 已用 / 总额度」「凭证池状态」「今日签到」「每日自动签到下次执行时间」四张指标卡、账号卡片、模型目录聚合；「刷新额度」「一键签到」「添加凭证」均通过上述管理 API 完成。管理密钥读取逻辑与管理中心「记住密码」的本地存储一致；未记住时会弹窗输入（仅保存在当前页面内存）。

### 自动签到调度

- 后台调度器在插件注册后启动，约每 45 秒检查一次（首次延迟约 12 秒）。
- 到达到当日 `checkin_time` 后，对全部未禁用 Qoder 凭证并发（最多 3 个）执行签到；结果写入状态文件。
- 若一轮全部失败，不标记今日完成，15 分钟后重试；只要有一个成功（含已签到）就标记今日已完成。
- 状态文件：`<CPA AuthDir>/.qoder-panel-state.json`（默认回退 `~/.cli-proxy-api/`），记录每个凭证当日签到结果与最近自动执行时间。
- 手动「一键签到」不受调度时间限制，单账号并发 4 个。

### 签到判定规则

- 活动列表中 `actionType == "CLAIM_BENEFIT"`：
  - `claimStatus == "CLAIMED"`：已签到
  - `claimStatus == "CLAIMABLE"`：可领取 → 逐个调用领取接口
- 没有可领取活动但已有已领取记录 → 返回「今日已签到」；完全没有可领活动 → 提示「暂无可领取的签到活动」（不算失败）。
- 领取接口未确认时提示「领取未确认（可能异步入账，稍后刷新额度查看）」，可在面板手动刷新额度。

## 错误映射

| 上游情况 | 插件返回 |
| --- | --- |
| 网关排队/并发拒绝（`code: 10605`，含流内帧） | `429` + `Retry-After`（取 `retryAfterSeconds`，缺省 2 秒） |
| 401/403 鉴权失败、流内 `code: 105` | `401`（触发 CPA 刷新/故障转移） |
| 其他非 2xx 响应 | 保留上游状态码与脱敏后的错误信息 |
| 客户端版本过低（430） | `430` 并提示客户端版本要求 |
| SSE 流内错误帧（`event: error`、`statusCodeValue >= 400`、`success: false` 等） | 终止流并上报对应状态（缺省 `502`） |
| 请求超时/取消 | `504` / 上下文错误 |

## 项目结构

```
cmd/qoder-plugin/      插件入口与 C ABI 导出、认证/登录/刷新、执行器桥接、面板与登录页、调度、quota
internal/qauth/        Qoder 协议层：COSY 签名/会话、jobToken、额度/OpenAPI、SSE 流与错误分类、签到活动、OAuth 设备流
internal/qoder/        业务层：凭证规范化、会话桥缓存、额度汇总、模型目录、签到、请求体构建、流/非流式转换
.github/workflows/     CI 与多平台构建发布工作流（qoder-plugin.yml）
```

## 测试

```bash
go test ./...
go vet ./...
```

- 协议层测试：自定义 base64 往返、签名/载荷、错误分类与脱敏、流标记与错误帧解析、活动解析。
- 业务层测试：请求体构建、流式帧转换、非流式聚合、凭证规范化与文件名、模型目录/倍率。
- 集成测试：本地 `httptest` 模拟 Qoder（COSY 编码请求、jobToken、额度、模型列表、签到领取、SSE 对话流、全球区 OpenAPI token 与 10605 忙错误映射）。
- 插件层测试：注册能力/路由、多入口 `auth.identifier`（Qoder国内/Qoder国际）、登录流程状态与区域回退、模型前缀与跨区拒绝、`model.for_auth` 友好名+前缀输出、配置解析、auth.parse、面板视图与缓存（含调用名与配置片段）、签到状态/调度、Shell CSP 哈希、`node --check` 语法与 stub DOM / 模拟宿主转义的登录/OAuth 流程测试（未安装 node 时跳过）。

## 发布流程

工作流位于 `.github/workflows/qoder-plugin.yml`，与 Kiro 插件发布流程一致：

- `push` 到 `main` / PR：在 Windows、Ubuntu、macOS 运行测试、vet、gofmt 与密钥扫描（不发布）。
- 推送 `v*` 标签（或 `workflow_dispatch` 指定已有 tag）：先运行三平台测试，再构建 5 个目标平台并上传到**草稿 Release**，全部完成后汇总 `checksums.txt` 并发布正式 Release。
- Release 资产：
  - 手动安装包：`cpa-qoder-windows-amd64.zip`、`cpa-qoder-linux-{amd64,arm64}.tar.gz`、`cpa-qoder-darwin-{amd64,arm64}.tar.gz` 及各自 `.sha256`
  - 插件商店包：`cpa-qoder_<version>_<os>_<arch>.zip` 及 `.sha256`（共 5 个平台）
  - `checksums.txt`：覆盖所有商店包的 SHA-256
- 标题格式：`Qoder plugin v<version>`。工作流通过 `$GITHUB_REPOSITORY` 自动指向当前仓库，无需修改仓库名。
- 版本号从 tag 注入到 `main.pluginVersion`，构建后会校验二进制中确实包含该版本字符串。

## 许可

[MIT](LICENSE)
