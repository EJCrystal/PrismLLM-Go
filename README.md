# PrismLLM-Go

PrismLLM 的 Go 版单实例 LLM 网关。Go 服务同时提供模型 API 和 Vue 3 管理台，数据存入 PostgreSQL。前端构建后可随网关一起部署。网关内置 Sub2API、New API 额度查询和 local、manxue 判分器，并支持本地进程插件。

## 使用 Docker Compose

在项目根目录运行以下命令生成首次启动所需的配置。已有 `.env` 时直接编辑该文件，保留原有主密钥。

```sh
cp -n .env.example .env
openssl rand -base64 32
```

将生成的 Base64 字符串填入 `GATEWAY_MASTER_KEY`，分别为 `ADMIN_PASSWORD` 和 `DATABASE_PASSWORD` 设置独立密码。默认管理员用户名为 `admin`，首次启动时写入数据库。之后可在管理台修改密码。若本机 8080 端口已占用，修改 `.env` 中的 `PORT`。

```sh
docker compose up -d --build --wait
docker compose ps
```

打开 [管理台](http://127.0.0.1:8080/admin/)，在渠道管理中添加上游地址、协议、模型和凭据，然后创建调用方密钥。将密钥放入环境变量 `PRISM_API_KEY`，查询该密钥可访问的模型。示例使用默认端口。

```sh
curl -fsS http://127.0.0.1:8080/v1/models -H "Authorization: Bearer $PRISM_API_KEY"
```

Compose 默认绑定本机回环地址。PostgreSQL 数据与待补写的用量、密钥结果和管理审计事件分别保存在 `pgdata`、`compensation` 卷。备份时同时保管主密钥，渠道凭据和补写记录均依赖该密钥解密。

## 本地开发

准备 Go 1.25 或更高版本、Node.js 22.13 或更高版本和 PostgreSQL 16。创建数据库与具备迁移权限的用户，在 `.env` 中填写上面的三个参数，并设置连接信息。进程环境变量优先于工作目录中的 `.env`。

```dotenv
DATABASE_URL=postgresql://127.0.0.1:5432/llm_gateway?sslmode=disable
DATABASE_USER=llm_gateway
DATABASE_POOL_SIZE=10
```

`DATABASE_POOL_SIZE` 设定每个网关实例的 PostgreSQL 连接数上限，取值 1 至 1024，默认为 10。Go 连接池最多保留两条空闲连接。

```sh
npm ci --prefix web
npm run build --prefix web
go build -o prismllm ./cmd/prismllm
./prismllm
```

从项目根目录启动时，管理台默认读取 `web/dist`。可通过 `STATIC_DIR` 指定其他路径。前端开发服务器使用 `npm run dev --prefix web`，默认将管理 API 代理到本机 8080 端口。

## 项目结构

| 目录 | 职责 |
| --- | --- |
| `cmd/prismllm` | Go 进程入口 |
| `internal/gateway` | HTTP 服务组装、渠道管理和模型发现、请求转发、流式响应与 WebSocket |
| `internal/admin`、`internal/client`、`internal/channel` | 管理员会话与审计、调用方密钥与授权、渠道与模型数据 |
| `internal/routing`、`internal/keypolicy` | 模型路由、调度和限流，上游密钥的停用与探测 |
| `internal/protocol`、`internal/upstream` | 协议转换、上游请求配置 |
| `internal/usage`、`internal/requestlog`、`internal/health`、`internal/metrics` | 用量配额与结算、价格与日志、健康报告和 Prometheus 指标 |
| `internal/detection`、`internal/notification` | 模型检测、通知投递 |
| `internal/store`、`web` | PostgreSQL 连接与迁移、Vue 管理台 |

## 接口与行为

| 路径 | 用途 |
| --- | --- |
| `GET /v1/models`、`GET /v1beta/models` | 按调用方授权列出模型 |
| `POST /v1/chat/completions` | OpenAI Chat Completions |
| `POST /v1/responses` | OpenAI Responses，原生透传支持由上游处理 `web_search` |
| `GET /v1/responses` | Responses WebSocket，需在渠道启用原生请求透传和 WebSocket |
| `POST /v1/messages` | Anthropic Messages |
| `POST /v1beta/models/{model}:generateContent`、`:streamGenerateContent` | Gemini，也支持 `/v1/models/` 前缀 |
| `GET /health/live`、`GET /health/ready`、`GET /metrics` | 存活、数据库与补写存储就绪、Prometheus 指标 |

网关按模型映射、渠道和凭据的优先顺序、密钥授权、限流和冷却状态选择上游。四种协议支持原生转发以及请求、响应和 SSE 事件转换。目标协议无法表达的扩展字段可能产生 `protocol_conversion_unsupported`。管理台可配置模型价格、配额、请求覆盖、日志保留、模型检测和通知。调用方密钥可配置请求透传策略。

渠道检测页提供连通性、模型指纹和智商测试。指纹检测使用内嵌参考库；智商测试支持鹈鹕、糖果及自定义数字/文本题库，可选择本地、满血 AI 或进程判分器。原生透传渠道的连通性测试使用固定测试正文，Responses 渠道启用 WebSocket 后还可检测单轮请求或完整会话，完整会话覆盖续接、工具结果回传和取消。检测会直接调用上游，可能产生上游费用。

## 从 Kotlin 版迁移

迁移以 Kotlin `main` 的 `d9db4dc6` 提交为基准。Go 二进制内嵌 `internal/store/migration` 下 V1 至 V120 的原版 SQL 脚本。启动时读取 `flyway_schema_history`，核对版本和校验和，在事务中应用待执行脚本。已应用早期 Go 版 V107 的数据库会在同一事务中补齐上游 DDL 并更新校验和。未知版本或其他校验和冲突会中止启动。

V108 删除旧请求脱敏数据和配置，V119 删除网关联网搜索设置。升级前备份数据库，在副本上验证迁移。默认 Compose 项目会创建自己的 PostgreSQL 数据卷。用 Compose 切换时，先启动 `postgres` 服务，将包含 `flyway_schema_history` 的数据库备份恢复到其中的 `llm_gateway` 数据库，再启动 `gateway` 服务。也可以直接运行 Go 二进制，通过 `DATABASE_URL` 指向要迁移的数据库。

切换实例时沿用原来的 `GATEWAY_MASTER_KEY` 和数据库。先暂停 Kotlin 的代理流量和管理写入，待内存中尚未落盘的事件写入后停机，备份补写卷，再将该卷挂载到 Go 的 `DURABLE_WRITE_DIRECTORY`。Go 启动时按文件名顺序回放根目录中的 Kotlin V1、V2 `.event` 文件，按原始回执去重，成功后移除文件。解密或回放失败时保留该文件并中止启动，修复后可以重试。Go 后续使用 `usage-v1`、`key-outcome-v1` 和 `admin-audit-v1` 三个子目录，三者共用 4 MiB 的磁盘应急预留。

## 第三方插件

网关启动时从 `IQ_JUDGE_PLUGIN_DIR`（默认 `plugins/iq-judges`）和 `QUOTA_PLUGIN_DIR`（默认 `plugins`）分别加载判分器和额度插件。每个插件包含同目录的 `acme.plugin.json` 和可执行文件 `acme`（Windows 为 `acme.exe`）。插件 ID 使用小写字母或数字开头，可含 `._-`，最长 64 个字符。以下是清单示例。

```json
{"id":"acme","displayName":"Acme","description":"自定义判分器","apiVersion":1}
```

只安装可信的程序。容器可将插件目录只读挂载到 `/app/plugins`，并给 UID 10001 读取和执行权限。重启后即可在管理台选择插件。设置 `IQ_DEFAULT_JUDGE=acme` 可指定默认判分器。旧版 JVM SPI JAR 需用可执行程序封装或移植为下述 JSON 协议，可沿用原插件 ID。

每次调用创建一个进程，从标准输入读取一个 UTF-8 JSON 对象，向标准输出写出一个不超过 64 KiB 的 JSON 对象并以状态码 0 退出。两类插件各最多并行执行 4 次。判分默认超时 60 秒（`IQ_JUDGE_TIMEOUT_MS`），额度查询共用 45 秒的请求时限。调用超时、取消或插件返回后，网关回收本次调用派生的子进程；Windows 使用 Job Object，Linux 使用独立进程组。

- 判分器接收 `benchmark`、`model`、`html` 和 `structure`。结构信息包含 `checks`、`htmlPresent`、`svgPresent`、`animationPresent`、`selfContained`。可返回 `{"verdict":"passed","label":"通过","score":95,"reason":"符合要求","details":{}}`。判定值支持 `passed`、`incorrect`、`review`、`failed`，分数范围 0 至 100，附加信息为字符串键值对。
- 额度插件接收 `channelId`、`baseUrl`、`authType`、`credential` 和 JSON 字符串 `configJson`。凭据仅供本次查询，避免记录或回传。可返回 `{"status":"AVAILABLE","remaining":"12.34","unit":"USD"}`。状态支持 `AVAILABLE`、`UNLIMITED`、`UNSUPPORTED`、`AUTHENTICATION_FAILED`、`RATE_LIMITED`、`ERROR`。可用余额必须给出 `remaining`，允许负数，`used` 和 `limit` 为可选非负数。错误信息用 `message` 返回。

## 仓库自动化

主分支 CI 通过后，发布工作流将当前提交的镜像推送到 GHCR，使用 `sha-<提交哈希>` 和 `main` 标签。迁移守卫在 PR 和主分支推送时检查 `internal/store/migration`，仅允许新增 `V<整数>__<描述>.sql` 文件。

每周一 03:17 UTC 自动检查指纹库，也可从 Actions 手动指定上游版本。工作流校验参考数据并运行 Go 指纹测试，发现更新时创建或刷新 PR，等待 Go/PostgreSQL、前端、监控工作流和迁移守卫四项检查成功后 squash 合并。合并前核对 PR 提交，检查失败、提交变更或等待超时都会停止。需配置拥有仓库内容和 PR 写权限的 `PR_AGENT_TRIGGER_TOKEN` 以触发分支 CI，并允许该身份合并 PR。可在本地运行 `python3 scripts/update_fingerprint_bank.py --dry-run` 预览变更。

## 验证

```sh
go vet ./...
go test -race ./...
npm test --prefix web
```

设置 `PRISM_TEST_DATABASE_URL` 后，Go 测试会额外执行 PostgreSQL 集成用例。使用独立测试库的完整连接 URL，测试用户需有创建和删除 schema 的权限。每个用例自动创建随机 schema、重复验证迁移并在结束时清理。模型上游使用本地模拟服务器。

## 许可

项目使用 [Apache License 2.0](LICENSE)。模型指纹检测器及其参考数据保留[原 MIT 许可](internal/detection/fingerprint/LICENSE)。
