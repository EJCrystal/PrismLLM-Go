# PrismLLM-Go

PrismLLM 的 Go 版单实例 LLM 网关。Go 服务同时提供模型 API 和 Vue 3 管理台，数据存入 PostgreSQL。前端构建后可随网关一起部署。Sub2API 和 New API 额度查询已内置为 Go 适配器，原 JVM SPI 插件需要单独移植。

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

Compose 默认绑定本机回环地址。PostgreSQL 数据和待补写的用量事件分别保存在 `pgdata`、`compensation` 卷。备份时同时保管主密钥，渠道凭据和用量补写记录均依赖该密钥解密。

## 本地开发

准备 Go 1.25 或更高版本、Node.js 22.13 或更高版本和 PostgreSQL 16。创建数据库与具备迁移权限的用户，在 `.env` 中填写上面的三个参数，并设置连接信息。进程环境变量优先于工作目录中的 `.env`。

```dotenv
DATABASE_URL=postgresql://127.0.0.1:5432/llm_gateway?sslmode=disable
DATABASE_USER=llm_gateway
```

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
| `internal/protocol`、`internal/upstream`、`internal/websearch` | 协议转换、上游请求配置、联网搜索 |
| `internal/usage`、`internal/requestlog`、`internal/health` | 用量配额与结算、价格与日志、健康报告 |
| `internal/redaction`、`internal/detection`、`internal/notification` | 内容脱敏、模型检测、通知投递 |
| `internal/store`、`web` | PostgreSQL 连接与迁移、Vue 管理台 |

## 接口与行为

| 路径 | 用途 |
| --- | --- |
| `GET /v1/models`、`GET /v1beta/models` | 按调用方授权列出模型 |
| `POST /v1/chat/completions` | OpenAI Chat Completions |
| `POST /v1/responses` | OpenAI Responses，可配置多轮联网搜索 |
| `GET /v1/responses` | Responses WebSocket，需在渠道启用原生请求透传和 WebSocket |
| `POST /v1/messages` | Anthropic Messages |
| `POST /v1beta/models/{model}:generateContent`、`:streamGenerateContent` | Gemini，也支持 `/v1/models/` 前缀 |
| `GET /health/live`、`GET /health/ready`、`GET /metrics` | 存活、数据库就绪和 Prometheus 指标 |

网关按模型映射、渠道偏好、密钥授权、限流和冷却状态选择上游。四种协议支持原生转发以及请求、响应和 SSE 事件转换。目标协议无法表达的扩展字段可能产生 `protocol_conversion_unsupported`。管理台可配置模型价格、配额、请求覆盖、脱敏规则、日志保留、模型检测和通知。

## 从 Kotlin 版迁移

Go 二进制内嵌 `internal/store/migration` 下的原版 SQL 脚本。启动时读取 `flyway_schema_history`，核对版本和校验和，在事务中应用待执行脚本。遇到未知版本或校验和冲突会中止启动。切换前先在数据库副本上验证，使用原来的 `GATEWAY_MASTER_KEY`，并让旧实例完成待补写任务。Go 版的补写文件采用独立的 `usage-v1` 格式。

## 验证

```sh
go vet ./...
go test -race ./...
npm test --prefix web
```

设置 `PRISM_TEST_DATABASE_URL` 后，Go 测试会额外执行 PostgreSQL 集成用例。使用独立测试库的完整连接 URL，测试用户需有创建和删除 schema 的权限。每个用例自动创建随机 schema、重复验证迁移并在结束时清理，模型上游和搜索服务使用本地模拟服务器。

## 许可

项目使用 [Apache License 2.0](LICENSE)。模型指纹检测器及其参考数据保留[原 MIT 许可](internal/detection/fingerprint/LICENSE)。
