# 监控

在项目根目录启动网关和监控。网关 Compose 已经运行时，只需执行第二条命令。

	docker compose up -d
	docker compose -f monitoring/docker-compose.yml up -d

监控 Compose 默认接入 `prismllm-go_default` 网络。若网关使用 `-p` 或 `COMPOSE_PROJECT_NAME` 指定了项目名，启动监控时将 `GATEWAY_COMPOSE_NETWORK` 设为网关实际所在的 Docker 网络。Prometheus 访问 `gateway:8080`，本机可打开 [Prometheus](http://127.0.0.1:9090)。

- `GET /health/live` 检查 HTTP 服务是否存活。
- `GET /health/ready` 检查服务是否仍在接收请求、能否访问 PostgreSQL、用量补写目录是否可写。Blackbox Exporter 对此端点执行 HTTP 探测。
- `GET /metrics` 暴露 Prometheus 样本，包含请求状态、时延、首段流式数据耗时、重试、冷却、限额与用量补写状态。已路由请求按业务模型和渠道统计，尚未选出渠道的请求聚合到 `alias="unresolved",channel="none"`。

补写目录由 `DURABLE_WRITE_DIRECTORY` 指定，Compose 将其放在持久卷中。数据库写入失败时，网关从补写目录重试配额、请求日志、密钥结果和管理审计。两处同时失败时，网关也会尝试补写尚在内存里的事件。增长的 `gateway_durable_write_unpersisted` 表示有事件在进程重启时可能丢失，`gateway_durable_write_oldest_seconds` 表示当前最老事件的等待时间。

Go 版使用 `gateway_database_connections_active`、`gateway_database_connections_idle` 和 `gateway_database_connections_max` 监控数据库连接池。`gateway_database_connection_waits_total` 记录累计等待次数，运行状态 API 的 `waitingConnections` 为 `null`。
