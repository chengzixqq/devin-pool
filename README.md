# Devin Pool Gateway

用管理员已有的 Devin 个人访问令牌（PAT）或兼容上游的 API Key，为团队提供统一的推理接口。网关提供中文管理控制台，使用 SQLite 存储配置、额度快照和请求记录。每个数据目录运行一个服务进程。

## 本地启动

需要 Node.js 24 或更高版本。在仓库根目录运行：

```sh
node scripts/init.mjs
node src/server.mjs
```

打开 `http://127.0.0.1:8787`。初始化会在 `data/secrets.json` 中生成 `adminToken` 和 `encryptionKey`。用 `adminToken` 解锁控制台。`encryptionKey` 用于 AES-256-GCM 加密上游令牌，备份数据库时应同时妥善备份此密钥。

配置项及默认值见 [.env.example](.env.example)。使用 `.env` 文件时，可通过 `node --env-file=.env src/server.mjs` 启动，或在进程环境中设置相应变量。

## Docker 部署

```sh
docker compose up -d --build
docker compose ps
```

Compose 将端口发布到宿主机的 `127.0.0.1:8787`，并将数据保存在 `pool-data` 命名卷中。从自己的终端读取初始管理员令牌：

```sh
docker compose exec devin-pool node -p "require('/app/data/secrets.json').adminToken"
```

需要远程访问时，在网关前配置 TLS、管理端访问控制和 SSE 转发。[Nginx 示例](docs/nginx.conf.example)

## 接入授权令牌

1. 在控制台创建分组，或使用默认分组。在「账号资源」里选择适配器，分别填写账号名称和已获授权的上游令牌。
2. 对该账号执行一次巡检，从上游获取模型目录和额度。管理台还可暂停账号或更换令牌。
3. 在「接入密钥」为对应分组创建客户端密钥。客户端使用该密钥和 Base URL `http://127.0.0.1:8787/v1`。
4. 向 `GET /v1/models` 发送 `Authorization: Bearer <客户端密钥>`，从返回结果中选取模型后发起推理。

Devin 适配器支持 Chat Completions、Responses 和 Claude Messages。网关也提供 Gemini 格式的接口。要接入已有的 OpenAI 兼容服务，先将服务的 origin 配入 `UPSTREAM_ORIGINS`，再在控制台填写该服务的 API 根路径和 API Key。通用桥接使用 Chat Completions。SWE 固定 Responses 上游的两个可选设置见 `.env.example`。

## 运行约定

- 上游令牌按账号加密保存。下游密钥按分组授权，数据库仅保存其摘要。管理接口和 `/metrics` 使用管理员令牌。
- 请求受分组并发、账号限速、模型授权和额度约束。已发送的请求遇到错误后不会自动重放。`401` 和 `403` 隔离账号，`429` 按上游返回的等待时间处理。
- `AUTO_REFRESH=0` 时由管理员手动巡检。设为 `1` 后，服务会定期刷新已导入账号的模型和额度。超过 `QUOTA_TTL_MS` 的快照需要重新核验。
- 进程通过锁文件独占数据目录。`GET /healthz` 用于确认本地进程状态。协议、存储和请求处理细节见[架构说明](docs/ARCHITECTURE.md)。

## 本地测试

```sh
node --test test/*.test.mjs
```

测试通过内存数据库和本机模拟上游覆盖令牌导入、鉴权、额度、流式响应、错误处理和协议转换。测试无需真实上游账号。

Devin 协议编解码器取自固定版本的 Magpie。来源及改动记录见 [vendor/PROVENANCE.md](vendor/PROVENANCE.md)。
