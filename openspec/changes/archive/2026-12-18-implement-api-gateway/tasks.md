# Tasks

## 1. 业务监听配置与 Core 生命周期

- [x] 1.1 在 `cmd/gather` 增加 `--gateway-config`，在 `internal/gateway/config.go` 实现严格 JSON 读取、回环地址校验、别名唯一性、渠道 ID、地址版本、模型名和协议能力校验。用配置单元测试覆盖 G01、G02、G05，并以 `go test ./internal/gateway` 证明重复别名、未知渠道和非回环地址均在启动前失败。
- [x] 1.2 在 `internal/core/core.go` 扩展 runtime、启动清理和 `serve`，在开库前预留健康和业务端口、只读检查别名，初始化管理服务后再绑定管理入口，任一步失败都完整释放资源。新增 Core 进程测试，运行 `go test ./internal/core ./cmd/gather`，确认默认启动时 `/v1/models` 为 404、显式配置后业务端口可用、停止后端口关闭、端口占用不留下部分监听（G01、G02）。
- [x] 1.3 在 `docs/开发说明.md` 增加 M1.3 的启动配置示例，说明桌面版和服务版都复用 Core、业务端口仅允许回环、修改别名需重启。用临时数据目录按文档命令启动并核对健康端口不暴露 `/v1/*`。

## 2. 应用授权与安全出站

- [x] 2.1 在 `internal/admin` 增加面向 gateway 的业务出站接口，复用 `Authorize`、`Recheck`、`network.connect`、凭证解密和 `guardedConn`，确保首个 socket 写入前再次复查应用、渠道、地址版本、业务许可和活动凭证。用同步信号测试 G15，确认等待期间撤销或收紧授权时假上游收到零次请求。
- [x] 2.2 在出站接口中构造白名单请求头、禁止重定向和客户端 Cookie/代理/鉴权头，限制目标 URL 只能来自已校验的渠道端点，并在错误路径清理凭证明文。运行 `go test ./internal/admin`，检查假上游只收到绑定渠道的凭证，日志和错误不包含 Key（G16）。
- [x] 2.3 扩展 `internal/testupstream` 以记录请求头、请求体接收字节数、首次写入和响应终态，为后续网关测试提供可控的连接失败、写入后超时和响应错误模式。运行 `go test ./internal/testupstream`，确认每个 fixture 都能断言实际请求次数。

## 3. Models 列表与请求入口

- [x] 3.1 在 `internal/gateway/http.go` 实现应用 Key 认证、请求 ID、`Cache-Control: no-store`、`GET /v1/models` 和稳定排序。按当前应用授权过滤静态别名，返回协议能力和脱敏状态，不触发网络访问。用两把应用 Key、两个渠道和离线假上游运行网关测试，验证 G03、G04 的列表隔离及零出站请求。
- [x] 3.2 实现 Chat 和 Responses 的路径分派、请求体有界读取、模型别名检查、协议能力检查、`stream` 检查和未知字段策略。仅替换绑定目标的 `model` 字段，保留工具、严格结构化约束、消息顺序和其他 JSON 值。用请求体快照测试 G06、G07，确认上游收到一次且没有删改能力字段。
- [x] 3.3 拒绝未知或未授权别名、未声明协议、非法参数、超出大小限制和 `previous_response_id`、文件、会话等续用字段，并映射到 400、401、403、404、409 或 503。运行 `go test ./internal/gateway`，对每种拒绝场景核对假上游收到零次请求（G08、G17）。
- [x] 3.4 在 `docs/开发说明.md` 写出应用 Key、Base URL、`/v1/models`、Chat 和 Responses 的最小调用示例，明确请求体中的 `model` 使用别名、续用字段暂不支持。用本地假上游执行文档中的非流式调用并核对返回的请求关联 ID。

## 4. 原生 JSON 与 SSE 协议

- [x] 4.1 在 `internal/gateway/protocol.go` 实现 Chat/Responses 的非流式响应校验和错误映射，保留上游原生模型标识与合法终态，不把两个协议互相转换。运行协议单元测试，覆盖 G06、G07 的完整 JSON、上游错误 JSON、空响应和非法响应。
- [x] 4.2 在 `internal/gateway/sse.go` 实现跨网络块 UTF-8、多行 `data`、CRLF/LF、注释、工具参数分片和协议事件终态解析。用假上游分片发送 Chat 和 Responses 事件，运行 `go test ./internal/gateway`，验证 G09、G10 中事件顺序、工具参数和终态可重建。
- [x] 4.3 实现有限预读和提交状态机，首个有效输出或合法终态前不写下游响应头，提交后按序转发并传播取消。用首事件前断流、输出中断流、工具参数中断流和无终态 EOF 测试 G11，确认不伪造结束事件、不拼接备用结果且上游每次最多收到一个 POST。

## 5. 结果状态与一次发送边界

- [x] 5.1 在 gateway 与 admin 出站结果之间定义 `NOT_SENT`、`SENT_UNKNOWN`、`COMPLETED`、`COMMITTED` 阶段，依据实际 socket 写入、完整 JSON/终态和下游响应提交位置生成安全错误。用拒绝连接、TLS 失败、写入后超时和正常完成 fixture 测试 G12、G13，确认未送达与结果未知不会混成普通 502。
- [x] 5.2 处理下游已提交后的上游异常和客户端取消，停止当前流并释放资源，禁止自动重试、跨站重发、补发终态或拼接第二个答案。运行 `go test -race ./internal/gateway ./internal/admin`，核对 G14 的提交状态、上游计数和日志字段。
- [x] 5.3 增加端到端测试覆盖 G15、G16，测试请求等待期间 Key 轮换、禁用、撤销、渠道停用、业务许可收回和恢复。确认发送前拒绝时上游零次收包，发送后异常只中止当前响应，响应、日志、审计不包含密钥或完整正文。

## 6. 集成验证

- [x] 6.1 将网关 handler 接入 `cmd/gather` 的真实进程测试，运行 `go test -count=1 ./cmd/gather ./internal/core`，验证业务端口启动、健康端口隔离、管理恢复阻断期间业务 503、`livez` 200 和 `readyz` 503。
- [x] 6.2 对改动的 Go 文件运行 `gofmt`，执行 `go build ./...`、`go test -count=1 ./...`、`go vet ./...` 和 `go test -race -count=1 ./...`。逐项记录 G01 至 G17 的测试证据，确认没有真实公益站、真实 Key、本地数据库或用户正文进入仓库。
- [x] 6.3 运行 `openspec validate implement-api-gateway --strict --no-interactive` 和 `openspec validate --all --strict --no-interactive`，对照实现、测试和文档检查静态别名、原生协议、SSE 断流、结果未知和未实现续用的描述一致。

## Workflow follow-up

- 实现和验收完成后归档此变更，更新 `openspec/specs` 基线并再次运行严格校验。

## 验收记录

2026-12-18 在 macOS arm64、Go 1.27.5 下运行。测试使用临时目录、合成 Key 和本机假站点。

| 场景 | 验证方法和实际结果 |
|---|---|
| G01、G02、G05 | `TestGatewayListenerLifecycle`、`TestChannelProcess`、`TestValidateConfig` 和 `TestConfigRejectAmbiguity` 通过。端口冲突后可重新启动，健康端口访问模型路径为 404，恢复阻断期间业务和就绪为 503，存活为 200 |
| G03、G04 | `TestChannelProcess` 和 `TestCatalogAfterFailure` 通过。两个渠道各有一把获准的应用 Key，各自只看到自己的别名。失败后别名保留并显示 `unavailable`，查列表未增加站点请求 |
| G06、G07 | `TestNativeJSON`、`TestStrictToolSnapshots` 和进程测试通过。每次 Chat 或 Responses 调用只产生一次 POST，工具、严格输出、大整数和消息顺序保留，返回上游模型标识 |
| G08、G17 | `TestRejectInvalidParameters` 和 `TestInvalidIdentityBeforeLookup` 通过。非法参数、未授权目标、文件和会话续用不出站，空目录也必须验证 Key |
| G09 至 G11、G14 | `TestNativeStreams`、`TestStreamLimitsAndFailure` 和 `TestClientCancellation` 通过。逐字节发送中文、工具参数和多行事件可重建。提前断开时只收到一次 POST，提交前返回错误，提交后客户端读到意外 EOF，取消传到站点 |
| G12、G13 | `TestBusinessDelivery`、`TestUpstreamErrorsAndRecheck` 和 `TestFirstOutputTimeout` 通过。DNS、拨号和 TLS 失败未发送业务请求，重定向未跟随。发送后无结果返回 `outcome_unknown` |
| G15、G16 | `TestBusinessRoundTripRechecksBeforeWrite`、`TestBusinessRoundTripWhitelist` 和 `TestChannelProcess` 通过。等待时轮换、禁用、撤销或收回后恢复授权均未发出旧请求。已发送后撤销应用，回答被拦截。日志和持久记录未发现测试密钥或正文标记 |

### 评审后的回归验证

- G02、G05 的 `TestGatewayPreflight` 和 `TestGatewayListenerLifecycle` 确认无效配置不会创建数据目录，业务端口冲突不会创建数据库。旧库中找不到别名所指的渠道时，数据库版本和上次运行标记保持原值，端口可以重新绑定。
- G06a、G09a 的 `TestChatChoiceCount` 和 `TestChatStreamChoices` 确认请求两条回答时，两个编号可按任意顺序结束。缺失、重复结束或越界时不会误报完成，已交付部分内容的流中断且没有 `[DONE]`，每次只发送一次请求。
- G13a 的 `TestSSETerminalBufferLimit` 和 `TestSSETerminalAfterDeadline` 确认累计预读恰好 1 MiB 可以交付。终态使总量超出一个字节时返回 502，读到终态时计时器已到期则返回 504，两者都保留上游完成、回答未交付的记录。

已执行 `gofmt`、`go build ./...`、`go vet ./...`、`go test -count=1 ./...`、`go test -race -count=1 ./...` 和 `git diff --check`，均通过。另用临时实例执行开发说明中的配置和调用命令，列表、Chat、Responses 及流式 Responses 均返回 200 和各自的请求 ID。假站点共收到一次验证目录 GET 和三次业务 POST。

Windows 和 Linux 的 amd64 版本以 `CGO_ENABLED=0` 交叉构建通过，未在这两个系统运行。未调用真实公益站。多目标路由、自动切换、跨请求去重和资源续用留到 M2。

已执行本变更和全项目两项 OpenSpec 严格校验，全部通过。
