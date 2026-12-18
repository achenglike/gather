# Tasks

## 1. 升级已有实例

- [x] 1.1 在 `internal/store` 用临时目录建立空库、版本 1 和含管理员与渠道的版本 2 样本。先用 `go test ./internal/store` 复现缺少版本 3 的失败，再加入应用、渠道授权和审计字段迁移，验证重复打开不丢记录、不发 Key，故障中断不留下半张表（K01）。
- [x] 1.2 更新 `internal/core` 及启动测试的数据库版本断言，在 `docs/开发说明.md` 记录备份与回退步骤。运行 `go test ./internal/core ./cmd/gather` 并用临时备份走一遍恢复流程，确认旧管理员仍可使用，健康端口不提供管理或模型接口（K01）。

## 2. 发放和管理应用 Key

- [x] 2.1 在 `internal/admin` 先写身份混用测试，再实现独立令牌的生成、摘要校验和上游录入检查。用合成凭证和可控随机源运行 `go test ./internal/admin`，验证缺失、重复和混用均被拒绝，应用 Key 无法保存为上游 Key（K02）。
- [x] 2.2 接入本机应用列表、详情和创建接口，检查名称、截止时间、目标地址版本和全局版本。测试省略授权、非法参数及渠道并发变更，核对空授权默认值、428、409 和一次成功只增加一条审计（K03、K13）。
- [x] 2.3 实现改名、替换授权、禁用、启用、轮换和撤销。用可控时钟覆盖到期前和到期时刻，重启核对应用 ID、令牌版本、权限和另一应用的状态。验证旧令牌失效、禁用后轮换不启用、到期和撤销不能恢复（K05、K06、K07、K13）。
- [x] 2.4 模拟响应丢失和事务回滚，检查响应头、列表、详情、错误、数据库、SQLite 写入日志和审计。运行 `go test -count=1 ./internal/admin`，确认只有成功发放的当次响应含明文，回滚不发 Key、不扩权且保留原状态（K04、K14）。
- [x] 2.5 在 `docs/开发说明.md` 写出创建、查询、丢失后轮换、禁用和撤销的操作步骤。通过临时实例的本机管理入口逐项核对，确认示例不把令牌写进命令历史或文档（K03、K04、K05、K06、K07）。

## 3. 预览和核对数据去向

- [x] 3.1 给 Core 提供测试用的同名别名和模型候选，先复现两把 Key 需要不同结果的场景，再实现按渠道、地址版本和模型过滤的函数。逐一移除实例、应用、别名和模型许可，断言无权限为 403，离线不改变授权（K08、K09）。
- [x] 3.2 在管理详情复用过滤规则，列出选择、有效渠道和排除原因。用本地假站点覆盖探测与业务许可、上游凭证切换、新增、改名、改址和改回。对照提案中的 A、B 表格更新开发说明，验证预览与权限检查期间站点收到的请求数均为零（K08、K10、K11）。
- [x] 3.3 为每次请求保留初始允许的目标，在准备发送前再次核对当前授权。用同步信号控制并发顺序，运行 `go test -race -count=1 ./internal/admin`，验证等待时撤销立即生效，新增授权仅供新请求使用，旧请求无法使用轮换后的身份（K12）。

## 4. 写入失败与恢复

- [x] 4.1 在 `internal/admin` 注入审计写入失败和提交结果不明的故障，区分明确回滚与必须阻断的操作。测试同时增加和移除渠道、连续撤销失败，验证未保存提示、禁止扩权、业务判断 503 和旧确认编号 409（K14、K15）。
- [x] 4.2 扩展启动检查和恢复接口，核对应用、校验值、授权及令牌版本。用 `go test ./internal/admin ./internal/core` 验证只有应用时异常退出也会阻断，持久记录不一致时拒绝确认，恢复响应不泄露密钥或校验值（K04、K16）。
- [x] 4.3 扩展 `cmd/gather` 的真实进程测试，在开发说明记录补做撤销和确认步骤。运行 `go test -count=1 ./cmd/gather`，核对阻断期间存活 200、就绪 503、未确认退出后仍需核对，补做并确认后就绪恢复且旧 Key 失效（K15、K16）。

## 5. 集成验收

- [x] 5.1 对改动的 Go 文件运行 `gofmt`，执行 `go build ./...`、`go test -count=1 ./...`、`go vet ./...` 和 `go test -race -count=1 ./...`。记录结果，核对已有启动、管理、渠道场景及 K01 至 K17，无真实上游调用。
- [x] 5.2 运行 `openspec validate manage-access-keys --strict --no-interactive` 和 `openspec validate --all --strict --no-interactive`，逐项对照测试证据与规范，确认文档描述与实现一致、未提前开放业务入口。

## 验收记录

2026-12-18 在 macOS arm64 使用 Go 1.27.5 完成。测试只使用临时目录、合成凭证和本机假上游。

| 场景 | 核对方式 | 结果 |
|---|---|---|
| K01 | `TestV1UpgradeAndRollback`、`TestV2UpgradeAndRollback`，另从 `9699bf6` 构建 M1.1 做停机备份和回退 | 版本 2 升到 3 后原管理员可以查到同一渠道，应用列表为空。用版本 2 备份回退成功 |
| K02、K03、K13 | `TestApplicationIdentity`、`TestApplicationManagement` | 拒绝身份混用、旧版本和多余的用途字段。新应用默认空授权，修改与审计一同保存 |
| K04 至 K07、K14 | `TestApplicationLifecycle`、`TestApplicationRedactionAndRollback`、`TestChannelProcess` | 轮换、到期、撤销及重启后身份符合预期。日志与持久记录无令牌明文，明确回滚未发布新权限 |
| K08 至 K12 | `TestApplicationTargets`、`TestApplicationPreview`、`TestAuthorizationRecheck` | 两把 Key 只获得各自选择的渠道。三次手动目录验证共收到三个请求，预览和鉴权未增加请求。等待中的请求不能使用新增授权 |
| K12 | `TestRecheckRequiresContinuousAuthorization` | 禁用后启用、移除后加回、渠道停用后恢复，都不能让旧请求重新获得已中断的权限。改名、未中断的渠道和其他应用不受误伤 |
| K17 | `TestRecoveryPreservesCommittedApplication` | 模拟撤销、轮换和收缩授权已经落盘但未收到确认。渠道更新全局版本后，旧记录写回仍被拒绝，重启核对后保留原提交结果 |
| K15、K16 | `TestApplicationRestrictionFailure`、`TestApplicationUncertainCommit`、`TestApplicationOnlyRecovery`、`TestChannelProcess` | 写入失败和提交结果不明时阻断。真实进程存活 200、就绪 503，补做撤销并确认后就绪恢复 200，再次重启仍为已撤销 |

已运行第 5 组列出的构建、全量测试、静态检查、竞态检测及两项 OpenSpec 严格校验，均通过。另在临时实例执行了开发说明中的本机发放、查询、暂停、轮换、启用与撤销示例。没有在 Windows 或 Linux 上运行进程测试，实际模型转发留到 M1.3。
