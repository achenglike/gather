# Proposal

## Why

你已经给聊天工具发了 Gather 的应用 Key，也选好了允许使用的站点，但工具还查不到模型，更没法收到回答。M1.3 要让你用这把 Key 完成第一次真实调用，并且在站点掉线时，能分清回答已经结束还是只收到了一半。

## What Changes

- 管理员给站点 A 的一个具体模型取名 `daily-chat`。这个名字叫模型别名，客户端只需填写 Gather 的地址、应用 Key 和别名。先用启动时读取的配置文件指定映射和已知能力。
- 显式开启独立的本机业务入口。例如把工具的 Base URL 设成 `http://127.0.0.1:8318/v1`。健康检查仍在原端口，管理接口仍只走本机私有通道。
- `GET /v1/models` 列出当前 Key 获准的别名。`POST /v1/chat/completions` 和 `POST /v1/responses` 分别按原协议发送，支持一次性返回 JSON，也支持通过 SSE（服务器逐条发回事件）边生成边显示。
- Gather 发送前复查渠道和 Key，用站点自己的凭证完成调用。每次入站生成请求最多发送一次。若站点收到请求后超时，提示执行结果未知。若工具参数只传了一半就断线，客户端能识别中断，不会收到伪造的结束标记。

例如聊天工具获准使用 A，编程工具只获准使用 B。前者能列出并调用 `daily-chat`，后者看不到这个别名，直接请求也不会把数据发到 A。用户自行决定授权范围，网关不分析正文的敏感程度。

本次每个别名只绑定一个目标。多站选路、自动故障转移、跨请求去重和会话续用留到 M2，定时发现模型和验证协议留到 M3。暂不做协议转换、图形界面或公网监听。

## Capabilities

### New Capabilities

- `api-gateway` 负责按应用授权列出和调用模型，限制请求去向，区分完整回答、明确失败和意外中断。

### Modified Capabilities

## Impact

复用 [Core 生命周期](../../../specs/core-runtime/spec.md)、[渠道及密钥管理](../../../specs/channel-management/spec.md)和[应用鉴权](../../../specs/access-keys/spec.md)。改动涉及 `cmd/gather`、`internal/core`、`internal/admin`、业务请求处理和本机测试站点。旧启动命令不开放业务端口。配置不保存密钥，无需修改数据库结构。
