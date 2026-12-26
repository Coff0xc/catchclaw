# 本地只读复核资源 · Read-only local review resource

[K-F4 · #201](https://github.com/Coff0xc/catchclaw/issues/201) 让受接收方管理的本地助手读取一份合成档案的[独立复核结果](profile-review.md)。每次列举或读取资源，都重新调用与 `profile-review check` 相同的复核内核。它只回答历史评估能否重现。即使历史评估拒绝了发布，复算结果也可以是 `reproduced`。

A receiver-managed local assistant can read one synthetic [offline review](profile-review.md). Listing and reading the resource both run the same verification engine as `profile-review check`. A reproduced historical decision may itself be a rejection. This interface grants no release, remediation or case-closure authority.

## 本地安装与演练 · Install and try locally

在仓库的 `go/` 目录中使用已安装的 Go 工具链与本机依赖缓存。以下 Bash 示例直接使用仓库内的合成签名档案。二进制文件写入新临时目录，MCP 复核进程本身只读。先运行独立 CLI，核对档案、授权时段和签发工具版本。

Run from `go/` with a local Go toolchain and cached dependencies. The Bash commands compile two binaries in a new temporary directory. The MCP process itself performs no file writes. First check the bundled synthetic archive, grant window and approved issuer version with the independent CLI.

```bash
set -eu
export GOTOOLCHAIN=local GOPROXY=off
work=$(mktemp -d)
base="$PWD/internal/enterprise/profilereview/testdata/legacy"
fixed=(--dir "$base/archive" --plan "$base/operator/plan.json"
       --policy "$base/operator/policy.json" --trust "$base/operator/trust.pem")
go build -mod=readonly -buildvcs=false -trimpath -o "$work/review-mcp" ./cmd/review-mcp
go build -mod=readonly -buildvcs=false -trimpath -o "$work/profile-review" ./cmd/profile-review
"$work/profile-review" check "${fixed[@]}"
```

将 `$work/review-mcp` 的绝对路径设为本地 MCP 客户端的 stdio 命令。由接收方固定其启动参数，每个值作为单独参数传入。两个版本任选其一。以下示例无需真实助手，关闭输入管道后即结束。

Set the absolute path of `$work/review-mcp` as the client's stdio command. The receiver fixes the argument array. Pass each argument separately, with exactly one protocol version. These examples run without a real assistant and close stdin at the end.

### 2026-07-28

每个请求都需要在 `params._meta` 中独立声明版本和客户端能力。可以直接读取，发现请求可选。成功响应带有 `resultType` 和服务端信息，拒绝旧版握手。缺少元数据返回 `-32602`，不支持的日期版本返回 `-32022`。[版本协商](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) · [请求元数据](https://modelcontextprotocol.io/specification/2026-07-28/basic) · [服务发现](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)

Declare the protocol version and client capabilities on **every** request. Discovery is optional. Success includes `resultType: "complete"` and server information. No initialization handshake is used. Missing metadata yields `-32602`. An unsupported dated version yields `-32022`.

```bash
"$work/review-mcp" --protocol 2026-07-28 "${fixed[@]}" <<'END'
{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"catchclaw://review/summary","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
END
```

### 2025-11-25

按顺序完成 `initialize` 和 `notifications/initialized` 后才能读取，支持 `ping`。示例预先给定双方支持的版本。交互客户端须核对初始化响应后再发通知。请求 ID 在同一次启动内不得复用。版本不符时返回含受支持版本的初始化错误，客户端应停止后选用匹配配置。[生命周期](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) · [旧版资源协议](https://modelcontextprotocol.io/specification/2025-11-25/server/resources)

Complete the initialization handshake before listing or reading. An interactive client checks the negotiated version before sending the initialized notification. This fixed transcript assumes both ends support the selected version. Use distinct request IDs throughout a legacy session. A version mismatch returns an initialization error with the supported version. Legacy `ping` is available.

```bash
"$work/review-mcp" --protocol 2025-11-25 "${fixed[@]}" <<'END'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-review","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"resources/list"}
{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"catchclaw://review/summary"}}
END
```

## 如何解读 · Reading the result

唯一资源是 `catchclaw://review/summary`。解析 `result.contents[0].text` 中的 JSON。机器格式固定为 `catchclaw.review-resource/v1`，字段只有 `schema`、`state`、`reason`、`ceiling` 和 `authority`。最后一项始终为 `none`。

Parse the JSON in `result.contents[0].text` for the sole URI `catchclaw://review/summary`. Its five fields are `schema`, `state`, `reason`, `ceiling` and `authority`. The last is always `none`. No evidence, identity, paths, digests, claim details or internal errors are returned.

| 复核结果 · State | 可解释范围 · Interpretation |
| --- | --- |
| `reproduced` / `consistent` | 已重现给定材料的历史评估。Historical replay agreed with the supplied record. |
| `different` / `differences_found` | 重算存在差异，在受控环境用独立 CLI 查看详情。Replay diverged. Inspect details locally with the separate CLI. |
| `signature_only` / `materials_incomplete` | 仅验签，缺少清单、计划、证据、已声明的语义快照或映射核准。Missing material limits verification to the signature. |
| `signature_only` / `replay_unavailable` | 版本、验证器或额外门禁材料限制复算。Version, verifier or separate gate checks prevent a full replay. |
| 无资源 · Unavailable | 授权无效或撤回、材料不可信或范围不符。The resource is hidden on invalid authorization, scope or integrity. |

前两种的 `ceiling` 为 `historical_replay_only`。仅验签时为 `signature_only`。访问被拒时，列表为空，读取与未知 URI 返回相同错误。2026 版为 `-32602`，2025 版为 `-32002`。不会借用上次结果。[2026 资源错误](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)

The ceiling is `historical_replay_only` for completed comparisons and `signature_only` for a partial check. Inaccessible resources are omitted from the list. Reading one returns the same error as an unknown URI, `-32602` in 2026 and `-32002` in 2025. A previous result is never substituted.

## 授权与限制 · Authorization and limits

- 接收方在启动前批准本地进程、受控路径和操作系统访问范围。授权文件、公钥及计划应在材料目录之外，使用同一卷上的本机普通文件，禁止链接和共享路径。沿用 `profile-review` 的 `synthetic` 策略、签发方密钥与主体、计划和档案标识、清单摘要、版本约束及授权时段。启动时固定许可与公钥文件字节，每次复核前后重新核对。客户端自报信息不授予权限。请勿把此进程开放给不同信任域。
- The receiver approves the local process, OS access and fixed paths before launch. Keep policy, public key and plan outside the archive on the same local volume. Use regular files without links. The engine checks the same synthetic policy, issuer, key, plan, profile, manifest, approved versions and time window as the CLI. Policy and public-key bytes are pinned at startup and checked around every review. Client metadata carries no authority. Use a separate trusted local process for each receiver.
- 每行一条 UTF-8 JSON-RPC 消息，最长 32 KiB，不支持批处理。每个进程最多 1,024 条消息，串行复算，最多 8 条排队，复算预算 30 秒。请求 ID 应使用绝对值小于 2⁵³ 的整数，或 1 到 64 个 ASCII 字母、数字、点、下划线和连字符构成的无敏感含义标识。取消未完成请求使用 `notifications/cancelled`。版本不可混用。只公开资源能力，模板列表为空。不支持工具、提示词、写入、订阅、任意文件访问、远程服务或旧采集服务注册。
- Send one UTF-8 JSON-RPC message per line. This subset accepts frames up to 32 KiB, 1,024 messages per process, eight queued reads and a 30-second cooperative verification budget. No batches. Use opaque IDs of 1–64 ASCII letters, digits, dots, underscores or hyphens, or integers with absolute value below 2⁵³. Cancel pending work with `notifications/cancelled`. Do not mix protocol eras. Only resources are advertised. The template list is empty. There are no tools, prompts, writes, subscriptions, dynamic paths, network servers or collector registrations. [2026 stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) · [2025 stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) · [Cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation)

## 停用、撤权与回退 · Shutdown, withdrawal and rollback

撤回权限时先停用本地客户端的启动配置，撤回接收方许可，关闭标准输入并等待进程退出。正常输入结束会处理已接收的请求，需立即停止时终止本地进程。授权或密钥更新后，由接收方重新核准并重启。不要恢复已经撤销的旧配置。已交付的缓存副本无法远程收回，应按当地留存政策清理。正常结束返回 `0`，启动参数错误、超长行、不完整行、超出进程消息上限或写入失败返回 `1`。单项核验失败在协议内表示。回退时移除本地 MCP 配置，继续用前述 `profile-review check`。旧档案、签名和命令均无变化。

Disable the client launch entry, withdraw the receiver grant and close stdin. Normal EOF drains accepted work. Terminate the local process for immediate shutdown. Reapprove and restart after changing authorized files. Never restore a withdrawn policy. Already delivered copies require local retention controls. Normal EOF exits `0`. Invalid launch options, oversized or partial frames, the message limit and output failure exit `1`. Individual review failures stay in the protocol. Remove the client entry and use the unchanged `profile-review check` command to roll back.

## 合成验证 · Synthetic verification

```bash
go test -mod=readonly -buildvcs=false -shuffle=on -count=3 -tags reviewintegration \
  ./cmd/review-mcp ./cmd/profile-review ./internal/enterprise/profilereview
```

[子进程测试](../../go/cmd/review-mcp/native_test.go) 实际对照两版协议和原 CLI，覆盖完整、缺件、篡改、恢复、签名内容与复算不符、权限撤销、错误范围和超长输入。尚未验证真实企业助手客户端、客户现场授权、网络传输或生产部署。

[Process tests](../../go/cmd/review-mcp/native_test.go) compare both wire versions with the original CLI using synthetic inputs, missing or tampered files, restoration, signed differences, withdrawal, scope errors and oversized requests. Real enterprise assistant integration, field approval, network transport and production deployment remain unverified.

协议核对还使用了 Context7 的分版本索引。Context7 cross-checks used `/websites/modelcontextprotocol_io_specification_2026-07-28` for [discovery and per-request metadata](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) and [`/websites/modelcontextprotocol_io_specification_2025-11-25`](https://context7.com/websites/modelcontextprotocol_io_specification_2025-11-25) for initialization and resource messages. The dated MCP specifications above define the wire contract.
