# 企业身份与本地目录 · Enterprise identity and local directory

工作台可在一个受控的本机工作区启用企业登录。一次登录只接受一个发行者、一个客户租户和一个工作区范围。账号能做什么由只读目录和本地访问策略共同决定。默认启动、合成演练和原有本地口令模式继续离线工作。

An operator can opt a local workspace into one issuer, one customer tenant and one workspace scope. A current directory and the local access policy must both authorize an account. The default experience, synthetic exercises and existing local-token mode stay offline.

**验证边界 · Validation boundary**
测试只使用进程内的临时 HTTPS 提供方与合成 SCIM 文件。没有连接客户目录、验证多因素认证、代办在线开通停用或验收跨主机单点登录。启用身份模式后，用户登录会访问管理员明确指定的 HTTPS 服务。工作台只读本地目录，离线恢复不请求身份提供方。

Tests use a temporary local TLS provider and synthetic SCIM files. No customer account, MFA assurance, live provisioning or multi-host SSO has been validated. Interactive identity sign-in contacts the configured HTTPS service. Directory checks and offline recovery need only local files.

## 启用与迁移 · Enable and migrate

1. 在受控计算机的私有目录内按[本机工作区](local-workspace.md)初始化策略。保护一次显示的临时令牌。初始化授权的有效期为 24 小时。为每名人员分配独立且不复用的本地账号，核对角色、到期时间和撤销状态。示例沿用初始化生成的 `local-operator` 和 `local-admin`。组织部署应使用每人唯一的代号。
2. 在 `access.json` 的顶层增加 `"identity": "identity.json"`，保留原来的 `schema`、`scope`、`users` 以及各账号的 `digest`。把下面两个文件与策略放在同一私有目录。只允许受信管理员修改配置与策略，只允许受信导出端原子替换目录快照。不要把这三份文件放进数据目录、仓库或支持工单。
3. 为身份模式选择**全新的工作区目录**。不要在原有工作区原地切换凭据类型。旧工作区保留原有授权边界。需要回退时先停止新实例，再用原来的策略打开原来的工作区。该操作不会迁移两边的活动记录。
4. 打开程序打印的 `127.0.0.1` 地址，在同一浏览器标签内完成登录。不要通过端口转发、代理或外网发布工作台。确认授权角色与预期一致后，测试一次退出、一次停用和一次恢复演练。

1. Initialize a policy in a private directory on a trusted device using the [local workspace guide](local-workspace.md). Protect the one-time bootstrap output. The initial grants expire after 24 hours. Check role, expiry and revocation for each non-reusable individual account. The examples use two bootstrap names for an exercise. Assign a distinct stable alias to every person in an organization.
2. Add `"identity": "identity.json"` at the top level of `access.json`. Keep the existing `schema`, `scope`, `users` and individual `digest` fields. Place the two files below next to this policy. Restrict policy and configuration writes to trusted administrators. A trusted exporter should atomically replace only the directory snapshot. Keep all three files separate from state, version control and support requests.
3. Start with a **fresh state directory**. Keep the old policy and workspace together. For rollback, stop the new instance and open the original workspace with its original policy. Histories do not migrate between these workspaces.
4. Use the printed IPv4 loopback address and keep the same tab through sign-in. Do not publish or forward the listener. Check the resulting permissions and rehearse sign-out, deactivation and recovery.

```sh
./catchclaw-workbench --init-access ./private/access.json
# Configure the three protected files before starting the workspace.
./catchclaw-workbench --access ./private/access.json --state ./identity-work
```

身份模式下，网页拒绝旧本地令牌。保留的本地管理员凭据只用于[离线备份和恢复](workbench-recovery.md)，仍要求同一范围、同一身份边界、有效的管理员策略与当前目录中的直接管理员组成员。受保护的管理员令牌文件需另行保管。仅有工作区备份无法恢复账号、策略或会话。

In identity mode the browser rejects local access tokens. The protected local administrator credential is reserved for [offline backup and restoration](workbench-recovery.md). Recovery also requires a matching scope and identity realm, current local admin policy and direct admin-group membership. Protect the administrator token file separately. A workspace backup cannot restore accounts, policies or sessions.

## 配置示例 · Configuration examples

以下 `.invalid` 地址不提供服务，示例时间已固定。真实接入前须由管理员核对端点、公开客户端注册、客户租户标识和授权映射，再由授权导出端生成当前有效的完整快照。只运行本机测试无需替换这些值。

The `.invalid` host is inert and the example times are fixed. An authorized deployment requires approved endpoints, a registered public client, confirmed tenant and identity mappings, and a fresh complete export. Local tests use their own fixtures.

### `identity.json`

```json
{
  "schema": "catchclaw.identity/v1",
  "scope": {"tenant_id":"example-enterprise","region":"eu-demo","environment":"prod-sim"},
  "issuer": "https://idp.example.invalid/tenant-a",
  "client_id": "catchclaw-desktop",
  "authorization_url": "https://idp.example.invalid/tenant-a/authorize",
  "token_url": "https://idp.example.invalid/tenant-a/token",
  "jwks_url": "https://idp.example.invalid/tenant-a/keys",
  "tenant_claim": "tid",
  "tenant_value": "tenant-a",
  "directory": "directory.json",
  "users": [
    {"subject":"sub-01","user_id":"u-01","account":"local-operator"},
    {"subject":"sub-02","user_id":"u-02","account":"local-admin"}
  ],
  "groups": [
    {"group_id":"g-ops","role":"operator"},
    {"group_id":"g-admin","role":"admin"}
  ]
}
```

`tenant_value` 是发行方在 ID Token 的 `tenant_claim` 中签署的客户租户值。它与工作台 `scope.tenant_id` 分开核对。`issuer + sub`、SCIM 用户 `id`、本地 `account` 必须一一对应。禁止以邮件地址、显示名、相同用户名、日期接近或令牌中额外的角色声明建立映射。工作区身份摘要只绑定 `scope`、`issuer`、`client_id`、`tenant_claim` 和 `tenant_value`。用户、组、端点和文件路径不参与该摘要。更改身份配置需重启并重新登录，即使身份摘要未变。

`tenant_value` is the exact string signed under `tenant_claim`. It is checked separately from `scope.tenant_id`. Bind each `issuer + sub` to one SCIM User `id` and one local `account`. Email, display names, similar usernames, timing and additional token roles never grant access. The workspace realm digest covers only `scope`, `issuer`, `client_id`, `tenant_claim` and `tenant_value`. Users, groups, endpoints and paths are outside this digest. Changes to identity configuration require a restart and fresh sign-in even within the same realm.

### `directory.json`

```json
{
  "schema": "catchclaw.scim-snapshot/v1",
  "scope": {"tenant_id":"example-enterprise","region":"eu-demo","environment":"prod-sim"},
  "issuer": "https://idp.example.invalid/tenant-a",
  "tenant_value": "tenant-a",
  "generation": 17,
  "as_of": "2026-01-08T09:00:00Z",
  "expires_at": "2026-01-08T10:00:00Z",
  "complete": true,
  "users": {
    "schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
    "totalResults":2, "startIndex":1, "itemsPerPage":2,
    "Resources":[
      {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"u-01","active":true},
      {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"u-02","active":true}
    ]
  },
  "groups": {
    "schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
    "totalResults":2, "startIndex":1, "itemsPerPage":2,
    "Resources":[
      {"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"g-ops","members":[{"value":"u-01","type":"User"}]},
      {"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"g-admin","members":[{"value":"u-02","type":"User"}]}
    ]
  }
}
```

只接受经过最小化处理的两路 SCIM `ListResponse` 投影。导出端先完成分页再按示例封装，去掉姓名、邮箱、手机号、照片、原始业务正文及其他字段。两组 `Resources` 都从 1 开始，数组长度须与 `totalResults` 和 `itemsPerPage` 相等。每个用户必须有显式布尔值 `active`，每个组必须有 `members` 数组，空集合用 `[]`。重复标识、重复成员、悬空引用、嵌套组、未知字段与字段大小写别名均会被拒绝。组里只接受 `type: "User"` 的直接成员。该封装不接收原始 SCIM 服务器转储、差量或游标。

The exporter must finish paging before projecting both SCIM `ListResponse` collections. Remove names, emails, telephone numbers, photographs, business content and other unneeded fields. Use start index 1 and set both totals to the actual resource count. A User has an explicit boolean `active`. A Group has a `members` array of direct User references, including `[]` for an empty group. Duplicate IDs or members, dangling links, nested groups, unknown fields and case aliases are rejected. This local format does not ingest arbitrary SCIM dumps, patches or cursors.

- 配置至多 128 KiB，最多 256 个账号映射和 512 个组映射。目录至多 1 MiB、4,096 个用户、512 个组。仅接受常规文件与严格 UTF-8 JSON。稳定标识使用可见 ASCII，避免空格和邮箱形式。`directory` 为同目录文件名。
- `generation` 从 1 开始，最大为 9,007,199,254,740,991。`as_of` 不可晚于当前时间或早于上次接纳的快照。导出端显式声明 `complete: true`。使用以 `Z` 结尾的规范 UTC 时间，推荐整秒，时窗不超过 24 小时。`expires_at` 本身已失效。
- 各项上限同时生效。达到条目数上限前，字节数限制可能先触发。选择可信范围内较小的完整投影，不能把截断的分页结果标为完整。

Configuration is limited to 128 KiB, 256 account mappings and 512 group mappings. The directory is limited to 1 MiB, 4,096 users and 512 groups. File and count limits both apply. Use regular files, strict UTF-8 JSON, visible ASCII identifiers without spaces or email addresses, and a sibling basename for `directory`. Require `complete: true`, a `generation` between 1 and 9,007,199,254,740,991 and canonical UTC timestamps ending in `Z`, preferably whole seconds. The validity interval is at most 24 hours, inclusive at `as_of` and exclusive at `expires_at`. Never label a partial page complete or move `as_of` backwards.

## 登录与交接 · Sign-in and handoff

- 公开客户端仅使用授权码、PKCE S256 与 `openid` 范围。提供方需允许 `http://127.0.0.1:<port>/api/identity/callback`，端口来自已绑定的本机监听器。回调严格接收各一次 `state`、`code`、`iss`，额外参数也会拒绝。浏览器还须单独提交发起登录时取得的临时证明，回调链接本身不会换取会话。
- 静态 HTTPS 发行地址与三个端点必须同源。服务端禁用重定向、代理、动态发现和来自令牌的密钥地址。每次交换重新读取公钥。只接受 RS256、唯一匹配 `kid` 的 2,048 至 8,192 位 RSA 验签公钥、单一受众、精确发行者、签名租户及本次 `nonce`。`iat` 必须在最近五分钟且不晚于现在，`exp` 必须未到。若提供 `azp`、`nbf`、`at_hash` 也会复核。
- 最多同时保留 32 个登录流程和 256 个会话。登录流程最多三分钟，回调后待换取的授权码最多再保留一分钟且不延长原有时限。本机会话最长 15 分钟，且不得超过 ID Token、目录或本地授权中最早的到期时间。登录完成后，服务端只在内存保留本地会话摘要及授权，网页收不到提供方令牌。退出使当前本地凭据失效，提供方会话由提供方自行管理。
- 当前用户必须启用且恰好属于一个已映射的直接组，组角色须与有效的本地角色完全一致。即使多个组给出相同角色也不授予权限。组角色与本地角色不一致时，待两边一致后重新登录。每次鉴权和交接复查使用同一份快照进行人员筛选。未登录时，调度器可以核对仍可接手的人选，不能据此创建用户会话。

Use a public authorization-code client, PKCE S256 and the `openid` scope. Register the IPv4 loopback redirect above with the actual listener port. The callback must return exactly one each of `state`, `code` and `iss`. Additional parameters are unsupported. Redeeming the code also requires the separate initiating-tab proof.

The HTTPS issuer and three static endpoints share an origin. Server requests disable proxies and redirects. Signing keys come from the configured endpoint on every sign-in. The profile requires RS256, one matching `kid` for a 2,048–8,192-bit public RSA signing key, a single audience, exact issuer and tenant, and the current nonce. Issuance must be within the last five minutes, expiry in the future. Optional `azp`, `nbf` and `at_hash` are checked when present.

A client bounds pending or exchanging flows to 32 and sessions to 256. A flow lasts up to three minutes. A returned code has at most one minute left within that limit. Sessions expire at the earliest of 15 minutes, ID token expiry, directory expiry and local grant expiry. Only the local session digest and grant are kept in server memory for the session. Provider tokens never reach the web UI. Sign-out revokes the local session. It does not terminate the provider's session.

A person must be active in exactly one mapped direct group with a role identical to the current local role. Two mapped groups deny access even when both roles match. The workbench can check the caller and eligible handoff recipients against one directory read. A background process can check eligibility without a browser. Eligibility alone cannot sign anyone in.

网页只在当前标签的临时存储中放置一次性证明、界面语言和对照时区。返回后先移除再换码。登录凭据只保留在页面内存。页面退出时会尝试通知本机服务销毁会话，浏览器崩溃或网络中断时仍以服务端超时和授权检查为准。回调页不反射参数，不加载第三方资源。不要把回调链接、网络记录或身份材料复制到工单。身份提供方需要独立保留登录审计，工作区案件日志没有保存授权码、人员目录或登录尝试。

The initiating tab stores only a one-use proof, language and comparison time zone in session storage. It removes them before completing sign-in. Local credentials live in page memory. Page exit requests local revocation on a best-effort basis. Crashes and lost requests still rely on server expiry and authorization checks. The callback does not reflect query data or load third-party assets. Keep callback URLs and network logs out of support tickets. Retain provider sign-in audits independently. The case journal records neither login attempts nor codes or directory rows.

## 撤销、故障与剩余风险 · Revocation and limits

工作台在受保护操作时重读本地材料，文件字节相同才复用解析结果。每次仍检查时间、代次冲突和本地授权。完整新快照中的退组、停用和换组撤销对应旧会话。已观察到的本地撤权、角色变化、授权版本变更和授权到期也阻止旧会话复用。正常替换本地策略文件会更新修改时间，其他账号也可能需要重新登录。交接使用的授权版本不含本地口令或其摘要。登录进行中目录版本变化须重新发起。仅修改 JSON 缩进和对象字段顺序不会改变版本。

缺文件、目录缺页、过期、跨范围和低代次快照暂停授权，不能由此推断全员离职。同代次不同有效内容会使客户端停止接受该代次并撤销会话。发布更高代次的有效完整快照后再登录。身份配置被修改或读取失败时，先核对配置与权限，再重启。

持久工作区记录最近核对的目录代次、生效时间、摘要与冲突标记。登录、已验证的读取、观察到退组后拒绝的读取以及业务写入都会核对这条记录，拒绝回退或替换同一代次的内容。退组后再入组不会恢复旧登录。交接审批也绑定当时的完整目录版本，换版后需要重核。无状态工作区只在进程内保留目录进度。任何模式下重启都不会恢复登录会话。

本机记录只证明这份工作区已经观察到的历史。旧备份、整机回退、两次读取之间的变化、写入失败或意外停机都可能使它落后。管理员应在启动或恢复前独立核对最新受信导出代次和时间，禁止回放旧目录。导出端及其文件权限是信任边界。摘要不能证明数据来自目录厂商，也无法发现两次读取之间已发生又撤回的变化。撤销延迟取决于目录导出频率和下一次核对。已经查看或下载的材料无法追回。

The client rereads local files. Identical byte digests can reuse a decoded snapshot while freshness, conflicts and current local policy are still checked. Observed deactivation, group removal or reassignment, local revocation, expiry, policy revision or role change invalidates the affected session. Replacing the local policy normally changes its modification time and can require other users to sign in again. The handoff revision excludes local credentials and their digests. Restart a pending login after a directory revision. Formatting-only changes do not alter the canonical revision.

A missing, partial, expired, out-of-scope or older directory pauses access without implying mass removal. Conflicting valid content for the same generation invalidates sessions and requires a newer complete version. A changed or unreadable identity configuration requires investigation and restart.

A persistent workspace records a directory generation, effective time, digest and conflict flag. Sign-in, authorized reads, reads denied after observed removal, and committed changes check this record. Rejoining cannot revive an old login. Handoff approvals bind the entire directory revision, so a fresh export requires rechecking them. In-memory workspaces lose their progress on restart. Sessions are always process-local.

This record covers only what the workspace has observed and saved. An old backup, host rollback, I/O error or abrupt termination can leave it behind. Verify the latest trusted export independently before startup or recovery. File access controls and the exporter are trusted. Hashes alone cannot authenticate an upstream exporter. Changes reversed between observations are invisible. Revocation latency depends on export cadence and the next check. Previously viewed or copied data cannot be recalled.

## 本机验收 · Local validation

从 `go/` 目录运行。前两项只使用本地测试材料和已经获取的 Go 依赖。合成提供方在每次测试中生成新的临时签名密钥，只在测试进程内信任本机 HTTPS 证书。可选的 `govulncheck` 会访问 Go 的公开漏洞数据库。

Run from `go/` with dependencies available. The first two checks use local fixtures. Tests generate ephemeral signing keys and trust a dedicated TLS certificate only on loopback. The optional `govulncheck` step reads the public Go vulnerability database.

```sh
go test -count=5 -shuffle=on -cover ./internal/enterprise/identity
go test -run '^TestIdentity' -count=3 ./internal/enterprise/workbench
go vet ./internal/enterprise/identity ./internal/enterprise/workbench
go test -cpu=4 -run '^$' -bench '^BenchmarkEligible' -benchtime=25x -benchmem -count=5 ./internal/enterprise/identity
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -show version ./internal/enterprise/identity
```

| 核对项 · Check | 可重复用例 · Reproducible tests |
| --- | --- |
| 跨站回调、回调重放、页面身份提示、下载与写入二次验证 · HTTP and handoff | [identity_http_test.go](../../go/internal/enterprise/workbench/identity_http_test.go) |
| 恢复同一身份边界、目录降版、回退旧令牌模式 · Persistent recovery | [identity_recovery_test.go](../../go/internal/enterprise/workbench/identity_recovery_test.go) |
| 真实本机 TLS 换码、独立证明、重复回调与并发重放 · Local TLS exchange and one-use flow | [identity_test.go](../../go/internal/enterprise/identity/identity_test.go) |
| 错签名配置、错租户、越权、公钥用途、错误信任根 · Signing profile, tenant, role claims and TLS trust | [profile_test.go](../../go/internal/enterprise/identity/profile_test.go) |
| 代次回退、同版本篡改、范围隔离、配置换绑 · Replay, conflicts, scope and reconfiguration | [directory_test.go](../../go/internal/enterprise/identity/directory_test.go) |
| 撤销、降权、他人请求先发现变更、换码期间的变化 · Revocation, downgrade and concurrent updates | [grants_test.go](../../go/internal/enterprise/identity/grants_test.go) |

在 Windows amd64、i7-11800H、Go 1.27.5、`GOMAXPROCS=4` 上，合成目录含 2,048 人和 64 个本地映射。两种路径每次都读取两份文件并筛选当前人员。对照组只在基准中清空原始字节指纹，强制重新解析同一份材料。每组 25 次，以下为 5 组的中位数。原始每组平均值按运行顺序给出。此项测量不含浏览器、网络、真实目录同步或全新快照首次导入。

The [same-build benchmark](../../go/internal/enterprise/identity/benchmark_test.go) reads both files and checks 64 mapped accounts from 2,048 synthetic users on every call. The comparison clears byte fingerprints only inside the benchmark. Results below are medians of five groups of 25 iterations each on Windows amd64, i7-11800H, Go 1.27.5 with `GOMAXPROCS=4`. They exclude browser and network latency, live directory sync and cold import.

| 路径 · Path | 各组耗时 · ns/op | 中位 · ms/op | B/op | allocs/op |
| --- | --- | ---: | ---: | ---: |
| FullDecode | 17520040, 18830876, 19766988, 21128856, 17830028 | 18.830876 | 12,368,758 | 175,468 |
| Snapshot | 1087836, 1030364, 971016, 1071228, 1020116 | 1.030364 | 669,560 | 5,437 |

本机 Go 1.27.5 的 5 轮打乱顺序测试均通过，身份包语句覆盖率为 95.0%。`go vet` 和 `golangci-lint` 2.15.0 均无报告。默认 Go 1.27.3 首轮依赖检查命中 5 项标准库提示。按 [Go 补丁版本记录](https://go.dev/doc/devel/release)切换至 Go 1.27.5 后，对该包运行 [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) 1.11.0 未报告命中，数据库时间为 2026-12-16 21:59:06 UTC。发布时请按实际工具链与目标平台重新核对。

All five shuffled test runs passed with 95.0% statement coverage on Go 1.27.5. Vet and golangci-lint 2.15.0 reported no issues. The initial Go 1.27.3 check reported five standard-library findings. With Go 1.27.5, govulncheck 1.11.0 reported none for this package against the database dated 2026-12-16 21:59:06 UTC. Repeat the check for each build configuration.

## 规范与取舍 · Standards and deliberate restrictions

- 发行者与稳定用户标识、令牌验证依据 [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) 和 [ID Token Validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)。The local profile adds strict single-audience, clock and tenant checks.
- 回环地址与授权码保护参考 [RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) 和 [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)。This integration requires a response issuer and a separate tab proof.
- 目录仅采用 [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html) 的 User 与 Group 字段子集及 [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.4.2.4) 的列表语义。The freshness envelope and local role bindings belong to CatchClaw.
- 实现复用 [go-oidc](https://github.com/coreos/go-oidc/blob/v3.22.0/oidc/verify.go)、[Go OAuth2](https://pkg.go.dev/golang.org/x/oauth2#S256ChallengeOption) 和 [go-jose](https://github.com/go-jose/go-jose/releases/tag/v4.1.9)。The [identity package](../../go/internal/enterprise/identity/) delegates PKCE, signature verification and JOSE parsing to these libraries.
