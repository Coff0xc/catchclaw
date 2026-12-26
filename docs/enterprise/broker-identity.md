# 经受信代理登录工作台 · Sign in through a trusted broker

同一企业有两套身份系统时，两个叫 Alex 的人可能都有编号 `0042`。工作台需要确认本次认证来自哪套系统，再把该系统中的固定主体关联到一个已批准的本地账号。即使两人同名，退出其中一人的旧会话也不能影响另一人。

Two identity providers can each have an Alex numbered `0042`. The workbench checks which provider authenticated this person, matches its stable subject to one approved local account and retires only the affected sessions.

**适用范围 · Scope**

仅在本机用合成身份和临时 TLS 代理验证。SAML 断言、签名、信任元数据、账号关联、上游注销和多因素认证由企业指定代理负责。工作台沿用已有 OIDC 登录和只读目录，不处理 XML，无新增回调或退出端点。真实 SAML 互通、客户开通、跨机器退出和延迟承诺仍需独立授权和现场验收。

Tests use synthetic identities and a temporary loopback TLS broker. The designated enterprise broker owns SAML validation, trust metadata, account linking, upstream logout and MFA. CatchClaw reuses OIDC and the local directory. It adds no XML parser, callback or logout endpoint. Real federation, enrollment, multi-host propagation and latency guarantees require separate field approval and tests.

## 身份来源 · Source of identity

1. 按[企业身份接入](identity.md)准备一个全新的私有工作区，固定 OIDC 发行者、客户租户、受众、回环回调和工作区范围。代理只从经过认证的上游会话产生下表声明，禁止让用户资料、浏览器、邮件或展示名填写这些字段。上游提供方标识需固定并禁止转给另一提供方。
2. 由独立管理员核准每条映射，固定 `issuer + sub`、上游提供方和永久主体、目录用户、本地账号。所有标识逐字区分大小写。账号仍需有效的本地授权、直接目录组和匹配的角色。登录令牌中的角色声明不能扩大权限。
3. 确认代理在每次登录的已签名 **ID Token** 中提供全部字段。Keycloak 的 `identity_provider_identity` 可能是可更改的用户名或邮箱。可由受信代理映射经过核实、永不复用的永久 NameID 或等价稳定键。无法证明永久性时停止接入。[Keycloak 管理指南](https://www.keycloak.org/docs/latest/server_admin/#_identity_broker)

1. Start a new private workspace using the [identity guide](identity.md). Pin the issuer, customer tenant, audience, loopback callback and scope. Take the claims below only from a trusted upstream session. Never reuse a provider alias or accept browser and user-editable attributes.
2. Independently approve each issuer and subject, upstream pair, directory user and local account. Comparisons are case-sensitive. An active direct group and matching local grant still determine permissions. Token roles have no authority.
3. Require the broker to put the fields in the signed **ID Token**. Keycloak’s `identity_provider_identity` can be a username or email address. Arrange a trusted mapping of a verified, non-reassignable persistent NameID or equivalent stable key. Stop if stability is unknown. [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/#_identity_broker)

| 声明 · Claim | 本地要求 · Local requirement |
| --- | --- |
| `sub` | 代理在指定租户内的唯一主体 · Stable broker subject within the pinned issuer and tenant |
| `catchclaw_upstream_provider` | 受控、不可复用的提供方代号 · Non-reassignable provider ID |
| `catchclaw_upstream_subject` | 仅在此提供方内唯一的永久键 · Stable key scoped to this provider |
| `auth_time` | 原认证时间，正整数 UTC 秒，不能晚于 `iat` · Actual authentication in positive Unix seconds, at or before issue time |

两个私有声明是本项目约定。直接 OIDC 模式拒绝带有任一保留声明的令牌。身份模式原有的签名、授权码、PKCE、单一受众、租户、时间、nonce 和浏览器证明校验仍适用。[OIDC 主体稳定性](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) · [ID Token 验证](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)

The two private names belong to this contract. Direct OIDC refuses tokens carrying either reserved claim. Existing signature, authorization code, PKCE, single audience, tenant, date, nonce and browser proof checks remain in force. This profile requires [auth_time](https://openid.net/specs/openid-connect-core-1_0.html#IDToken) even when the provider might otherwise omit it.

## 两个受控文件 · Two protected files

以下为[配置示例](identity.md)的顶层字段替换片段。保留示例中的其他字段。不得直接加载片段，示例地址和时间均为演示值。

Replace only the corresponding top-level fields in the [configuration examples](identity.md). Keep every other field. These fragments are incomplete by design. Example addresses and times are inert.

### `identity.json`

```json
{
  "schema": "catchclaw.identity-broker/v1",
  "broker": [
    {"subject":"sub-01","provider_id":"north","upstream_subject":"0042"},
    {"subject":"sub-02","provider_id":"south","upstream_subject":"0042"}
  ]
}
```

### `directory.json`

```json
{
  "schema": "catchclaw.scim-broker-snapshot/v1",
  "broker": {
    "client_id": "catchclaw-desktop",
    "tenant_claim": "tid",
    "bindings": [
      {"subject":"sub-01","provider_id":"north","upstream_subject":"0042","user_id":"u-01","logout_through":1767862800},
      {"subject":"sub-02","provider_id":"south","upstream_subject":"0042","user_id":"u-02","logout_through":0}
    ]
  }
}
```

两组映射与 `users` 顺序一致，每个本地映射都要有一行。上游键对禁止重复。每行必须明确写出 `logout_through`。示例中 north 在 2026-01-08 09:00 UTC 及以前的认证失效。south 没有已知退出记录。

Both arrays follow the ordered `users` bindings with one row per account. Upstream pairs must be unique. Each cutoff is mandatory. The example retires north authentications at or before 09:00 UTC on 8 January 2026. Zero records no known logout for south.

## 退出与恢复 · Logout and recovery

- **信任来源**　只有经过授权的本机导出端可以原子替换完整目录。导出端须认证退出来源，核对签发者、受众、时间、租户、提供方和关联主体，去重后按每个主体维护累计最大退出时间。只收到某个会话的退出时，不能自行扩大为整个主体退出。工作台信任本机受控文件的写入方，不对目录做独立签名认证，也不接收原始退出令牌。[OIDC 后通道退出校验](https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation)
- **生效时间**　每次受保护请求和登录完成前重新核对。退出时间不能晚于快照时点。新登录必须满足 `auth_time > logout_through`，同秒也拒绝。令牌重新签发不改变原认证时间。交互退出只清除当前本地令牌。停职应另行撤销本地授权或目录组。退出不删除已有案件，也不自动撤销离线恢复管理员资格。
- **失败和回退**　缺行、错绑定、目录过期、同版冲突或退出时间倒退会阻止使用。进程内检测整秒级时钟倒退。工作区和备份仅保存有序退出时间与既有目录版本，无主体映射或会话令牌。保护这些时间数据。恢复时要求当前目录、原授权范围、有效的本地管理员凭据及管理员组。恢复早期备份无法推断此后的退出事件，必须先取得最新完整目录。更换映射、顺序或退回直接登录须停止实例并分别使用匹配策略的独立工作区，不能原地删除映射。旧版直接登录及其工作区仍可独立使用。

- **Trust**　Restrict atomic snapshot replacement to the authorized exporter. It must authenticate the source, check issuer, audience, time, tenant, provider and subject, deduplicate and keep the maximum per-subject cutoff. Never turn a session-only signal into a subject-wide logout. The workbench trusts this protected writer. It does not verify a directory signature or process raw [back-channel logout tokens](https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation).
- **Timing**　Checks run on protected requests and before session issuance. Cutoffs cannot exceed snapshot time. Require `auth_time > logout_through`, even within one second. Reissuing a token cannot refresh the authentication. Interactive sign-out removes only the current bearer. Revoke directory or local grants separately when offboarding. Sign-out leaves case history and independent offline administrator eligibility intact.
- **Recovery**　Missing slots, mismatched bindings, stale snapshots, conflicting generations or decreasing cutoffs prevent access. The process checks wall-clock rollback at second precision. Protect the ordered cutoffs saved with the directory bookmark. It contains no identity mapping or login tokens. Recovery still requires the pinned scope, current directory, admin group and a valid local administrator credential. An older backup cannot reconstruct subsequent withdrawals. Supply the latest complete projection. Stop the instance before changing bindings, order or login mode. Use a separate matching workspace and policy for each. Existing direct workspaces retain their original format.

## 合成复测 · Synthetic checks

从 `go/` 运行，使用已缓存依赖。测试仅在回环接口启动临时签发方。

Run from `go/` with cached dependencies. Test issuers listen temporarily on loopback only.

```sh
go test -count=3 -shuffle=on -cover ./internal/enterprise/identity
go test -count=3 -shuffle=on -run '^Test(Broker|Identity|Tenant|Recovery|Restore|AuditExport)' ./internal/enterprise/workbench
go vet ./internal/enterprise/identity ./internal/enterprise/workbench
```

[跨版本恢复](tenant-recovery.md)复测需要预先固定的旧版合成构建目录。未设置 `CATCHCLAW_RECOVERY_BASE_GO` 时，跨版本用例会跳过。

The [cross-version check](tenant-recovery.md) requires the pinned historical source tree. It skips when `CATCHCLAW_RECOVERY_BASE_GO` is unset.
