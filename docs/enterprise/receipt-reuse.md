# Rechecking acceptance receipts / 验收收据复用与失效复核

[English](#english) · [中文](#中文) · [Run / 运行](#run) · [Results / 结果](#results)

## English

This opt-in command covers [#200](https://github.com/Coff0xc/catchclaw/issues/200) under [#28](https://github.com/Coff0xc/catchclaw/issues/28). It answers a narrow question for a registered AI service and its action approval control. Can a receiver reuse an earlier result for the exact evidence and authority it has now?

The exercise uses the repository's [benign](../../examples/acceptance/evidence/benign.bundle.json) and [corrected unsafe](../../examples/acceptance/evidence/vulnerable.bundle.json) synthetic snapshots, copied into [the fixture](../../go/internal/enterprise/recheck/testdata/approval.json). The receiver uses the approval claim and controls in [the strict example policy](../../examples/acceptance/policy-strict.yaml). It compiles the subject and policy with `acceptance.Compile`. On a miss it calls `acceptance.BuildProfile` with the real built-in registry. Each result contains the native profile, receipts, evidence levels, coverage and decision. This path makes no network calls, performs no live verification and changes no approval or case state.

### What can be reused

1. The operator supplies the receiver file, separately from the request and derived directory. Each invocation rereads its scope, bindings, grants, policy, verifier identity, public keys and clocks. `at` fixes the evaluation instant. `now` checks current permission and freshness. These are explicit simulation clocks. Use the correct current receiver file. The command cannot discover a withdrawal absent from that file.
2. The request identifies tenant, region, environment, registered binding, exact subject version and every covered source with its authority, grant and revision. Only bounded inline JSON evidence is accepted. A saved result, a file reference or a request-supplied trust policy cannot grant access. Missing permission yields `denied` before any derived profile is read. A denial carries no past decision.
3. The receiver validates the native evidence IDs and payload hashes. Local or derived trust also requires an independently pinned whole-bundle digest. A producer-only result stays at its native level. If any required source lacks a current contribution or evidence is stale, the full evaluator gets an empty eligible set. This prevents removing a weaker or contradictory contributor from improving a conclusion.
4. The signed dependency record covers exact scope and binding, subject, canonical original and eligible evidence, source identities and revisions, grant windows, compiled plan, policy, evaluation instant, receiver-declared verifier deployment, built-in verifier names, CatchClaw build version, trust context and permitted lifetime. Object key order and whitespace do not create a new identity. `upgrade.json` simulates a changed deployment version. The test suite also changes the actual verifier list.
5. Every hit checks both signatures with receiver-owned trust, the signed dependency record, current signer and grant windows, expiry and native `Profile.CheckIntegrity`. The embedded key alone has no authority. The read path also checks local evidence behind verified verdicts. A hit bypasses every built-in `Verify` invocation. The counters record actual invocations.
6. `--compare` separately prepares the same authorized inputs, bypasses derived state and constructs a fresh full profile. It compares canonical native profiles including all receipt details. Denials are independently checked without invoking a verifier. A mismatch fails the command. `comparison_calls` records only this extra work.

## 中文

[任务 #200](https://github.com/Coff0xc/catchclaw/issues/200) 增加了一个可选的本地命令，用来判断当前企业范围、授权和证据是否仍能支撑上次验收结果。演练复用仓库公开的[正常](../../examples/acceptance/evidence/benign.bundle.json)与[审批关闭](../../examples/acceptance/evidence/vulnerable.bundle.json)两份合成快照，采用[严格策略示例](../../examples/acceptance/policy-strict.yaml)中的审批要求。未命中时使用原有 `acceptance.Compile`、`acceptance.BuildProfile` 和内置验证器，保留原生收据、证据等级、覆盖率及判定。全程离线，不执行现场采集，不改动审批或案件状态。

### 复用条件

1. 接收方配置、交付材料和派生目录分开提供。每次运行都重新读取接收方的范围、绑定、授权、策略、验证器身份、公钥和时钟。`at` 固定评估时点，`now` 检查当前权限与新鲜度。两者均由合成演练显式提供。请使用接收方当前有效配置，命令无法自行发现文件中未登记的撤权。
2. 逐项核对租户、地域、环境、登记绑定、主体版本，以及全部来源的身份、授权引用和修订。只接受有界的内联 JSON 证据。上传收据、文件引用或在交付中指定信任策略均不能取得授权。权限不符时在读取派生结果前返回 `denied`，不带出历史判定。
3. 原生证据标识与载荷摘要须能重算。声明本地或派生信任的材料还须命中接收方独立登记的完整证据包摘要。生产方报告保留原有较弱等级。若任一路必要来源缺少当前事实或材料已经过期，则全量评估接收空的可用证据集，防止删掉较弱或矛盾的事实后抬高判定。
4. 签名依赖记录绑定精确范围、主体、绑定、原始与可用证据摘要、来源及修订、授权窗口、编译计划、策略、评估时点、接收方登记的验证器部署、实际内置验证器名称、CatchClaw 构建版本、信任上下文和复用期限。JSON 对象键顺序及空白变化不改变身份。`upgrade.json` 模拟部署版本变化，测试另有实际增加验证器的用例。
5. 每次命中均依照当前接收方信任校验内外两层签名、依赖、授权时段、到期时间及原生 `Profile.CheckIntegrity`，并复查已验证结论引用的本地证据。嵌入公钥不能自行取得信任。命中时内置验证器的 `Verify` 调用数为零。
6. 开启 `--compare` 后，独立重新准备输入，绕开派生结果生成完整原生档案，逐项比对规范化档案和全部收据。拒绝项独立复查授权，两边均不调用验证器。差异会使命令失败，额外调用单独计入 `comparison_calls`。

## Run

Use a new private temporary directory. The following Bash commands start at the repository root. `--init` refuses an existing directory and generates two disposable local Ed25519 identities using the existing attestation package. Keep private PEMs outside version control and away from the sender. No private demonstration key ships in the repository.

以下 Bash 命令从仓库根目录运行。请使用独立的私有临时目录。`--init` 拒绝覆盖已有目录，使用现有签名包在本机生成两套一次性 Ed25519 演练身份。私钥仅留在接收方，请勿提交到仓库或发给交付方。仓库不包含演练私钥。

```bash
cd go
go test -count=1 -shuffle=on ./internal/enterprise/recheck ./cmd/recheck
go test -v -count=1 -run 'TestRecheckRestart|TestCLIMatrix' ./cmd/recheck
go vet ./internal/enterprise/recheck ./cmd/recheck
work=$(mktemp -d)
go build -o "$work/recheck" ./cmd/recheck
cd "$work"
./recheck --init receiver
mkdir state batch
./recheck --sample > request.json

./recheck --receiver receiver/current.json --input request.json --state state > cold.json
./recheck --receiver receiver/current.json --input request.json --state state > hit.json
./recheck --receiver receiver/current.json --input request.json --state state --compare > checked.json
./recheck --receiver receiver/current.json --input request.json --full > full.json

./recheck --scenario seed-batch | ./recheck --receiver receiver/current.json --input - --state batch --compare
./recheck --scenario mixed | ./recheck --receiver receiver/current.json --input - --state batch --compare
./recheck --scenario mixed | ./recheck --receiver receiver/current.json --input - --state batch --compare
```

Test one dependency at a time. Each directory starts with its own current result. An operator file can change independently of a request. An evidence correction can leave the operator file unchanged.

每项单独建立当前结果，再改变一个依赖。接收方规则可以在交付不变时变化，证据更正也可以保持接收方规则不变。

```bash
for config in expired lifetime policy upgrade reevaluated renewed rotated revoked stale withdrawn
do
  mkdir "state-$config"
  ./recheck --receiver receiver/current.json --input request.json --state "state-$config" > "before-$config.json"
  ./recheck --receiver "receiver/$config.json" --input request.json --state "state-$config" --compare > "after-$config.json"
done
for variant in corrected producer missing source-revision cross-scope
do
  mkdir "state-$variant"
  ./recheck --receiver receiver/current.json --input request.json --state "state-$variant" > "before-$variant.json"
  ./recheck --scenario "$variant" | ./recheck --receiver receiver/current.json --input - --state "state-$variant" --compare > "after-$variant.json"
done
```

## Results

Go 1.27.5 on Windows amd64. The receiver evaluates 2026-12-21 00:01 UTC, checks permission at 00:02 UTC and permits ten minutes of reuse. The receipt expires at 00:12. The configuration evidence becomes stale at 00:30. End times are exclusive.

本地验收使用 Windows amd64 和 Go 1.27.5。固定评估时刻为 2026-12-21 00:01 UTC，当前授权检查时刻为 00:02 UTC，允许复用十分钟。00:12 起旧收据到期，00:30 起配置证据过期。截止时刻均不包含在有效区间内。

| Exercise / 演练 | Hits / misses / denied | Primary calls / 主调用 | Comparison calls / 对照调用 |
| --- | --- | ---: | ---: |
| cold | 0 / 1 / 0 | 1 | 0 |
| restarted hit / 独立进程重启命中 | 1 / 0 / 0 | 0 | 0 |
| checked hit / 命中另做全量对照 | 1 / 0 / 0 | 0 | 1 |
| full / 关闭复用 | 0 / 0 / 0 | 1 | 0 |
| seed-batch | 0 / 3 / 0 | 3 | 3 |
| mixed | 1 / 2 / 1 | 2 | 3 |
| mixed retry / 混合重试 | 3 / 0 / 1 | 0 | 3 |

The separate-process hit and the full path returned the same native profile and receipt. The mixed batch preserved a verified satisfied claim, recomputed the unsafe correction and a weaker producer report, and denied the withdrawn binding. Every explicit comparison matched.

独立进程命中和全量路径返回相同的原生档案及收据。混合批次保留一条本地已验证且符合要求的结论，重算审批关闭的更正和较弱的生产方报告，并拒绝已撤权的绑定。所有显式对照均一致。

| Stable synthetic identifier / 合成结果标识 | Digest |
| --- | --- |
| Profile | `sha256:b61716ae1addc5d09c205a00ca42d332dc2ff63e84ee3cc00cead5d6fabc0921` |
| Receipt | `sha256:06500a42ff8a5dcfa06c624201ecf49d97cc69952742bd2c780409696f40600d` |

| Change / 变化 | Expected reason / 预期原因 | Result / 结果 |
| --- | --- | --- |
| corrected, producer, missing | `evidence_changed` | Full / 全量 |
| source-revision, renewed | `sources_changed`, `grants_changed` | Full / 全量 |
| expired, lifetime | `receipt_expired`, `lifetime_changed` | Full / 全量 |
| policy, upgrade, reevaluated | `policy_changed`, `verifier_changed`, `evaluation_time_changed` | Full / 全量 |
| rotated, revoked | `trust_rotated`, `trust_revoked` | Full under the replacement key / 新身份全量 |
| stale | `evidence_stale` | Full with missing evidence / 全量后缺证 |
| damaged derived result / 派生项损坏 | `derived_damaged` | Full and repair / 全量重建 |
| withdrawn, cross-scope | `grant_inactive`, `scope_mismatch` | Denied / 拒绝 |

## Recovery and rollback / 恢复与退回

- The receiver accepts at most 32 requests per batch, 16 sources per binding and 128 items per bundle. Each input, receiver file and cache entry is bounded to 8 MiB. Entries are published independently by staged write, sync and rename. A partial batch may leave earlier completed entries. Retrying rechecks each binding. Concurrent writers may replace the same slot. Every reader verifies the full set of signed dependencies again.
- `TestDerivedCorruptionAndInterruptedWrite` exercises truncated, altered and abandoned staged material. `TestConcurrentMixedWritersAndReaders` compares 12 simultaneous local evaluations. `TestSignedArchiveRemainsNative` checks existing profile save, load, signature and integrity APIs. The native signed copy remains at `body.profile` inside the derived entry. Results expose the unsigned native build for exact comparison. Independent receiver keys and wrapper signatures vary between setups.
- For rollback use `--full` without `--state` or `--compare`. This bypasses all derived reads and writes and preserves current authorization checks. Existing acceptance commands and archived signatures are unchanged. Treat `denied` as an explicit result. Malformed documents and comparison failures exit with an error. A locally privileged operator can change these synthetic inputs. This exercise provides no customer trust, live-source attestation or trusted external clock.

- 每批最多 32 项，每个绑定最多 16 个来源，每包最多 128 条。输入、接收方配置及单个缓存文件分别限制为 8 MiB。各项独立完成暂存、同步和重命名。批次中断时，先前完成的项可保留。重试时重新核对每个绑定。并发写入可替换同一位置，读取时再次校验全部签名依赖。
- `TestDerivedCorruptionAndInterruptedWrite` 覆盖截断、篡改和中断遗留的暂存文件。`TestConcurrentMixedWritersAndReaders` 对照 12 个并发本地评估。`TestSignedArchiveRemainsNative` 验证原有档案保存、读取、签名与完整性接口。派生项中的 `body.profile` 保留原生签名副本。命令输出未附签名的原生评估结果，便于严格比对。不同初始化目录的接收方密钥与外层签名会不同。
- 退回时仅使用 `--full`，省略 `--state` 和 `--compare`。全量路径跳过派生目录的读写，保留当前授权检查。原有验收命令及归档签名均未变更。`denied` 是明确的逐项拒绝结果，格式错误或对照失败会返回错误。拥有本地管理权限的人可以修改演练输入，本演练不证明客户身份、现场来源真实性或外部时钟可信。
