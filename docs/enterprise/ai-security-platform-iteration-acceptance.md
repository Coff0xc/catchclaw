# AI 安全平台阶段验收 / AI security platform implementation checkpoint

[实施契约 / Master plan](ai-security-platform-plan.md) · [English master plan](ai-security-platform-plan.en.md) · [Program #333](https://github.com/Coff0xc/catchclaw/issues/333) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28)

## 2026-12-27 实施范围 / Delivery scope

本轮让独立授权的本机原生资产目录进入实际运行时，构建可恢复的资产历史索引、Web 资产核对以及独立检测质量验收。同时将跨平台任务、调用和独立业务效果关联从原始快照上限扩展到持久来源时间索引，并提供持续文件接入和后台续算。交付包含合成及本机自主管理测试。客户来源完整性、长期容量和真实业务修复效果仍需各自验证。

This iteration connects locally authorized native asset catalogs to the actual runtime, recoverable inventory history, the browser asset review and independent detection-quality gates. Cross-platform tasks, calls and independently reported business effects use a durable source-time index beyond the bounded raw snapshot, with continuous local file delivery and scheduled catch-up. Independent source completeness, actual field outcomes and capacity have separate acceptance criteria.

## 可操作路径 / Operator workflows

| User workflow | Entry and evidence |
|---|---|
| 已登记资产、类型与责任 / Inventory and ownership evidence | [Field workspace](field-workspace.md), [live asset center](runtime-assets.md), [native catalogs](local-asset-catalogs.md). Explicit sources and scope, distinct consumer credential, exact native identity, observed classification and provenance, known/unknown/conflict status. |
| 连续接入 / Continuous intake | [Asset catalog spool](runtime-asset-spool.md), [OTLP spool](runtime-spool.md), [runtime operations](runtime-operations.md). Durable sequence, exact retry, gaps, rotation, revocation and restart. |
| 运行中的 Agent 业务影响 / Agent behavior and business effects | [Runtime desk](runtime-workbench.md), [durable correlation](runtime-correlation-index.md). Registered task identity, delegation, tool calls, outcome citations and two cutoffs. The existing preflight and [admission](runtime-admission.md) require their separate permissions and coverage. |
| 检测准确性 / Detection quality | [Independent quality benchmark](detection-quality.md), `catchclaw-quality` and `catchclaw-quality --review`. Independent synthetic labels, explicit unknown/conflict and source denominator, strict threshold exit, deterministic reports. |
| 供应链补丁核对 / Vendor patch review | [Authorized supply patch review](supply-patch-review.md), `catchclaw-supply-review`. Independent registered component inventory, deployed version and vendor statements, exact or bounded numeric version claims, applicable patch evidence, observed version repair and recurrence; JSON and local bilingual HTML. |
| AI 外部姿态 / Ingress posture | [Authorized ingress review](perimeter-posture-review.md), `catchclaw-perimeter-review`. Separately approved inventory, gateway and existing independent external-observation facts; unexpected exposure, authentication change, restoration, missing evidence and recurrence; JSON and local bilingual HTML. |
| 安装与升级 / Installation | [Suite guide](suite-release.md). Versioned archive, actual native program smoke, fixed executable registry, dependency and integrity checks, repeat-build equality. Earlier public candidate archives retain their own acceptance evidence. |

## 实测 / Measured evidence

| Capability | Acceptance evidence |
|---|---|
| Scoped asset domain | #340: old directory compatibility, typed AI inventory, strict record validation and stable source-scoped identity. #341: durable per-source two-clock histories, pagination, authorization/scope isolation, recovery and replay beyond 256 batches. |
| Background asset indexing | #345: 400 batches, two sources, four bounded advances without a UI query, complete raw replay equality, cancellation/rotation/withdrawal. Actual runtime HTTP 270 directory receipts plus six preflight-source receipts, two independent interval orderings. |
| Native infrastructure integration | #346: standard Kubernetes DeploymentList and Docker inspect documents, exact input/manifest matching, separate registered source tokens, two accepted batches and four assets; exact retries reproduce accepted receipts. #353 adds durable spool and actual loopback acknowledgement-loss recovery. |
| Web | #345: thirteen real Chromium checkpoints across the synthetic desk and a separately provisioned field-mode workspace using synthetic data, exact scope, bilingual and narrow viewport behavior, credential clearing. |
| Classification quality | #342: 39 labels, 20 adequate classifications, 16 unknown and 3 conflicting preserved, six rejected inputs, 3/5 source coverage. #347: 19 evidence-review labels, five executable rules, 28 true positive and 67 true negative decisions, no false decisions on this bounded corpus, 2/3 source coverage, correction/recurrence linked with stable finding identity. Both public support claims remain ineligible below the minimum independent sample floor. |
| Asset query cost | #348: 1,000 small batches, 50 assets per page, five alternating trials of 50 reads per mode, same store and exact independent replay equality. Median 1.0659 ms indexed versus 72.019788 ms replay, about 67.6×; index catch-up 312.5762 ms across eight segments, first page after reopening 1.6109 ms. This is a warm, single reader asset workload. [Raw results](runtime-asset-index.md#same-store-query-measurement). |
| Cross-platform behavior | #352: 306 original receipts independent replay, nine differential cases, late conflicts, source gaps, withdrawal, old-writer recovery and explicit budget holds. HTTP 270 task-source batches, 128/128/13 advancement across restart, complete independent business-effect counts, fixed time-window repeat equality, bounded compatibility and withdrawn citations excluded. #354: 275 batches, shared mapping checkpoints, three independent background schedules and authorization-filtered progress. |
| AI-native model directory | #356: two native Ollama catalog snapshots, six observations, independently registered model slot and digest, unknown version, classification conflict and version-update identity preservation. Actual local receiver and durable restart/replay pass. |
| Applicable patch evidence | #357: ten synthetic deployments, three independently registered sources, seven captures and six observation cutoffs. Exact and bounded numeric-triplet claims, unique available affected-to-fixed patch reference, withdrawal and later observation, version unknown, version conflict and recurrence. Actual binary with explicit two-file input and revoked registration refusal; existing CLI and workbench compatibility passes. |
| Real installed workflow | Windows amd64 `TestNativeSuite` from the full reproducible ZIP: all five packaged connector profiles (Kubernetes, Docker, Ollama, VS Code MCP, Copilot MCP) with independent field-mode registrations using synthetic inputs, five scopes, 13 assets, background catch-up before a query, repeated spool start and runtime child-process restart on the same local port retaining evidence and receipt times. Five command manifest fingerprints, supply JSON/HTML and two independent quality modes verified. Native test 23.47 s. [Verification steps](native-asset-install-smoke.md). |
| Beginner runtime desk | #364: one-step `--serve-demo` in a new private directory, actual authenticated ten-source seeded state with sequence one and local browser page, no credential values printed, existing-directory and invalid listener rejection, graceful shutdown. Actual archived executable verified in repeat-build native package smoke (35.80 s). |
| External posture | #365: nine synthetic API/MCP endpoints from three independently registered sources across six cutoffs. Confirmed private exposure/public weak authentication, independently observed restored gateway and external posture, late observation visible only after receipt, recurrence, incomplete external coverage and changed-intent identity. Actual independent two-file input equals embedded report modulo current authorization check time. Revoked registration refused, old supply/runtime/CRM purpose boundaries preserved, existing workbench and general CLI regression passed. |
| Historical query compute | #367: first same-machine 428/3,007 packet trials reduce checked first-page median 20.4% and 13.6%, about 62% fewer allocations; typed fact decode same-process 19.126→6.323 μs. 51,368 differential fuzz evaluations, 12 compare-full first pages across independent original and updated executables with identical digests. [Measurements and noisy reverse-order trial](refund-canonical-read.md). A supplemental sequential-copy million-event pair was attempted; the available source was generation 403 without the required task blocks instead of the frozen generation-428 index, so the baseline harness stopped, the temporary copy was cleaned, and no accepted timing sample was produced. |
| Installed six-program suite | Windows amd64 native ZIP repeat-build and extracted execution now cover six installed commands, five native asset profiles, one-step seeded desk, both quality modes, supply and ingress JSON/HTML output, independent two-file fixture parity, reviewed posture restoration/recurrence and revoked-registration refusal. Actual native package integration 37.79 s, Go tests/vet/lint passed. |
| Explicit asset relationship evidence | #369: versioned operator mappings with independent proof and exact source/asset identity, direct point lookup against 300-asset raw replay, persisted mapping history, cross-scope permissions, historic corrections/withdrawal and currently withdrawn source redaction. Real browser: two independent field-mode synthetic sources, explicit Agent→model relationship, linked original observation references, then revoked model source causing pending with both endpoint identities and proof cleared. 13 real Chrome checkpoints and nine JS contract tests. [Relation registration](runtime-asset-relations.md). |

The source tree's enterprise package and relevant command tests passed on the development machine. Native package integration and CI are verified at the corresponding PR heads. The runtime and asset index measurements do not establish independent field detection accuracy or the million-observation cold historical-query target.

### Integrated code and local distribution

All twenty implementation PRs (#340, #341, #342, #345, #346, #347,
#348, #352, #353, #354, #356, #357, #359, #360, #364, #365, #367, #368,
#369 and #370) completed their seventeen applicable remote checks before
merge. The tested integrated source head `99c1c24` has the same tree as
the resulting master merge `ab55b750422921de63cb3bb9f51709dcaeec5863`.
The initial browser job in #340 was rerun after a zero-checkpoint startup
failure. The initial #369 secret-scanning result identified two synthetic
fixed credential-shaped test strings; the corrected tested commit derives
fresh test credentials with the existing generator. Both final PR check
sets passed.

The first main-branch Chromium run on the integrated tree also stopped before
its synthetic DevTools session reached the first checkpoint; the separate
field-mode browser subtest passed. The startup harness now permits one fresh
private-profile retry only for a dedicated DevTools startup error before any
navigation or evidence mutation. A started browser journey, failed assertion,
or unsafe request still fails normally without retry. The actual local browser
journey was repeated after this test-harness correction.

The final local Windows amd64 archive from `99c1c24` was built twice with
native installed smoke and matched byte-for-byte. It is a source-built
local candidate of 20,975,030 bytes, with six actual binaries and the five
Native asset input profiles. SHA-256:
`b852932c6cd9d1b839d6b3624611aeb45398f2044917de87a46e578d576beebb`.
Both installed offline review commands also generated their local HTML
reports from the packaged examples, and the final actual Chromium journey
passed 13 checkpoints in 9.42 s. The existing public candidate release tag
retains its separate earlier archive and independent acceptance record.

## 后续并行验收 / Follow-up parallel acceptance

The follow-up started from remote master `d675fd15267146b2c04a60b82576f206c43c785d`.
Its CI, CodeQL, offline review, package and container workflows had all passed.
The implementation and dependency-maintenance result is master
`93c6525742942e00ed385fbf8d86c22a2ff89f06`. Every listed PR was merged after
all checks applicable to its final head passed (ten sets of 17/17 and two
sets of 11/11). The test and documentation changes in this follow-up record
remain separate from the executable source revision used for distribution.
The implementation master then passed all six triggered workflows:
[CI](https://github.com/Coff0xc/catchclaw/actions/runs/52143185390),
[CodeQL](https://github.com/Coff0xc/catchclaw/actions/runs/52143185454),
[offline review](https://github.com/Coff0xc/catchclaw/actions/runs/52143185384),
[packages](https://github.com/Coff0xc/catchclaw/actions/runs/52143185407),
[container](https://github.com/Coff0xc/catchclaw/actions/runs/52143185380), and
[dependency graph](https://github.com/Coff0xc/catchclaw/actions/runs/52143191646).

| Work package / 工作包 | Issue, PR and independently reproducible local slice |
| --- | --- |
| AP01/AP03 | #387, [#388](https://github.com/Coff0xc/catchclaw/pull/388), 17/17. Five semantic mismatch regressions failed previously and pass in ordinary and exact asset pages. Reject inconsistent durable tenant, region, native identity, source-run and trust values without publishing partial rows. Rebuild typed and legacy rows from original receipts. Four related package tests and vet pass. |
| AP02/AP04 | #391, [#392](https://github.com/Coff0xc/catchclaw/pull/392), 17/17. Actual local HTTP scoped operations active/withdrawn/reopened/renewed checkpoint/pending counts 7/1 → 6/0 → 6/0 → 7/1. Worker statistics omitted while relevant grant is inactive; checkpoint survives, grant windows rechecked at publication. Expiry and operations-only tests plus full livefeed/runtime API/command tests pass. |
| AP04 | #383, [#384](https://github.com/Coff0xc/catchclaw/pull/384), 17/17. Actual checked revision and service start time on authenticated scoped operations, stable through reload and changed on reopen. Existing public probe body and scoped capabilities preserved; three focused repetitions and runtime package tests/vet pass. |
| AP05 | #377, [#378](https://github.com/Coff0xc/catchclaw/pull/378), 17/17. Report source/scope, source-run/observation IDs and two clocks independently reconciled to all 39 classification and 19 review rows. Missing predictions retain no invented observation, unlabelled predictions retain actual references. Native explicit/embedded reports match byte-for-byte, raised 0.61 coverage gate exits 1, both public-claim gates stay false. |
| AP11/AP12 | #389, [#390](https://github.com/Coff0xc/catchclaw/pull/390), 17/17. Unbound authorized runtime-only dependency slot remains visible at six synthetic cutoffs with three observation IDs. Inventory binding is pending, no vendor finding, patch recommendation, repair or recurrence inferred. Ambiguous/withdrawn/stale/late sources rejected as concrete evidence. Native local JSON and bilingual HTML output and regression pass. |
| AP20 | #393, [#394](https://github.com/Coff0xc/catchclaw/pull/394), 17/17. Two prior false deletion/repair conclusions (wrong session and memory kind) now preserve the earlier violation and open pending state. Nine existing cleanup scenarios, five shuffled knowledge/residency rounds, workbench 21-scenario checks and vet pass. |
| AP22 | #379, [#380](https://github.com/Coff0xc/catchclaw/pull/380), 17/17. Eight preflight cases and full stream package pass. A new generation-428 synthetic reference matches 1,000,109 archived observations, full fact SHA, two index base generations and delta. Actual independent full replay and 3,000 HDD fresh-file query results match the frozen witnesses. The candidate cold-new-file P95 medians and threshold results remain failed. [Raw measurements and method](refund-canonical-read.md#canonical-scale-follow-up). |
| AP25/AP30 | #375, [#376](https://github.com/Coff0xc/catchclaw/pull/376), 17/17. Actual single-host stopped-copy recovery, independent receipts for ten synthetic sources and two review receipts. An earlier coordinated copy is ready but fails reconciliation; current copy preserves acknowledgement time, withdrawal and review state and independently recomputes current denial. Five repetitions and package/vet pass. |
| AP26 | #373, [#374](https://github.com/Coff0xc/catchclaw/pull/374), 17/17. Actual Windows Chromium 159.0.8154.113 / Go 1.27.3 accessibility tree and keyboard checks for both existing synthetic journeys, 320/1,366 pixels, English/Simplified Chinese, named tables, descriptive evidence controls, skip-link focus in both journeys and keyboard activation of asset evidence in the field-format journey, 13 checkpoints in 11.56 s and all nine JS contract tests. |
| AP28 | #381, [#382](https://github.com/Coff0xc/catchclaw/pull/382), 11/11. Exact candidate and two pinned compatibility baselines prepare and verify their own lockfiles before offline Go compatibility/recovery tests. Fresh private cache reproduced missing old dependency versions; three lockfile pairs remained byte-identical after preparation. [#322](https://github.com/Coff0xc/catchclaw/pull/322) was refreshed and merged at 17/17 with the fixed CI, updating websocket and bbolt. |
| AP28 | #385, [#386](https://github.com/Coff0xc/catchclaw/pull/386), 11/11. Independently downloaded historical rc.1 Windows x64 and Linux x64 archives and verified the signed checksum list, ZIP and SPDX SBOM against exact source, tag and workflow, 31 internal checksums and three manifest binaries; an incorrect expected commit is rejected. New candidate description and verification reflect the six-program source suite. [Release guide](suite-release.md). |
| AP29 | #43 remains open. Re-ran `TestField` synthetic pilot suite in 6.617 s at the exact initial master tree, 20/20 native CRM receipts, cross-tenant/independence/clock/renewal negative cases. No real field sample is counted. |

The scale gate has recoverable input evidence now. The six new timing samples
and the 19 original archived phase samples were checked by the archived Go
tests. The new candidate P95 values are 1,655.6587, 1,052.0142 and 532.9577 ms;
953 of 1,500 candidate requests exceeded 100 ms. The variable disk load limits
algorithm comparison. [#80 results](https://github.com/Coff0xc/catchclaw/issues/80#issuecomment-8125863507).
The current source-built reference is retained locally under
`dist/ap80-verified-reference-20261227`, with independently matched whole-file
SHA-256 and a successful metadata preflight after copying.

### 六平台本机源码制品 / Six-target local source distribution

The clean `93c6525742942e00ed385fbf8d86c22a2ff89f06` checkout was packaged
with Go 1.27.3 on Windows amd64. All six archives were assembled twice in
separate temporary directories and matched byte-for-byte before publication
to the local workspace directory `dist/ap-followup-suite-93c6525`. The first
all-target invocation built and compared four macOS/Linux targets, then the
Windows amd64 compiler stopped due to host virtual-memory pressure. The
remaining two Windows targets were individually retried with
`GOMAXPROCS=2` and the same pinned build flags; repeat build and Windows amd64
native extracted-suite smoke both passed. The Windows arm64 and four
non-Windows archives are cross-build artifacts; native runner evidence is
tracked in the applicable GitHub workflow results.

An independent local archive read verified all six external SHA-256 hashes,
the 55 internal member checksums per archive, the six registered binary sizes
and hashes and manifest platform/version/toolchain. The entire local install
directory has the external `SHA256SUMS` and `archive-verification.json`.

| ZIP target | Bytes | SHA-256 |
| --- | ---: | --- |
| darwin-amd64 | 20,648,437 | `4623ccf7fa947bff50b4fe81f7cf48e00781f32dfbb8c293af4576d361f27fec` |
| darwin-arm64 | 19,088,179 | `691da701f6431efe2726f6a1ce6b7f763393aa5639f8dca35244d8f67abdba3d` |
| linux-amd64 | 20,383,323 | `ff8b5503cd863b8688b1fe24d488ac7e22218797965670057a1c03eb78cd5c58` |
| linux-arm64 | 18,441,644 | `000d3858617c40781c6e5080a7f0548d261b6dc2716a5ea2b57168f38a5b6120` |
| windows-amd64 | 20,984,152 | `6e9deb81360a8afc84d89d171e6fb5fb7a2dd143142fcd671978955e38d53812` |
| windows-arm64 | 18,798,525 | `4f7eb8b8073e1e14b5f788af96073285e35158250c81ea80cf9a7754b352235d` |

Use the [suite installation/upgrade guide](suite-release.md) and the
[container deployment guide](../../deploy/README.md). This is the locally
built, installable six-program suite for this source commit. The earlier
published rc.1 remains a separately verified three-program release; a new
public candidate with its own source-bound attestations and native target
evidence remains an AP28 release gate.

Final local integration on the same implementation source passed all 63
tested enterprise and selected command packages (one additional package has
no test files), scoped `go vet`, nine JavaScript tests, and the actual private
Chromium desk journey (13 checkpoints, 8.95 s). The archived phase tests
rechecked all 19 previous and six new fresh samples. After the bbolt upgrade,
the retained generation-428 reference passed metadata preflight plus a
separate 500-task read with the historic ordered result digest. The reference
whole-file SHA-256 remained unchanged. This direct compatibility read is
archived separately from the timed new-file pairs.

Standards research now maps specific acceptance evidence to [NIST's AI Agent
Standards Initiative](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure),
[WCAG 2.2](https://www.w3.org/TR/WCAG22/), and the [SLSA v1.2 build track](https://slsa.dev/spec/v1.2/build-track-basics),
with governance, provenance and source-version constraints in the [production
readiness matrix](production-readiness.md#standards-and-acceptance-evidence--标准与验收证据).
The existing CycloneDX parser and local OTLP adapter provide starting contracts;
[CycloneDX ML-BOM](https://cyclonedx.org/capabilities/mlbom/), the [OSV format](https://ossf.github.io/osv-schema/),
and maintained [OpenTelemetry GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai)
are relevant to the remaining inventory, version dialect and source lifecycle
gates. Adoption needs a concrete contract, supported dialect, license and
compatibility evidence. Identity resolution, source authorization, two-clock
interpretation and independent outcome/repair verification remain product core.

## 2026-12-28 并行研发复验 / Swarm implementation and verification

本轮从 `b17975f6b2b4d66c0550ddd0e84960adeb81bb8d`（#396）继续，当时适用的五个主分支 push 工作流均成功：[CI](https://github.com/Coff0xc/catchclaw/actions/runs/52219953490)、[CodeQL](https://github.com/Coff0xc/catchclaw/actions/runs/52219953472)、[独立离线复核](https://github.com/Coff0xc/catchclaw/actions/runs/52219953539)、[跨平台制品](https://github.com/Coff0xc/catchclaw/actions/runs/52219953491)、[容器](https://github.com/Coff0xc/catchclaw/actions/runs/52219953458)。两个发行工作流由版本标签触发，继续采用各自验收条件。

The implementation source is `a66eac170d86439ca5917e69f6b053e544f13e3c`. Thirteen independently reviewed slices merged only after all 17 applicable checks on each final PR head succeeded. All five applicable push workflows on this implementation source succeeded: [CI](https://github.com/Coff0xc/catchclaw/actions/runs/52230036449), [CodeQL](https://github.com/Coff0xc/catchclaw/actions/runs/52230036528), [independent offline review](https://github.com/Coff0xc/catchclaw/actions/runs/52230036510), [packages](https://github.com/Coff0xc/catchclaw/actions/runs/52230036468) and [container](https://github.com/Coff0xc/catchclaw/actions/runs/52230036455). Superseded master runs were canceled by the existing workflow concurrency policy. Separate browser harness and documentation PR [#424](https://github.com/Coff0xc/catchclaw/pull/424) merged at `b4e8c32aa17726417b86fda282fcb2e315476fb7` after 17/17 checks and the implementation source's five workflows had succeeded. The latest acceptance revision has its own push-workflow checks. The AP01–AP30 exit contracts, #43 and #80 remain open.

| 工作包 / Package | 合入切片与实测 / Merged slice and evidence |
| --- | --- |
| AP01/AP03, [#414](https://github.com/Coff0xc/catchclaw/pull/414) | 17/17, authorized case detail retains the original ingress/supply baseline, readback and follow-up effective/known cutoffs and original observation clocks. Reopened case/receipt ownership and stored bytes unchanged on restart. Existing 14-case `--check` digest remains compatible; unmatched checkpoints withhold evidence. Native browser history 97 layout checks, 12/12 paths. |
| AP02/AP04, [#406](https://github.com/Coff0xc/catchclaw/pull/406) | 17/17, approved source status distinguishes receipt health from registered authority identity. Broad/narrow synthetic consumers see 3/2 visible shared registrations in 10/7 authorized sources. Waiting, gap, expiry, withdrawal, restart and renewal pass; credential/digest redaction and `independence_verified=false` preserved. |
| AP04/AP25, [#402](https://github.com/Coff0xc/catchclaw/pull/402) | 17/17 at corrected final head. Actual HTTP audit-history continuation checks 105 original personal receipts in three pages, later append exclusion, token alteration/foreign identity and strict query shape. Restart or changed configuration/scope invalidates the process-bound continuation; a new walk under current authorization recovers the durable originals. A 2,001-filtered-record history returns an empty page with continuation and then the permitted original. The initial lint failure was corrected before the final head passed. |
| AP05, [#400](https://github.com/Coff0xc/catchclaw/pull/400) | 17/17, unique source-scoped asset groups separately count positive, negative, mixed and unresolved evidence. Repeating two classification submissions 50× each and one review submission 100× crosses the old row floor but leaves grouped counts unchanged. Both actual CLI modes retain deterministic explicit/embedded parity. Public claims and independent holdout verification remain false. |
| AP06/AP07/AP11, [#410](https://github.com/Coff0xc/catchclaw/pull/410) | 17/17, optional approved Docker top-level image content ID pin matches local native export without publishing digest or tag. Eight negative native cases, malformed pin, byte-identical matching and unpinned output. Actual CLI and loopback spool hold mismatched approved export with no partial report or new receipt, resume corrected sequence, and retain cursor after restart. |
| AP11/AP12, [#413](https://github.com/Coff0xc/catchclaw/pull/413) | 17/17 on final head after a same-head browser-job retry. Unique current authorized runtime identity/version conflict appears in existing offline JSON and bilingual HTML with its separate original receipt. Actual locally built synthetic two-file CLI produces six pending checkpoints; effective runtime, patch, repair and recurrence remain withheld. Ambiguous, stale, revoked, unavailable and foreign evidence remain withheld. |
| AP17/AP18, [#420](https://github.com/Coff0xc/catchclaw/pull/420) | 17/17, current attributable pending business receipts retain exact scoped attempt/transaction and both clocks. Actual indexed/bounded HTTP, raw and independently replayed durable results match, including late terminal, prior knowledge cutoff, restart, same native transaction IDs and inactive/competing sources. Pending entries leave the terminal/effect/unresolved count definitions intact. Bilingual runtime result validation checks pending scope, status and citations. |
| AP20/AP14, [#417](https://github.com/Coff0xc/catchclaw/pull/417) | 17/17, cleanup review cites the exact earlier retained memory slot used by #394's validation, with competing rows. Five shuffled full knowledge runs, actual workbench 21-scenario check and scoped vet pass; the synthetic outcome remains 12 paths, 15 calls, 5 verified, 7 violations, 3 pending, with one deletion/repair/recurrence each. |
| AP22/#80, [#408](https://github.com/Coff0xc/catchclaw/pull/408), [#418](https://github.com/Coff0xc/catchclaw/pull/418) | Each 17/17. Two separate six-arm frozen fresh HDD comparisons, 6,000 exact checked page witnesses, independent full replay and unchanged reference SHA. Optional phase telemetry merged; both experimental default changes withheld because the complete cold-file evidence is inconclusive. All raw results and exact second experiment patch are archived. |
| AP23/AP26, [#398](https://github.com/Coff0xc/catchclaw/pull/398) | 17/17, native Chromium keyboard focus moves from replaced evidence to localized heading or visible source navigation. Stale asset/relation evidence clears on unavailable state, and unrelated focus remains. Both synthetic journeys and nine JS contracts pass. |
| AP26, [#424](https://github.com/Coff0xc/catchclaw/pull/424) | 17/17, test and documentation synchronization only. The same field-assets browser timeout occurred on two unrelated PRs, each succeeded on same-head browser-job retry. The fixture waits for every original name/label/relation in one idle snapshot, pauses polling and checks the complete refreshed snapshot before the existing accessibility and keyboard assertions. Two focused actual field and two complete Chromium journeys pass. |
| AP24/AP25/AP30, [#422](https://github.com/Coff0xc/catchclaw/pull/422) | 17/17 final-head checks after same-head browser-job retry. Identity-backed recovery supports independent canonical `--expect-directory` anchor in inspect/restore and preview comparison. Older coordinated backup/directory, revised same-generation identity, withdrawn administrator and publication-time changes deny without creating a destination. Matching current directory, formatting-only change and preview-bound restore pass with source bytes retained. |
| AP29/#43, [#404](https://github.com/Coff0xc/catchclaw/pull/404) | 17/17, baseline reproduced two premature new-closure watch windows that could wrongly appear complete. Fixed version passes five actual CLI boundary cases and existing 20/20 synthetic native paired CRM receipts, three complete synthetic windows and one synthetic recurrence. Prior actual closure timestamp/version/receipt anchoring remains. No real field sample is counted. |

### 集成验证 / Integrated verification

The local unpushed integration merge `a18990343190561456b3f06e9052e9af3d20b5b5` contained every final implementation head with no conflicts. `git diff --exit-code` between that tree and `a66eac170d86439ca5917e69f6b053e544f13e3c` returned zero. Windows amd64 local tests covered all enterprise packages and the eight selected defensive commands, 64 package tests passed and two packages had no test files. Scoped package vet, 14 JavaScript runtime/history contracts and all 12 new plus seven preceding scale/reference sample records passed. Logs were retained under local `dist/swarm-20261228/integration-checks`, including `go-integrated-tests.txt` (SHA-256 `ded19feb7b105366845f7f1b5299e015aac10251365804116d81bffeab3fe81b`) and `archive-tests.txt` (SHA-256 `dfc2c59188d48fa9ad4707d498a7d94c1ef23843e93fb0a351343a7310053e5d`).

- Actual local Chromium 159.0.8154.113 runtime journey passed 13/13 checkpoints in 12.07 s, both field-format and synthetic fixtures. Log SHA-256 `551ecbe4f78ef21cfddab61af44c094e4a8ac4367112b0c1382501846880b1e`.
- Classic workbench `--shift-only` first-run Chromium passed 97 layout checks, 684 render checks, 12/12 original checkpoint history paths, zero browser errors, 62 inspections, 11 unavailable selections, two restarts and both read-only roles. Original manifest remained unchanged. Browser wall 54.446 s, summary SHA-256 `05b8b923d99c96fb091a64e53d065df8a3f550d60610ff8bdebbd30a1e61877d`.
- A second integration tree `bee5490cf5dd7cfec06fb5603a8f715c82b59033` added only the separate browser harness and documentation synchronization change. The actual runtime journey passed 13/13 at first attempt in 15.57 s. `git diff --exit-code` confirmed that tree exactly matches the later #424 master `b4e8c32aa17726417b86fda282fcb2e315476fb7`. Log SHA-256 `0613fbad17c8065882b6175d8724a54b99864ba85e1d01793f2cbd337b90e765`. All browser logs and classic summary are retained in the local integration worktree's ignored evidence directories.

### #80 冻结百万事件复测 / Frozen million-event repeat measurement

The closed reference was independently read, never modified, and the whole-file SHA-256 remained `0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c` after both experiments. Each experiment ran three pairs of fresh 3,221,225,472-byte HDD copies, without OS cache flushing, 20 readers × 25 distinct historical tasks per copy, fixed effective/knowledge cutoffs and checked full-report digest. All 6,000 first pages exactly match the frozen ordered witnesses. Separate full replay after each experiment selected 100 observations and replayed 1,000,109 observations with the archived normalized first-page digest. These are synthetic measurements on the original reference, not real field evidence.

| Experiment / frozen seed | Baseline P95 ms | Candidate P95 ms | Result |
| --- | ---: | ---: | --- |
| Sorted source-header threshold, 1582236524 | 787.3750 | 398.7323 | Above 100 ms |
| Sorted source-header threshold, 857089304 | 576.3678 | 83.1212 | This individual candidate passed |
| Sorted source-header threshold, 1064129939 | 341.8750 | 2030.6536 | Regressed, above 100 ms |
| Bounded exact-transaction reference catalog, 1582236524 | 257.2739 | 333.1876 | Regressed; 5,438.2412 ms first catalog construction |
| Bounded exact-transaction reference catalog, 857089304 | 188.1926 | 82.5480 | This individual candidate passed |
| Bounded exact-transaction reference catalog, 1064129939 | 86.7068 | 55.0561 | Both arms individually passed |

The first experiment's later baseline phase breakdown measured task lookup 28.32% and delta validation 0.06% of summed later-request time. The second experiment's six matched frozen results demonstrated reference reuse (one catalog load, 499 reuses per candidate) but first-group P95 regressed from 866.2291 to 6,712.9442 ms in pair one. Later cumulative lookup time was 3,378.9686 to 15.9378 ms in the second experiment. Host disk/cache conditions and the cold scan cost prevent establishing a general latency benefit. The current production threshold remains 1,024, and ordinary lookup remains targeted. Full chronology, exact experiment patch, all 12 raw timing samples, reference verification, original/source binary digests and validators are in [the phase breakdown](refund-ap80-phase-breakdown.md) and [directory experiment](refund-ap80-directory-experiment.md). The retained reference is the local `dist/ap80-verified-reference-20261227/reference-428.db`. #80 stays OPEN; independently evaluate a versioned compact persisted reference layout built with the index, migration and preparation cost, row parsing/evaluation/digest CPU work and mixed write/read capacity with separately recorded physical layout and unchanged original evidence.

### 六平台本机交付 / Six-target local delivery

The exact clean implementation source `a66eac170d86439ca5917e69f6b053e544f13e3c` built on Windows amd64 with Go 1.27.3. Each of the six `catchclaw-suite-7.4.0` ZIP targets passed its independent first-attempt `--check-repeat` build; Windows amd64 additionally passed the actual extracted verified-archive native `--smoke` (local workbench HTTP, runtime/restart, OTLP and native asset connector intake, quality and offline supply/ingress reporting). The other five targets completed repeat cross-build and archive verification. The existing distribution guide and controlled Linux container service guide remain [suite-release.md](suite-release.md) and [deploy/README.md](../../deploy/README.md).

| Target | Bytes | SHA-256 |
| --- | ---: | --- |
| darwin-amd64 | 20,666,618 | `2e89d26ebd7f71cd843f14b7e7489c6d16f4dcbb848e9fde5e8cbf312beabc56` |
| darwin-arm64 | 19,112,948 | `d24381e19adb56cbf704434b49df5a1ac23421b0b3c40f0252517542a86f7565` |
| linux-amd64 | 20,415,528 | `ceab613c8133633f125bcc370ed4c44078112b15108c894f7244f2126eddf787` |
| linux-arm64 | 18,468,245 | `f01a75baa3e2c0a78100ac52151ddc7fe444ed630db45891f4fd3c997aac74c5` |
| windows-amd64 | 20,996,217 | `c578fec78d8f7d764e202d59ad4b0d9205991b82edec7603bfdeaa25c69c6df0` |
| windows-arm64 | 18,835,184 | `ec33b8a51a1e776fbfff9e210921f815240c7858411aef0681f4ea3f06b6bcfe` |

The independent ZIP verifier checked 56 members and 55 internal SHA-256 rows per archive, exactly six manifest programs and their real PE/ELF/Mach-O machine headers, target and toolchain fields, binary lengths and digests, entry safety, expected licenses/examples, fixed timestamps/modes and all outer checksums. The outer six-file list was read back and recomputed independently. Output and original per-target build/smoke logs are preserved at local `dist/ap-swarm-suite-a66eac1`. Archived [SHA256SUMS](benchmarks/ap-swarm-suite-a66eac1-sha256sums.txt) SHA-256 is `ac5a0e0027a09d1bbba9bb1e90a646774c82e238d26c3a171e28e198c57d321b`; [archive verification JSON](benchmarks/ap-swarm-suite-a66eac1-verification.json) SHA-256 is `897a5b5071efa6b9614c1add7b61c94cefa69fda6c7246da5fdc1bbc20d43714`. All six native target installations in independently operated environments and a new public attested candidate remain AP28 acceptance gates. The available package directory contains local source-built artifacts.

## AP 工作包覆盖 / Scope by work package

The status below refers to this iteration's integrated portions, not a percentage of the product or completed work packages. M1 refers only to a listed integrated capability on its verified source revision. Broader M2–M4 require the independent gates in the master plan.

| Package | Current integrated portion and remaining exit condition |
|---|---|
| AP01 | M1 asset schema, stable source-scoped identity, two clocks and compatibility; #388 shared identity validation before asset publication; #414 original-derived authorized case checkpoint provenance. Unify remaining domain contracts and migrations. |
| AP02 | M1 asset source and consumer grant separation, scope and publication checks, #392 inactive preflight source progress redaction/republication check; #406 registered authority group and receipt state are scoped and independently unverified. Independent source trust, enterprise identity lifecycle and evidence governance remain. |
| AP03 | M1 asset and correlation indexes, replay and recovery; #388 derived-row validation and original-receipt recovery; #414 checkpoint evidence selected from original reports agrees after persisted restart. General event/case projection migrations and larger capacity remain. |
| AP04 | M1 scoped runtime API and three bounded worker types; #384 accepted revision and start time, #392 scoped grant checks, #402 bounded authenticated audit continuation and #406 scoped source status. Wider platform API, fleet and operations acceptance remain. |
| AP05 | M1 executable classification and evidence review quality gates; #378 normalized source/observation/time lineage and deterministic negative cases; #400 conservative distinct source-scoped group support floor. Independent per-class holdout, frozen partitions, actual independent review and broader detector catalogue remain. |
| AP06 | M1 continuous approved local catalog and OTLP intake; #410 optional Docker image-content pin validated by normal CLI and continuous spool. Additional platform lifecycle, SDK, management, upgrade and signing coverage remain. |
| AP07 | M1 local Kubernetes DeploymentList and Docker inspect, including #410 independent optional native image ID pin. Host/cloud catalog breadth, authoritative ownership and source denominator remain. |
| AP08 | M1 native approved Ollama model-directory file and spool: #356, two delivered snapshots and six observations, stable model slots, independently matched digest, unknown version, explicit conflict, and replay. MCP VS Code editor and Copilot portable declarations added in #359 with strict input, twelve received observations, no endpoint contact, and unknown running state/version. Broader AI platform/framework inventory and customer source acceptance remain. |
| AP09 | M1 asset center with scoped history, classifications, evidence review and independently registered exact cross-source relations, including authorized Web panel and two-clock history. The local service admits up to 256 relation revisions including history. Automated corroborated entity graph, larger history, ownership workflow, export and independent graph quality remain. |
| AP10 | M1 separately registered local asset/gateway/existing independent external observation, precise endpoint/intent, exposure and authentication review, independent restoration and recurrence. Broader real-source coverage and tying posture observations to the asset graph remain. |
| AP11 | M1 registered local dependency inventory and independent runtime version bindings for models, MCP and plugins; #390 unbound runtime-only slots retained for evidence review, #413 unique mismatched runtime and exact citation retained separately, #410 an optional native Docker content pin. Complete multi-component BOM/relationship, origin and dependency coverage remain. |
| AP12 | M1 independently registered vendor declarations, exact/bounded numeric versions, explicit patch references, observed fixed version and recurrence. #390 incomplete inventory and #413 mismatched runtime identity preserve pending state without adopting a version or premature vendor action. Broader trusted persistent knowledge, standard providers, additional version dialects, VEX and lifecycle remain. |
| AP13 | M1 five evidence review rules with versioned rule identity/quality. Wider detection SDK, limits, source and risk matrix, rule signing and incremental scheduling remain. |
| AP14 | Existing case workbench and typed review items are available; #414 per-report checkpoint evidence and #417 retained memory trace improve independent review. A unified durable events-to-findings-to-cases workflow across both product views remains. |
| AP15 | Existing independent repair checks and recurrence workflows remain available. Integrate deployed component patch recommendations, approvals, independent readback and the wider risk classes. |
| AP16 | Existing synthetic and repository acceptance tooling remains. Independent platform detector/evaluation gates and actual developer workflow coverage remain. |
| AP17 | M1 registered cross-platform durable source-time correlation, original citations, bounded catch-up and three worker integration; #420 separate authorized pending business receipt evidence. Larger entity-level projections, broad native sources and field reconciliation remain. |
| AP18 | Existing refund behavior and independent effect verification remain; #420 preserves pending evidence separately from terminal effects and historical knowledge cutoffs. General continued behavior analysis, baselines, shifts, broader workflows and field signals remain. |
| AP19 | Existing scoped incremental preflight and one-shot local reservation remain. Independently validated production enforcement and reservation reconciliation remain. |
| AP20 | Existing knowledge, disclosure and residency domains remain available; #394 deletion proof bound to correct retained session and memory kind, #417 cites the actual earlier retained witness and competing rows used in the same review. Integrate data flow, memory and knowledge version/deletion effects with asset/task graph and real scope proof. |
| AP21 | Existing investigation and response scenario tools remain. Unified impact-oriented incident lifecycle and customer-controlled reversible response acceptance remain. |
| AP22 | 1,000-batch local asset first page measured; checked historical query fact-decoding optimization with independent replay and small-store timing. Frozen million-event reference recovered and verified; #408 and #418 add 6,000 correct frozen pages across 12 new HDD copies and two separately archived experiments. Each experiment has failed cold-file arms, and the default lookup remains unchanged. #80, mixed writes, persisted compact reference layout engineering/measurement and cross-platform capacity remain. |
| AP23 | M1 bilingual asset view and correlation UI connected to actual Go runtime, installed one-step seeded runtime command; #398 keyboard focus and stale evidence recovery, #414 historical checkpoint navigation and #420 pending business outcome view. Unified case/asset/risk/repair navigation and independently observed onboarding completion remain. |
| AP24 | Existing local workspace separation and capability checks extend to asset and correlation; #422 opt-in independently retained current identity directory digest guards offline recovery. SSO, governed identity lifecycle, tenant operations and regulated retention remain. |
| AP25 | Current network-local process, container, scoped readiness and recovery procedures; #376 single-host stopped-copy independent receipt reconciliation, #402 bounded personal audit history and #422 current directory recovery anchor. Multi-host deployment, independent-machine backup/restore and enterprise resilience require separate acceptance. |
| AP26 | M1 two-language runtime asset and correlation display, narrow viewport checks, bilingual local supply/ingress reports, six-language repository entry guides. Real Chromium accessibility-tree checks cover named evidence tables, column headers and cells at 320 and 1,366 pixels, both localized disclosure names and keyboard activation. #398 adds focus recovery on refreshed or unavailable evidence; native integrated Chromium checks and #414 historical navigation pass; #424 stabilizes the field-assets browser snapshot while preserving every accessibility assertion. [Reproduction](runtime-workbench.md#表格无障碍--accessible-evidence-tables). Wider locale coverage and independent assistive-technology/user trials remain. |
| AP27 | Existing authorized evidence and workflow integrations remain available. Independent enterprise receiver systems, acknowledgements, retry and conflict reconciliation remain. |
| AP28 | Current source suite includes six commands, integrity/license checks and native smoke including native asset delivery, one-step desk, offline patch and posture review; #382 fixed pinned offline compatibility CI, #386 verified historical artifacts and documented source-bound six-program candidate, #322 dependency upgrade passed refreshed checks. New six-target local artifacts at `a66eac1` pass repeated build and 55 internal digest checks each, with Windows x64 native installation smoke. New public candidate, independent native target evidence and wider community maintenance have their own gates. |
| AP29 | #404 corrects the newly closed root's synthetic observation-window time floor. #43 open: required customer authorization, two independent sources, twenty paired field samples and thirty days observation remain outstanding. |
| AP30 | Current operational documentation and local health/worker states, #384 scope-bound configuration/start identity, #376 stopped-copy reconciliation, #402 audit history and #422 independent directory anchor. Stable support, maintenance, service-level evidence and incident recovery period remain. |

## 独立环境与外部条件 / Independent environment and external gates

The remaining engineering items are enumerated individually above and in the
master plan. Their dependencies continue to apply. The following material and
independent trial requirements cannot be established using repository fixtures.

| Gate / 工作包 | Evidence, environment or external prerequisite still required |
| --- | --- |
| AP05/AP13/AP16 | Independent and permitted per-class labelled holdout, reviewers separate from development, frozen denominators and sample support (plan target floor 100 positive and 100 negative per claimed class), actual supported platform/detector acceptance, source coverage and qualified evaluation workflow. |
| AP06–AP12/AP17/AP18 | Approved real native exports for each claimed host, cloud, AI/model, Agent, MCP and other platform/version, source ownership and scope, platform-complete independent coverage denominator, independent external observation and vendor statements as applicable, corresponding real workflow/effect references. |
| AP14–AP15/AP19–AP21 | Independent authorized case, change, retention/deletion, business-effect and closure evidence; approved actual execution control points, reversible integration and reservation reconciliation where applicable. |
| AP22/#80 | Matching frozen reference is now available. The measured cold-new-file 100 ms engineering target remains unmet, and approved stable measurement environments for mixed writes, broad graph/runtime capacity and continuous service limits are still needed. |
| AP23/AP26 | Independent onboarding participants, actual assistance/time records, native assistive technology, accessible authentication and language/locale reviewers and supported regional use cases. |
| AP24 | Approved real enterprise identity/SSO and directory environment, lifecycle and revocation scenarios, independently observed tenant/region isolation, organization-specific governance and retention/deletion policy validation. |
| AP25/AP30 | Independently operated deployment tiers and separate nodes, real backup/restore/failover, RPO/RTO, upgrade/rollback, operational observation interval, incident recovery and agreed service/support targets. |
| AP27 | At least two independent real or self-managed receiving systems, approved scopes, acknowledged delivery receipts, retry/conflict reconciliation and governance integration evidence. |
| AP28 | New publicly downloadable six-program candidate, exact tag/attestations, all native target installation results, independent upgrade/rollback and supported-version, community maintenance evidence. |
| AP29/#43 | Named tenant, written approved S2 read-only scope and stopping conditions, two independent authoritative source originals and windows, at least 20 real independently labelled pairs with adjudication, original timings/person-minutes, production closure versions/receipts and continuous 30-day observation after closure. Synthetic receipts do not count as field evidence. |

No parent AP01–AP30 exit checkbox is marked complete by a merged slice alone.

### 下一轮可启动工程 / Independently startable next work

Prioritize the AP22 physical directory-layout and CPU investigation against
separately versioned synthetic data, keeping the frozen reference and cold
comparison unchanged. Continue the AP01/AP03 common event, finding and case
projection with compatible readback, historical corrections and recoverable
migration before broadening AP14/AP15/AP21 cross-domain case and repair
workflow. For AP06–AP12, extend authorized local export lifecycle, asset graph
and BOM/vendor contracts with independently registered denominators and
negative compatibility evidence. AP13/AP16 can extend the typed rule and
quality harness while the independent holdout corpus remains pending. AP17–AP20
can extend bounded outcome and retention lineage, with actual production
enforcement and field signals subject to the approved control/source gates.
AP23/AP26 can extend explicit time-zone display and locale checks while
retaining original UTC evidence; independent assistive-technology and
onboarding measurements are still required. AP24/AP25/AP27/AP30 continue
local recovery, governed receipt-reconciliation and operator readiness work
pending the independent deployment, directory and receiver environments.
AP28 public candidate provenance and actual native target installations and
AP29 customer evidence remain separate release and field acceptance gates.

优先顺序依据既有 AP 依赖和本轮实测。上述工程可进一步缩小为独立实现与合成回归；
每个真实来源、企业运行条件、独立审阅和现场效果均继续采用原计划的逐项退出口径。

## 2026-12-28 第二轮 Swarm 基础工程与性能验收 / Second Swarm product checkpoint

本轮从远端 `c8ec475ceba83602c01e9ac93ec2446b0e8a3278` 继续。
第一优先级为 #80 的持久化物理引用、磁盘尾部读取和报告 CPU 开销，
并行完成领域资产、评测一致性、工作台及受控运维的基础产品入口。
之前全部验收记录保留。当前各父工作包没有仅以一个合并实现认定退出。

The eight earlier integrated slices passed all five applicable push
workflows at `1faa810c22c21f0ad0182e2bcf93ccdece3a6bea` ([CI](https://github.com/Coff0xc/catchclaw/actions/runs/52273267371),
[CodeQL](https://github.com/Coff0xc/catchclaw/actions/runs/52273267351),
[offline review](https://github.com/Coff0xc/catchclaw/actions/runs/52273267420),
[packages](https://github.com/Coff0xc/catchclaw/actions/runs/52273267416),
[container](https://github.com/Coff0xc/catchclaw/actions/runs/52273267406)).
The final implementation master `75f85e1d454ecf7bf9096d73057ea70661a84ccb`
passed all five applicable push workflows ([CI](https://github.com/Coff0xc/catchclaw/actions/runs/52281311386),
[CodeQL](https://github.com/Coff0xc/catchclaw/actions/runs/52281311220),
[offline review](https://github.com/Coff0xc/catchclaw/actions/runs/52281311120),
[packages](https://github.com/Coff0xc/catchclaw/actions/runs/52281311147),
[container](https://github.com/Coff0xc/catchclaw/actions/runs/52281311148)).
The acceptance-only revision has its own applicable push-workflow checks.

### 本轮产品切片与校验 / Delivered slices and verification

Each of the nine merged product slices passed 17/17 applicable final-head checks.
Independent Swarm reviews checked the code and records; the automated
Copilot review reported insufficient quota on the checked pull requests.
The reviews reproduced and corrected a local time-zone reconnect flaw,
an explicit compact-directory target-integrity gap and a tail adoption
diagnostic fallback flaw. Their corrected local negative controls and
regressions are retained. Intermediate master runs superseded by the
existing workflow concurrency policy may be canceled.

| AP / PR | Exact final PR head | Merge commit | Local product evidence |
| --- | --- | --- | --- |
| AP23/AP26 [#428](https://github.com/Coff0xc/catchclaw/pull/428) | `43330ebba6808c338010d9784c4d426b966e9413` | `869ef2dc5897df87f911d324c15cdbe3eb9d12a3` | Optional local evidence display with original UTC, historical offset and two languages; 10 JS contracts and two actual full Chromium journeys 13/13 (14.41 and 14.46s). |
| AP01/AP03 [#432](https://github.com/Coff0xc/catchclaw/pull/432) | `5b0531df05f15f5b995bf4baf6042a875fd19367` | `5e949f26a2fa5758efb82a7467c1853bfe6d8e5d` | Receipt-bound v2 historical assets; five new incorrect publications reproduced with the check disabled, all ten mismatch regressions rejected; two-clock typed/legacy replay, two restarts, old writer fallback, original logical byte preservation, four packages and vet. |
| AP25/AP27/AP30 [#431](https://github.com/Coff0xc/catchclaw/pull/431) | `361c1a518b44639df4310649c573e771f210f82c` | `4248ce9815df8bfe569318f40c5c67fbe842305b` | Actual restore optionally binds independent retained sender/receiver delivery anchor. Eight top-level tests, 28 native subprocesses (15.350s), six incomplete argument combinations, two rollback timings, eight retained queue events and matching reopened workspace digest; workbench/ticket full packages and vet. |
| AP23/AP26 [#435](https://github.com/Coff0xc/catchclaw/pull/435) | `e728fb48c5d854acca9d8af9873733b49e8ea185` | `8a670bdecfedc5fb122ebbdceb029c820d047932` | Independent review found stale locale formatter cache across reconnect. Chromium negative control exit 125, fixed 13/13 (14.25s); same connection pinned zone and renewed Shanghai zone across reconnect, exact evidence, ten JS contracts. |
| AP05 [#439](https://github.com/Coff0xc/catchclaw/pull/439) | `8f1b00ec38f1c7497ecd8547711da72c6162a685` | `6116fea7a74285b76b231d90e4d6ea129191d465` | Cross-submission immutable normalized observation digest shared with live intake; six incorrect acceptances reproduced, final 10/10 plus four scope checks, eight full packages and native Windows both quality modes, conflicting reports projected=0, support unchanged. |
| AP24/AP30 [#440](https://github.com/Coff0xc/catchclaw/pull/440) | `64e528976fd0de97bd18825f03c590c2fb21238c` | `335af4b8af93a0e0f12a5c9404636baf361a4097` | Authorized coarse review_writes_ready, fail closed at capacity, keep read readiness, bounded metadata faults 503; negative control five fails, five repeated final regressions, retained two original receipts and restart/legitimate capacity change. |
| AP22/#80 [#438](https://github.com/Coff0xc/catchclaw/pull/438) | `c8e569afe7ad9f1c66b48aaa2f3e36917ada44ec` | `754e306d395ceb216702457fa0b4c25fc62932f5` | Opt-in compact directory with explicit original target validation, four error rollback tests. 3,000 fresh-HDD witnesses exact, candidate 1/3 P95 target, independent full replay and frozen source SHA match. Corrected new preparation physical SHA matches prior B; 500 direct readback separate. |
| AP22/#80 [#442](https://github.com/Coff0xc/catchclaw/pull/442) | `7336cbdad9f2b797cfeb57ac584528d299a780e0` | `1faa810c22c21f0ad0182e2bcf93ccdece3a6bea` | Streaming report digest, 4,800 independent canonical transport matches, 2,400 complete warm checked page matches, median total 6.6%/6.1% lower, contrary component timings retained. No new cold-file conclusion. |
| AP22/#80 [#445](https://github.com/Coff0xc/catchclaw/pull/445) | `754c2dd86204d70b9e09725b5c7687318e2440b9` | `75f85e1d454ecf7bf9096d73057ea70661a84ccb` | Explicit per-query sequential tail layout, bridge fallback marker negative control, 12 dual-clock, 20 concurrent and eight corrupted layout checks. Three new fresh-HDD pairs (3,000 frozen witnesses), each B P95 lower but all above 100ms; exact affected-task full replay and all three file hashes preserved. |

On the integrated product commit `ef25d7a92e04a8a4c1f437a883642eacf113849a`
before the final tail evidence-only/test archive, 64 Go package tests for
enterprise and eight defensive commands passed and two packages had no
test files (scoped vet succeeded). Actual Runtime Chromium synthetic and
field-configured synthetic journeys passed 13/13 (16.30s), ten JS contracts
passed, and the final evidence archive added the new six arms to the
previous 26 for 32 validated reference records. The final clean local
integration `425f40e4275fd0fc175035c2a2351d2951ee1688` has tree
`88786ad01305b17fb6539057195d3e2b3d773e04`. The original logs are retained
locally under `dist/swarm-next-integration/dist/swarm-next-integration-checks`.

| Raw local log | SHA-256 |
| --- | --- |
| enterprise-final-product.txt | `5848e4d246a46235c5d171dd30705e38019e536eee0a552405be83032a640562` |
| browser-final-product.txt | `c3abd16fcde5c75b0caf2ebc1ef0f9fd9b9622e30ed99b338ec82676a923d057` |
| js-final-product.txt | `c72e54133318c44b962c89abfcee4694e82a84d468a177aff69c74e82ecb37b2` |
| archive-final-product.txt | `1e44ad111dbc95a76647e5ef8b623e9fc1589b133be059139d8d947b198ed4d1` |

### 同类平台基础能力复核 / Baseline product capability coverage

The existing [78-contract capability audit](capability-audit.md) records
68 bounded synthetic acceptances and 10 partial contracts as of its
2026-12-26 snapshot. This is the repository's own contract inventory.
The AP gates below and independent field maturity are tracked separately.

Public documentation for [Microsoft Defender for Cloud AI-SPM](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-security-posture),
[Prisma AIRS AI Inventory](https://docs.paloaltonetworks.com/prisma-airs/ai-inventory/agent-discovery/ai-agent-discovery-with-cortex-cloud)
and [Wiz AI-SPM](https://www.wiz.io/academy/ai-security/what-is-ai-security-posture-management-ai-spm)
describes asset visibility, security posture and finding remediation as
core product functions. These references inform the capability categories
and the actual CatchClaw entry points and evidence remain the acceptance
basis.

| Foundation capability | Available CatchClaw entry and evidence | Remaining product or external gate |
| --- | --- | --- |
| Authorized data intake and asset inventory | [Runtime asset center](runtime-assets.md), [continuous spool](runtime-spool.md), structured local Kubernetes, Docker, Ollama and editor declaration inputs, source-scoped historical asset identity and coverage. | Broader native provider and authoritative cloud/host/SaaS coverage, ownership, complete relationship graph and independently observed coverage denominator (AP06–AP12). |
| Posture, dependency and advisory review | [Perimeter posture review](perimeter-posture-review.md), [supply patch review](supply-patch-review.md), independently registered vendor/version and repair evidence, [quality contracts](detection-quality.md). | Wider platform input, standardized BOM/VEX, provider-specific version semantics, risk rule coverage and independent labelled holdout (AP05, AP10–AP13, AP16). |
| Findings, triage, owner, tickets and remediation | [Workdesk dispatch](dispatch.md), [advisory operations](advisory-operations.md), [ticket workflow](ticket-workspace.md), [repair review](remediation-check.md), recurring cases. | Unified durable event/finding/case and asset workflow across the product views, real receiving-system records and independent business effect (AP01/AP03, AP14/AP15, AP21/AP27). |
| Runtime evidence, scoped authorization and audit | [Runtime service](runtime-service.md), [preflight](preflight-incremental.md), [admission contract](runtime-admission.md), [cross-platform behavior](cross-platform-behavior.md), source and consumer scopes and original evidence. | Independently validated production control points, reservation reconciliation and coverage of real native runtime sources (AP17–AP21). |
| Enterprise access, governance and recovery | [Identity](identity.md), [directory sync](directory-sync.md), [residency](residency.md), [delivery recovery](recovery-delivery.md), [runtime operations](runtime-operations.md); existing scoped local administrative and audit contracts. | Enterprise SSO and KMS lifecycle, regulated retention, independent SIEM/receiver systems, multi-host HA/restore and service-level observations (AP24/AP25/AP27/AP30). |
| Deployment, usability and service capacity | [Six-platform suite](suite-release.md), [Linux container](../../deploy/README.md), actual workbench browser and package verification. | Stable #80 capacity; independent native platforms, accessibility and onboarding trials, a publicly attested candidate and production observation intervals (AP22/AP23/AP26/AP28/AP29). |

核心基础入口已实际交付并有本地或合成证据。市场成熟平台覆盖广度、
持续生产运维和独立现场证明仍须按 AP 的具体退出条件推进。

### 本轮 AP22/#80 实测 / Performance evidence

The [persisted compact directory comparison](refund-ap80-compact-directory.md)
and [sequential-tail comparison](refund-ap80-packed-tail-scale.md) each
have three predeclared fresh-HDD pairs, 20 readers × 25 tasks per arm
and 3,000 checked pages per comparison. Across both comparisons, all
6,000 new checked pages have exactly matching independent ordered witness
digests. Each physical comparison uses its own exact single
binary for both arms and frozen historical cutoffs. All samples and adverse
host conditions are retained. No corpus or timed source was modified;
the explicit maintenance ran on separately verified reference copies.
No shared decoded/checked tail reuse, preload or OS cache flush is counted
in either ordinary fresh-file comparison.

| Physical experiment | Pair 1 A/B P95 (ms) | Pair 2 A/B P95 (ms) | Pair 3 A/B P95 (ms) |
| --- | ---: | ---: | ---: |
| Optional compact directory | 131.4547 / 132.3691 | 171.7459 / 52.1252 | 703.4656 / 455.3439 |
| Optional sequential tail (both arms include compact directory and CPU change) | 1103.2169 / 229.5583 | 786.0837 / 109.5549 | 1703.2959 / 349.4369 |

The compact directory contains 20,000 task references and 1,481,128
bytes; the first preparation took 7,979.096 ms. Independent review added
original segment, range and chunk digest validation and four negative
transaction rollback fixtures. A second explicit validation-inclusive
preparation took 864.549 ms under different observed conditions, producing
the **identical physical file SHA**; 500 direct checked pages matched
with P95 107.009 ms, separately reported from cold-file runs. The original
legacy reference's read-only SHA remained
`0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`;
the independently prepared compact reference SHA is
`8bac5987f6cc5651c3a734e366ff613ab772b50149464805bc84b23532f73797`.
Independent compact full replay selected 100 against 1,000,109 observations
and agreed on complete normalized first-page
`61054a5002308599bbd272fb313f7cbad259c4b6c0b39707457f519aed2f14bc`.

The real sequential-tail maintenance on another verified closed copy
retained generation 428/base 403, 25 runs, 100 facts, 76,136 bytes; elapsed
2,888.787 ms. B SHA
`714d5d1342be9f3567947db08d1c6afce23a21f5574023460b130c939de891b3`
remained identical after all six timed files and independent touched task
3800. Its independent full replay selected 101 and checked 1,000,109
observations with ordinary/checked/normalized event page SHA
`18ffafebd4ba424bff71088dc30f12f459d4e3a825b55ced128d9d122121d1bb`.
All three original/compact/packed file hashes and metadata matched final
rechecks. The exact measured tail+CPU source
`66b6a0275585d537638cf7dcd4782079c481f944` and binary
`9a09d67ce39e389ee496be94083c1c3843767a69035fa6c92a10d3e5336907ba`
are retained as ancestors of the final archive. The independent remote
reviewer recomputed all six raw distributions, matched each frozen task
sequence and corresponding recorded ordered digest, reviewed all phase
shapes and run logs, and verified the source ancestry. The local original
and two derived databases were separately hashed and replayed by the
measurement process.

All 14 actual B tail queries verified visible packed source runs themselves;
shared tail reuse was zero. A/B cumulative scan 38,973.9762 → 400.5298 ms,
boundary 3,838.1036 → 931.6359 ms. Each B P95 improved versus its pair,
yet no tail B arm passes 100 ms. Candidate later phase shares included
evaluation 34.722%, row/graph 22.245%, complete digest 19.065%, and tail
scan just 0.488%. Host HDD background queues continued to vary, up to 29
before a copy. First source-directory cold load, ordinary block locality,
evaluation and graph/CPU allocations, independent mixed writes and a stable
measurement environment remain engineering and capacity priorities.

The [checked digest transport benchmark](refund-report-digest-stream.md)
archives 4,800 canonical digest comparisons (same process, named AB/BA
subrun groups) and 2,400 warm complete-page comparisons. Allocated bytes
for 100/1,000-row projections fell 56.5%/49.9%; warm complete-page median
decreased 6.6%/6.1%. The 428-run digest itself became slower in the median,
and other contrary observations remain visible. This is separate CPU
evidence. **The stable 100 ms #80 target remains OPEN.**

### 六平台制品 / Six source-bound suite archives

The clean local integrated commit `425f40e4275fd0fc175035c2a2351d2951ee1688` (tree
`88786ad01305b17fb6539057195d3e2b3d773e04`) produced the following six ZIPs on Windows amd64,
Go 1.27.3, with each target's first `--check-repeat` successful.
The final implementation master `75f85e1d454ecf7bf9096d73057ea70661a84ccb`
has exactly the same complete Git tree `88786ad01305b17fb6539057195d3e2b3d773e04`.
The full `git diff --exit-code` between the build commit and that precise
remote master returned zero after #445 merged. The build logs and
verification attachment retain the actual local build commit.
Windows amd64 also successfully exercised the verified extracted archive
via the actual native `--smoke` path. The five other target archives
were cross-built twice and verified on this computer; native runtime
installation on their own platforms remains an independent release gate.

| 7.4.0 suite target | Archive bytes | SHA-256 | Local execution evidence |
| --- | ---: | --- | --- |
| darwin-amd64 | 20688785 | `5b39b5e44add1f7520b835338aa0d64cfe919025d664cb6ac1e7308ae5f452e7` | Repeated cross-build |
| darwin-arm64 | 19125697 | `3d3852cb7707ab9d7902dce9a011d5cfd78b34704b8f615b3d2332cb91472e8c` | Repeated cross-build |
| linux-amd64 | 20415871 | `952f0f2d5a6eacd653f0c6eebaae8930daa45f4192e8e70a53c3e2a74d37ba4c` | Repeated cross-build |
| linux-arm64 | 18468737 | `955b600dc803031dd4a5c9af9d52d500836e392cde3c45930dfd60aa47b5aef3` | Repeated cross-build |
| windows-amd64 | 21011395 | `8c0b343e0898a0ee152b27a38c660dd4d063332b19c58a5b03b6ecc2111253f4` | Repeated build + native smoke |
| windows-arm64 | 18827420 | `c6c32551663bba4015960ca6a40333b0af9644b4bb8653403353dfe5cc158107` | Repeated cross-build |

The actual local artifacts, raw per-target build logs and verification
scripts remain at `dist/ap-swarm-next-suite-425f40e`.
The separate verifier checked the external SHA, 56 ZIP members, all 55
internal entries, the six manifest programs and actual PE/ELF/Mach-O
target headers, packaging structure, component checksums and safe archive
names. An independent read-only ZIP verifier also recomputed every outer
hash and length, 330 internal SHA-256 values and 36 actual program headers,
and read the per-target first-attempt logs. The archived [outer SHA list](benchmarks/ap-swarm-next-suite-425f40e-sha256sums.txt)
SHA-256 is `bedfd2d468b13123ca107995cdc6f9d70b682caac319365b81716840df90cee9`;
the [archive verification JSON](benchmarks/ap-swarm-next-suite-425f40e-verification.json)
SHA-256 is `1138c44d469538e5781a3fbe1f6eee84ea5b060a4c08810e5ac9d65c25f748cb`.
[Suite install guide](suite-release.md) and [Linux deployment guide](../../deploy/README.md)
remain the installation and recovery entry points. Public attested release,
all independent native target execution, upgrade/rollback and support
acceptance remain AP28 criteria.

### AP01–AP30 逐项本轮增量及剩余条件 / Exit-gate deltas

The earlier full thirty-row table remains the preceding checkpoint. Apply
the following updated evidence to its corresponding rows; the original
engineering and independent field gates remain cumulative.

| AP | Added verified portion | Remaining exit emphasis |
| --- | --- | --- |
| AP01, AP03 | #432 privately versioned historical asset receipt binding, late revisions, original receipt and v1 compatible replay. | Unified general event/finding/case projection, all cross-domain migrations, capacity and independently operated recovery. |
| AP02 | No new field authorization or source-trust proof this round. | Independent real source trust/incorporation, tenant identity lifecycle and governance evidence. |
| AP04 | #440 operations-authorized review-write readiness and fixed metadata failure response. | Wider runtime API, fleet, continuous service and independently measured capacity. |
| AP05 | #439 immutable normalized observation identity across quality corpus submissions, rejection without partial identities/support. | Independent labelled holdout, frozen denominators and actual per-class/platform acceptance. |
| AP06–AP12 | Existing limited-format asset, provider inventory, supply intake and evidence contracts remain in use. | Wider native provider/platform coverage, lifecycle, graph, standardized complete BOM and VEX/vendor evidence. |
| AP13–AP16 | Existing case, remediation and quality contracts retained; AP05 consistency also covers evidence-review evaluator. | Broader typed rule catalogue, unified case workflow, independent actual repairs and qualified external evaluation. |
| AP17–AP21 | Existing scoped execution evidence, preflight, behavior, data and incident contracts retained; no new real enforcement acceptance. | Independent customer-owned execution control points, platform-native correlation and business receipts, data lifecycle and reversible actual incident response. |
| AP22 | #438/#442/#445 physical compact directory, streaming digest, sequential tail, 6,000 checked new-file pages and independent replays. | Stable #80 100 ms not achieved; source header/base-block locality, evaluation/graph/digest, device stability, mixed writes and cross-platform capacity. |
| AP23, AP26 | #428/#435 optional bilingual historical local offset and original exact UTC with no request changes, captured zone refresh on reconnect; actual Chromium checks. [#447](https://github.com/Coff0xc/catchclaw/pull/447) adds a shared locally hosted CatchClaw interface across both workbenches, the offline case viewer and reports, responsive light/dark layouts, keyboard page search, progress from real state and reduced-motion support. The subsequent studio redesign adds the real case distribution and interactive metric filters, measured exercise tracks, collapsible navigation, authorized case preview drawer, state-confirmation feedback, and unified evidence report layouts. Real synthetic browser and report fixtures continue to verify the existing product contracts. | Integrated case workflow, independent new-user onboarding, native assistive technology and broader language/locale qualification. |
| AP24 | #440 current authorized operations report; no independent enterprise identity onboarding. | Enterprise SSO lifecycle, enterprise directory/region isolation, revocation and governed retention. |
| AP25, AP27 | #431 optional independent delivery continuity anchor in actual restore; rejection before publication and original receipt readback. #440 keeps read readiness during audit exhaustion. | Independent receiver systems, separate-host backup/restore/failover, RPO/RTO, conflict reconciliation and actual service capacity. |
| AP28 | Six source-built archives with repeat checks, archive verification and Windows amd64 native installation smoke. | New public attested candidate and independent native installs/support. |
| AP29 / #43 | Local implementation work may support pilot preparation; no new real customer evidence. | Named and written S2 read-only authorization, two independent authoritative original sources, 20 real labelled/adjudicated pairs and original timings, 30-day continuous post-closure observation. |
| AP30 | #431/#440 operator restore and write-readiness evidence. | Independent deployment tiers, sustained observation/availability/support, incident recovery, regulated operations. |

No synthetic run is counted toward real field acceptance. #43 and #80
remain OPEN, and no parent AP01–AP30 exit checkbox is set complete by
the delivered local slices. The next engineering priority is the
independent source-header/ordinary base-block physical locality and
CPU/GC profile for #80, retaining the frozen input and separate mixed-write
and stable-host tests, followed by the common event/finding/case data
foundation, authoritative native asset lifecycle/BOM and enterprise
workflow integration. Independently operated SSO, HA, receiving systems,
labelled holdout, native accessibility and public release remain their
own external conditions.

## 2026-12-29 Swarm continuation / 本轮独立增量验收

The preceding checkpoint remains the historical record. This round uses the exact starting master `add64c0b2927222b1b67969f005a1872ca11978f`. All four applicable starting-master workflows completed successfully. Separate worktrees retained the source identity, synthetic measurement, product checks and corrective review independently. The new results below apply to the preceding thirty-row exit register. A completed local engineering slice and an externally accepted parent exit are distinct conditions.

### Product engineering and evidence / 已验证产品入口与证据

| AP | PR / implementation | Verified local evidence |
| --- | --- | --- |
| AP01/AP03 | [#452](https://github.com/Coff0xc/catchclaw/pull/452), final head `94c872a052a38743d442325c36dbdcd164cf28ee`, merged `bbdc5f38aecd001806751e32b34231b5063600fc`, 17/17 checks. | Versioned case history at the actual classic workbench and scoped HTTP entry. Pin a real admitted publication revision and both historical cutoffs; original artifact receipts require the original-evidence role. Independent review corrected exact supplier/component advisory basis and invalid revision use. Six focused regressions, full workbench/risk/ledger, CLI compatibility, vet and 45 actual Chromium layouts, including narrow-screen and viewer permission. [Case lifecycle](case-lifecycle.md), [regression evidence](benchmarks/ap-case-projection-regression.txt), [browser evidence](benchmarks/ap-case-projection-browser-core.json). |
| AP04/AP25/AP30 | [#453](https://github.com/Coff0xc/catchclaw/pull/453), final head `5a665845c87a087a5f856cad1360b1a209b68042`, merged `3c44f4c345d7f67a2c0691e6c0c23c8c3339ef39`, 17/17 checks. | Existing runtime durable feed and control operations verify the opened instance binding; readiness rechecks current configuration and request context before publication. Three actual synthetic negative-control groups reproduced prior false readiness/acceptance, then passed with the fix, including missing, malformed, foreign binding and configuration races. Full livefeed, runtime API, runtime CLI and vet passed; original receipts and legitimate bounded capacity semantics remain verified. [Operations entry](runtime-operations.md). |
| AP07/AP09/AP03 | [#457](https://github.com/Coff0xc/catchclaw/pull/457), final head `bc8367d7060b545c35bef24e5d3d448f569dcea7`, merged `cff05bcf4a01d6e962f5226bd0a88ba365cbbc2b`, 17/17 checks. | Actual scoped asset history HTTP entry and Runtime Assets row interaction use the existing stable asset identity, current instance and authorization, historical cutoffs and a bounded continuation pinned to its original generation/configuration. Independent review led to cursor context binding, legacy Unicode/long identity coverage and source-head receipt bound checks. 270 original-receipt versions were replayed across restart; actual HTTP, five Go packages, Node 11/11, vet and actual Chromium 10 synthetic plus 3 field-fixture checkpoints passed after correction. The independent final reviewer reran four livefeed tests (0.963 s) and the HTTP test (0.321 s), including a true residual receipt after source-head rollback and unchanged original receipt SHA. [Asset history entry](runtime-assets.md), [index contract](runtime-asset-index.md), [focused evidence](benchmarks/ap09-asset-history-focused.txt), [browser evidence](benchmarks/ap09-asset-history-browser.txt). |
| AP22 / #80 | [#450](https://github.com/Coff0xc/catchclaw/pull/450), head `fe1f1ff7e323c90194bda8ce1d2996dea95e0ca6`, merged `feb9ea7d32e03d2d7d9ce0c047b7c110db434dbf`, 17/17; [#451](https://github.com/Coff0xc/catchclaw/pull/451), head `fced4cfcedab44115bb9c6ef559be5b11436935b`, merged `258b0f3be015c86e6917cf1d8a99774e190d91c8`, 17/17; [#454](https://github.com/Coff0xc/catchclaw/pull/454), head `d67c97057134e16e5a9169f3d5e71e554b9ecb9f`, merged `2a91df88406ce0dc717f2a53d331fbf03d736e49`, 17/17. | Explicit checked physical base maintenance and independent query-local evaluation allocations. The first 3,000-page fresh-file comparison was exact; candidate P95 888.7176, 34.9000 and 59.1651 ms, including a failed arm. The 35 segments, 71,513,865 bytes, 1,440-byte directory and preserved packed tail were independently validated. [Complete first-round evidence](refund-ap80-base-cpu-scale.md). |
| AP22 / #80 | [#455](https://github.com/Coff0xc/catchclaw/pull/455), final head `94a0c9d344a78a8aa16f323e6ae3a1646afc2ed3`, merged `15dc2ac747ab799de5b41406dbd9a8c907e264f5`, 17/17 checks. | Ordinary per-query relation scratch preserves exact original digests, long identifiers, historical scope, conflict handling and error text. Two small-fixture sizes showed about 13.5% fewer allocation objects across 800 checked operations and 12 exact full-replay pairs; latency variation remains archived. The independent same-physical-reference million-observation trial achieved three of three candidate P95 below 100 ms. [Small-fixture evidence](refund-ap80-row-scratch-next.md), [complete second-round evidence](refund-ap80-row-scale.md). |
| AP29 / #43 | [#456](https://github.com/Coff0xc/catchclaw/pull/456), final head `0d237de5c30bb5990081f243cb30dd5aa234316e`, merged `fb60c6d4fa2441cc58ddb55167d2caf8f204a2c0`, 17/17 checks. | The legacy metadata comparison keeps all offline metrics and now retains the scoped original-receipt replay gate for the field class. A synthetic 20-pair negative control reproduced the former empty requirements; actual synthetic and partial scoped native comparisons remain pending, and existing valid renewal and CLI semantics are preserved. Full pilot and CLI, CRM regressions, vet, plus independent five focused tests and pilot package passed. [Acceptance boundary and evidence](pilot-field-metadata-boundary.md). Customer authorization and real independent evidence remain external requirements. |

### AP22 measured subcondition / #80 性能子条件

The same generation-428 prepared physical reference retained SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`. The second comparison uses the same closed source in both arms, with ordinary row-relation scratch reuse as the new application change. All 3,000 frozen tasks retained their exact ordered checked page hashes. Each arm used 20 independent readers × 25 distinct tasks, fixed dual cutoffs, verified base and compact directory, checked sequential tail, and an exclusive new flushed copy. No timed input was pre-read or reused. Exact source, binary identities and raw phase timings are recorded by [#455](https://github.com/Coff0xc/catchclaw/pull/455).

| Pair | Prior ordinary P95 (ms) | Row candidate P95 (ms) | Candidate above 100 ms individual requests |
| --- | ---: | ---: | ---: |
| 1 | 103.7096 | 38.1351 | 20 |
| 2 | 34.1583 | 41.1176 | 0 |
| 3 | 22.3649 | 25.2888 | 20 |

All three candidate P95 measurements meet the measured 100 ms target for this repeated historical workload. Both previous unfavorable experiments and the two slightly higher candidate P95 comparisons are preserved. The candidate's first-group P95 still reached 736.7511 ms in pair 1. The independent task-3800 replay selected 101 observations of the frozen 1,000,109, with all checked and normalized event witnesses matching. All three retained physical-file SHA-256 values matched after both series; the original frozen digest remains `0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`.

The measured P95 subcondition is achieved in this three-pair test. Initial burst, stable-hardware repetition, continuous mixed-write workload, broader graph/runtime capacity and cross-platform operational limits remain under #80. A possible authoritative-source header locality change was designed separately and retained as an unimplemented draft; it is outside this measured product and exit evidence.

### Six-platform source-bound artifacts / 六平台制品

The clean local candidate implementation source `4eebaaccc70ef2c9ca1f5d4a109f4d556c12711a`, tree `4d286d85f51d51779726ca150c53d426d41d0acc`, built all six source archives on Windows amd64 with Go 1.27.3. The build retained separate first-attempt logs and required `--check-repeat` for every target and actual extracted-archive `--smoke` for Windows amd64. The independent verification checked each external SHA-256, 55 internal entries and six manifest program identities and platform headers per ZIP (330 internal hashes and 36 program headers in total). The source also independently passed 11 complete integrated Go packages covering runtime, classic workbench, asset graph, checked refund stream, verification and pilot commands, plus all 16 JavaScript history/runtime contracts. [Go regression](benchmarks/ap-swarm-next-suite-4eebaac-integrated-go-regression.txt) · [JavaScript regression](benchmarks/ap-swarm-next-suite-4eebaac-integrated-js-regression.txt).

After #457 merged, the exact remote implementation master `cff05bcf4a01d6e962f5226bd0a88ba365cbbc2b` has the identical complete Git tree `4d286d85f51d51779726ca150c53d426d41d0acc`. The full `git diff --exit-code` returned zero and the local package-source worktree remained clean; see the [source binding record](benchmarks/ap-swarm-next-suite-4eebaac-source-checks.txt). Every one of the eight implementation/evidence PRs #450–#457 recorded all 17 applicable checks successful on the final respective head before merging. The five exact implementation-master workflows are the report merge gate: [CI](https://github.com/Coff0xc/catchclaw/actions/runs/52428262159), [Workbench packages](https://github.com/Coff0xc/catchclaw/actions/runs/52428262285), [CodeQL](https://github.com/Coff0xc/catchclaw/actions/runs/52428262150), [Independent offline review](https://github.com/Coff0xc/catchclaw/actions/runs/52428262147) and [Defensive suite container](https://github.com/Coff0xc/catchclaw/actions/runs/52428262101).

| Target | ZIP bytes | SHA-256 | Local acceptance |
| --- | ---: | --- | --- |
| darwin-amd64 | 20,943,665 | `f5833854395ca9ee4cab3d600ddb10610fd045e6fdd7d6f7aaaac7a99036b4e1` | Repeated cross-build |
| darwin-arm64 | 19,378,141 | `1dbc052b3347c4428ef098fccd67e281eb17d0bbd5a00a5221a2df1c5a33a421` | Repeated cross-build |
| linux-amd64 | 20,685,706 | `5f0f4271b431a0b06134621a77c2510ecf32c8b743724c22dcb2ff005422de1e` | Repeated cross-build |
| linux-arm64 | 18,724,784 | `2650c9240d092730efc4471d09c996c02cac4b7a86485bfaabddd21663c507f8` | Repeated cross-build |
| windows-amd64 | 21,273,525 | `e52df4cbc49b9988adc32fe7dfe4c2e719243e0fe52267c8d2766ec187aed4e2` | Repeated build and native extracted archive smoke |
| windows-arm64 | 19,105,085 | `b29f7b50c2964d19734166fd19560b738591b17b0f1fc4377a628b3bdc99124b` | Repeated cross-build |

Local artifacts and original per-target logs, build script and independent verifier are retained in `dist/ap-swarm-next-suite-4eebaac`. The [outer checksum list](benchmarks/ap-swarm-next-suite-4eebaac-sha256sums.txt) has SHA-256 `e1d19f468ca906da84391418db67d95830e4db08a22925eb7c768acf2850b1ea`, and the [independent archive verification JSON](benchmarks/ap-swarm-next-suite-4eebaac-verification.json) has SHA-256 `92e5e12948b29a2c91d2f71f70420d979a51e194b8ad81fdfa924dc05b2e8ca9`. The installation and [deployment guide](../../deploy/README.md) remain the supported product entry points. Formal public attestation, independent execution on all native targets, upgrade/rollback and support qualification are separate AP28 conditions.

### Remaining exit register / 逐项剩余退出条件

| AP | Current local portion | Remaining gate |
| --- | --- | --- |
| AP01/AP03 | #452 extends receipt-bound evidence to exact two-clock case projection. | Unified cross-domain event/finding/case and remediation/delivery materialization, legacy migrations, independent capacity and recovery. |
| AP02 | Existing authorized-source and immutable evidence contracts; local checks remain in use. | Independent approved sources, real tenant/directory lifecycle and governed ingestion. |
| AP04 | #453 durable instance binding and readiness consistency. | Wider runtime/provider coverage, separate fleet, independently measured continuous capacity and operations. |
| AP05 | #439 immutable observation identity and earlier quality gate. | Independent labelled holdout, frozen per-class/platform denominators, qualified evaluation. |
| AP06–AP08, AP10–AP12 | Existing versioned local assets, provider inventory and supply-chain ingestion evidence; source-local history contracts support the asset foundation. | Wider native platform lifecycle, complete standardized BOM/VEX, vendor evidence and coverage denominators. |
| AP09 | #457 adds actual source-local version history, exact scoped identity, dual clocks, bounded continuation and current receipt-head verification. | Real independent lifecycle/ownership facts, cross-source consolidation, wider native platform/graph coverage and capacity/HA acceptance. |
| AP13–AP16 | Existing bounded risk, case, review and remediation data contracts, extended historical case projection. | Broader typed rule catalogue, cross-domain workflow, qualified independent results and authorized repair/closure receipts. |
| AP17–AP21 | Existing scoped verification evidence, behavior, data and incident contracts. | Customer-owned control points, actual authorized local/platform evidence, business receipts and independently observed effects. |
| AP22 | Two independent new-file series (6,000 newly checked pages) and two full replays. Latest three-candidate P95 subcondition meets 100 ms. | Initial burst, controlled stable environment, mixed writes, broader and sustained cross-platform limits; #80 remains OPEN. |
| AP23/AP26 | Existing bilingual workbench UI and prior browser regressions; #452 adds accessible historical-case controls and 45 actual browser layouts. | Independent users, assisted onboarding, native assistive technology and regional/language qualification. |
| AP24 | Existing scoped access, review audit and local authorization checks. | Real enterprise SSO/directory, revocation, tenant/region isolation and governed retention. |
| AP25/AP27 | #453 strengthens local instance-bound availability and retains previous independent delivery anchor. | Separate-host backup/restore/failover, actual RPO/RTO, delivery receivers and reconciliation. |
| AP28 | Six renewed source-bound archives, first-attempt repeated builds, 330 independently verified internal hashes and Windows amd64 native verification from this round. | Public attested candidate, all independent native target installs, upgrade/rollback and support. |
| AP29/#43 | #456 preserves offline metrics while enforcing the scoped original receipt replay condition. | Named customer, written authorized S2 scope, two independent authoritative original sources, 20 real independently labelled and adjudicated pairs with timings, at least 30 days continuous post-closure observation. |
| AP30 | #453 runtime durable identity and coarse readiness; previous restore and audit capacity evidence. | Independently operated deployment tiers, continuous observation, availability/support targets, incident and regulated operations. |

#28, #333, #80, #43 and #334–#338 retain their individual OPEN parent conditions. This increment counts synthetic checks exclusively as local engineering evidence. No parent AP01–AP30 exit is asserted complete solely from these slices. The next #80 work can focus on first-query visibility/source-header locality, workload stability and mixed writes without changing the archived three-pair result.

## Reproduction and independent gates

```sh
go -C go test -mod=readonly ./internal/enterprise/... ./cmd/catchclaw-runtime ./cmd/catchclaw-runtime-connector ./cmd/catchclaw-workbench ./cmd/catchclaw-quality ./cmd/catchclaw-supply-review ./cmd/catchclaw-perimeter-review ./cmd/pilot-report ./cmd/package-workbench
go -C go vet ./internal/enterprise/livefeed ./internal/enterprise/runtimeapi ./internal/enterprise/runtimeconnector ./internal/enterprise/crossplatform
go -C go test -mod=readonly -count=1 -v -run '^TestRefund(AP80PhaseBreakdownEvidence|AP80DirectoryEvidence|CanonicalScaleEvidence|AP80CompactEvidence|AP80TailPackEvidence|AP80BaseCPUEvidence|AP80RowScaleEvidence)$' ./internal/cli
node --test go/internal/enterprise/runtimeweb/testdata/runtime-test.mjs scripts/workbench-history.test.mjs
```

Use the environment switches documented in the [runtime browser guide](runtime-workbench.md), [asset measurement](runtime-asset-index.md), and [suite guide](suite-release.md) for actual-browser, paired timing and native install verification. Retain #43 customer-approved source evidence and #80 frozen historical tasks separately. No field record or independent holdout can be generated from these synthetic fixtures.
