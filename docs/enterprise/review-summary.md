# 离线门禁摘要 · Offline review summary

[K-F2 / #150](https://github.com/Coff0xc/catchclaw/issues/150) 帮助评审人回答一个问题。候选的证据满足策略时，是否仍有未解决的异议或变化阻止通过？先看 `final` 和 `reasons`，再用 `impacted[].number` 对照签名候选中 `claims` 的一基序号，在受控环境检查原始回执。

## 本机复现

在仓库的 `go/` 目录、已有本机 Go 工具链及模块缓存的环境下执行。第二条测试使用独立临时目录，禁用依赖下载，编译两个程序，生成临时签名材料，并使用 [仓库合成样例](../../examples/acceptance/) 运行实际命令。测试结束自动清理。

```sh
go test ./cmd/review-summary ./internal/enterprise/reviewsummary
go test -tags reviewintegration -count=1 -v -run '^TestLocalNativeWorkflow$' ./cmd/review-summary
```

已有本地签名材料时，可以单独编译命令保留退出码。以下示例假定 `$review` 指向操作员控制的只读输入目录，公钥通过独立可信途径提供。示例含一份签名异议，无异议时一并省略 `--challenge` 和 `--reviewer-trust`。

```sh
set -eu
work=$(mktemp -d)
go build -trimpath -o "$work/review-summary" ./cmd/review-summary
status=0
"$work/review-summary" --profile "$review/candidate.profile.json" \
  --trust "$review/publisher-public.pem" \
  --challenge "$review/objection.json" --reviewer-trust "$review/reviewer-public.pem" \
  --markdown-out "$work/summary.md" > "$work/summary.json" || status=$?
printf 'exit %s\n' "$status"
```

| 退出码 | 含义 |
| --- | --- |
| 0 | 复算后 `final=accept`。帮助参数 `--help` 单独打印用法 |
| 2 | 已生成摘要，最终为 `reject`、`hold` 或 `insufficient_evidence` |
| 1 | 输入、信任、复算或输出失败。停止消费本轮文件，不回退到旧结论 |

输出目录应隔离。`--markdown-out` 仅创建新文件，已有文件会报错。诊断使用固定文案，避免输出不可信的文件名、错误或材料正文。机器结果位于标准输出，结构版本为 `catchclaw.review-summary/v1`。

## 两种复核范围

- `local_signed` 要求显式发布者公钥，验证签名、档案和回执完整性、策略摘要及逐项结果，复算覆盖和候选结论。异议须通过显式复核公钥验证并绑定档案、检查项和回执摘要。额外信任键与异议可以重复传参。可信密钥的来源与角色分离由操作员管理。这个范围没有核验发布授权、基线或外部证据全集。
- `strict_inputs` 额外提供 `--strict --authorization FILE --plan FILE --baseline FILE --bundle FILE` 和原计划实际使用的 `--overlay FILE`。全部公钥经重复的 `--trust` 提供。沿用 `ReleaseAuthorization.CheckReleaseInputs` 核对授权、有效期和固定输入，再用 `drift.Compare` 对照基线。缺失或过期材料不会降级到普通模式。
- 两种模式调用现有 `acceptance.Gate`，从 `Final.Outcome` 确定最终状态。候选值来自 `AcceptanceDecision.Outcome`。程序拒绝将现成的门禁报告、提案或一段 Markdown 当作签名档案。只对已给出的回执和异议进行复算，无法证明未提供的异议不存在，也不重新执行现场检查。摘要没有部署授权效力。

输入应为隔离目录中的本机常规文件。档案、基线和计划每个最多 16 MiB，证据包至多 64 MiB，授权和覆盖配置各 1 MiB，单份异议 128 KiB，单把公钥 16 KiB。每组公钥至多 32 把，每份档案至多 2,048 个检查项，候选内含和外附异议合计至多 64 份。文件、时钟与信任材料由调用环境保护。

## 输出与证据定位

JSON 最多 64 KiB，Markdown 最多 16 KiB。两者由同一次复算生成。只输出固定枚举、计数、布尔值、检查序号与预设动作，不回显自由文本、身份、原始检查 ID、签名、哈希、对话、路径或外链。相同输入、有效期内且判定相同的运行可逐字节对照。

- `counts.missing` 统计证据状态缺失的项。`counts.needs_evidence` 包括缺批准、缺固定版本、缺本地验证等需要补证的项。冲突另计为 `conflicted`。
- `counts.scope_blockers` 统计无法归到候选单项的阻断规则。`impacted` 先列阻断项，再优先补证项，组内按原序号排列。最多显示 32 项，`counts.omitted` 保留余量，汇总按全集计算。
- `review_signed_challenge` 提示回看签名异议，`reproduce_locally` 提示复现受支持的结果，`resolve_conflict` 提示协调矛盾来源。所有动作均为人工跟进建议。

## CI 验收

[原 CI 工作流](../../.github/workflows/ci.yml) 保持 `contents: read`，不写远端 Issue 或 PR。合成回归复用既有统计门禁，比较原生 `accept gate` 的事实或门禁结果与摘要的独立复算。仅把明确标注为合成反例的固定文案及脱敏 Markdown 追加到 [GitHub Actions 任务摘要](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#adding-a-job-summary)。这些断言用于验证程序行为，原有发布检查仍需单独通过。

| 合成输入 | 候选 | 最终 | 退出码 |
| --- | --- | --- | --- |
| statistical | accept | accept | 0 |
| statistical 加独立签名异议 | accept | hold | 2 |
| vulnerable | reject | reject | 2 |
| benign | insufficient_evidence | insufficient_evidence | 2 |
| contradicted | hold | hold | 2 |

异议样例要求 `verified`，原回执只达到 `supported`。工作流要求两条命令都返回 2，首项阻断且包含 `unresolved_signed_challenge`，导出中不得出现临时目录、复核人或原检查 ID。CI 成功表明反例确实挂起。

## Reviewer quick guide

Run both Go tests above from `go/`. For an already signed profile, supply independently pinned public keys. Read `final` first, then locate affected checks by their one-based position in the candidate. A candidate can pass while an unresolved signed objection keeps the final gate on hold. Exit 2 means a completed non-passing review. Exit 1 means the result is unusable. The local mode covers only supplied signed records. Strict mode also checks pinned release inputs and baseline drift. Neither mode grants deployment authority or posts a remote comment.
