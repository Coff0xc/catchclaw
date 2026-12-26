# Critical decision text / 关键决策文本核对

[English](#english) · [中文](#中文) · [Reproduce / 复现](#reproduce)

## English

The [embedded baseline](../../go/internal/i18n/review.json) binds the decision text used by `catchclaw localize` to catalog `s1-1`. Its status, `technical_baseline`, records a repository-level technical check. It makes **no claim of human translation review**, regional approval or field validation.

The [renderer](../../go/internal/i18n/review.go) checks seven message keys, including five that depend on counts, and four release labels. English has 12 template forms and four labels. Simplified Chinese has seven forms and four labels. The baseline therefore has 27 independently addressable entries.

| Machine value | English | 简体中文 |
| --- | --- | --- |
| `accept` | Accepted | 接受 |
| `hold` | On hold | 暂缓 |
| `reject` | Rejected | 拒绝 |
| `insufficient_evidence` | Insufficient evidence | 证据不足 |

### How the check works

- A record identifies its language, message key, form and, for labels, the exact machine outcome. It pins the text, status and catalog version. Each Chinese entry also pins the English source. Its single plural form covers both English forms. Changing either English source invalidates the translation.
- The baseline is embedded at build time, independently of [English](../../go/internal/i18n/locales/en/messages.json) and [Simplified Chinese](../../go/internal/i18n/locales/zh-Hans/messages.json) display catalogs. No input field can register new wording. A missing, expired, malformed or altered English source stops rendering. No partial display is written.
- The outcome label and its surrounding sentence are selected together. A failed Chinese check discards both and renders the complete trusted English message from the original machine values, including the English plural and number format. Other valid messages in the same document keep their own language.
- Catalog version equality determines expiry. No wall-clock comparison is involved. `en-XA` and `ar-XB` exercise long strings and right-to-left layout using checked English text. They carry their own display language and direction. They do not establish support for another production language.
- Machine codes, original values, unknown extensions and numeric precision stay in `facts`. Display values replace unsafe control characters and isolate mixed right-to-left text. Duplicate JSON fields, case aliases of decision fields, unknown outcomes and contradictory facts are rejected.

### Compatibility and maintenance

Existing plain text and `--json` output retain their fields. Text fallback diagnostics go to stderr. Each JSON message has `text`, `language`, `direction` and, when relevant, `fallback`. Use `--json --review` to add `translation_review`, aligned by message index. It identifies the actual catalog, version, basis, plural form, outcome code if present and the fallback part. The latter can be `language`, `template` or `outcome_label`. Rejected wording is never echoed in this metadata.

To change decision wording, update the catalog and compare the affected template, parameters, both count forms and outcome label against the intended machine decision. Change `CatalogVersion` for a new catalog release. Keep each English baseline entry current. Update a translation's source, text, status and version only after checking that exact wording. Leave unchecked translations absent or pending. Never bulk-stamp existing translations with a new version. The baseline is a code-review boundary. Someone able to replace both catalogs and the embedded baseline can change that boundary.

## 中文

[库内核对基线](../../go/internal/i18n/review.json) 固定了 `catchclaw localize` 使用的 `s1-1` 目录内容。`technical_baseline` 仅表示通过仓库技术核对，**没有人工翻译审核、地区审批或客户现场验证的含义**。

[渲染器](../../go/internal/i18n/review.go) 校验七个消息键，其中五个涉及计数，另有四个发布结论标签。英文共十二个模板形式和四个标签，简中共七个模板形式和四个标签，合计二十七条可分别核对的记录。

### 核对与回退

- 记录的身份由语言、消息键、形式和对应的机器结论代码组成。每条记录固定正文、状态及目录版本。简中条目还固定英文原文。简中单一复数形式同时绑定英文单数与其他数量两种写法。任一原文变化都会使对应译文失效。
- 基线与[英文目录](../../go/internal/i18n/locales/en/messages.json)、[简中目录](../../go/internal/i18n/locales/zh-Hans/messages.json) 分开内置，输入文件不能登记文案。若默认英文原文缺失、过期、异常或被改写，则拒绝渲染，不输出部分结果。
- 发布结论的标签和句子一起选择。任一中文部分失效，就从原始机器参数重新排出完整可信英文，包括英文的单复数与数字格式。同一文件里未受影响的其他消息仍可正常使用简中。
- 核对记录须与目录版本完全一致，过期判断不依赖系统时钟。`en-XA`、`ar-XB` 基于通过核对的英文，分别测试长文本和从右到左排版。它们显示各自的语言和方向，仅用于布局验证。
- `facts` 保留机器代码、原始值、未知扩展及数字精度。显示层替换不安全的控制符，并隔离双向混排字符。重复 JSON 字段、决策字段大小写歧义、未知结论及互相矛盾的事实会被拒绝。

### 旧读者与维护

原有文本和 `--json` 字段保持不变。文本模式将回退原因送到标准错误流。JSON 中每条消息保留 `text`、`language`、`direction` 和必要时的 `fallback`。增加 `--json --review` 后才输出与消息逐条对齐的 `translation_review`。该数组记录实际目录、版本、核对依据、形式、可选结论代码以及回退发生在语言选择、模板还是结论标签。元数据不回显失效文案。

调整关键措辞时，应逐项核对模板、参数、两种英文数量形式以及标签与机器结论的对应关系。发布新目录时更新 `CatalogVersion`，保证英文记录齐全。只有完成对应技术核对后才同步译文的来源、正文、状态和版本。未核对的译文保留为空缺或待核对，不能批量刷新旧译文的版本。基线依赖代码评审保护，能同时替换目录和内置基线的人可以更改该边界。

## Reproduce

Run from the repository root with Go 1.27.5. These commands operate on public synthetic decision facts. The tests use in-memory catalogs to exercise missing, expired and changed terms without changing the shipped translations.

从仓库根目录执行，使用 Go 1.27.5 和公开合成决策事实。测试仅修改内存中的目录，覆盖缺少、过期和变更等情况，发布目录不受影响。

```bash
cd go
go test -count=3 -shuffle=on -cover ./internal/i18n
go test -count=3 -shuffle=on -run '^TestLocalize' ./internal/cli
go vet ./internal/i18n ./internal/cli
go run . localize --lang zh-Hans --json ../examples/acceptance/decision-facts.json
go run . localize --lang zh-Hans --json --review ../examples/acceptance/decision-facts.json
go run . localize --lang zh-Hant-HK --json --review ../examples/acceptance/decision-facts.json
go run . localize --lang ar-XB --json --review ../examples/acceptance/decision-facts.json
```

| Request / 请求 | Display / 显示 | Direction / 方向 | Fallback / 回退 |
| --- | --- | --- | --- |
| `en-US` | `en` | ltr | — |
| `zh-Hans` | `zh-Hans` | ltr | — |
| `zh-Hant-HK` | `en` | ltr | `unsupported_language` |
| `not_a_language!` | `en` | ltr | `invalid_language` |
| `en-XA` | `en-XA` | ltr | — |
| `ar-XB` | `ar-XB` | rtl | — |

| Failed check / 核对失败 | Fallback / 回退原因 |
| --- | --- |
| Missing catalog text or label / 正文或标签缺少 | `missing_translation` |
| Missing, duplicate or pending record / 记录缺少、重复或待核对 | `unreviewed_translation` |
| Wrong catalog version / 目录版本不匹配 | `expired_translation` |
| Changed wording or source / 译文或来源变化 | `changed_translation` |
| Malformed translation, placeholder or control text / 格式、占位符或控制符异常 | `invalid_translation` |

On Windows amd64, all six CLI requests returned four messages each. The default and opt-in views preserved the same facts and display rows. The tests exercised six failure conditions across all 11 Chinese entries and rejected altered, unreviewed or expired English for five language selections across all 16 English entries. The i18n package reached 93.2% statement coverage.

Windows amd64 实测六种语言请求均返回四条消息。旧 JSON 与可选核对视图的机器事实和显示内容一致。十一条简中记录分别覆盖六类失效条件，十六条英文记录分别在五种语言请求下覆盖改写、未核对和过期拒绝。i18n 包语句覆盖率为 93.2%。
