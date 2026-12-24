# 模型制品来源复核 · Model provenance review

同名模型从不同来源进入企业后，如何判断两份清单指向同一制品、厂商声明适用于哪个版本，以及构建来源是否有独立依据？本地复核按已批准的部署绑定逐项给出结论。[K-B1 到 K-B6](capabilities.md#group-b) · [输入定义](../../go/internal/enterprise/provenance/types.go) · [复核规则](../../go/internal/enterprise/provenance/evaluate.go)

在工作台的 **模型来源** 页面加载样例，先检查六项结果，再查看训练与评测数据集、构建材料和按版本列出的厂商声明。使用“构建者未获批”验证有效签名仍需独立核查来源。“当前版本受影响”会展示一项风险，“厂商声明冲突”则要求补证。对照不会影响当前材料。命令行可用 `go run ./cmd/catchclaw-workbench --analyze provenance` 输出模板，加 `--input FILE` 重算。

In **Model provenance**, load the example and expand the subject, dataset, inventory and vendor tables. Compare a valid receipt from an unapproved builder, conflicting vendor statements and an affected release. The six checks describe the supplied documents at a fixed cutoff. They provide no assurance about unlisted dependencies or a live service.

## 复现

在 `go/` 目录运行。测试只读本地元数据，Go 工具链和项目现有依赖已就绪后可断网执行。

```sh
go test -v -run '^TestSPDX23PublicMavenExample$' ./pkg/catchclaw/acceptance
go test -v -run '^Test(CompleteProjection|Scenarios|Cutoffs)$' ./internal/enterprise/provenance
go test -shuffle=on -count=10 -cover ./pkg/catchclaw/acceptance ./internal/enterprise/provenance
go vet ./pkg/catchclaw/acceptance ./internal/enterprise/provenance
```

`provenance.Sample()` 返回已组装的合成输入，`Scenario(name)` 切换命名对照，`Evaluate(raw)` 复算 `catchclaw.provenance/v1`。部署使用 `example-enterprise / eu-demo / prod-sim` 的 `underwriting-live`，依赖槽位 `score-model`，绑定 `bind-model-17`，实际修订 `deployment-r17`。目标是 `pkg:generic/atelier/credit-assist@2.0.0` 与一个明确的 SHA256。

默认样例核对一个 SPDX 包、一个模型、两个独立数据集和一个 Syft 文件。两个 in-toto 主体中只有一个匹配制品摘要。三条产品状态中，1.0.0 受影响，2.0.0 与 2.1.0 声明已修复。只有 2.0.0 参与当前部署的厂商状态判断。六项比较通过时，表示这些合成证据满足本地检查条件。上线批准、部署层面的实际生效、业务复测和案件关单各有独立流程。

### 反例和预期

| 输入 | 复核结果 |
| --- | --- |
| `missing-version` | 数据集引用保留，缺失版本不推定已固定。K-B2、K-B6 挂起。 |
| `alias-conflict` | 相同包标识和摘要对应了不同名称。保留各别名与来源，K-B3、K-B6 挂起。 |
| `foreign-version` | Syft 对应另一个同名版本。清单保留两个制品，不跨版本补证，K-B3、K-B6 挂起。 |
| `other-subject` | 主体名称相同但摘要不同。K-B4、K-B6 挂起。 |
| `missing-statement` / `unknown-predicate` | 缺少声明或无法解释谓词。K-B4、K-B6 挂起。后者仍有一个摘要匹配，保留原文供人工复查。 |
| `vex-conflict` | 同一发布方、公告和当前版本同时出现两种状态。四条声明都展示，K-B5 单独挂起。 |
| `affected` | 厂商声明当前版本受影响。K-B5 提醒负责人核对实际部署，其他五项保持原结论。 |
| `scope-mismatch` | 已签证明属于另一个绑定。K-B6 挂起，错误绑定的证明引用不进入当前证据列表。 |
| `missing-proof` / `untrusted-key` / `tampered` / `expired-proof` | 缺证明、未知签名者、签后改动、达到到期时刻。K-B6 分别给出不同原因。 |
| `untrusted-builder` / `other-process` / `missing-material` | 证明签名有效，构建者、生成过程或材料不符合批准条件。K-B6 仍挂起。 |

## 实际支持范围

这些是新增的严格导入入口。原有 `ParseBOM`、报告导入、CLI、签名库、通用门禁与旧拼写兼容路径原样保留。通用资产映射仍负责单一来源的清单和直接依赖。此复核单独要求模型卡引用、用途声明、精确版本与独立签名证明。未添加第三方运行时或外部连接器。

| 项 | 读取并比较 | 证据上限 |
| --- | --- | --- |
| K-B1 · `ParseSPDX23` | [SPDX 2.3 JSON 包字段](https://spdx.github.io/spdx-spec/v2.3/package-information/)，沿用原 `ParseBOM` 的包投影。保留逐包标识、版本及唯一 SHA1、SHA256。 | 只有明确的 SHA256 可用于制品绑定。文件级元数据、许可文字及依赖关系不提供身份或许可裁决。 |
| K-B2 · `ParseModelBOM16` | [CycloneDX 1.6 JSON](https://github.com/CycloneDX/specification/blob/0bd48c88d1b1877c7a3536252e06893850763190/schema/bom-1.6.schema.json)，单一 `machine-learning-model`，`modelCard.modelParameters.datasets[].ref` 直接指向 `data` 组件。 | `catchclaw.dataset.purpose` 是本地约定。分别要求 `training` 与 `evaluation`，独立摘要和明确版本。数组顺序、普通依赖边及组件名称均不能代替用途证据。未覆盖内嵌数据集、外部 BOM 链接或递归引用。 |
| K-B3 · `ParseSyft16` | [Syft JSON 16.1.13](https://github.com/anchore/syft/blob/fa02ff2d26e5a382ab49d69b5315b18752d0a06f/schema/json/schema-latest.json) 文件型合成子集，显式 `contains` 关系将包 ID 绑定到单个文件 ID 和 SHA256。 | 只接受扁平文件标签、空位置、许可、语言和 CPE 数组对应的窄配置。路径不打开。按带发布方及数字版本的 `pkg:generic` 标识分组，再对照名称、声明版本和摘要。未覆盖一般容器或多文件包。 |
| K-B4 · `ParseStatementV1` | [in-toto Statement v1](https://github.com/in-toto/attestation/blob/06eafe3635bf8a425ad52cc82c6c90861e94a471/spec/v1/statement.md) 每个主体各自带名称和一个 SHA256。逐项保留匹配标识，要求唯一匹配和对应名称。 | 未知谓词的 `RawPredicate` 仅在导入结果可取，报告只展示类型、摘要和主体匹配。未知谓词不能支持可信构建。 |
| K-B5 · `ParseOpenVEX02` | [OpenVEX 0.2.0](https://github.com/openvex/spec/blob/3a134a07ded89296cbc97d40a01a1ef1542e6196/OPENVEX-SPEC.md)，单一声明文档，按产品数组完整展开。精确匹配发布方、公告和带版本产品标识。 | 识别 `affected`、`fixed`、`not_affected`、`under_investigation`。要求受影响时提供行动引用，不受影响时提供明确依据。自由文本在本地配置中收窄为引用。未知、矛盾或缺失状态挂起。没有推断版本区间。 |
| K-B6 · `attestation.Verify` | [SLSA 1.2 Build Provenance](https://slsa.dev/spec/v1.2/build-provenance) 中的 v1 谓词子集。核对构建者、构建类型、唯一外部参数 `target`、两份 `resolvedDependencies` 的 URI 和 SHA256。 | [签名检查](../../go/internal/enterprise/provenance/proof.go) 使用仓库已有验证器和固定合成公钥。签名覆盖本地回执，其中包含完整声明的规范化摘要、制品、来源、许可引用、部署绑定和有效期。没有验证 DSSE、Sigstore 透明日志、厂商身份或 SLSA 等级。 |

### 时间和隔离

`catchclaw.provenance-input/v1` 仅接受 `mode=synthetic`。范围由租户、地区、环境、部署、依赖槽位、绑定与实际修订共同确定。不同来源需要独立声明标识、授权方和证据引用。跨范围来源或无效观察权限导致整包拒收。合法范围内的缺证和语义冲突进入对应检查的 `pending` 状态。证明不得配置自己的信任根。

样例的有效时点是 2026-12-20 12:30 UTC，已知时点是 12:55 UTC。12:00 签发的合成证明在 13:00 UTC 失效，到期时刻不包含在有效区间内。来源或证明晚于已知时点才到达时，早期视图不显示这些证据。读权限必须覆盖材料时间和本次复核时间。已签回执用于说明如何独立验证构建声明，其他本地授权及来源身份仍是合成假设。企业必须独立提供实际信任根与受权交付链。

整包最多 8 MiB、五路导出，每份最多 2 MiB。各格式的包、组件、主体、展开后的产品和材料分别最多 256 项。原始谓词最多 128 KiB。另有输入结构计数和精确字段检查。此适配只读公开标准或自有合成的离线元数据，任何 URI 都作为标识处理。没有模型权重解析、抓取、漏洞探测、代码执行、实际签发、自动准入或自动关单功能。

### 官方样例、来源和许可

[SPDX 官方 Maven 样例](https://github.com/spdx/spdx-examples/blob/fc94728a5cdbe1c692d2604ae8340569837d4f56/software/example8/spdx2.3/examplemaven-0.0.1.spdx.json) 的 `dataLicense` 为 `CC0-1.0`。本仓库仅在 [acceptance/testdata](../../go/pkg/catchclaw/acceptance/testdata/examplemaven-0.0.1.spdx.json) 保存该公开测试材料。上游 Git blob 为 `773ca7ddddcb5601ad9d3305327133d206bf6fce`。测试锁定 LF 文本的 SHA256、六个包的 ID、名称、版本和校验值。仅 `SPDXRef-example` 声明 SHA1，其他五包没有包级校验值。未知主版本返回明确的严格配置兼容范围。

其余示例为自有合成数据，构建证明只包含公钥对应的签名。规范和格式参考了 [CycloneDX 许可](https://github.com/CycloneDX/specification/blob/0bd48c88d1b1877c7a3536252e06893850763190/LICENSE)、[Syft 许可](https://github.com/anchore/syft/blob/fa02ff2d26e5a382ab49d69b5315b18752d0a06f/LICENSE)、[in-toto 许可](https://github.com/in-toto/attestation/blob/06eafe3635bf8a425ad52cc82c6c90861e94a471/LICENSE)、[OpenVEX 规范许可](https://github.com/openvex/spec/blob/3a134a07ded89296cbc97d40a01a1ef1542e6196/LICENSE) 与 [SLSA Community Specification License](https://github.com/slsa-framework/slsa/blob/main/LICENSE.md)。前三项为 Apache-2.0，OpenVEX 规范为 CC0-1.0。未复制这些项目的代码或规范正文。格式升级需要重新核对绑定语义、样例许可和失败行为。[上游登记](upstreams.md)

## English interpretation

The commands above exercise one offline deployment and sixteen counterexamples. The six findings are scoped evidence checks. A verified row means that its declared prerequisites matched for this synthetic revision. A vendor assertion is external information. A receipt with a trusted signature can still name an unapproved builder or omit a required dataset. Check `findings[].decision` and the separate evidence references before relying on any result.

Only exact package URLs, declared releases and SHA256 values can align this model with its Syft file. The two dataset purposes are an explicit local convention. Unknown predicates retain their original bytes at the import boundary and never produce a trusted build decision. The signed proof binds the canonical statement digest to a specific grant, source and deployment. No private signing key, live environment, hosted verifier or production release authority is included.
