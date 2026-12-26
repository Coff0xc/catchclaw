# 验收文档能否升级与回退？ / Acceptance compatibility

在 [#99](https://github.com/Coff0xc/catchclaw/commit/85f9fe366f22396476b5e03c52798c58b811c067) 和 [#177](https://github.com/Coff0xc/catchclaw/commit/698b131bc1bbf0398cb84734cd13493b241d7a94) 之间，两版 `accept` 都能重新读取对方生成的四组[公开合成样例](../../examples/acceptance/README.md)，复算出的声明、证据引用、安全结论和发布决定一致。新版写入、旧版读取的测试覆盖九种共有契约的回退。新增 CLI 参数、真实客户环境和生产发布授权需另验。

[CI 的 build 作业](../../.github/workflows/ci.yml)准备本地提交与 Go 依赖后，以当次检出的 HEAD 对照 #99。复算脚本在禁用自动下载的环境构建两个版本。CI 仅上传 `matrix.json`，保留七天。密钥、原件和工作目录均不上传。若变更涉及样例或契约，先核对差异并给出迁移验收，不能以更新原基线替代兼容性调查。

## 本机复现

从仓库根目录执行。需要 Node.js 24、Git、tar、符合两版 `go.mod` 的 Go 工具链、本地模块缓存和这两个提交。脚本只构建本地提交，未提交文件不会混入任一版本。仅选择已审阅的候选提交。

```sh
node scripts/verify-acceptance-compatibility.mjs 698b131bc1bbf0398cb84734cd13493b241d7a94
```

[脚本](../../scripts/verify-acceptance-compatibility.mjs) 使用 `git archive` 分开导出两份源码、Schema 与示例，在独立目录关闭 Go 联网取包和自动工具链切换。它只调用两版程序的 `accept` 子命令，不运行巡检、外部模型或客户接入。两把本次生成的测试密钥限于临时目录，结束时逐份清理。签名使用演练身份，门禁以演示模式运行。

每次运行输出 `dist/platform-100/compat/matrix-*/matrix.json`。同级的 `baseline/published/` 与 `candidate/published/` 保存两组原始产物，`candidate-reads-baseline/` 对应升级，`baseline-reads-candidate/` 对应回退。各读取目录有复算档案、证据包、两种门禁结果和 `formats.json`。运行目录留在本机，勿将演练签名当成受信发布凭据。

## 实测结果

2026-12-26 在 Windows amd64、Go 1.27.5、Node.js 24.19.0 上运行。两份归档的 BOM、Overlay、两份策略与四份证据样例共八个文件逐一比对 SHA-256，内容相同。矩阵中按检查次数计数，同一文档可以被两个版本分别读取。

| 写入 | 读取 | 格式通过 | 缺字段被拒 | 错值或结构被拒 | 原档复算一致 | CLI 反例被拒 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| #99 | #99 | 42 | 42 | 42 | 4 | 5 |
| #99 | #177 | 42 | 42 | 42 | 4 | 5 |
| #177 | #99 | 42 | 42 | 42 | 4 | 5 |
| #177 | #177 | 42 | 42 | 42 | 4 | 5 |
| 合计 | | **168** | **168** | **168** | **16** | **20** |

共 130 次 `accept` 调用。86 次退出码为 0，16 次篡改计划、档案、证据包或质疑后按预期返回 1。28 次按预期返回 2，涵盖未获放行的正常业务结论、拒绝门禁和公钥不匹配。每次都核对具体退出码及相应字段或错误原因。

| 样例 | 证据 | 安全结论 | 两版决定 |
| --- | --- | --- | --- |
| statistical | supported | satisfied | accept |
| benign | supported | satisfied | insufficient_evidence |
| vulnerable | supported | violated | reject |
| contradicted | conflicted | violated | hold |

前两例的策略要求不同。统计样例允许有条件接受，严格样例需要本地验证。以统计档案作为已接受基线、严格策略的 vulnerable 档案作为候选时，两版均得到 `claim_added` 和 `claim_removed` 两项漂移，签名质疑为 `confirms`。两份漂移报告和实际门禁中两项内容逐一相同。

| 本次产物 | SHA-256 |
| --- | --- |
| #99 命令行程序 | `55e1aa9cbc9b6ec5b9979658edd5d6b59074364b3497cba3a191bc64ac0f6369` |
| #177 命令行程序 | `ed1829f8c475737f1b97de94011ec1a6b50bedd8403820d075507a522731af07` |
| matrix.json | `7da262d2319ef0942fedd50b30ae4508e225a6fd2d330b9714e18287a453a916` |

## 九类文档的来源和检查方法

[独立合成测试](../../scripts/acceptance-compatibility/contract_test.go) 分别链接两个归档中对应的 Go 包。读取端只登记该版本的九份 JSON Schema，在本地解析引用并检查日期格式。每份正例先通过完整校验，再分别删除一个必填字段、破坏一个字段的枚举或结构。每个反例都从原正例单独构造。

| 格式 | 每组写读次数 | 来源及关键检查 |
| --- | ---: | --- |
| evidence-bundle/v1 | 12 | 四次 `seal`、四次初验和四次复算的 `--bundle-out`。核对完整性、缺项与日期 |
| assurance-overlay/v1 | 1 | `init` 与 `run` 读取的 YAML 输入，由写入端 Go 库规范化为 JSON。核对主体和信任枚举 |
| release-policy/v1 | 4 | 四份 `init` 计划内的 `policy`，核对策略名和证据要求 |
| acceptance-plan/v1 | 4 | `init` 直出。读取端从原 BOM、Overlay 和策略重编译，核对计划标识及策略引用 |
| acceptance-receipt/v2 | 8 | 初验和复算档案内的逐声明收据。核对声明、证据级别、收据摘要和引用的证据项 |
| acceptance-profile/v2 | 8 | 四份签名档案与四份复算档案。核对收据引用、身份及证据包摘要 |
| acceptance-drift/v1 | 1 | 两版 `accept gate` 只输出漂移数组。写入端用 `drift.Compare` 生成完整文档，读取端独立重算并与门禁明细对照 |
| acceptance-challenge/v1 | 1 | `challenge --sign-key` 直出。核对判定枚举、签名、档案标识与收据摘要 |
| acceptance-gate/v1 | 3 | 写入端一份拒绝结果，读取端各一份放行和拒绝结果。核对基线、候选、签名质疑与最终决定 |

`verify` 校验原始签名与公钥，`show --json` 的输出须和原档案完整一致。新的 `run` 会重建证据包、时间戳和收据摘要。每次复算都校验这些引用在本次档案内正确，再逐字段比较计划标识、策略摘要、主体、声明、覆盖率、证据标识、条件、统计量和判定。允许重算时钟和重新封装的摘要不同。若结构、引用、验签或判定不一致，脚本失败并保留隔离目录供检查。

## 回退边界 / Rollback limits

- 只验证两个固定提交、四组输入和九类共同格式。回退前保留原签名档案、原始证据、计划、策略和 Overlay。先让旧版在副本上完成验签与重算，出现未知字段、缺引用或判定差异时停止切换，保留原版本处理。
- [Promptfoo 的独立断言映射](promptfoo-assertions.md) 属于新增功能。#99 缺少 `--promptfoo-map`，不能据此证明它能执行新版的逐断言约束。遇到需要新映射的档案，保留支持该功能的版本和独立映射进行复核。
- 下一组可独立验证的合成范围包括带新扩展的降级拒绝、多个声明和多份证据交叉引用、多个质疑、严格门禁下轮换与撤销角色、不同平台生成与读取、损坏离线归档后的恢复。生产授权和客户试点另计。

Run the command above from the repository root with both commits and their Go dependencies available locally. The four reader/writer pairs validated 168 document instances, rejected 336 malformed variants and reproduced the four release outcomes in both directions. Another 20 CLI checks rejected changed artifacts or an unrelated key. The overlay is a normalized input, policy and receipts are nested documents, and the standalone drift report comes from the writer's Go API. Signed profile checks and demo gates use temporary test identities. This result covers shared formats only. Retain a compatible reviewer for newer features, including the independent Promptfoo map.
