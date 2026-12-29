# W15 试点标注与配对对照

现场只读试点使用[可执行交付包](field/README.zh-Hans.md)，其中包含 S2 准入契约、两路导出、20 组配对采集表、30 天随访和退出检查。[English](field/README.md)

[冻结标注](labels-v1.json)含 23 组合成预期，包括 #52 的 12 组退款行为和共享 CRM 的 11 组变更。退款标注按用例 ID 引用 #52 的独立真值。CRM 单轮复核检查三个部署及十二项正反探针，覆盖版本失配、部分生效、缺账本、业务受损、独立关单和同根因复发。合成行用于产品回归，现场处理周期和投入由独立观测记录。[Issue #43](https://github.com/Coff0xc/catchclaw/issues/43) · [路线图及试点退出条件](https://github.com/Coff0xc/catchclaw/issues/28)

## 运行合成对照

在仓库的 `go` 目录中运行，先准备 Go 依赖与本地测试缓存。

~~~sh
pilot_dir="$(mktemp -d)"
go test ./internal/enterprise/pilot -count=1
go test ./internal/cli -run '^TestSyntheticPilotCRM$' -v -count=1 \
  -args -crm-pilot-observations="$pilot_dir/crm-observations.json"
go run ./cmd/pilot-report --labels ../examples/enterprise/pilot/labels-v1.json \
  --observations "$pilot_dir/crm-observations.json" > "$pilot_dir/crm-comparison.json"
~~~

CLI 测试实际导入合成目录、权限、审批、工具和业务账本，调用现有 `risk plan`、`risk verify`、`risk assess` 和 `risk show`。部分生效样例保留分析 Agent 的写权限，业务回归样例将合法售后写入的账本终态改为明确无效果。对应负例保留失败项和证据引用。观察文件由测试创建，已存在的输出文件会使测试报错。[既有 CRM 流程](../crm/README.md#verify-close-and-reopen-the-case)

在 Windows amd64、Go 1.27.3 上，以 `deb306b` 的 W13 流程复跑上述命令。23 组冻结标注中的 11 组 CRM 实测均匹配，关键漏判、缺证误放行、错误关单和意外严重业务回归各为零。处理周期、人工投入和 30 天复发指标待现场记录。其余退款样例使用 #52 的执行证据单独比对。

在仓库根目录运行 `bash examples/enterprise/pilot/run-synthetic.sh NEW_COMPARISON.json` 可组合两组实际输出，生成 23 项逐条对照。退款观测来自 #52 测试输出和来源引用，CRM 观测来自上述 CLI 测试。脚本只汇总合成质量观测，`field_open_requirements` 保留现场缺项。[断网复核工作流](../../../.github/workflows/offline-review.yml)

## 配对观测

1. 由业务和安全人员分别在看产品输出前标注批准范围、实际效果、未覆盖证据、正常依赖和可否关单。分歧交第三人裁定。版本化保存标注、原始分歧及裁定的受控引用，再固定观察时点。
2. 同一变更的既有流程与 CatchClaw 使用同一组获准材料和同一截止时点。预先交叉安排先后次序，分开复核记录，避免前一次判断成为后一次输入。每个根因只指定一项 `comparison_sample`，翻译、重试或复查变体保留其原根因。
3. 分别记录确认问题的时刻、独立复核完成的时刻及调查和复核人分钟。人分钟包括拼接材料、补证和误报复审。尚未结束的案例保留等待来源。单列接入和持续维护投入、平台版本及数据供给成本。
4. 比较同一根因的两次结果，保存原始观测的证据引用与原因码。报告两条流程的中位数、P90 及每对相对降幅的中位数。基线为零的样本留在绝对值统计中，相对降幅分母另列。空观察和未完成对照在报告里保留。
5. 对实际关单的根因按第一次关闭时间观察 30 天，记录第一笔复发以及证据覆盖到的时间。窗口未满、缺跟踪、窗口内复发分别统计。复发和关闭的版本、时间和证据源留在受控台账。

输出比较关键漏判、证据不足却给出可放行结论、错误的关单建议或关单，以及正常业务意外回归。注入已知业务失败的负例要求检出失败和阻止关单，正常业务样本上的回归另计。`field_open_requirements` 列出统计和证据缺项，受权人依实际准入材料判断是否进入现场阶段。

观测文档使用规范化标签摘要 `label_digest`，与报告中的同名字段对应。受权材料仅填不透明引用、原因码和汇总数值。数据文件内的声明需要对照源系统审计记录及独立审阅人确认。可通过合成测试产出的观察文件查看字段实例。[标注格式](../../../schemas/pilot-labels-v1.schema.json) · [观测格式](../../../schemas/pilot-observations-v1.schema.json) · [报告格式](../../../schemas/pilot-comparison-v1.schema.json)

传统 `pilot-report --labels ... --observations ...` 继续计算配对元数据指标。若输入声明 `field` 类别，报告始终保留 `scoped_field_receipt_replay_required` 验收条件。现场评审须使用[独立受限试点入口](field/README.zh-Hans.md)的授权契约、两路冻结原件、原生产品回执和连续观察记录，通过 `field report --require-ready` 做退出检查。合成观测统计及真实外部门槛保持原有定义。

## 外部验收条件

| 未具备的条件 | 需要的材料 |
|---|---|
| 单租户现场授权 | 客户批准的租户、地域、用途、允许字段、最小只读凭据、独立证据来源，及本地隔离、加密存储、保留与清理、回退的验收记录 |
| 配对标签和工时 | 至少两个可分别核对的来源、至少 20 组现场预标注变化、独立标签与裁定记录，同案既有流程及 CatchClaw 原始计时 |
| 复发观察 | 每个已关闭根因的复发证据和完整 30 天观察窗口，未满窗口继续记录 |
| 后续阶段 | 试点退出通过后验证第二平台、身份及授权和增量事实。业务执行点另需客户批准、回读和恢复条件 |

现场试点在具备授权后以独立只读契约处理获准材料。合成入口仍按其数据类别工作。采用本地回放减少独立复核时的依赖。等待真实条件期间可以重复运行合成例、固定受控导出与对照方法。处理周期中位数下降 30%、人工投入中位数下降 50%、标注集关键失败为零及 30 天复发情况，都由现场材料验收。[S2 准入要求](../../../docs/enterprise/global-requirements.md)
