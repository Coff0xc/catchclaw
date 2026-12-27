# CatchClaw 防御套件 / Defensive Suite

[GitHub Releases](https://github.com/Coff0xc/catchclaw/releases) · [Issue #323](https://github.com/Coff0xc/catchclaw/issues/323) · [现场工作区 / Field workspace](field-workspace.md) · [实时服务 / Runtime service](runtime-service.md) · [接入 / Connectors](runtime-connectors.md)

## 候选发行 / Release candidates

候选发行使用 `suite-v<version>-rc.<number>` 独立标签，在 GitHub Releases 标为预发行。仅包含六个平台的防御套件 ZIP、SPDX SBOM 和外部 SHA-256 清单。候选流水线要求对应主分支提交的五套验收工作流成功，并在全部六种原生架构环境中重复构建、启动实际套件，检查原生运行时合成回路、现场初始化及 OTLP 导出。发布前再次核对包内校验与 SBOM。候选发行用于独立体验和验收。

Candidates use a dedicated `suite-v<version>-rc.<number>` tag and a GitHub pre-release. A candidate contains the six defensive suite ZIPs, the SPDX SBOM and external checksums. Five successful master acceptance workflows are required for the tagged commit. Candidate jobs build twice and exercise the actual suite on all six native runner targets, with synthetic runtime, field provisioning and OTLP export smoke checks. The publication job re-verifies the internal checksums and SBOM and provides build attestations.

后续包含检测质量入口的源码构建还会执行分类及补证规则两组独立合成验收。旧候选包仍以其内部 `manifest.json` 和发布时的验收记录为准。

Builds that include the detection-quality command also run separate classification and evidence-review quality gates. Earlier candidate archives retain their original manifests and acceptance evidence.

候选资产的证明使用候选工作流路径。For a candidate ZIP, verify its external checksum first, then verify provenance against the candidate workflow, for example:

```sh
gh attestation verify catchclaw-suite-7.4.0-linux-amd64.zip --repo Coff0xc/catchclaw --signer-workflow Coff0xc/catchclaw/.github/workflows/suite-candidate.yml
```

正式发行使用下面独立的稳定版本工作流。Stable release assets use the separate version-tagged release workflow described below.

## 下载、验证与安装 / Download, verify and install

版本发布工作流在每次符合版本格式且与程序版本匹配的标签上构建六份 ZIP。选择操作系统和 CPU 架构，核对相应版本的清单和制品证明，完整解压到独立目录。无需安装 Go。

The version-tagged release workflow builds six ZIP archives using the version declared in the source. Select your operating system and CPU architecture, verify the release checksums and artifact attestation, and extract the entire archive into a separate directory. Users do not need a Go installation.

| 平台 / Platform | Release 文件 / Asset |
| --- | --- |
| Windows x64 | `catchclaw-suite-<version>-windows-amd64.zip` |
| Windows ARM64 | `catchclaw-suite-<version>-windows-arm64.zip` |
| Linux x64 | `catchclaw-suite-<version>-linux-amd64.zip` |
| Linux ARM64 | `catchclaw-suite-<version>-linux-arm64.zip` |
| macOS Intel | `catchclaw-suite-<version>-darwin-amd64.zip` |
| macOS Apple Silicon | `catchclaw-suite-<version>-darwin-arm64.zip` |

检查下载文件的 SHA-256 是否与该 Release 的 `SHA256SUMS.txt` 中同名行一致。外部清单覆盖完整 ZIP，包内 `SHA256SUMS` 覆盖所有其他包内文件。`manifest.json` 记录发行版本、目标平台、Go 工具链、包内各程序的相对路径、大小与 SHA-256。Release 同时提供项目 SPDX SBOM 与 GitHub Actions 构建证明。后者可约束到本仓库的发布工作流。以下命令中的文件名需换成实际下载的文件。

Compare the ZIP digest with its corresponding line in the same release's `SHA256SUMS.txt`. The internal `SHA256SUMS` covers every other packaged member. The internal `manifest.json` identifies the version, platform, toolchain, binary paths, sizes and SHA-256 fingerprints. The release includes the project SPDX SBOM and GitHub build provenance. Use the actual downloaded asset name in these examples.

Windows PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 .\catchclaw-suite-7.4.0-windows-amd64.zip
gh attestation verify .\catchclaw-suite-7.4.0-windows-amd64.zip --repo Coff0xc/catchclaw --signer-workflow Coff0xc/catchclaw/.github/workflows/release.yml
```

Linux:

```sh
sha256sum catchclaw-suite-7.4.0-linux-amd64.zip
gh attestation verify catchclaw-suite-7.4.0-linux-amd64.zip --repo Coff0xc/catchclaw --signer-workflow Coff0xc/catchclaw/.github/workflows/release.yml
```

macOS:

```sh
shasum -a 256 catchclaw-suite-7.4.0-darwin-arm64.zip
gh attestation verify catchclaw-suite-7.4.0-darwin-arm64.zip --repo Coff0xc/catchclaw --signer-workflow Coff0xc/catchclaw/.github/workflows/release.yml
```

使用可信的解压工具并保留程序权限。发布证明用于制品来源验证。组织的桌面签名、公证、软件白名单和无人值守注册仍按其分发要求另行办理。

Use a trusted extractor that preserves executable permissions. GitHub artifact attestations verify build provenance. Native code-signing, notarization, managed desktop allowlists and unattended service registration follow the organization's own distribution process.

## 使用 / Use

| 入口 / Program | 用途 / Purpose |
| --- | --- |
| `catchclaw-workbench` | 浏览器案件管理、报告核对和修复复核 / Local case workbench, report validation and repair review |
| `catchclaw-runtime` | 持久证据接收、执行前核对和跨平台关联 / Governed runtime intake, preflight and correlation |
| `catchclaw-runtime-connector` | 本机已登记 OTLP 工具调用导出的转换 / Conversion of registered local OTLP tool-call exports |
| `catchclaw-quality` | 独立本机合成检测质量和资产补证规则基准 / Local synthetic classification and evidence-review quality evaluation |
| `catchclaw-supply-review` | 已授权本地独立部署版本与厂商补丁核对，JSON 或双语 HTML / Authorized local deployed-version and vendor-patch review in JSON or bilingual HTML |
| `catchclaw-perimeter-review` | 使用已批准提供的资产、网关及独立外观证据核对 AI 入口姿态 / Review AI ingress posture using approved inventory, gateway and independent external observation evidence |

One command starts a fully seeded private runtime exercise in a new folder and prints the browser desk URL and credential-file location. The default listener is a free local port.

在新目录一键初始化、填充并启动本机合成工作台，默认分配空闲回环端口，输出浏览器地址和私有凭据文件位置。

```sh
./catchclaw-runtime --serve-demo ../runtime-desk-demo
```

Windows 程序名以 `.exe` 结尾；macOS/Linux 下在当前目录运行程序需要 `./`。启动器 `Start-CatchClaw.cmd`、`Start-CatchClaw.command` 或 `Start-CatchClaw.sh` 直接启动本机案件工作台。通过其界面的合成演练独立试用，无需客户材料。终端中可核对随包附带的真实格式合成报告。

Use the platform launcher to open the local case workbench and start a guided synthetic exercise. For these terminal examples, use the unpacked suite directory as the current working directory. On Windows, replace `./name` with `.\name.exe`.

```sh
./catchclaw-workbench --reports examples/cases --check
./catchclaw-workbench --reports examples/cases --open
./catchclaw-runtime --exercise-demo runtime-exercise
./catchclaw-runtime --init-demo runtime-demo
./catchclaw-runtime --config runtime-demo/config.json --state runtime-demo/state --listen 127.0.0.1:8080
```

两个运行时演练目录必须尚不存在。第一条运行时命令启动本机 HTTP、核对允许与拒绝、重启并核对重送后退出。第二条创建可交互的合成状态；第三条启动服务。在浏览器打开 `http://127.0.0.1:8080/runtime/`，使用本机 `runtime-demo/demo-credentials.json` 中的消费者凭证（有效期一小时）。[实时操作指南](runtime-service.md)解释如何推送演练来源、核对结果和查看历史。两套工作台分别运行，按 Ctrl+C 停止对应服务。

Start both runtime demonstrations in new directories. The first runtime command exercises local HTTP, checks an allow and deny, restarts, verifies replay and exits. The second creates an interactive synthetic workspace and the third starts the runtime service. Browse to `http://127.0.0.1:8080/runtime/` and use a local consumer credential from `runtime-demo/demo-credentials.json` (valid for one hour). The [runtime guide](runtime-service.md) covers source intake, decisions and history. Each browser workbench runs in a separate process; stop it with Ctrl+C in the corresponding terminal.

可单独转换合成 OTLP 文件 / Convert the packaged OTLP sample separately:

```sh
./catchclaw-runtime-connector --policy examples/otlp/policy.json --registration examples/otlp/registration.json --input examples/otlp/traces.otlp.json --output tool-call-export.json
```

包含资产目录适配器的发行包也可直接转换五份合成原生导出。安装包中的登记及原件摘要相互匹配。使用[资产目录接入指南](local-asset-catalogs.md)将结果按授权来源交付运行时。

Suites containing the asset-catalog adapters include five complete native-format synthetic exports and their exact byte-bound registrations. Follow the [asset catalog guide](local-asset-catalogs.md) for authorized runtime intake.

```sh
./catchclaw-runtime-connector --asset-catalog --policy examples/asset-catalog/policy.json --registration examples/asset-catalog/kubernetes-registration.json --input examples/asset-catalog/kubernetes.json --output asset-kubernetes.json
./catchclaw-runtime-connector --asset-catalog --policy examples/asset-catalog/policy.json --registration examples/asset-catalog/docker-registration.json --input examples/asset-catalog/docker.json --output asset-docker.json
./catchclaw-runtime-connector --asset-catalog --policy examples/asset-catalog/ollama-policy.json --registration examples/asset-catalog/ollama-registration.json --input examples/asset-catalog/ollama.json --output asset-ollama.json
./catchclaw-runtime-connector --asset-catalog --policy examples/asset-catalog/mcp-policy.json --registration examples/asset-catalog/vscode-mcp-registration.json --input examples/asset-catalog/vscode-mcp.json --output asset-vscode-mcp.json
./catchclaw-runtime-connector --asset-catalog --policy examples/asset-catalog/mcp-policy.json --registration examples/asset-catalog/copilot-mcp-registration.json --input examples/asset-catalog/copilot-mcp.json --output asset-copilot-mcp.json
```

合法的合成输出为两次工具调用、一个重复项和一个跳过项，采样范围未知。样例登记在 2031-01-01 UTC 到期。重试需要新输出文件名。登记、输入和输出必须在获准工作目录内。

Expected synthetic counts are two calls, one duplicate, one skipped span and unknown sampling. The sample registration expires on 2031-01-01 UTC. Use a new output file on subsequent runs. Keep the policy, registration, input and new output under the approved working directory.

在包含质量入口的发行包中，以下两个独立演练使用内置合成语料，输出机器可读 JSON 和验收退出状态。可编辑的证据及独立标签也位于 `examples/quality`。实际结论的样本数和支持范围参见 [检测质量及独立标注契约](detection-quality.md)。

In suites that include the quality command, both exercises use embedded synthetic materials and return a machine-readable JSON report, with nonzero exit on a failed candidate gate. Editable corpus and label files are in `examples/quality`. See the [quality benchmark](detection-quality.md) for sample size and support limits.

```sh
./catchclaw-quality
./catchclaw-quality --review
```

在包含供应链核对入口的发行包，执行虚构公告、部署版本和补丁路径的独立验收。正式使用时提供已获授权的登记和证据，并独立核对修复。The [supply patch review](supply-patch-review.md) exercises the approved inventory, independent version and vendor evidence path using synthetic data. An HTML report can be opened locally.

```sh
./catchclaw-supply-review --demo
./catchclaw-supply-review --registration examples/supply-review/registration.json --evidence examples/supply-review/evidence.json --format html > supply-review.html
```

使用[外部姿态独立核对](perimeter-posture-review.md)读取获准提供的资产、网关及既有独立外部观测。该步骤无需访问外部入口即可复核意外暴露、鉴权变化、缺证、独立恢复及复发。The offline [ingress posture review](perimeter-posture-review.md) consumes separately approved evidence and produces a local report of posture risks, observed restoration and recurrence.

```sh
./catchclaw-perimeter-review --demo
./catchclaw-perimeter-review --registration examples/perimeter-review/registration.json --evidence examples/perimeter-review/evidence.json --format html > perimeter-review.html
```

## 获准现场部署 / Authorized field deployment

现场登记及其明确授权由企业运营方提供。将登记、凭证、数据和配置保存在受限、独立于程序安装的路径。现场工作区初始化命令需要新目录，返回文件路径，分别保管生成的来源与消费者凭证。以下以程序目录的相邻数据目录举例；实际位置应由组织的数据保留权限和驻留要求确定。

The tenant operator supplies the applicable authorization and explicit field registration. Save the registration, credentials, data and configuration in a restricted directory independent of the unpacked program. Provisioning requires a new directory and returns file paths; keep generated producer and consumer credentials private. Choose the actual data location according to the organization's regional and retention requirements.

```sh
./catchclaw-runtime --init-field ../field-data --registration ../approved-registration.json
./catchclaw-runtime --config ../field-data/config.json --state ../field-data/state --listen 127.0.0.1:8080
```

现场服务保持数字回环监听。连接方式、源身份、实际审批、消费者能力、证据独立性、凭证轮换、地域和网络边界由授权方登记及管理，具体契约见[实时服务](runtime-service.md)和[来源接入](live-feed.md)。持久目录需要受控访问、磁盘容量监控和单写者服务管理。尚未完成现场运行测试的部署配置应先作为授权试点，经独立验收再上线。Docker、集群部署、高可用切换和各实际运行架构的验收另行开展。

The field runtime retains numeric loopback binding. The operator needs governed source identities, approvals, scoped consumer capabilities, independent evidence, rotation, approved transport and region. See the [runtime service](runtime-service.md) and [intake](live-feed.md) contracts. Protect the durable data directory, monitor storage capacity, and manage the runtime as a single writer. Validate actual integration in an approved pilot before production use. Container execution, clustered deployment, high availability and native execution on each architecture require separate acceptance.

## 升级、恢复和卸载 / Upgrade, restore and remove

1. 停止来源提交和服务，备份同一实例的两份运行时数据库与匹配配置；保留独立最后回执。Stop ingestion and services, back up the two runtime databases and matching configuration together, and retain independent final receipts.
2. 验证新 ZIP，解压到新的版本目录，保留原程序，不覆盖正式状态。Verify the new ZIP, extract to a new version directory and retain the previous programs without overwriting field state.
3. 独立副本先核对兼容性、序号、授权修订、单实例身份及重要判定，按[恢复契约](runtime-service.md#deployment-and-recovery)验证后再切换。Test compatibility, sequences, authorization revisions, service identity and important decisions in an isolated copy before switching. Consult the [recovery contract](runtime-service.md#deployment-and-recovery).
4. 回退须结合已接收新事件和当前授权独立对账。只有受支持的状态和配置组合才能重开；不要盲目降级数据库。Reconcile new events and current authorization before a rollback. Only reopen supported state/configuration combinations.
5. 卸载时停服并按组织策略取消服务登记，再移除已解压的程序目录。数据备份、正式数据库、凭证与日志按数据保留政策处理。To uninstall, stop the services, remove any organization-managed service registration and delete the extracted program directory. Dispose of data, credentials and logs according to retention requirements.

## 构建与验收 / Build and verify

维护者从仓库根目录运行 / From the repository root:

```sh
go -C go test -mod=readonly ./cmd/package-workbench
go -C go vet -mod=readonly ./cmd/package-workbench
go -C go run -mod=readonly ./cmd/package-workbench suite --target all --out ../dist/suite --check-repeat --smoke
```

当前源码构建逐项检查六个 Go 程序的实际依赖闭包、入口、构建目标和许可材料。构建固定 CPU 基线、禁用 CGO 和 VCS 时间戳，并重新读取归档校对全部字节、文件权限与时间。两次构建在不同临时目录进行。复现依赖相同源码、工具链和依赖字节。Native smoke 从已验证 ZIP 回读各程序，执行工作台的检查和本机 HTTP、运行时合成判定和重启重送、OTLP 转换、原生目录持续接入到实际运行时资产页（重启核对）、两种质量核对与供应链补丁与外部姿态 JSON/HTML 报告（内置与显式文件输入语义一致，并验证门禁失败退出和撤权拒收）。六目标交叉编译与本机运行是不同验收层级。

The current packager checks actual dependency closures, binary entry points, target settings and license files for all six programs. It fixes CPU baselines, disables CGO and VCS stamping, and validates bytes, modes and timestamps from the completed archive. Repeat builds use separate temporary directories. Reproducibility assumes identical source, dependency and toolchain bytes. Native smoke checks the workbench report input and loopback HTTP, runtime synthetic decisions and post-restart replay, OTLP conversion, continuous native asset catalog delivery and runtime restart, both quality modes, and supply patch and ingress posture JSON/HTML review including explicit fixtures, nonzero gate exits and revoked registration rejection. Cross-platform compilation and native execution have separate acceptance evidence.

The release workflow builds all six targets twice and executes the Linux amd64 archive on its runner. Pull-request packaging CI executes the native suite on Linux, Windows and macOS runners with `CATCHCLAW_SUITE_INTEGRATION=1`. Existing CLI and short-lived [workbench archives](workbench-packages.md) retain their established formats. No version tag or Release is implied by a pull-request build.
