# CatchClaw 防御套件 / Defensive Suite

[GitHub Releases](https://github.com/Coff0xc/catchclaw/releases) · [Issue #323](https://github.com/Coff0xc/catchclaw/issues/323) · [现场工作区 / Field workspace](field-workspace.md) · [实时服务 / Runtime service](runtime-service.md) · [接入 / Connectors](runtime-connectors.md)

## 候选发行 / Release candidates

候选发行使用 `suite-v<version>-rc.<number>` 独立标签，在 GitHub Releases 标为预发行。仅包含六个平台的防御套件 ZIP、SPDX SBOM 和外部 SHA-256 清单。候选流水线要求对应主分支提交的五套验收工作流成功，并在全部六种原生架构环境中重复构建、启动实际套件，检查原生运行时合成回路、现场初始化及 OTLP 导出。发布前再次核对包内校验与 SBOM。候选发行用于独立体验和验收。

Candidates use a dedicated `suite-v<version>-rc.<number>` tag and a GitHub pre-release. A candidate contains the six defensive suite ZIPs, the SPDX SBOM and external checksums. Five successful master acceptance workflows are required for the tagged commit. Candidate jobs build twice and exercise the actual suite on all six native runner targets, with synthetic runtime, field provisioning and OTLP export smoke checks. The publication job re-verifies the internal checksums and SBOM and provides build attestations.

后续包含检测质量入口的源码构建还会执行分类及补证规则两组独立合成验收。旧候选包仍以其内部 `manifest.json` 和发布时的验收记录为准。

Builds that include the detection-quality command also run separate classification and evidence-review quality gates. Earlier candidate archives retain their original manifests and acceptance evidence.

[已发布的 rc.1](https://github.com/Coff0xc/catchclaw/releases/tag/suite-v7.4.0-rc.1) 对应提交 `b540353e6e41eb26fc170ed2c725da03ad5cec32`，其六个目标各包含三个程序（工作台、运行时、接入）。当前源码套件包含下方列出的六个程序。新候选需要独立标签及制品验收；同一程序版本不代表不同候选的 ZIP 字节相同。

The [published rc.1](https://github.com/Coff0xc/catchclaw/releases/tag/suite-v7.4.0-rc.1) binds commit `b540353e6e41eb26fc170ed2c725da03ad5cec32` and contains three programs per target (workbench, runtime and connector). The current source suite contains the six programs listed below. Each subsequent candidate needs its own tag and artifact acceptance, even when its program version is unchanged. See the [independent rc.1 record](https://github.com/Coff0xc/catchclaw/issues/332#issuecomment-8117547163).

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

从同一 Release 下载所选 ZIP、`SHA256SUMS.txt` 和 SPDX SBOM。参照该标签的独立验收记录，取得预期 Git 提交，并使用支持来源约束的 [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)。下面以已发布的 rc.1 为例。先对三个文件分别验签，确认仓库、工作流、标签及源提交，再核对签名清单的同名行。任一检查失败时停止安装。验证其他候选应使用其实际标签和源提交；验证稳定版时工作流改为 `release.yml`，标签改为实际 `v<version>`，SBOM 名为 `catchclaw.spdx.json`。

Download the selected ZIP, `SHA256SUMS.txt` and SPDX SBOM from the same release. Obtain its expected Git commit from the corresponding release acceptance record. Use a recent [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) supporting source-ref and source-digest checks. The examples verify the published rc.1. Check all three attestations against the repository, workflow, tag and expected source commit, then compare the selected files to the signed checksum list. Stop installation on any failure. For another candidate, replace the tag and commit. For a stable release use `release.yml`, the actual `v<version>` tag, and `catchclaw.spdx.json` as the SBOM filename.

Windows PowerShell (run in the download directory):

```powershell
$repository = 'Coff0xc/catchclaw'
$tag = 'suite-v7.4.0-rc.1'
$sourceCommit = 'b540353e6e41eb26fc170ed2c725da03ad5cec32'
$workflow = "$repository/.github/workflows/suite-candidate.yml"
$archive = 'catchclaw-suite-7.4.0-windows-amd64.zip'
$sbom = 'catchclaw-suite.spdx.json'

gh attestation trusted-root > trusted_root.jsonl
if ($LASTEXITCODE -ne 0) { throw 'Trusted root retrieval failed' }
foreach ($artifact in @('SHA256SUMS.txt', $archive, $sbom)) {
    gh attestation verify $artifact --repo $repository --signer-workflow $workflow --source-ref "refs/tags/$tag" --source-digest $sourceCommit --custom-trusted-root trusted_root.jsonl --format json > "$artifact.verification.json"
    if ($LASTEXITCODE -ne 0) { throw "Provenance verification failed: $artifact" }
}
foreach ($artifact in @($archive, $sbom)) {
    $rows = @(Get-Content -LiteralPath SHA256SUMS.txt | Where-Object { ($_ -split '  ', 2)[1] -ceq $artifact })
    if ($rows.Count -ne 1) { throw "Expected one checksum for $artifact" }
    $expected = ($rows[0] -split '  ', 2)[0]
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifact -ErrorAction Stop).Hash
    if ($actual -ne $expected) { throw "Checksum mismatch: $artifact" }
}
```

Linux / macOS (change `archive` to the downloaded target):

```sh
set -e
repository=Coff0xc/catchclaw
tag=suite-v7.4.0-rc.1
source_commit=b540353e6e41eb26fc170ed2c725da03ad5cec32
workflow="$repository/.github/workflows/suite-candidate.yml"
archive=catchclaw-suite-7.4.0-linux-amd64.zip
sbom=catchclaw-suite.spdx.json

gh attestation trusted-root > trusted_root.jsonl
for artifact in SHA256SUMS.txt "$archive" "$sbom"; do
    gh attestation verify "$artifact" --repo "$repository" --signer-workflow "$workflow" --source-ref "refs/tags/$tag" --source-digest "$source_commit" --custom-trusted-root trusted_root.jsonl --format json > "$artifact.verification.json"
done
for artifact in "$archive" "$sbom"; do
    expected=$(awk -v name="$artifact" '$2 == name { print $1; n++ } END { if (n != 1) exit 1 }' SHA256SUMS.txt)
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum "$artifact" | awk '{print $1}')
    else
        actual=$(shasum -a 256 "$artifact" | awk '{print $1}')
    fi
    test "$actual" = "$expected"
done
```

离线复核前，在联网的受信机器获取三个制品各自的证明包与新鲜信任根，将它们与下载材料一同经批准转移。按 [GitHub 离线验证指南](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline) 使用 `--bundle` 和 `--custom-trusted-root`，同时保留上述工作流、标签、源提交约束及预期库 ID。`*.verification.json` 记录各制品的可复查验证结果。

For isolated offline review, retrieve the attestation bundles and fresh trusted roots for the three artifacts on a trusted online machine. Transfer them with the release files through the approved channel. Follow the [GitHub offline verification procedure](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline), retaining the workflow, tag, source commit and expected repository identity checks with `--bundle` and `--custom-trusted-root`. Keep the `*.verification.json` results for audit.

通过外部检查后解压到新目录，逐项核对内层 `SHA256SUMS`；查看 `manifest.json` 的版本、架构、工具链、程序名、大小及 SHA-256 与该发行契约是否匹配。After the external checks, extract to a new directory, check every inner `SHA256SUMS` entry, and compare the manifest version, target, toolchain, program paths, sizes and digests with the chosen release's acceptance record.

Windows PowerShell (continue with the verified `$archive`):

```powershell
New-Item -ItemType Directory -Path verified-suite -ErrorAction Stop | Out-Null
Expand-Archive -LiteralPath $archive -DestinationPath verified-suite -ErrorAction Stop
Push-Location (Join-Path verified-suite ([System.IO.Path]::GetFileNameWithoutExtension($archive))) -ErrorAction Stop
try {
    foreach ($row in (Get-Content -LiteralPath SHA256SUMS -ErrorAction Stop)) {
        $expected, $relativePath = $row -split '  ', 2
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $relativePath -ErrorAction Stop).Hash -ne $expected) {
            throw "Package checksum mismatch: $relativePath"
        }
    }
    $manifest = Get-Content -Raw -LiteralPath manifest.json -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($manifest.schema -cne 'catchclaw.suite-release/v1' -or @($manifest.binaries).Count -eq 0 -or
        "catchclaw-suite-$($manifest.version)-$($manifest.target).zip" -cne $archive) { throw 'Manifest identity mismatch' }
    foreach ($binary in $manifest.binaries) {
        $file = Get-Item -LiteralPath $binary.path -ErrorAction Stop
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $binary.path -ErrorAction Stop).Hash
        if ($actual -ne $binary.sha256 -or $file.Length -ne $binary.bytes) { throw "Manifest mismatch: $($binary.path)" }
    }
    $manifest | ConvertTo-Json -Depth 4
} finally { Pop-Location }
```

Linux / macOS (continue with the verified `$archive`):

```sh
mkdir verified-suite
unzip -q "$archive" -d verified-suite
cd "verified-suite/${archive%.zip}"
if command -v sha256sum >/dev/null; then
    sha256sum -c SHA256SUMS
else
    shasum -a 256 -c SHA256SUMS
fi
cat manifest.json
```

rc.1 Windows x64 独立复查：外部 ZIP 与 SBOM 的 SHA-256 分别为 `fa09740cde2d4883b5789a5b3e0a8d6ae0f6c7c746eb1bcefaac63371c387767` 和 `5727194a2723fde8f61caaf98742c074b107d2164ae2d1811e4d8dd289c39205`。清单、ZIP、SBOM 的证明各成功验证一次；31 条包内校验、三个程序的清单大小及摘要均匹配，SBOM 为 SPDX-2.3（115 个 package）。这次验收对应历史 rc.1，而后续六程序候选需要其独立制品结果。

Independent rc.1 Windows x64 recheck matched the ZIP and SBOM digests above, verified one attestation for each of the checksum list, ZIP and SBOM against the exact tag and revision, matched all 31 internal checksums and all three binary manifest sizes and digests, and read an SPDX-2.3 SBOM with 115 packages. The POSIX commands also passed in Git Bash against the historical Linux x64 ZIP (`e0249abdc9a39f5ee9f30405f10ece6976b0a749a242d8865acf69f7a402d503`), including 31 internal checksums and separate checks of its three manifest sizes and digests. These were file-verification checks; Linux native execution has the [candidate workflow evidence](https://github.com/Coff0xc/catchclaw/actions/runs/52091101733). Verification rejected a mismatching expected source revision. A later six-program candidate needs its own artifact verification.

同一份 POSIX 验证说明在 Git Bash 下核验历史 Linux x64 ZIP 的证明和文件（摘要见上），31 条内部校验及三个程序的清单大小/摘要均匹配。Linux 原生执行见[候选流水线记录](https://github.com/Coff0xc/catchclaw/actions/runs/52091101733)。错误的预期源提交被验证器拒绝。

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

源码基线 `d675fd15267146b2c04a60b82576f206c43c785d` 的本机 Windows x64 双构建与原生 smoke 已通过。Go 1.27.3 下构建的 ZIP SHA-256 为 `055aea287469bb7fba668567a360f4e8672cf3649eacfb837d8396c4540914bc`，解压复核 55 项文件摘要以及六个程序的清单大小和摘要均匹配。该记录对应本机源码制品。

At source commit `d675fd15267146b2c04a60b82576f206c43c785d`, the Windows x64 repeat build and native smoke passed. Using Go 1.27.3, the local ZIP has SHA-256 `055aea287469bb7fba668567a360f4e8672cf3649eacfb837d8396c4540914bc`. Re-extraction matched 55 internal file checksums and all six manifest binary sizes and digests. This records the local source artifact; release provenance and other native platforms remain separate acceptance gates.

The release workflow builds all six targets twice and executes the Linux amd64 archive on its runner. Pull-request packaging CI executes the native suite on Linux, Windows and macOS runners with `CATCHCLAW_SUITE_INTEGRATION=1`. Existing CLI and short-lived [workbench archives](workbench-packages.md) retain their established formats. No version tag or Release is implied by a pull-request build.
