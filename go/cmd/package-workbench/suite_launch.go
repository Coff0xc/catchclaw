package main

import (
	"fmt"
	"strings"
)

func (t target) suiteGuide() []byte {
	local := func(command string) string {
		prefix := "./"
		if t.system == "windows" {
			prefix = ".\\"
		}
		return prefix + t.suiteExecutable(command)
	}
	workbench, runtime, connector, quality, supply, perimeter := local(program), local(runtimeProgram), local(connectorProgram), local(qualityProgram), local(supplyReviewProgram), local(perimeterReviewProgram)
	text := fmt.Sprintf(`CatchClaw Defensive Suite | %s

Extract the entire archive to a trusted version-specific directory. Open
%s for the local Workbench, select a synthetic exercise and
follow the browser instructions. To check the packaged example reports:
    %s --reports examples/cases --check
To open those reports:
    %s --reports examples/cases --open

Run the independent local runtime exercise (use a new directory):
    %s --exercise-demo runtime-exercise
It verifies an allowed decision, a denied decision and replay after restart.
For an interactive synthetic workspace, in a new directory:
    %s --serve-demo runtime-desk-demo
Open the printed runtime desk address and use the single consumer credential
from its private file. The command chooses a free local port by default.
Alternatively, create an empty synthetic workspace and start the service:
    %s --init-demo runtime-demo
    %s --config runtime-demo/config.json --state runtime-demo/state --listen 127.0.0.1:8080
Open http://127.0.0.1:8080/runtime/ and use the consumer credentials
in runtime-demo/demo-credentials.json. They expire after one hour.
Treat the entire demo directory as private.

Convert the packaged synthetic OTLP export offline:
    %s --policy examples/otlp/policy.json --registration examples/otlp/registration.json --input examples/otlp/traces.otlp.json --output tool-call-export.json

Convert the packaged synthetic infrastructure catalogs offline:
    %s --asset-catalog --policy examples/asset-catalog/policy.json --registration examples/asset-catalog/kubernetes-registration.json --input examples/asset-catalog/kubernetes.json --output asset-kubernetes.json
    %s --asset-catalog --policy examples/asset-catalog/policy.json --registration examples/asset-catalog/docker-registration.json --input examples/asset-catalog/docker.json --output asset-docker.json
    %s --asset-catalog --policy examples/asset-catalog/ollama-policy.json --registration examples/asset-catalog/ollama-registration.json --input examples/asset-catalog/ollama.json --output asset-ollama.json
    %s --asset-catalog --policy examples/asset-catalog/mcp-policy.json --registration examples/asset-catalog/vscode-mcp-registration.json --input examples/asset-catalog/vscode-mcp.json --output asset-vscode-mcp.json
    %s --asset-catalog --policy examples/asset-catalog/mcp-policy.json --registration examples/asset-catalog/copilot-mcp-registration.json --input examples/asset-catalog/copilot-mcp.json --output asset-copilot-mcp.json
The local runtime accepts the resulting typed inventory under its registered source.

Run the two local, independently labeled synthetic quality exercises:
    %s
    %s --review
The command prints a JSON candidate report and returns nonzero on failure.
Separate benchmark evidence and labels are in examples/quality.
These exercises provide bounded synthetic acceptance evidence.

Review local supply inventory, independent deployment versions and vendor patch statements:
    %s --demo
    %s --registration examples/supply-review/registration.json --evidence examples/supply-review/evidence.json --format html > supply-review.html
Open the generated HTML report locally to review the deployment and patch evidence.
The examples are synthetic. For field use, obtain and retain actual authorized evidence.

Review registered endpoint intent, gateway state and independent existing external observations:
    %s --demo
    %s --registration examples/perimeter-review/registration.json --evidence examples/perimeter-review/evidence.json --format html > perimeter-review.html
The local report shows confirmed posture risks, missing evidence, observed restoration and recurrence.

For an operator-authorized field workspace, obtain the approved registration
JSON and choose a new dedicated data directory outside this installation:
    %s --init-field ../field-data --registration ../approved-registration.json
    %s --config ../field-data/config.json --state ../field-data/state --listen 127.0.0.1:8080
The service binds a numeric loopback address. Keep credentials and state
private. Do not use synthetic credentials for a field workspace.

Keep a terminal open while a service runs. Ctrl+C stops it.
Keep field data and configuration outside the unpacked program directory.
To upgrade, stop the services, back up data and configuration and unpack
the verified new archive to a different directory. Check compatibility
before reopening state. To uninstall, stop the services and remove the
extracted program directory; retain data until your retention policy allows
its removal.

Compare the ZIP against the Release SHA256SUMS.txt, check the GitHub
artifact attestation and see manifest.json for the binary fingerprints.
See LICENSE, LEGAL.md and licenses/ for repository and dependency terms.

CatchClaw 防御套件 | %s

将完整的 ZIP 解压到可信的独立版本目录。打开 %s，
选择合成演练。工作台也可读取 examples/cases 中的样例报告。
在解压目录运行以下命令，独立验证运行时的允许、拒绝及重启重送：
    %s --exercise-demo runtime-exercise
交互式演练可运行 --serve-demo runtime-desk-demo，使用输出的本机网址及单个私有凭据；
或使用 --init-demo，按照英文命令启动服务，
在浏览器打开 http://127.0.0.1:8080/runtime/ 并使用本地合成凭证。
使用英文的 --asset-catalog 命令转换 examples/asset-catalog 中的合成基础设施、模型和 MCP 配置目录，
获得类型化资产清单，再按运行时授权登记接入。
独立的本地合成检测质量与资产补证规则验收：
    %s
    %s --review
程序输出 JSON 验收报告，未通过则返回非零退出码。独立样例位于 examples/quality；
本轮验收范围为合成标签。
本地供应链版本及补丁核对：
    %s --demo
使用英文两文件命令生成双语 HTML，在本机浏览器查看部署版本、厂商补丁依据、缺证及复发。
外部姿态核对（使用获准已提供的三路独立材料）：
    %s --demo
使用英文两文件命令生成本机 HTML 报告，查看暴露、认证、恢复观察及复发。
获得明确授权的现场登记文件后，使用 --init-field DIR --registration FILE
创建现场工作区；不要使用合成凭证连接现场。
保留终端才能维持服务运行，按 Ctrl+C 停止服务。把正式配置、凭证、
状态放在安装目录外。升级前停服、备份并核对兼容性，将新包解压到另一目录。
卸载时移除已停止服务的解压目录，按保留政策处理数据。
下载后对照 Release SHA256SUMS.txt 与 GitHub 制品证明核验，包内
manifest.json记录各二进制指纹。依赖许可见 licenses/。

Release and operations guide / 发行与操作说明：
https://github.com/Coff0xc/catchclaw/blob/master/docs/enterprise/suite-release.md
`, t.label(), t.launcher(), workbench, workbench, runtime, runtime, runtime, runtime, connector, connector, connector, connector, connector, connector, quality, quality, supply, supply, perimeter, perimeter,
		runtime, runtime, t.label(), t.launcher(), runtime, quality, quality, supply, perimeter)
	if t.system == "windows" {
		text = "\ufeff" + strings.ReplaceAll(text, "\n", "\r\n")
	}
	return []byte(text)
}
