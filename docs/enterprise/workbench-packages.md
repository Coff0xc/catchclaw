# 独立工作台下载与打包

[工作台构建任务](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) · [打包器](../../go/cmd/package-workbench) · [独立工作台入口](../../go/cmd/catchclaw-workbench) · [验收范围 #104](https://github.com/Coff0xc/catchclaw/issues/104)

## 首次使用

从与目标提交对应且已成功的 **Workbench packages** 运行中下载一个 ZIP。先确认仓库、分支和提交由你的组织信任。企业分发前请完成内部审批。这些构建产物没有项目发布签名，校验和只用于核对文件完整性。

| 设备 | 下载文件 | 解压后打开 |
|---|---|---|
| Windows，Intel 或 AMD 64 位 | `catchclaw-workbench-windows-amd64.zip` | `Start-CatchClaw.cmd` |
| Windows，Arm64 | `catchclaw-workbench-windows-arm64.zip` | `Start-CatchClaw.cmd` |
| macOS，Apple 芯片 | `catchclaw-workbench-darwin-arm64.zip` | `Start-CatchClaw.command` |
| macOS，Intel 芯片 | `catchclaw-workbench-darwin-amd64.zip` | `Start-CatchClaw.command` |
| Linux，x86-64 | `catchclaw-workbench-linux-amd64.zip` | `Start-CatchClaw.sh` |
| Linux，Arm64 | `catchclaw-workbench-linux-arm64.zip` | `Start-CatchClaw.sh` |

1. 将整个 ZIP 解压到可信目录。保留启动器与程序的相对位置。用户无需安装 Go、Bash 或编辑清单。
2. 打开上表中的启动器，保持终端窗口运行。它只向相邻的独立程序传入 `--open`。程序先绑定本机回环地址，再请求系统浏览器打开首页。若浏览器未打开，复制终端显示的 `http://127.0.0.1` 地址及端口。
3. 在空白工作区依次选择 **值班演练 → 开始演练 → 发起检查**，跟着[七步手册](guided-shift.md#zh)核对入口和公告。关闭标签页后，用同一终端打印的地址返回，打开 **值班演练** 继续。默认会话保存在进程内存中，重新启动会新开会话。**加载合成样例** 会直接进入含 14 案的完整历史，适合另开会话查看。打开 `T-17` 并选择[核对退款轨迹](refund-timeline.md#zh)会临时写入两份合成事件库，正常结束后清理。请只使用合成材料。
4. 结束时在终端按 `Ctrl+C`。关闭浏览器标签页不会停止工作台。

部分桌面会把脚本作为文本打开，部分解压工具会丢失可执行位。请使用组织认可且保留文件权限的解压方式。若允许直接运行程序，可在解压目录使用 Windows PowerShell 的 `.\catchclaw-workbench.exe --open`，或 macOS 与 Linux 的 `./catchclaw-workbench --open`。如果设备管理或签名策略阻止运行，请联系管理员取得批准的构建。

### 包内材料和校验

每个 ZIP 包含一个与目标平台同名的目录，内有独立工作台程序、启动器、中英文 `README.txt`、`LICENSE`、仓库级 `LEGAL.md`、Go 与第三方依赖的 `licenses/` 以及文件校验清单 `SHA256SUMS`。仓库通用命令行程序未打入这些包。Windows 启动器使用带引号的相邻路径，关闭延迟变量展开，错误时保留窗口。macOS 和 Linux 启动器使用系统 `/bin/sh`，不要求 Bash。

工作流另提供一份同名的外部 `SHA256SUMS`，列出六个 ZIP 的 SHA-256。下载单个包时，在解压前对照文件名和对应摘要。解压后可在包含程序的目录核对内部清单。只对来自可信构建的校验清单执行检查。

| 平台 | 外部 ZIP 摘要示例 | 内部清单核对 |
|---|---|---|
| Windows PowerShell | `Get-FileHash -Algorithm SHA256 .\catchclaw-workbench-windows-amd64.zip` | 用 `Get-FileHash -Algorithm SHA256 .\catchclaw-workbench.exe` 对照内部清单中的程序行 |
| macOS | `shasum -a 256 catchclaw-workbench-darwin-arm64.zip` | `shasum -a 256 -c SHA256SUMS` |
| Linux | `sha256sum catchclaw-workbench-linux-amd64.zip` | `sha256sum -c SHA256SUMS` |

## 维护者构建和验收

以下操作从仓库根目录开始。需要与 [go.mod](../../go/go.mod) 兼容的 Go 工具链及已下载或可获取的模块。发布给用户的 ZIP 无此要求。为每次构建选择单独的输出目录，已有同名生成文件会被替换。

```sh
cd go
go test -mod=readonly -count=1 ./cmd/package-workbench
go vet ./cmd/package-workbench
go run -mod=readonly ./cmd/package-workbench --out ../dist/workbench --check-repeat --smoke
```

- 默认目标为全部六个平台。只构建一个平台时可添加 `--target windows-arm64` 等参数。跨平台单目标构建时省略 `--smoke`，它需要一个本机可运行的目标。
- 每个目标先检查实际依赖闭包，拒绝通用命令注册表等不在允许范围内的本地包。固定独立入口、`CGO_ENABLED=0` 和 CPU 基线，关闭工作区覆盖及 VCS 时间戳，使用 `-trimpath`、只读依赖和固定链接选项。[Go 构建参数](https://pkg.go.dev/cmd/go#hdr-Compile_packages_and_dependencies)
- 每个包都校验二进制的 Go 入口、操作系统、架构及编译设置。归档按文件名排序，使用固定 UTC 时间和明确权限，重新读取最终 ZIP 核对每项内容。两份 `SHA256SUMS` 分别覆盖包内文件与完整 ZIP，清单不对自身计算摘要。
- `--check-repeat` 使用不同的临时目录再次构建并逐字节比对 ZIP。复现条件为相同的源码字节、内嵌资源、依赖及 Go 工具链版本。不同工具链、资源或换行符可能改变产物，不把某一台机器的摘要当成通用版本号。
- `--smoke` 使用从本机 ZIP 中回读的程序，核对原生样例清单、`--open` 参数和默认内存会话的首页。测试只访问刚启动的子进程打印的 `127.0.0.1` 数字端口，关闭代理与跳转，结束后清理子进程。此步骤不会打开图形浏览器。
- 设置 `CATCHCLAW_PACKAGE_INTEGRATION=1` 运行包测试，可同时触发本机构建及实际启动检查。常规单测还会在含空格、中文、`&` 和 `!` 的目录中用测试程序核对本机启动器实际传入的参数。
- 验收覆盖跨平台编译和归档结构，以及执行机器上的原生启动。其他架构的桌面双击、浏览器关联、企业软件分发策略、代码签名和 macOS 公证需在对应环境另行验证。

[工作流](../../.github/workflows/workbench-packages.yml) 在 PR 和 `master` 推送时执行，权限仅为 `contents: read`，不持久化检出凭据，不上传依赖缓存。工作流通过 [actions/upload-artifact](https://github.com/actions/upload-artifact) 的 `archive: false` 直接保存已生成的六个 ZIP 与外部清单，保留 7 天。该流程不创建版本、发布 Release 或向第三方分发。

工作流还在 Windows 与 macOS 的原生运行器执行同一主机构建测试，在 Linux 上从 ZIP 解压并执行[浏览器验收](browser-acceptance.md)。浏览器摘要单独保存，默认不上传截图、工作区、浏览器配置和登录材料。桌面点击、签名和各架构的真实运行需独立验收。

2026-12-26 本地验证使用 Windows amd64、Go 1.27.5，六个目标各重复构建两遍并逐字节比较，Windows amd64 包的本机启动和只读检查通过。其他五个目标在这台机器上只验证编译、归档、入口、架构和包内材料。 [本机整合候选的六档校验清单](benchmarks/workbench-integrated-package-sha256.txt)保留实测文件摘要，其他工具链或 CI 批次应配套使用同轮校验清单。

## English quick start

Download one trusted artifact from a successful **Workbench packages** run using the table above. Extract the whole ZIP and open the matching `Start-CatchClaw` launcher. Keep the terminal open. If your default browser does not start, copy the printed local URL including its port. Start with **Guided shift → Start exercise → Run check** and [follow the seven steps](guided-shift.md#en). To return after closing a tab, reopen the address printed by the same running process and select **Guided shift**. Press `Ctrl+C` in the terminal to stop. Restarting opens a new in-memory session. **Load sample** opens the complete 14-case history in one action. Try it in a separate session. The optional [T-17 timeline](refund-timeline.md#en) creates two temporary stores for synthetic events and removes them on return.

No Go installation, Bash or configuration file is required for end users. If desktop policy or signing requirements prevent launch, request an approved build from your administrator. The ZIP includes a bilingual quick start and checksums. The separate workflow manifest covers the ZIP itself. Verify provenance separately before use.
