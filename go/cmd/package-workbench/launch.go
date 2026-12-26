package main

import (
	"fmt"
	"strings"
)

func (t target) launcher() string {
	switch t.system {
	case "windows":
		return "Start-CatchClaw.cmd"
	case "darwin":
		return "Start-CatchClaw.command"
	default:
		return "Start-CatchClaw.sh"
	}
}

func (t target) script() []byte {
	if t.system == "windows" {
		// ASCII source and a quoted, script-relative path avoid the current
		// code page, spaces, ampersands and delayed expansion of '!'.
		return []byte("@echo off\r\n" +
			"setlocal DisableDelayedExpansion\r\n" +
			"\"%~dp0catchclaw-workbench.exe\" --open\r\n" +
			"if errorlevel 1 (\r\n" +
			"  echo Workbench stopped. See README.txt and the error above.\r\n" +
			"  pause\r\n" +
			"  exit /b 1\r\n" +
			")\r\n")
	}
	return []byte(`#!/bin/sh
case "$0" in
    */*) here=${0%/*} ;;
    *) here=. ;;
esac
exec "$here/catchclaw-workbench" --open
`)
}

func (t target) instructions() []byte {
	return t.guide(true)
}

// A historical package must keep the exact guide shipped with its assets.
// Each archive has one expected guide, including its platform line endings.
func (t target) guide(guided bool) []byte {
	en, zh := `3. Choose the sample data in the browser to start the synthetic exercise.
   If the browser stays closed, copy the printed http://127.0.0.1 address.
4. Press Ctrl+C in the terminal to stop. The default session is in memory.
   Closing the browser tab alone leaves the local process running.`, `3. 在浏览器中选择加载样例，开始合成演练。若浏览器没有打开，请复制终端显示的
   http://127.0.0.1 地址，包含端口号。
4. 在终端按 Ctrl+C 停止。默认会话只在内存中保留。仅关闭网页不会停止本地进程。`
	if guided {
		en, zh = `3. Open the printed http://127.0.0.1 address if the browser stays closed.
   Choose Guided shift, then Start exercise. The seven steps load local
   synthetic evidence. Nothing is sent to a supplier or a customer.
4. Run the gateway check. Review support-mcp, verify its repair, check for
   recurrence and claim candidate-mcp. Then load DEMO-MCP-01, verify the
   upgrade and load the rollback. Compare all three deployment actions.
5. Use Guided shift in the menu to resume. Load sample is a separate path
   with 14 cases and the final outcomes. To start again without losing any
   work, launch a second copy and use the new address in its terminal.
6. Closing a tab leaves the service running. Ctrl+C in its terminal stops
   that service and clears its default in-memory session.`, `3. 浏览器未打开时，请复制终端显示的 http://127.0.0.1 地址，包含端口号。
   选择「值班演练」，点击「开始演练」。七步合成演练只读取本机样例，
   不会向厂商或客户发送数据。
4. 发起网关检查，查看 support-mcp，复核修复，随访复发，再认领 candidate-mcp。
   载入 DEMO-MCP-01，复核升级后载入回退记录。对照三个部署各自的处置建议。
5. 从导航中的「值班演练」返回当前步骤。「加载样例」会直接打开已有最终结果的
   14 个案件。若想从头开始并保留当前工作，请另开一份工作台，访问新终端显示的地址。
6. 仅关闭网页不会停止服务。要停止本次服务并清空默认内存会话，在对应终端按 Ctrl+C。`
	}
	text := fmt.Sprintf(`CatchClaw Workbench  |  %s

1. Extract the entire ZIP to a folder you trust.
2. Open %s. Keep its terminal open while you work.
%s

If the desktop opens the launcher as text, run the following command in a
terminal in the extracted folder.
    %s --open
If your organization blocks unsigned software, ask your administrator for
an approved build. The checksums detect changes. They do not sign the app.

This distribution contains the local workbench only. Use synthetic data.
LICENSE and LEGAL.md cover the repository. See licenses/ for dependencies.

CatchClaw 企业工作台  |  %s

1. 将 ZIP 完整解压到可信目录。
2. 打开 %s，使用期间保持终端窗口打开。
%s

若桌面把启动器当成文本，请在解压目录打开终端并运行以下命令。
    %s --open
若组织限制未签名软件，请向管理员申请获准的版本。校验和仅供核对文件完整性。

此包仅含本地工作台。请使用合成数据。仓库许可及使用说明见 LICENSE 与 LEGAL.md，
依赖许可见 licenses/。
`, t.label(), t.launcher(), en, t.localCommand(), t.label(), t.launcher(), zh, t.localCommand())
	if t.system == "windows" {
		text = "\ufeff" + strings.ReplaceAll(text, "\n", "\r\n")
	}
	return []byte(text)
}

func (t target) localCommand() string {
	if t.system == "windows" {
		return ".\\" + t.executable()
	}
	return "./" + t.executable()
}
