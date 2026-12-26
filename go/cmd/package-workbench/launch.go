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
	text := fmt.Sprintf(`CatchClaw Workbench  |  %s

1. Extract the entire ZIP to a folder you trust.
2. Open %s. Keep its terminal open while you work.
3. Choose the sample data in the browser to start the synthetic exercise.
   If the browser stays closed, copy the printed http://127.0.0.1 address.
4. Press Ctrl+C in the terminal to stop. The default session is in memory.
   Closing the browser tab alone leaves the local process running.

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
3. 在浏览器中选择加载样例，开始合成演练。若浏览器没有打开，请复制终端显示的
   http://127.0.0.1 地址，包含端口号。
4. 在终端按 Ctrl+C 停止。默认会话只在内存中保留。仅关闭网页不会停止本地进程。

若桌面把启动器当成文本，请在解压目录打开终端并运行以下命令。
    %s --open
若组织限制未签名软件，请向管理员申请获准的版本。校验和仅供核对文件完整性。

此包仅含本地工作台。请使用合成数据。仓库许可及使用说明见 LICENSE 与 LEGAL.md，
依赖许可见 licenses/。
`, t.label(), t.launcher(), t.localCommand(), t.label(), t.launcher(), t.localCommand())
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
