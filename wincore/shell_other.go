//go:build !linux

/*
 * shell_other.go - 非 Linux 平台的 shell 执行器桩
 *
 * Windows 的数据面是 wintun（Go 库，不走 shell），所以这里不需要真正执行命令：
 * 一旦有代码误调用，返回明确错误而不是"悄悄什么都没做"。
 */
package main

import "errors"

var errNoShell = errors.New("当前平台不支持 shell 引流规则（Windows 走 wintun 数据面）")

func runShell(cmds []string, tolerate func(cmd, out string) bool) error {
	if len(cmds) == 0 {
		return nil
	}
	return errNoShell
}

func tolerateMissing(cmd, out string) bool { return false }

func nftSupported() bool { return false }
