//go:build linux

/*
 * shell_linux.go - 规则下发用的 shell 执行器（仅 Linux/OpenWrt）
 *
 * 引流规则本质是 nft / ip 命令，只有 Linux 有。把它单独放一个文件，
 * 是为了让"平台边界"在目录结构上一眼可见：Windows 构建里，
 * 任何想执行 shell 规则的代码都拿不到实现，链接期就会暴露出来，
 * 而不是等到运行时才在 cmd.exe 上炸。
 */
package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// runShell：逐条执行 shell 命令，失败即停（tolerate 返回 true 的算可接受）
func runShell(cmds []string, tolerate func(cmd, out string) bool) error {
	for _, cmd := range cmds {
		out, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput()
		if err == nil {
			continue
		}
		s := strings.TrimSpace(string(out))
		if tolerate != nil && tolerate(cmd, s) {
			continue
		}
		return fmt.Errorf("%s（%s）", s, cmd)
	}
	return nil
}

// tolerateMissing：清理类命令在"本来就不存在"时必然失败，属正常
func tolerateMissing(cmd, out string) bool {
	if strings.HasPrefix(cmd, "nft delete") {
		return true
	}
	for _, kw := range []string{"No such file", "does not exist", "No such"} {
		if strings.Contains(out, kw) {
			return true
		}
	}
	return false
}

// nftSupported：当前环境能不能真的执行 nft 规则（已安装 nft 命令）
func nftSupported() bool { return hasBinary("nft") }
