//go:build windows

/*
 * cleanup_windows.go - 控制台关闭/注销时把系统状态收干净
 *
 * 为什么必须做这件事（2026-11-04 的两次事故）：
 *
 *	1) akd 是双击 start_akd.cmd 起的，用户关窗口 = CTRL_CLOSE_EVENT。
 *	   Go 的 os/signal 不把这个事件翻译成 SIGINT，所以之前所有"停止加速"
 *	   的清理逻辑**根本不会跑**：进程被直接杀掉，wintun 网卡和上千条路由
 *	   留在系统里（表现为"加速永远起不来 + 时好时坏"）。
 *	2) 现在多了一层 DNS：如果系统 DNS 还指着 127.0.0.1 而进程没了，
 *	   整机域名解析全挂——这不是"加速失效"，是"上不了网"。
 *
 * 所以关窗口时必须抢在进程被杀之前（Windows 只给约 5 秒）：
 *
 *	先恢复 DNS（毫秒级、必须完成），再尽力撤路由/关网卡（可能几百毫秒到
 *	两秒）。清理整体加 4 秒兜底，绝不因为某一层卡住而让 DNS 留在半路。
 */
package main

import (
	"log"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

var (
	// x/sys/windows 没有封装这个函数，直接取 kernel32 的导出
	procSetConsoleCtrlHandler = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	consoleCleanupOnce        sync.Once
)

// setConsoleCtrlHandler：注册/注销控制台事件处理器。
func setConsoleCtrlHandler(cb uintptr, add bool) error {
	var addFlag uintptr
	if add {
		addFlag = 1
	}
	r1, _, err := procSetConsoleCtrlHandler.Call(cb, addFlag)
	if r1 == 0 {
		if err != nil {
			return err
		}
		return windows.ERROR_INVALID_FUNCTION
	}
	return nil
}

/*
installConsoleCleanup：注册控制台事件处理。

返回值语义：回调返回 1 表示"我处理了"，系统就不再调用默认处理器；
默认处理器会立即 TerminateProcess，那我们就没机会恢复 DNS 了。
*/
func installConsoleCleanup(fn func()) {
	consoleCleanupOnce.Do(func() {
		cb := windows.NewCallback(func(ctrl uint32) uintptr {
			switch ctrl {
			case windows.CTRL_C_EVENT, windows.CTRL_BREAK_EVENT,
				windows.CTRL_CLOSE_EVENT, windows.CTRL_LOGOFF_EVENT,
				windows.CTRL_SHUTDOWN_EVENT:
				fn()
				return 1
			}
			return 0
		})
		if err := setConsoleCtrlHandler(cb, true); err != nil {
			log.Printf("[akd] 注册控制台退出清理失败：%v（关窗口后可能残留 DNS/路由）", err)
		}
	})
}

// exitCleanup：关窗口/注销/关机时的清理序列。函数末尾直接退出进程。
func (c *Core) exitCleanup() {
	log.Printf("[akd] 收到退出事件，正在恢复系统状态（DNS → 路由 → 网卡）…")

	// 第一步必须同步完成：DNS 不恢复，用户重开浏览器就是"无法解析"
	disableDNSRedirect()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.clearDivert()
	}()
	select {
	case <-done:
		log.Printf("[akd] 清理完成，退出")
	case <-time.After(4 * time.Second):
		// 路由/网卡残留不影响上网（适配器一关路由就失效），可以放弃
		log.Printf("[akd] 清理超时（4s），强制退出（DNS 已恢复，网络可用）")
	}
	os.Exit(0)
}
