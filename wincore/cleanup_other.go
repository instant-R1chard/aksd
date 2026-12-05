//go:build !windows

/*
 * cleanup_other.go - 非 Windows 平台不需要控制台事件钩子
 *
 * Linux/OpenWrt 上 akd 由 procd/init 管理，SIGTERM 走的是正常的关闭路径
 * （main 里的 ListenAndServe 被打断，defer/信号处理负责收尾），不存在
 * Windows 那种"关窗口直接 TerminateProcess"的事件模型。
 */
package main

func installConsoleCleanup(fn func()) {}

// exitCleanup：Windows 专用，这里保留空实现让 main 的调用点保持单一分支。
func (c *Core) exitCleanup() {}
