//go:build !windows

/*
 * udpowner_other.go - 非 Windows 平台没有 GetExtendedUdpTable，
 * 进程归属一律返回空（状态里显示 "-"，不影响任何流量走向）。
 */

package main

func udpOwnerByPort(port uint16) string { return "" }
