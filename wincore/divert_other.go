//go:build !windows && !linux

/*
 * divert_other.go - 其它平台（macOS / BSD）：没有引流后端
 *
 * 只为"能在开发机上 go build / go test"。pickPlane 会返回空 + 明确原因，
 * 界面显示"当前平台无可用数据面"，不会假装加速成功。
 */
package main

func buildDivertList() []divertBackend { return nil }
