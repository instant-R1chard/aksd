//go:build !windows && !linux

/*
 * platform_other.go - 其它平台（macOS / BSD）的最小默认值
 *
 * 只是为了"能在开发机上 go build / go test"，不承诺数据面可用：
 * 没有 wintun 也没有 nft，引流后端会落到 none，界面会如实显示不可用。
 */
package main

import (
	"os"
	"path/filepath"
)

func platformDefaults() platformInfo {
	return platformInfo{
		Name:       "other",
		DataDir:    "data",
		WebDir:     firstExistingDirOther("./www", filepath.Join("..", "src", "akd", "www")),
		CacheDir:   filepath.Join(os.TempDir(), "akd-cache"),
		ListenAddr: "127.0.0.1",
		LocalOnly:  true,
	}
}

func firstExistingDirOther(cands ...string) string {
	for _, c := range cands {
		if st, err := os.Stat(filepath.Join(c, "index.html")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}
