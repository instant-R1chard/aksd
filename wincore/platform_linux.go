//go:build linux

/*
 * platform_linux.go - Linux / OpenWrt 形态默认值
 *
 * 同一份二进制要在两种 Linux 上跑，差别只在路径与缓存落点：
 *
 *	OpenWrt  /etc/akd（overlay）+ /usr/share/akd/www + /tmp/akd（tmpfs）
 *	通用发行版  ./data + ./www + /var/cache/akd
 *
 * 运行期用 /etc/openwrt_release 判别，不需要单独的构建目标 ——
 * 路由器上刷固件的人不会去挑一个"openwrt 专用版"。
 */
package main

import (
	"os"
	"path/filepath"
	"strings"
)

func platformDefaults() platformInfo {
	if isOpenWrt() {
		return platformInfo{
			Name:       "openwrt",
			DataDir:    "/etc/akd",
			WebDir:     firstExistingDir("/usr/share/akd/www", "./www"),
			CacheDir:   "/tmp/akd", // 必须 tmpfs：overlay 写多了磨损 flash
			ListenAddr: "0.0.0.0",  // 旁路由：必须能从内网访问控制台
			LocalOnly:  false,      // 旁路由形态：按绑定的局域网设备分流
		}
	}
	return platformInfo{
		Name:       "linux",
		DataDir:    "data",
		WebDir:     firstExistingDir("./www", filepath.Join("..", "src", "akd", "www")),
		CacheDir:   "/var/cache/akd",
		ListenAddr: "127.0.0.1",
		LocalOnly:  false,
	}
}

// isOpenWrt：/etc/openwrt_release 存在，或 os-release 里 ID 是 openwrt
func isOpenWrt() bool {
	if _, err := os.Stat("/etc/openwrt_release"); err == nil {
		return true
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		return strings.Contains(strings.ToLower(string(b)), "openwrt")
	}
	return false
}

// firstExistingDir：返回第一个含 index.html 的目录，都不存在则空串
func firstExistingDir(cands ...string) string {
	for _, c := range cands {
		if st, err := os.Stat(filepath.Join(c, "index.html")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}
