//go:build windows

/*
 * platform_windows.go - Windows 单机形态默认值
 *
 * Windows 端定位是「全功能调试机」：能开 TUN、能抓本机流量、能看完整前端，
 * 但不需要 procd/UCI 那套。路径全部相对当前目录，方便一个文件夹拷走就能跑。
 */
package main

import (
	"os"
	"path/filepath"
)

func platformDefaults() platformInfo {
	return platformInfo{
		Name:       "windows",
		DataDir:    "data",
		WebDir:     findLocalWebDir(),
		CacheDir:   filepath.Join(os.TempDir(), "akd-cache"),
		ListenAddr: "127.0.0.1", // 单机调试，别把控制台暴露到局域网
		LocalOnly:  true,        // 只加速本机：wintun 接管的是本机全部流量
	}
}

/*
findLocalWebDir：按"开发态优先"的顺序找前端资源。

	wincore 里跑      -> ../src/akd/www      （仓库结构，改一行前端刷新即见）
	拷到别处单独跑    -> ./www
	发布包            -> ./www（与 exe 同级）

都找不到就返回空串 —— Windows 后端允许完全无 UI 运行，不报错。
*/
func findLocalWebDir() string {
	cands := []string{
		filepath.Join("..", "src", "akd", "www"),
		"www",
		filepath.Join("src", "akd", "www"),
	}
	// exe 所在目录下的 www（从别处启动时 cwd 可能不同）
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "www"))
	}
	for _, c := range cands {
		if st, err := os.Stat(filepath.Join(c, "index.html")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}
