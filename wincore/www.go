/*
 * www.go - 内置控制台静态资源
 *
 * 为什么 Go 版也要提供前端：OpenWrt 上用户装完 akd 直接浏览器开 8080 就能用，
 * 不必再装 luci-app-akd；Windows 上改一行 app.js 刷新即见，不用另起 debug_server.js。
 * 两份前端资源是同一批文件（src/akd/www），C 版与 Go 版共用，不会出现"两边不一致"。
 *
 * 三个约束：
 *
 *  1. /api/ 下的请求一律不碰 —— 静态服务只做兜底，绝不抢业务路由；
 *  2. 构建期预压缩的 .gz 优先发送（C 版 Makefile 里已 gzip -9，路由器上省 CPU）；
 *  3. 缓存策略按文件类型分开：assets 长缓存，index/app.js/style.css 每次校验。
 *     前端迭代时被浏览器缓存咬过一次（改完样式看不见效果，误判成没修好），
 *     所以入口文件宁可多一次 304，也不要让用户拿到旧版本。
 */
package main

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// serveWeb：命中静态资源返回 true；false 表示交给 API 路由继续处理。
func (c *Core) serveWeb(w http.ResponseWriter, r *http.Request) bool {
	if !plat.webEnabled() {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	urlPath := r.URL.Path
	if strings.HasPrefix(urlPath, "/api/") || urlPath == "/api" {
		return false
	}

	root, err := filepath.Abs(plat.WebDir)
	if err != nil {
		return false
	}

	// path.Clean 会把 ".." 折掉，再拼到 root 下就不会越界
	rel := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if rel == "" || rel == "." {
		rel = "index.html"
	}
	full := filepath.Join(root, filepath.FromSlash(rel))

	// 二次确认仍在 root 之内（符号链接 / Windows 盘符大小写都可能绕过上面的 Clean）
	if relFull, err := filepath.Abs(full); err != nil || !strings.HasPrefix(relFull, root) {
		return false
	}

	st, statErr := os.Stat(full)
	if statErr != nil || st.IsDir() {
		/* 单页应用兜底：非 assets 的非文件路径交给 index.html 处理。
		   assets 下找不到就老实 404 —— 把图片 404 也返回 HTML 会让前端更难排查。 */
		if strings.HasPrefix(rel, "assets/") {
			http.NotFound(w, r)
			return true
		}
		full = filepath.Join(root, "index.html")
		if st2, err := os.Stat(full); err != nil || st2.IsDir() {
			return false // 连 index.html 都没有：这不是一份可用的前端，交回业务路由
		}
	}

	serveWebFile(w, r, full, rel)
	return true
}

// serveWebFile：带 gzip 协商与分级缓存的文件响应。
func serveWebFile(w http.ResponseWriter, r *http.Request, full, rel string) {
	// 入口文件不缓存（每次 If-None-Match 校验）；assets 下的静态图长缓存
	if strings.HasPrefix(rel, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=604800") // 7 天
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("Vary", "Accept-Encoding")

	/* gzip：构建期已产出 xxx.gz 就直接发，路由器上不必实时压缩。
	   只在客户端明确接受时才用，且 .gz 必须比源文件新（避免前端改了没重新打包）。 */
	if acceptsGzip(r) {
		gz := full + ".gz"
		if gs, gerr := os.Stat(gz); gerr == nil && !gs.IsDir() {
			if ss, serr := os.Stat(full); serr != nil || !gs.ModTime().Before(ss.ModTime()) {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Type", contentTypeOf(full))
				http.ServeFile(w, r, gz)
				return
			}
		}
	}

	// 让 ServeFile 负责 Range / If-Modified-Since / Content-Type
	http.ServeFile(w, r, full)
}

func acceptsGzip(r *http.Request) bool {
	for _, enc := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		if strings.EqualFold(strings.TrimSpace(strings.SplitN(enc, ";", 2)[0]), "gzip") {
			return true
		}
	}
	return false
}

// contentTypeOf：.gz 文件自身没有扩展名信息，得按去掉 .gz 的原名判类型。
// （Go 的 mime 表里没有 .js.gz，不显式设置会变成 application/octet-stream）
func contentTypeOf(gzPath string) string {
	base := strings.TrimSuffix(filepath.Base(gzPath), ".gz")
	switch strings.ToLower(filepath.Ext(base)) {
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	}
	return "application/octet-stream"
}

// touchWebStamp：启动时写一个时间戳，排查"前端是不是旧版本"时用
// （/api/status 里带 web_dir 与 mtime，一眼能对上是哪份资源）
func webStamp() (dir string, mtime time.Time) {
	if !plat.webEnabled() {
		return "", time.Time{}
	}
	dir = plat.WebDir
	if st, err := os.Stat(filepath.Join(dir, "app.js")); err == nil {
		mtime = st.ModTime()
	}
	return
}
