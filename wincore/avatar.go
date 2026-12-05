package main

import (
	_ "embed"
	"net/http"
	"os"
	"strconv"
)

// defaultAvatarPNG：内置默认头像。
// /api/avatar 在任何情况下都必须返回一张图——官方客户端在没有 userpic 缓存时
// 也显示默认头像，不会让 <img> 拿到 404（浏览器会记成资源错误）。
//
//go:embed assets/avatar_default.png
var defaultAvatarPNG []byte

// serveAvatar 输出头像：本地缓存优先，缺失时回落到内置默认图。
func (c *Core) serveAvatar(w http.ResponseWriter, r *http.Request) {
	if p := c.localHeadImage(); p != "" {
		if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Cache-Control", "no-store")
			http.ServeFile(w, r, p)
			return
		}
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(defaultAvatarPNG)))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(defaultAvatarPNG)
}
