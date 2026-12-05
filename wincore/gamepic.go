/*
 * gamepic.go - /api/gamepic/<game_id>：返回游戏 hero 大图（_big 1218x728）。
 *
 * 图源（官方逆向定案）：
 *   1. 官方 CDN：https://gdl-js.akspeedy.com/ak_game/ak_pc_new/<id>/<id>_big.png
 *      需 Token 头（裸请求 404，带会话 Token 200），MITM 证实官方客户端直连此域。
 *      首次拉取后落盘缓存（data/gamepic/<id>_big.png），之后直出本地。
 *   2. 官方客户端本地缓存（Windows 调试环境）：cache/gamepic/<id>_big.png
 *   3. 均无 → 404（前端渐变兜底）
 */
package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// akGamePicCDN：官方游戏图 CDN 前缀（gdl-js，Token 鉴权）
const akGamePicCDN = "https://gdl-js.akspeedy.com/ak_game/ak_pc_new/"

var gamepicLocalDirs = []string{
	`C:\Program Files (x86)\AKPlatform\cache\gamepic`,
	`C:\Program Files\AKPlatform\cache\gamepic`,
	"/usr/share/akd/gamepic",
}

func (c *Core) gamepicDir() string {
	d := filepath.Join(c.dataDir, "gamepic")
	os.MkdirAll(d, 0o755)
	return d
}

func (c *Core) gamepicHandler(w http.ResponseWriter, r *http.Request, idStr string) {
	idStr = strings.TrimSuffix(strings.TrimSpace(idStr), ".png")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	// 尺寸：list（180x180 卡片图）/ little（40x40 底栏与侧栏图标）/
	//      default（220x304）/ big（1218x728 hero）；未知尺寸回落到 big
	size := r.URL.Query().Get("size")
	switch size {
	case "list", "little", "default", "big":
	default:
		size = "big"
	}
	name := strconv.Itoa(id) + "_" + size + ".png"

	// 1. 进程磁盘缓存
	cached := filepath.Join(c.gamepicDir(), name)
	if fi, err := os.Stat(cached); err == nil && fi.Size() > 0 {
		serveGamepic(w, r, cached, name)
		return
	}

	// 2. 官方 CDN（带会话 Token）
	if token := c.sessionToken(); token != "" {
		url := akGamePicCDN + strconv.Itoa(id) + "/" + name
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, url, nil)
		req.Header.Set("Token", token)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusOK && resp.ContentLength > 0 {
				if f, oerr := os.Create(cached); oerr == nil {
					if _, cerr := io.Copy(f, resp.Body); cerr == nil {
						f.Close()
						resp.Body.Close()
						serveGamepic(w, r, cached, name)
						return
					}
					f.Close()
					os.Remove(cached)
				}
			}
			resp.Body.Close()
		}
	}

	// 3. 官方客户端本地缓存（Windows 调试环境兜底）
	for _, dir := range gamepicLocalDirs {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
			serveGamepic(w, r, p, name)
			return
		}
	}
	http.NotFound(w, r)
}

func serveGamepic(w http.ResponseWriter, r *http.Request, path, name string) {
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// sessionToken：当前会话 Token（无登录时为空）。
// 走只读快照，不加锁——封面图是最高频的请求（一屏几十张），
// 绝不能让它在任何一个写操作后面排队。
func (c *Core) sessionToken() string {
	return c.ro().Session.Token
}
