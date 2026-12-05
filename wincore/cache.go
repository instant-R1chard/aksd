package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

/*
带 TTL 的内存缓存 + 可选落盘。

背景：游戏列表（389 个游戏 / 60KB）、区服列表、独享线路节点这些上游数据
变化极慢（小时级），但前端每次切页、每次搜索、重启后第一次打开都要现拉一遍。
实测上游 TLS+响应 0.9~1.8s，加上全局锁串行化，首页打开就是"转圈"。

这里只做最朴素的两件事：
  1. 内存命中直接返回（0ms）；
  2. 进程重启后从 data/cache 读回上次结果（磁盘 mtime 当时间戳，过 TTL 即失效）。

并发安全由各自的小锁保证，不碰 c.mu —— 否则读接口又要排到业务锁上。
*/

type memItem struct {
	at time.Time
	v  any
}

type memCache struct {
	mu sync.Mutex
	m  map[string]memItem
}

func newMemCache() *memCache {
	return &memCache{m: make(map[string]memItem)}
}

// get：命中且未过期才返回
func (k *memCache) get(key string, ttl time.Duration) (any, bool) {
	if k == nil {
		return nil, false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	it, ok := k.m[key]
	if !ok {
		return nil, false
	}
	if ttl > 0 && time.Since(it.at) > ttl {
		return nil, false
	}
	return it.v, true
}

func (k *memCache) set(key string, v any) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.m[key] = memItem{at: time.Now(), v: v}
	k.mu.Unlock()
}

func (k *memCache) del(key string) {
	if k == nil {
		return
	}
	k.mu.Lock()
	delete(k.m, key)
	k.mu.Unlock()
}

/* ---------------------------------------------------------------- 磁盘层 */

// cacheFile：data/cache 下的缓存文件；目录不存在就建
func (c *Core) cacheFile(name string) string {
	dir := filepath.Join(c.dataDir, "cache")
	_ = os.MkdirAll(dir, 0o755)
	return filepath.Join(dir, name)
}

// saveJSONCache：先写临时文件再 rename，断电/退出时不会留下半个 JSON
func (c *Core) saveJSONCache(name string, v any) error {
	path := c.cacheFile(name)
	text, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, text, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

/* ---------------------------------------------------------------- 业务缓存 */

const (
	// 游戏列表：上游 60KB/389 条，内容一天都不一定变一次
	gameListTTL = 30 * time.Minute
	// 区服列表：跟版本走，半小时足够
	gameServersTTL = 30 * time.Minute
	// 独享线路节点：跟节点上下线有关，10 分钟
	exipNodesTTL = 10 * time.Minute
	// "我的游戏"：用户随时会加速新游戏，缓存要短；一次请求 200ms 左右
	myGamesTTL = 2 * time.Minute
)

var (
	gameListCache    = newMemCache()
	gameServersCache = newMemCache()
	exipNodesCache   = newMemCache()
	myGamesCache     = newMemCache()
)

// loadJSONCache：按文件 mtime 判断新鲜度（重启后仍能命中，且不需要额外存时间戳）
func (c *Core) loadJSONCache(name string, ttl time.Duration, out any) bool {
	path := c.cacheFile(name)
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	if ttl > 0 && time.Since(st.ModTime()) > ttl {
		return false
	}
	text, err := os.ReadFile(path)
	if err != nil || len(text) == 0 {
		return false
	}
	return json.Unmarshal(text, out) == nil
}
