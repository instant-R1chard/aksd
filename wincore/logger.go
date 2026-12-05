/*
 * logger.go - 后端日志预留（OpenWrt LuCI「日志」功能对接）。
 *
 * 三路输出：
 *   1. stdout —— 控制台 / OpenWrt init 脚本重定向到 syslog（procd stdout → logd）
 *   2. 环形内存缓冲 —— /api/log 端点供 LuCI 日志页直接 fetch（最近 N 行）
 *   3. 可选文件 —— 启动参数 --log <path>（如 /tmp/akd.log），追加写 + 1MB 轮转截断
 *
 * 用法：log.SetOutput(setupLogging(logPath)) 后，全部 log.Printf 自动三路。
 */
package main

import (
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
)

const (
	logRingCap   = 800     // 环形缓冲行数上限
	logRotateMax = 1 << 20 // 文件 1MB 轮转截断
)

type ringLog struct {
	mu    sync.Mutex
	lines []string
}

var logRing = &ringLog{lines: make([]string, 0, logRingCap)}

/* maskPII：日志脱敏——11 位大陆手机号（1 开头、第二位 3-9）打码成 139*****974。
 *
 * 为什么在日志层做：上游登录/续期响应体里带明文 user_account，而 upstream.go
 * 会把响应前 400 字节打进日志，前端「日志」页（/api/log）与 --log 文件都能看到。
 * 仅靠 /api/status 出口打码堵不住这条路（2026-11-03 实测复现）。
 * 放在 multiWriter 最前面，stdout / 环形缓冲 / 文件三路一次覆盖。 */
var phoneRe = regexp.MustCompile(`(^|[^0-9])(1[3-9][0-9]{9})([^0-9]|$)`)

func maskPII(s string) string {
	if len(s) < 11 {
		return s
	}
	return phoneRe.ReplaceAllStringFunc(s, func(m string) string {
		loc := phoneRe.FindStringSubmatchIndex(m)
		// loc: [0:1 整体][2:3 前缀][4:5 手机号][6:7 后缀]
		if len(loc) < 8 || loc[4] < 0 {
			return m
		}
		phone := m[loc[4]:loc[5]]
		return m[:loc[4]] + phone[:3] + "*****" + phone[8:] + m[loc[5]:]
	})
}

// Write：拆行写入环形缓冲
func (r *ringLog) Write(p []byte) (int, error) {
	s := string(p)
	r.mu.Lock()
	for _, ln := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if ln == "" {
			continue
		}
		r.lines = append(r.lines, ln)
		if len(r.lines) > logRingCap {
			r.lines = r.lines[len(r.lines)-logRingCap:]
		}
	}
	r.mu.Unlock()
	return len(p), nil
}

// snapshot：取最近 n 行
func (r *ringLog) snapshot(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > len(r.lines) {
		n = len(r.lines)
	}
	out := make([]string, n)
	copy(out, r.lines[len(r.lines)-n:])
	return out
}

// multiCloser：聚合多 Writer（stdout / ring / file）
type multiWriter struct {
	ws   []io.Writer
	file *os.File
}

func (m *multiWriter) Write(p []byte) (int, error) {
	n := len(p)
	// 三路统一脱敏：stdout / 环形缓冲 / 文件。先脱敏再分发，避免"只在网页打码、
	// 落地文件仍明文"这种半吊子防护。
	if red := maskPII(string(p)); red != string(p) {
		p = []byte(red)
	}
	for _, w := range m.ws {
		if _, err := w.Write(p); err != nil {
			return n, err
		}
	}
	// 文件超限轮转截断（保留最近内容，日志场景足够）
	if m.file != nil {
		if st, err := m.file.Stat(); err == nil && st.Size() > logRotateMax {
			m.file.Truncate(0)
			m.file.Seek(0, io.SeekStart)
		}
	}
	return n, nil
}

// setupLogging：替换 log 默认输出为「stdout + 环形缓冲 +（可选）文件」；
// 返回聚合 writer。logPath 为空时仅前两路。
func setupLogging(logPath string) *multiWriter {
	ws := []io.Writer{os.Stdout, logRing}
	m := &multiWriter{ws: ws}
	if logPath != "" {
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			m.file = f
			m.ws = append(m.ws, f)
		} else {
			log.Printf("[log] 日志文件打开失败（仅控制台+内存）: %v", err)
		}
	}
	log.SetOutput(m)
	log.SetFlags(log.LstdFlags)
	return m
}

// logAPI：/api/log 处理 —— 返回最近 lines 行（默认 200，上限 ring 容量）
func logAPI(lines int) map[string]any {
	if lines <= 0 {
		lines = 200
	}
	return map[string]any{
		"lines": logRing.snapshot(lines),
	}
}
