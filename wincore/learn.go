/*
 * learn.go - 被动嗅探：mDNS（UDP 5353 组播）设备↔主机名↔服务类型学习。
 * DNS 53 端口嗅探（OpenWrt 上 dnsmasq 流量）结构相同，同一解析器复用；
 * Windows 调试环境仅 mDNS 组播可达，53 嗅探仅 OpenWrt 启用（net.ListenMulticastUDP）。
 * 学习结果写入 devices.go 的 deviceStore（hostname / domains / guess 细化）。
 */
package main

import (
	"log"
	"net"
	"strings"
	"sync/atomic"
)

// 嗅探统计（/api/learn）
var (
	sniffPackets int64 // 已解析的 mDNS 报文数
	sniffLearned int64 // 学习到的记录数
)

// serviceHints：mDNS 服务类型 → 设备类型细化
var serviceHints = []struct {
	suffix string // 服务实例后缀
	guess  string // 设备类型
}{
	{"_nsw-ns", "console"},   // Nintendo Switch
	{"_nintendo", "console"}, // Nintendo
	{"_sony", "console"},     // Sony
	{"_ps4", "console"},      // PS4 remote play
	{"_ps5", "console"},      // PS5 remote play
	{"_xbox", "console"},     // Xbox
	{"_xboxone", "console"},  // Xbox One
	{"_airplay", "phone"},    // iOS/macOS AirPlay
	{"_raop", "phone"},       // iOS AirPlay audio
	{"_companion", "phone"},  // iOS/macOS
	{"_googlecast", "tv"},    // Android TV / Chromecast
	{"_androidtv", "tv"},     // Android TV
	{"_sftp-ssh", "pc"},      // 通用主机
	{"_smb", "pc"},           // Windows 文件共享
	{"_workstation", "pc"},   // Windows
	{"_rdp", "pc"},           // 远程桌面主机
}

// refineGuess：按 mDNS 服务名细化设备类型
func refineGuess(name string) string {
	ln := strings.ToLower(name)
	for _, h := range serviceHints {
		if strings.Contains(ln, h.suffix) {
			return h.guess
		}
	}
	return ""
}

/* ---------------------------------------------------------------- DNS 报文解析 */

type dnsRecord struct {
	Name string
	Type uint16
	IP   string // A/AAAA 记录的地址（可空）
	Data string // PTR/TXT 等（可空）
}

// parseDNS：轻量 DNS/mDNS 报文解析（含压缩指针），提取所有记录
func parseDNS(buf []byte) []dnsRecord {
	if len(buf) < 12 {
		return nil
	}
	qd := int(buf[4])<<8 | int(buf[5])
	an := int(buf[6])<<8 | int(buf[7])
	pos := 12

	readName := func(p int) (string, int) {
		var parts []string
		jumped := false
		next := p
		depth := 0
		for {
			if depth > 8 || p >= len(buf) {
				break
			}
			l := int(buf[p])
			if l&0xc0 == 0xc0 { // 压缩指针
				if !jumped {
					next = p + 2
					jumped = true
				}
				p = (l&0x3f)<<8 | int(buf[p+1])
				depth++
				continue
			}
			if l == 0 {
				if !jumped {
					next = p + 1
				}
				break
			}
			if p+1+l > len(buf) {
				break
			}
			parts = append(parts, string(buf[p+1:p+1+l]))
			p += 1 + l
			depth++
		}
		return strings.Join(parts, "."), next
	}

	var recs []dnsRecord
	// Questions
	for i := 0; i < qd && pos < len(buf); i++ {
		name, np := readName(pos)
		if np+4 > len(buf) {
			return recs
		}
		pos = np + 4
		_ = name // 查询名也可用于域名学习（由调用方决定）
	}
	// Answers / Additionals
	for i := 0; i < an && pos+10 <= len(buf); i++ {
		name, np := readName(pos)
		if np+10 > len(buf) {
			break
		}
		rtype := uint16(buf[np])<<8 | uint16(buf[np+1])
		rdlen := int(buf[np+8])<<8 | int(buf[np+9])
		rdata := np + 10
		rec := dnsRecord{Name: name, Type: rtype}
		if rdata+rdlen <= len(buf) {
			rd := buf[rdata : rdata+rdlen]
			switch rtype {
			case 1: // A
				if len(rd) == 4 {
					rec.IP = net.IP(rd).String()
				}
			case 28: // AAAA
				if len(rd) == 16 {
					rec.IP = net.IP(rd).String()
				}
			case 12: // PTR
				if cn, _ := readName(rdata); cn != "" {
					rec.Data = cn
				}
			}
		}
		recs = append(recs, rec)
		pos = rdata + rdlen
	}
	return recs
}

/* ---------------------------------------------------------------- mDNS 监听 */

// learnAPI：/api/learn 嗅探统计
func learnAPI() map[string]any {
	return map[string]any{
		"packets": atomic.LoadInt64(&sniffPackets),
		"learned": atomic.LoadInt64(&sniffLearned),
	}
}

// startMDNSSniffer：加入 mDNS 组播并持续学习（失败仅记日志，不影响主流程）
func startMDNSSniffer() {
	addr := &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}
	conn, err := net.ListenMulticastUDP("udp4", nil, addr)
	if err != nil {
		log.Printf("[learn] mDNS 组播监听失败（不影响其他功能）: %v", err)
		return
	}
	log.Printf("[learn] mDNS 被动嗅探已启动（224.0.0.251:5353）")
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for _, rec := range parseDNS(buf[:n]) {
				atomic.AddInt64(&sniffPackets, 1)
				name := rec.Name
				if rec.Type == 12 && rec.Data != "" {
					name = rec.Data
				}
				if name == "" {
					continue
				}
				host := strings.TrimSuffix(strings.TrimSuffix(name, ".local"), ".")
				// 过滤显然非主机名的服务实例名（保留服务类型用于 guess）
				ip := rec.IP
				if ip == "" && from != nil {
					ip = from.IP.String()
				}
				if g := refineGuess(name); g != "" || (rec.Type == 1 && host != "") {
					deviceUpsert(ip, "", host, name)
					atomic.AddInt64(&sniffLearned, 1)
				}
			}
		}
	}()
}
