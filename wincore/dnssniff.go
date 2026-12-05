/*
 * dnssniff.go - DNS 报文的最小解析/构造（无外部依赖，跨平台）
 *
 * 只做一件事：从一条 DNS **应答**里抽出「被查询的域名」和「A 记录里的 IPv4」。
 *
 * 为什么需要它（见 dnsproxy.go 的长注释）：
 *
 *	TUN 白名单模式的根本问题是"表里没有的目标进不了隧道"，而"进不了隧道
 *	就学不到"——学习层自锁。域名解析是应用**连接之前**唯一必经的、可观测的
 *	一步：只要在这一步拿到 (域名, IP)，就能在 connect 发生之前把路由下去。
 *
 * 所以这里的解析必须足够克制：不校验、不改写、不重建报文，只在旁路读一份
 * 副本。任何解析失败都只是"这次没学到"，绝不影响转发本身——DNS 是网络
 *	的命门，代理层不能因为自己的解析器有 bug 就让用户上不了网。
 */
package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	dnsTypeA   = 1
	dnsClassIN = 1

	dnsHdrLen = 12
	// 压缩指针链最多跟 16 跳：正常报文最多 2~3 跳，超过就是畸形/环路
	dnsMaxJumps = 16
)

/*
dnsReadName：从 off 处读一个域名，返回 (名字, 名字之后的偏移, 是否成功)。

必须支持压缩指针（0xC0 | 高6位偏移）：应答里的 answer name 几乎全是
"指针指回 question"，不支持就只能读到空名字，A 记录一条都认不出来。
*/
func dnsReadName(msg []byte, off int) (string, int, bool) {
	var sb strings.Builder
	next := -1 // 指针之后应该继续的位置（只有第一跳需要记）
	jumps := 0

	for {
		if off < 0 || off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		if l == 0 { // 根标签，名字结束
			off++
			break
		}
		if l&0xC0 == 0xC0 { // 压缩指针
			if off+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if next < 0 {
				next = off + 2
			}
			if ptr >= len(msg) {
				return "", 0, false
			}
			off = ptr
			jumps++
			if jumps > dnsMaxJumps {
				return "", 0, false
			}
			continue
		}
		if l&0xC0 != 0 { // 0x40/0x80：扩展标签类型，DNS 里没有实际部署，直接放弃
			return "", 0, false
		}
		off++
		if off+l > len(msg) {
			return "", 0, false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off : off+l])
		off += l
		if sb.Len() > 253 { // 域名长度上限，超了必然是畸形
			return "", 0, false
		}
	}
	if next < 0 {
		next = off
	}
	return sb.String(), next, true
}

/*
dnsAnswerA：解析一条 DNS 应答。

返回 (查询的域名, A 记录列表, 是否可解析)。

	ok=false 时调用方什么都不该做（畸形包 / NXDOMAIN / SERVFAIL）。
	ok=true 且 ips 为空是合法的（只有 AAAA、或 CNAME 链没有 A），
	此时只有"域名经过代理"这一事实可被记录，没有路由可加。
*/
func dnsAnswerA(msg []byte) (string, []netip.Addr, bool) {
	if len(msg) < dnsHdrLen {
		return "", nil, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 { // QR=0：这是查询，不是应答
		return "", nil, false
	}
	if rcode := flags & 0x000F; rcode != 0 { // 0 = NOERROR
		return "", nil, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))

	off := dnsHdrLen
	var qname string
	for i := 0; i < qd; i++ {
		name, n2, ok := dnsReadName(msg, off)
		if !ok {
			return "", nil, false
		}
		if i == 0 {
			qname = name
		}
		off = n2 + 4 // QTYPE + QCLASS
		if off > len(msg) {
			return "", nil, false
		}
	}
	if an == 0 {
		return qname, nil, true
	}

	var ips []netip.Addr
	for i := 0; i < an; i++ {
		_, n2, ok := dnsReadName(msg, off)
		if !ok {
			break
		}
		off = n2
		if off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		class := binary.BigEndian.Uint16(msg[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if typ == dnsTypeA && class == dnsClassIN && rdlen == 4 {
			var a [4]byte
			copy(a[:], msg[off:off+4])
			ips = append(ips, netip.AddrFrom4(a))
		}
		off += rdlen
	}
	return qname, ips, true
}

// dnsQuestion：从查询报文里取 (域名, QTYPE)，只用于日志与诊断。
func dnsQuestion(msg []byte) (string, uint16, bool) {
	if len(msg) < dnsHdrLen {
		return "", 0, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) < 1 {
		return "", 0, false
	}
	name, off, ok := dnsReadName(msg, dnsHdrLen)
	if !ok || off+2 > len(msg) {
		return "", 0, false
	}
	return name, binary.BigEndian.Uint16(msg[off : off+2]), true
}
