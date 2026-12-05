/*
 * dnssniff_test.go - DNS 报文解析的回归测试
 *
 * 这里的用例都是"真实报文的最小复刻"，不是随便造的字节串：
 *
 *	1) 应答里的 name 字段在真实网络里**几乎总是压缩指针**（0xC0 0x0C 指回
 *	   question），只测明文名字的解析器上线就废；
 *	2) CNAME 链的 A 记录，name 指针指向**另一条记录的 RDATA**，偏移不是 12；
 *	3) 只有 AAAA 的应答必须返回 ok=true + 空列表（"解析成功但没有 v4"），
 *	   不能当成失败——否则调用方会误判成"这个域名不解析"。
 */
package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// dnsNameWire：把 "a.b.com" 编码成 DNS 标签序列（不含结尾 0）。
func dnsNameWire(name string) []byte {
	var out []byte
	for _, part := range splitLabels(name) {
		out = append(out, byte(len(part)))
		out = append(out, part...)
	}
	return append(out, 0)
}

func splitLabels(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == '.' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(c)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func dnsRR(name []byte, typ uint16, rdata []byte) []byte {
	out := append([]byte{}, name...)
	var hdr [10]byte
	binary.BigEndian.PutUint16(hdr[0:2], typ)
	binary.BigEndian.PutUint16(hdr[2:4], dnsClassIN)
	binary.BigEndian.PutUint32(hdr[4:8], 60) // TTL
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
	out = append(out, hdr[:]...)
	return append(out, rdata...)
}

// buildReply：拼一条标准应答（QD=1，AN 由调用方给）。
func buildReply(qname string, answers [][]byte) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234) // ID
	binary.BigEndian.PutUint16(msg[2:4], 0x8180) // QR=1 RD=1 RA=1 NOERROR
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(answers)))

	msg = append(msg, dnsNameWire(qname)...)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], dnsTypeA)
	binary.BigEndian.PutUint16(qt[2:4], dnsClassIN)
	msg = append(msg, qt[:]...)

	for _, a := range answers {
		msg = append(msg, a...)
	}
	return msg
}

// 压缩指针指回 question 的偏移（12），真实报文最常见的形态
var ptrQuestion = []byte{0xC0, 0x0C}

func aRecord(ip string) []byte {
	addr := netip.MustParseAddr(ip).As4()
	return dnsRR(ptrQuestion, dnsTypeA, addr[:])
}

func TestDNSAnswerACompressedPointer(t *testing.T) {
	msg := buildReply("store.steampowered.com", [][]byte{
		aRecord("23.45.138.131"),
		aRecord("23.45.138.132"),
	})
	host, ips, ok := dnsAnswerA(msg)
	if !ok {
		t.Fatal("解析失败：压缩指针的应答必须能解析")
	}
	if host != "store.steampowered.com" {
		t.Fatalf("域名解析错误：%q", host)
	}
	want := []string{"23.45.138.131", "23.45.138.132"}
	if len(ips) != len(want) {
		t.Fatalf("A 记录数量 %d，期望 %d", len(ips), len(want))
	}
	for i, w := range want {
		if ips[i].String() != w {
			t.Fatalf("第 %d 条 A 记录 %s，期望 %s", i, ips[i], w)
		}
	}
}

func TestDNSAnswerACNAMEChain(t *testing.T) {
	/* 真实形态：
	   question   store.steampowered.com
	   answer[0]  store.steampowered.com CNAME edge.akamai.net
	   answer[1]  edge.akamai.net(z 指针指向 answer[0] 的 RDATA) A 23.45.138.131
	   计算 answer[1] 的名字指针偏移需要知道 answer[0] 的 rdata 落点。 */
	qlen := 12 + len(dnsNameWire("store.steampowered.com")) + 4
	cnameRdata := dnsNameWire("edge.akamai.net")
	// answer[0] 的 RDATA 起点 = qlen + 2(指针) + 10(固定头)
	rdataOff := qlen + 2 + 10
	ptr := []byte{byte(0xC0 | (rdataOff >> 8)), byte(rdataOff & 0xFF)}

	a0 := dnsRR(ptrQuestion, 5 /* CNAME */, cnameRdata)
	a1 := dnsRR(ptr, dnsTypeA, []byte{23, 45, 138, 131})

	host, ips, ok := dnsAnswerA(buildReply("store.steampowered.com", [][]byte{a0, a1}))
	if !ok {
		t.Fatal("CNAME 链解析失败")
	}
	if host != "store.steampowered.com" {
		t.Fatalf("域名解析错误：%q", host)
	}
	if len(ips) != 1 || ips[0].String() != "23.45.138.131" {
		t.Fatalf("CNAME 链末端的 A 记录没取到：%v", ips)
	}
}

func TestDNSAnswerAOnlyAAAA(t *testing.T) {
	aaa := dnsRR(ptrQuestion, 28 /* AAAA */, []byte{0x24, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	host, ips, ok := dnsAnswerA(buildReply("v6only.example.com", [][]byte{aaa}))
	if !ok {
		t.Fatal("只有 AAAA 的应答应该算\"解析成功\"")
	}
	if host != "v6only.example.com" {
		t.Fatalf("域名解析错误：%q", host)
	}
	if len(ips) != 0 {
		t.Fatalf("不应该有 A 记录，实际 %v", ips)
	}
}

func TestDNSAnswerANXDomain(t *testing.T) {
	msg := buildReply("nope.invalid", nil)
	msg[3] = 0x83 // RCODE=3 NXDOMAIN
	if _, _, ok := dnsAnswerA(msg); ok {
		t.Fatal("NXDOMAIN 必须返回 ok=false，否则会被当成\"解析成功但没有 IP\"")
	}
}

func TestDNSFailReply(t *testing.T) {
	req := buildReply("store.steampowered.com", nil)
	msg := dnsFailReply(req)
	if msg == nil {
		t.Fatal("构造失败应答返回 nil")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		t.Fatal("QR 必须置 1")
	}
	if flags&0x000F != 2 {
		t.Fatalf("RCODE 应为 SERVFAIL(2)，实际 %d", flags&0x000F)
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		t.Fatal("问题段计数应为 1")
	}
	if binary.BigEndian.Uint16(msg[6:8]) != 0 {
		t.Fatal("回答段计数应为 0")
	}
	if _, _, ok := dnsAnswerA(msg); ok {
		t.Fatal("失败应答不应被解析成有效结果")
	}
	if len(msg) <= 12 {
		t.Fatal("问题段没有被保留（部分解析器会直接丢弃这种应答）")
	}
}

func TestSameFamily(t *testing.T) {
	cur := []ipRange{{start: ipv4ToU32([4]byte{23, 45, 0, 0}), end: ipv4ToU32([4]byte{23, 45, 255, 255})}}
	if !sameFamily(cur, netip.MustParseAddr("23.45.138.131")) {
		t.Fatal("同 /16 应判定为同一家族")
	}
	if sameFamily(cur, netip.MustParseAddr("23.46.1.1")) {
		t.Fatal("相邻 /16 不能算同一家族（否则会无限外扩，退回整机接管）")
	}
}
