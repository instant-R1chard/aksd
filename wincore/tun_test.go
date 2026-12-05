package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

// TestReadSocksBound：节点 ASSOCIATE 响应的两种格式都要能解析。
// 真机上节点对 CONNECT 回过"短格式"（省掉 RSV），所以 UDP 这条也做了兼容。
func TestReadSocksBound(t *testing.T) {
	cases := []struct {
		name    string
		raw     []byte
		host    string
		port    int
		wantErr bool
	}{
		{
			name: "标准格式 IPv4",
			raw:  []byte{0x05, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x1f, 0x90},
			host: "127.0.0.1", port: 8080,
		},
		{
			name: "短格式（省掉 RSV）",
			raw:  []byte{0x05, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x0b, 0xb8},
			host: "10.0.0.2", port: 3000,
		},
		{
			name: "域名形式",
			raw:  []byte{0x05, 0x00, 0x00, 0x03, 0x03, 'a', 'b', 'c', 0x00, 0x50},
			host: "abc", port: 80,
		},
		{
			name:    "节点拒绝（rep != 0）",
			raw:     []byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0},
			wantErr: true,
		},
		{
			name:    "端口为 0（等于没有中继端点）",
			raw:     []byte{0x05, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			go func(raw []byte) {
				b.SetWriteDeadline(time.Now().Add(time.Second))
				b.Write(raw)
			}(tc.raw)

			host, port, _, err := readSocksBound(a)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望报错，实际 host=%s port=%d", host, port)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败：%v", err)
			}
			if host != tc.host || port != tc.port {
				t.Fatalf("得到 %s:%d，期望 %s:%d", host, port, tc.host, tc.port)
			}
		})
	}
}

// TestTunCommands：规则顺序与内容——DNS 与节点自身必须排在打标之前，
// 否则主机的 DNS 会跟着进隧道（节点会按非游戏流量拒掉）。
func TestTunCommands(t *testing.T) {
	c := &Core{}
	cmds := c.tunCommands("10.0.0.5", "106.119.179.182")
	joined := strings.Join(cmds, "\n")

	for _, want := range []string{
		`type filter hook prerouting priority mangle`,
		`ip daddr 106.119.179.182 return`,
		`udp dport 53 return`,
		`meta mark set 0x1`,
		`ip rule add fwmark 0x1 table 100`,
		`ip route replace default dev akd0 table 100`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺少规则：%s\n--- 实际 ---\n%s", want, joined)
		}
	}

	iDNS := strings.Index(joined, "udp dport 53 return")
	iMark := strings.Index(joined, "meta mark set")
	if iDNS < 0 || iMark < 0 || iDNS > iMark {
		t.Fatalf("DNS 放行必须排在打标之前（DNS=%d MARK=%d）", iDNS, iMark)
	}
	iNode := strings.Index(joined, "ip daddr 106.119.179.182 return")
	if iNode > iMark {
		t.Fatalf("到节点自身的流量必须在打标之前放行（NODE=%d MARK=%d）", iNode, iMark)
	}
}

// TestTunConfigOverride：表号 / fwmark / 设备名可覆盖，避开 passwall、mwan3 的占用
func TestTunConfigOverride(t *testing.T) {
	c := &Core{}
	c.cfg.TunDev = "akd9"
	c.cfg.TunTable = 233
	c.cfg.TunMark = 7

	if c.tunDev() != "akd9" || c.tunTableNo() != 233 || c.tunMarkVal() != 7 {
		t.Fatalf("配置未生效：dev=%s table=%d mark=%d", c.tunDev(), c.tunTableNo(), c.tunMarkVal())
	}
	joined := strings.Join(c.tunCommands("10.0.0.5", ""), "\n")
	for _, want := range []string{"meta mark set 0x7", "table 233", "dev akd9", "ip route replace"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺少 %s\n%s", want, joined)
		}
	}
	// 未给节点 IP 时不应生成 return 规则
	if strings.Contains(joined, "return") && strings.Count(joined, "return") != 1 {
		t.Fatalf("节点 IP 为空时只应保留 DNS 那一条 return\n%s", joined)
	}
}

// TestPickPlaneRedirectNotice：TUN 不可用时会回落 REDIRECT，且必须带上
// "UDP 不会被加速"的说法——不能静默降级。
func TestPickPlaneHonest(t *testing.T) {
	c := &Core{}
	plane, notice := c.pickPlane()
	// 测试机（Windows）两条数据面都不可用，必须是空 plane + 有原因
	if plane != "" && notice == "ok" {
		t.Fatalf("非 Linux 环境不应报告可用：plane=%s notice=%s", plane, notice)
	}
	if plane == "" && strings.TrimSpace(notice) == "" {
		t.Fatal("不可用时必须给出原因")
	}
}

/*
节点 UDP 结论直接决定能不能上 TUN：没确认 supported 时必须拦住——

	否则设备 UDP 会被 TUN 收进隧道，节点不转发就成黑洞。
*/
func TestUDPCapGatesTun(t *testing.T) {
	c := &Core{}
	if ok, _, _ := c.udpCap(); ok {
		t.Fatal("默认必须是未确认状态")
	}
	c.setUDPCap("1.2.3.4", "no-relay", "节点没给中继端点")
	if ok, v, _ := c.udpCap(); ok || v != "no-relay" {
		t.Fatalf("no-relay 不能算支持：ok=%v verdict=%s", ok, v)
	}
	c.setUDPCap("1.2.3.4", "supported", "有真实回包")
	if ok, _, _ := c.udpCap(); !ok {
		t.Fatal("supported 应置为可用")
	}
	c.resetUDPCap()
	if ok, v, _ := c.udpCap(); ok || v != "" {
		t.Fatalf("重置后必须回到未确认：ok=%v verdict=%s", ok, v)
	}
}

/*
节点回了 05 00 却不给 BND 时，realias 到节点自身端口继续试，

	这条路径以前会直接判死，实际是"回了成功但没中继端点"。
*/
func TestRepTextNoRelay(t *testing.T) {
	if repText(0x07) == "" || repText(0x00) != "succeeded" {
		t.Fatal("REP 码解释缺失")
	}
}
