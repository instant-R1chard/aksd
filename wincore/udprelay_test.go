/*
 * udprelay_test.go - 帧构造/解析的金标准测试
 *
 * 样本全部取自真实抓包（ak4/ak7/ak8），任何字节对不上都说明实现偏离协议。
 */
package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

/*
ak7 会话首帧（175B，节点 113.250.4.226:9999 捕获，逐字节来自 pcap）。

注意 inner 开头的 `01 01` 是**游戏自己的协议头**，不是我们加的前缀：
同一个抓包里 5783 的首帧 inner 是 `01 00 00 00…`、8000(QUIC) 的是 `28 00 00 00 c0…`，
三者没有共同前缀。把 01 01 当 join 前缀是本文件曾经最大的误判（见 udprelay.go 勘误 A）。
*/
const ak7JoinFrameHex = "a55a000000af000041000000000084c5beed169612b30dd701010206004e5057" +
	"364a350c00774879736f536572696f75732a0070736573732d31646264326333" +
	"382d636232352d643731302d646230662d643661336536613034386538000000" +
	"0000000000000000000000000000000000000000000000000700556e6b6e6f77" +
	"6e00000000000000000000000000000000000000000000000000000000000000" +
	"000000000000000001000000000000"

func TestOuterUpMatchesAk7Join(t *testing.T) {
	token, err := tokenFromPassword("2227551981") // ak7 spy 登录密码 = token 0x84c5beed
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(token[:]); got != "84c5beed" {
		t.Fatalf("token 解析错误：got %s want 84c5beed", got)
	}
	var sess [6]byte
	// 会话 ID = 目的地 sockaddr：5782 + 18.179.13.215
	sess[0], sess[1] = 0x16, 0x96
	copy(sess[2:], net.IPv4(18, 179, 13, 215).To4())

	ref, _ := hex.DecodeString(ak7JoinFrameHex)
	if len(ref) != 175 {
		t.Fatalf("金标帧长度异常：%d", len(ref))
	}
	// 内层原样透传：游戏首包是什么就发什么，不加 01 01
	inner := ref[24:]

	got := outerUp(token, sess, inner, true)
	if !bytes.Equal(got, ref) {
		t.Fatalf("上行首帧与 ak7 抓包不一致:\n got=%x\nwant=%x", got, ref)
	}
}

/*
TestOuterUpLaterFrameFlag：后续帧 [8] 必须是 0x01。

ak7 上行 34788 帧里 0x41 只有 18 帧（3 个目的地 × 6 次重发），其余 34770 帧是 0x01。
原实现对所有帧写 0x41，等于把每一帧都标成"会话首帧"。
*/
func TestOuterUpLaterFrameFlag(t *testing.T) {
	var tok [4]byte
	var sess [6]byte
	first := outerUp(tok, sess, []byte("x"), true)
	later := outerUp(tok, sess, []byte("x"), false)
	if first[8] != 0x41 {
		t.Fatalf("首帧 [8] 应为 0x41，实得 %02x", first[8])
	}
	if later[8] != 0x01 {
		t.Fatalf("后续帧 [8] 应为 0x01，实得 %02x", later[8])
	}
	// 除 [8] 外其余字节必须完全一致
	first[8], later[8] = 0, 0
	if !bytes.Equal(first, later) {
		t.Fatal("首帧与后续帧除 [8] 外不应有差异")
	}
}

/*
TestDecodeDownPassesGameData：下行游戏数据必须原样透传。

样本取自 ak7 真实下行（20B 外层头 + inner）：
  a55a0000001631180100000100 00169612b30dd7 0105   → inner `01 05`
  a55a00000028325001000019000 00169612b30dd7 0312000b → inner `03 12 00 0b`
第一版按 GTP v2 解析，这两类（首字节 01/03）全被判成"无法解析"丢掉，
于是上行虽发得出去、应用侧却永远收不到东西。
*/
func TestDecodeDownPassesGameData(t *testing.T) {
	cases := []string{
		"a55a0000001631180100000100" + "00169612b30dd7" + "0105",
		"a55a0000002832500100001900" + "00169612b30dd7" + "0312000b",
		"a55a0000002931e20100000900" + "00169612b30dd7" + "0302000b",
	}
	for _, h := range cases {
		frame, _ := hex.DecodeString(h)
		inner := frame[20:]
		data, ok := decodeDown(inner)
		if !ok || !bytes.Equal(data, inner) {
			t.Fatalf("%s 的下行数据应原样透传：ok=%v data=%x", h, ok, data)
		}
	}
}

func TestDecodeDownControlFrames(t *testing.T) {
	// ak7 下行地址反射帧（ak8 实测格式：02 00 fe <n> <出口IP> <seq>）——应识别为控制帧并忽略
	ctrl := []byte{0x02, 0x00, 0xfe, 0x33, 0x0e, 0x6b, 0xaf, 0xc0, 0x00, 0x51}
	data, ok := decodeDown(ctrl)
	if !ok || data != nil {
		t.Fatalf("地址反射帧应识别为控制帧: ok=%v data=%v", ok, data)
	}
	// 02 开头但不是 02 00 的，也是游戏数据（ak7 里 `02 8c 79 6a…` 出现 4998 次）
	game := []byte{0x02, 0x8c, 0x79, 0x6a, 0x00}
	if d, ok := decodeDown(game); !ok || !bytes.Equal(d, game) {
		t.Fatal("02 8c 开头的是游戏数据，不该被当控制帧丢掉")
	}
}

func TestDecodeDownRejectsShortGarbage(t *testing.T) {
	if _, ok := decodeDown([]byte{}); ok {
		t.Fatal("空载荷不应被接受")
	}
}

func TestSessID(t *testing.T) {
	// ak7 会话 ID 实测：5782/18.179.13.215 -> 169612b30dd7
	id, err := sessID(&net.UDPAddr{IP: net.IPv4(18, 179, 13, 215), Port: 5782})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(id[:]); got != "169612b30dd7" {
		t.Fatalf("会话 ID 错误：got %s want 169612b30dd7", got)
	}
}

func TestTokenFromPasswordRejectsGarbage(t *testing.T) {
	if _, err := tokenFromPassword("not-a-number"); err == nil {
		t.Fatal("非数字密码应报错")
	}
	if _, err := tokenFromPassword(""); err == nil {
		t.Fatal("空密码应报错")
	}
}
