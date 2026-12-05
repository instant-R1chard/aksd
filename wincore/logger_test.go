package main

import "testing"

// TestMaskPII：日志脱敏只动 11 位手机号，不能误伤 IP / 端口 / 时间戳。
func TestMaskPII(t *testing.T) {
	cases := []struct{ in, want string }{
		{`body={"code":200,"data":{"user_account":"13983135974"}}`, `body={"code":200,"data":{"user_account":"139*****974"}}`},
		{`账号已在其他设备登录 13983135974`, `账号已在其他设备登录 139*****974`},
		{`ip 14.107.175.192 port 8080`, `ip 14.107.175.192 port 8080`},
		{`node 113.250.4.176 rtt 6ms`, `node 113.250.4.176 rtt 6ms`},
		{`2026/11/03 16:16:19 [accel] start`, `2026/11/03 16:16:19 [accel] start`},
		{`订单号 1234567890123`, `订单号 1234567890123`},
		{`uid=100000001`, `uid=100000001`},
	}
	for _, c := range cases {
		if got := maskPII(c.in); got != c.want {
			t.Errorf("maskPII(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}
