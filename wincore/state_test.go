package main

import "testing"

// TestVipUsable：会员可用性判定（非免费时段加速门禁的依据）。
// vip_expire 为北京时间字符串；left_minute>0 与有效期未过任一成立即可用。
func TestVipUsable(t *testing.T) {
	cases := []struct {
		name string
		s    Session
		want bool
	}{
		{"有效期未过", Session{VipExpire: "2999-01-01 00:00:00"}, true},
		{"有效期已过（当前用户 2026-09-26 到期）", Session{VipExpire: "2026-09-26 11:44:10"}, false},
		{"剩余时长尚存即可用", Session{VipExpire: "2026-09-26 11:44:10", LeftMinute: 30}, true},
		{"空字段", Session{}, false},
		{"格式异常不崩", Session{VipExpire: "garbage"}, false},
		{"空白符", Session{VipExpire: "   "}, false},
	}
	for _, c := range cases {
		if got := vipUsable(c.s); got != c.want {
			t.Errorf("%s: vipUsable=%v want %v", c.name, got, c.want)
		}
	}
}
