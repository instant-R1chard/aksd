/*
 * divert.go - 引流后端注册表（平台差异的唯一分派点）
 *
 * 之前 forward.go 靠运行期平台判断分叉：Windows 那段还得插在 Linux 的 switch
 * 外面，加一种运行环境就要动共享逻辑，改的时候很容易顾此失彼。
 *
 * 现在改成「平台文件提供后端列表，共享代码只遍历」：
 *
 *	divert_windows.go -> [wintun]            wintun 虚拟网卡 + 内嵌 gVisor 栈
 *	divert_linux.go   -> [tun, redirect]     nft 分流 + tun / redsocks
 *	divert_other.go   -> []                  没有数据面，如实报不可用
 *
 * 新增平台（macOS utun、BSD 之类）只需要补一个 divert_xxx.go，
 * forward.go / handlers.go 一行不用改。
 */
package main

import "strings"

/* udpGate：节点不具备 UDP 中继能力时，这个后端该怎么处理。
 *
 * 语义差别来自「拒绝之后还有没有别的路」：
 *   gateHard —— 拒绝。TUN 一旦收进 UDP 而节点不转发，主机就整块失去网络，
 *               比不加速更糟；而此时还能回落到 redirect（只加速 TCP）。
 *   gateSoft —— 照常启用，只在 note 里如实写"UDP 不加速"。Windows 只有
 *               wintun 一条路，拒绝等于完全没有数据面，且数据面内部已把
 *               UDP 直连（不进隧道），不存在黑洞。
 *   gateNone —— 本来就不碰 UDP（redsocks 只做 TCP），无需门禁。
 */
type udpGate int

const (
	gateNone udpGate = iota
	gateSoft
	gateHard
)

// divertBackend：一条引流通道。
type divertBackend interface {
	// Name 同时是 forward_mode 的取值（tun / redirect / wintun）
	Name() string
	// Caps 只读探测：这个环境能不能用，不能的话原因是什么
	Caps() (ok bool, why string)
	// Gate UDP 门禁策略
	Gate() udpGate
	// Selected 被选中时的补充说明（不含 UDP 门禁部分），空串表示不必解释
	Selected() string
	// Apply 下发引流。必须自己保证幂等（重复调用不报错、不叠加规则）。
	Apply(c *Core, info divertInfo, devIP, nodeIP string) divertInfo
	// Clear 撤销引流。必须幂等，且要在任何状态下都能安全调用。
	Clear(c *Core)
}

// platformDiverts：由各平台的 divert_*.go 提供，顺序即优先级。
func platformDiverts() []divertBackend { return buildDivertList() }

// findBackend：按名字取后端（没编入当前平台则返回 nil）
func findBackend(name string) divertBackend {
	for _, b := range platformDiverts() {
		if b.Name() == name {
			return b
		}
	}
	return nil
}

// backendNames：给错误信息用，"可用：tun, redirect"
func backendNames() string {
	var n []string
	for _, b := range platformDiverts() {
		n = append(n, b.Name())
	}
	if len(n) == 0 {
		return "（无）"
	}
	return strings.Join(n, ", ")
}

/*
pickPlane：按配置与能力挑一条数据面。

返回 (plane, notice)：

	plane 为空 = 没有可用数据面，此时 notice 必然是可读的原因（绝不静默）
	notice 为 "ok" = 完全按预期启用
	否则 notice 是要如实告诉用户的降级说明

auto 模式按 platformDiverts() 的顺序取第一个可用的：TUN 优先，
因为主机联机对战（UDP）只有 TUN 能覆盖，REDIRECT 只能算止损。
*/
func (c *Core) pickPlane() (string, string) {
	list := platformDiverts()
	if len(list) == 0 {
		return "", "当前平台（" + plat.Name + "）没有编入可用的引流后端"
	}

	udpOK, verdict, _ := c.udpCap()
	udpReady := udpOK || c.udpDataplaneReady()

	want := strings.ToLower(strings.TrimSpace(c.cfg.ForwardMode))
	if want == "" {
		want = "auto"
	}

	var reasons []string // 前面那些后端为什么没被选中
	for _, b := range list {
		if want != "auto" && want != b.Name() {
			continue
		}
		ok, why := b.Caps()
		if !ok {
			reasons = append(reasons, b.Name()+"："+why)
			continue
		}
		switch b.Gate() {
		case gateHard:
			if !udpReady {
				reasons = append(reasons, b.Name()+"："+udpBlockedText(verdict)+"，TUN 会把主机 UDP 送进黑洞")
				continue
			}
		case gateSoft:
			// 不拦，只把真实情况写进 note（见下方 softNote）
		}

		note := b.Selected()
		if b.Gate() == gateSoft && !udpReady {
			note = joinNote(note, udpBlockedText(verdict)+"：UDP 走直连（不加速），TCP 仍走节点")
		}
		if len(reasons) > 0 {
			note = joinNote(note, "回落原因 "+strings.Join(reasons, "；"))
		}
		if note == "" {
			note = "ok"
		}
		return b.Name(), note
	}

	// 一个都没命中：区分"配置指名的后端不存在"和"存在但不可用"
	if want != "auto" && findBackend(want) == nil {
		return "", "配置要求 " + want + "，但当前平台没有这个后端（可用：" + backendNames() + "）"
	}
	if len(reasons) == 0 {
		return "", "没有可用的引流后端（可用：" + backendNames() + "）"
	}
	return "", strings.Join(reasons, "；")
}

// udpBlockedText：UDP 不可用的统一措辞（probe 的 verdict 为空表示还没测过）
func udpBlockedText(verdict string) string {
	switch verdict {
	case "":
		return "节点 UDP 能力尚未确认"
	case "unverified":
		/* 探针目标是 DNS，节点对非游戏目标本来就不回包（udprelay.go 定案 3）。
		   这不是"不支持"，别再用"不具备中继能力"这种话去吓人。 */
		return "节点 UDP 能力未验证（DNS 探针不被节点转发，属已知行为）"
	}
	return "节点不具备 UDP 中继能力（" + verdict + "）"
}

// joinNote：把两段说明拼起来，空段自动跳过
func joinNote(a, b string) string {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "；" + b
}
