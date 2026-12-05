//go:build windows

/*
 * route_windows.go - 批量下发「导入 TUN 的目标路由」（白名单模式的数据面）
 *
 * 为什么不用 netsh / route.exe：
 *   11180 条明细路由，`netsh -f` 实测 17.78 秒。用户点「开始加速」等 18 秒
 *   不可接受，而且这期间 stop 请求会和下发抢路由表。
 *   iphlpapi 的 CreateIpForwardEntry2 支持逐条调用，纯 syscall 无进程创建，
 *   同样的量实测在百毫秒级。
 *
 * 为什么用 MibIpForwardRow2 而不是 route add：
 *   1) 可以精确控制 Metric / Protocol / Origin，不依赖命令行字符串转义；
 *   2) 支持按前缀精确删除（DeleteIpForwardEntry2），不用 shell 拼命令；
 *   3) 失败能拿到 NTSTATUS，"对象已存在"可以安全忽略。
 *
 * 生命周期：所有路由 Immortal=0（非持久），适配器一关就随之失效。所以进程
 * 崩溃也不会留下死路由——这正是原端模式五（CreateIpForwardEntry）的语义，
 * 也是它从没出现"整机卡死"的结构性原因。
 */

package main

import (
	"fmt"
	"net/netip"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiOnce sync.Once
	iphlpapiErr  error
	procInitRow  *windows.LazyProc
	procCreateR2 *windows.LazyProc
	procDeleteR2 *windows.LazyProc
)

// NTSTATUS 错误码（winerror.h）
const (
	statusSuccess        = 0x00000000
	statusObjNameExists  = 0x800700B7 // ERROR_OBJECT_ALREADY_EXISTS
	statusObjNameNoFound = 0x80070490 // ERROR_NOT_FOUND
)

func loadIphlpapi() error {
	iphlpapiOnce.Do(func() {
		dll := windows.NewLazySystemDLL("iphlpapi.dll")
		procInitRow = dll.NewProc("InitializeIpForwardEntry")
		procCreateR2 = dll.NewProc("CreateIpForwardEntry2")
		procDeleteR2 = dll.NewProc("DeleteIpForwardEntry2")
		for name, p := range map[string]*windows.LazyProc{
			"InitializeIpForwardEntry": procInitRow,
			"CreateIpForwardEntry2":    procCreateR2,
			"DeleteIpForwardEntry2":    procDeleteR2,
		} {
			if err := p.Find(); err != nil {
				iphlpapiErr = fmt.Errorf("iphlpapi!%s 不可用：%v", name, err)
				return
			}
		}
	})
	return iphlpapiErr
}

// sockaddrInet4：把 IPv4 填进 SOCKADDR_INET（28 字节 union 的前 4 字节是 sin_addr）。
//
// 必须按字节写，不能赋 uint32：sin_addr 是网络字节序，赋 uint32 会在小端机器上翻转。
func sockaddrInet4(ip netip.Addr) windows.RawSockaddrInet {
	var sa windows.RawSockaddrInet
	sa.Family = windows.AF_INET
	sa.Port = 0
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is4() {
		v4 := ip.As4()
		p := (*[4]byte)(unsafe.Pointer(&sa.Data[0]))
		copy(p[:], v4[:])
	}
	return sa
}

// buildRow：构造一条 IPv4 转发表项。
func buildRow(ifIndex uint32, dst netip.Prefix, gw netip.Addr, metric uint32) windows.MibIpForwardRow2 {
	var row windows.MibIpForwardRow2
	// 先按系统默认值初始化，避免未显式设置的字段带上垃圾值
	procInitRow.Call(uintptr(unsafe.Pointer(&row)))

	row.InterfaceIndex = ifIndex
	row.DestinationPrefix = windows.IpAddressPrefix{
		Prefix:       sockaddrInet4(dst.Addr()),
		PrefixLength: uint8(dst.Bits()),
	}
	row.NextHop = sockaddrInet4(gw)
	row.Metric = metric
	row.Protocol = windows.MIB_IPPROTO_NETMGMT // 手工管理（等价于 route add）
	row.Origin = windows.NlroManual
	row.ValidLifetime = 0xFFFFFFFF     // 无限
	row.PreferredLifetime = 0xFFFFFFFF // 无限
	row.Immortal = 0                   // 非持久：适配器关闭即消失
	return row
}

// pushRoutes：把前缀列表批量下发到指定接口，返回成功条数与首个错误。
// "已存在"不算失败（重复启动是常态）。
func pushRoutes(ifIndex uint32, prefixes []netip.Prefix, gw netip.Addr, metric uint32) (int, error) {
	if err := loadIphlpapi(); err != nil {
		return 0, err
	}
	if len(prefixes) == 0 {
		return 0, fmt.Errorf("路由列表为空")
	}
	ok := 0
	var firstErr error
	for _, p := range prefixes {
		row := buildRow(ifIndex, p, gw, metric)
		r, _, _ := procCreateR2.Call(uintptr(unsafe.Pointer(&row)))
		switch uint32(r) {
		case statusSuccess, statusObjNameExists:
			ok++
		default:
			if firstErr == nil {
				firstErr = fmt.Errorf("CreateIpForwardEntry2(%s) = 0x%08X", p, uint32(r))
			}
		}
	}
	if ok == 0 && firstErr != nil {
		return 0, firstErr
	}
	return ok, firstErr
}

// deleteRoutes：按前缀精确撤销（关闭适配器前先拔路由，和默认路由时代同一个理由：
// 网络要比网络栈收尾更快恢复）。
func deleteRoutes(ifIndex uint32, prefixes []netip.Prefix, gw netip.Addr, metric uint32) int {
	if err := loadIphlpapi(); err != nil {
		return 0
	}
	n := 0
	for _, p := range prefixes {
		row := buildRow(ifIndex, p, gw, metric)
		r, _, _ := procDeleteR2.Call(uintptr(unsafe.Pointer(&row)))
		switch uint32(r) {
		case statusSuccess, statusObjNameNoFound:
			n++
		}
	}
	return n
}

/* ------------------------------------------------------------ 残留清理 */

// tunGwPrefix：wintun 适配器的网关固定在这个测试网段（RFC 2544）。
// 只看下一跳，不看接口名——适配器可能叫 akd0、也可能叫 "akd0 1"（wintun 的
// 孤儿适配器会带序号），按名字匹配迟早漏。
var tunGwPrefix = netip.MustParsePrefix("198.18.0.0/15")

// rowAddr：从 MIB 行里取出 sockaddr 的 IPv4 地址。
// Data 是 [14]uint32（x/sys 为对齐把 SOCKADDR 的字节区放大成 DWORD 数组），
// 所以必须先转成 *[4]byte 再读，不能直接 copy 字节切片。
func rowAddr(sa windows.RawSockaddrInet) netip.Addr {
	p := (*[4]byte)(unsafe.Pointer(&sa.Data[0]))
	var a [4]byte
	copy(a[:], p[:])
	return netip.AddrFrom4(a)
}

// rowDest：把行里的目的前缀格式化成 CIDR（仅用于日志）。
func rowDest(row windows.MibIpForwardRow2) string {
	p := netip.PrefixFrom(rowAddr(row.DestinationPrefix.Prefix), int(row.DestinationPrefix.PrefixLength))
	return p.String()
}

// cleanStaleRoutes：删掉所有「下一跳指向 wintun 网关」的 IPv4 路由。
//
// 什么时候需要：进程被强杀（关控制台窗口、任务管理器结束进程、崩溃）时，
// Immortal=0 的路由会随适配器留一段时间。适配器还活着但没人转发，于是这些
// 目标全部黑洞——表现为「关掉加速器之后外网就上不去了」。
//
// 为什么不依赖 PowerShell：Remove-NetAdapter / Remove-NetRoute 属于 NetAdapter
// 模块，实测在提权后的会话里可能整模块不可用（2026-11-04 03:50 apply-update
// 报 CommandNotFoundException），清理脚本因此静默失败。iphlpapi 是系统 DLL，
// 不会有这个问题。
func cleanStaleRoutes() (int, error) {
	if err := loadIphlpapi(); err != nil {
		return 0, err
	}
	dll := windows.NewLazySystemDLL("iphlpapi.dll")
	procGetTable2 := dll.NewProc("GetIpForwardTable2")
	if err := procGetTable2.Find(); err != nil {
		return 0, fmt.Errorf("iphlpapi!GetIpForwardTable2 不可用：%v", err)
	}

	var table *windows.MibIpForwardTable2
	if r, _, _ := procGetTable2.Call(uintptr(windows.AF_INET), uintptr(unsafe.Pointer(&table))); uint32(r) != 0 || table == nil {
		return 0, fmt.Errorf("GetIpForwardTable2 = 0x%08X", uint32(r))
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	removed := 0
	var firstErr error
	for _, row := range table.Rows() {
		if !tunGwPrefix.Contains(rowAddr(row.NextHop)) {
			continue
		}
		r, _, _ := procDeleteR2.Call(uintptr(unsafe.Pointer(&row)))
		switch uint32(r) {
		case statusSuccess, statusObjNameNoFound:
			removed++
		default:
			if firstErr == nil {
				firstErr = fmt.Errorf("DeleteIpForwardEntry2(%s) = 0x%08X", rowDest(row), uint32(r))
			}
		}
	}
	return removed, firstErr
}
