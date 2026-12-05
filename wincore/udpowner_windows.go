//go:build windows

/*
 * udpowner_windows.go - 一条 UDP 流是谁发的（Windows 专用）
 *
 * 为什么需要它（2026-11-04 那次 check 的 6 个 [!!]）：
 *
 *   akd 的导流是按**路由**做的，不像原端 WFP 那样能按进程挑流量。于是进隧道的
 *   UDP 里混着大量根本不是游戏的东西 —— 实测一轮加速的目的地是：
 *     5.223.49.51:5349 / 188.245.32.45:5349 / 178.156.154.131:5349   TURN over DTLS
 *     88.198.152.68:60080 / :55920（415B DTLS 握手）
 *     155.133.x:27015+、103.10.x:270xx、162.254.x:270xx             Steam SDR
 *   这些是 Xbox Game Bar / Xbox App 和 Steam 的语音与联机设施，不是游戏服务器。
 *   节点对非游戏目标一律不回，于是每次 check 都看到 "relayed=0 首帧 -1ms"，
 *   看起来像"UDP 加速没生效"，实际上被观察的对象根本不是游戏流量。
 *
 * 归属办法：TUN 里的 UDP 包保留着原始源端口，那个端口此刻仍被原进程的 socket
 * 占着，所以拿源端口去 GetExtendedUdpTable 里查 OwningPid 就能对上是哪个 exe。
 * 纯读，不改任何流量走向。
 */

package main

import (
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	udpTableOwnerPID = 1 // UDP_TABLE_CLASS::UDP_TABLE_OWNER_PID
	afInet           = 2 // AF_INET
	ownerCacheTTL    = 800 * time.Millisecond
)

var procGetExtendedUdpTable = windows.NewLazySystemDLL("iphlpapi.dll").
	NewProc("GetExtendedUdpTable")

// mibUDPRowOwnerPID 对应 MIB_UDPROW_OWNER_PID（3×DWORD）
type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32 // 网络字节序的低 16 位
	OwningPID uint32
}

var (
	ownerMu   sync.Mutex
	ownerAt   time.Time
	ownerPort map[uint16]string // 本地端口 → 进程名（如 "XboxApp.exe"）
)

// udpOwnerByPort：本地端口 → 占用它的进程可执行文件名（查不到返回空串）。
//
// 整表 dump 一次约 1ms 级，而 UDP 流是成批出现的，所以缓存 800ms；
// 缓存过期后重新 dump，保证新起的进程也能认出来。
func udpOwnerByPort(port uint16) string {
	if port == 0 {
		return ""
	}
	ownerMu.Lock()
	defer ownerMu.Unlock()
	if time.Since(ownerAt) > ownerCacheTTL || ownerPort == nil {
		ownerPort = dumpUDPOwners()
		ownerAt = time.Now()
	}
	return ownerPort[port]
}

// dumpUDPOwners：整表 → map[本地端口]进程名
func dumpUDPOwners() map[uint16]string {
	out := map[uint16]string{}
	var size uint32
	// 第一次调用只为拿所需缓冲区大小（必然返回 ERROR_INSUFFICIENT_BUFFER）
	procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0,
		afInet, udpTableOwnerPID, 0)
	if size == 0 {
		size = 64 * 1024
	}
	for try := 0; try < 4; try++ {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, afInet, udpTableOwnerPID, 0)
		if r != 0 { // 非 0 = 失败；size 可能被更新，重试
			if size == 0 {
				return out
			}
			continue
		}
		/* 不能用 uintptr 中转再转回 unsafe.Pointer（vet 会报 misuse，GC 也可能
		   在中间挪动）。全程用 unsafe.Add 保持在 unsafe.Pointer 上做偏移。 */
		hdr := unsafe.Pointer(&buf[0])
		n := *(*uint32)(hdr)
		if n > uint32(len(buf)/12) {
			n = uint32(len(buf) / 12)
		}
		rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
		nameCache := map[uint32]string{}
		for i := uint32(0); i < n; i++ {
			row := (*mibUDPRowOwnerPID)(unsafe.Add(hdr, 4+uintptr(i)*rowSize))
			p := uint16(row.LocalPort&0xFF)<<8 | uint16(row.LocalPort>>8) // 网络序还原
			if p == 0 {
				continue
			}
			if _, dup := out[p]; dup {
				continue
			}
			name, ok := nameCache[row.OwningPID]
			if !ok {
				name = processExeName(row.OwningPID)
				nameCache[row.OwningPID] = name
			}
			if name != "" {
				out[p] = name
			}
		}
		return out
	}
	return out
}

// processExeName：PID → 可执行文件名（不带路径，小写原样保留）
//
// 缓冲区不能写死 MAX_PATH：这台机器的 Steam 库在 VMware 共享目录里，镜像是
// UNC 路径（`\\vmware-host\Shared Folders\SteamLibrary\...`），
// QueryFullProcessImageName 返回的是 `\??\UNC\...` 形式，长路径很容易突破
// 260 字符。一旦截断就返回空串，上游"按进程锚定"会把游戏当成名单外进程
// 直接跳过——那种失败是静默的，所以这里必须按需扩容重试。
func processExeName(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	for _, sz := range []uint32{windows.MAX_PATH, 1024, 32768} {
		buf := make([]uint16, sz)
		n := sz
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
			continue
		}
		full := syscall.UTF16ToString(buf[:n])
		if full == "" {
			continue
		}
		return filepath.Base(strings.ReplaceAll(full, `\`, `/`))
	}
	return ""
}
