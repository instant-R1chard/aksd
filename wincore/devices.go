/*
 * devices.go - 内网设备发现：ARP 表 + OUI 厂商识别 + 设备类型猜测。
 * 跨平台：OpenWrt 直接读 /proc/net/arp；Windows 解析 `arp -a` 输出。
 * 类型猜测依据：OUI 厂商 → 主机/手机/游戏机/网络设备，mDNS/DNS 学习可进一步细化（learn.go）。
 */
package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// DeviceInfo：一台内网设备的已知信息
type DeviceInfo struct {
	Key      string   `json:"key"` // 稳定标识：MAC（无 MAC 时 ip:xxx）
	IP       string   `json:"ip"`
	MAC      string   `json:"mac"`
	Vendor   string   `json:"vendor"`    // OUI 厂商
	Guess    string   `json:"guess"`     // 自动类型猜测：pc / phone / console / tv / router / unknown
	Kind     string   `json:"kind"`      // 生效类型：手动标记优先，否则为 Guess 归一后的值
	Name     string   `json:"name"`      // 用户自定义名称（手动标记）
	Manual   bool     `json:"manual"`    // 是否已被手动标记（名称或类型）
	Hostname string   `json:"hostname"`  // mDNS/DNS 学习到的主机名（可能为空）
	Domains  []string `json:"domains"`   // 该设备查询过的域名（学习）
	LastSeen int64    `json:"last_seen"` // Unix 秒
}

// deviceStore：设备表（内存态）
type deviceStore struct {
	mu      sync.Mutex
	devices map[string]*DeviceInfo // key: deviceKey（MAC 优先）
	marks   map[string]DeviceMark  // 手动标记镜像（真身在 state.json，启动时灌入）
}

var devStore = &deviceStore{devices: map[string]*DeviceInfo{}, marks: map[string]DeviceMark{}}

// deviceKey：稳定标识，MAC 优先（DHCP 换 IP 后标记仍跟着设备走）
func deviceKey(mac, ip string) string {
	m := strings.ToLower(strings.TrimSpace(mac))
	if m != "" && m != "00:00:00:00:00:00" {
		return m
	}
	return "ip:" + ip
}

// devSetMarks：把落盘的标记灌进内存表（loadState 之后调用）
func devSetMarks(m map[string]DeviceMark) {
	devStore.mu.Lock()
	devStore.marks = map[string]DeviceMark{}
	for k, v := range m {
		devStore.marks[strings.ToLower(k)] = v
	}
	devStore.mu.Unlock()
}

// deviceUpsert：更新设备（嗅探/ARP 各来源共用）
func deviceUpsert(ip, mac, hostname, domain string) *DeviceInfo {
	devStore.mu.Lock()
	defer devStore.mu.Unlock()
	key := deviceKey(mac, ip)
	d, ok := devStore.devices[key]
	if !ok {
		d = &DeviceInfo{Key: key, IP: ip, MAC: mac}
		devStore.devices[key] = d
	}
	if ip != "" {
		d.IP = ip
	}
	if hostname != "" {
		d.Hostname = hostname
	}
	if domain != "" {
		// 每设备最多记 32 个域名，去重
		dup := false
		for _, x := range d.Domains {
			if x == domain {
				dup = true
				break
			}
		}
		if !dup && len(d.Domains) < 32 {
			d.Domains = append(d.Domains, domain)
		}
	}
	d.LastSeen = time.Now().Unix()
	d.Guess = guessDeviceType(d)
	applyMarkLocked(d)
	return d
}

// applyMarkLocked：把手动标记盖到设备上（调用方需持锁）
func applyMarkLocked(d *DeviceInfo) {
	m, ok := devStore.marks[d.Key]
	d.Name, d.Manual = "", false
	d.Kind = normalizeKind(d.Guess)
	if ok {
		d.Name = m.Name
		if m.Kind != "" {
			d.Kind = normalizeKind(m.Kind)
		}
		d.Manual = m.Name != "" || m.Kind != ""
	}
}

// normalizeKind：把手动标记与自动猜测归一成同一套类型值。
// 主机细分（ps/xbox/switch）是手动标记才有的，自动猜测只能到 console。
func normalizeKind(k string) string {
	switch k {
	case "ps", "xbox", "switch", "pc", "phone", "tv", "router", "other":
		return k
	case "console":
		return "console"
	case "":
		return "unknown"
	}
	return "unknown"
}

// validKind：允许写入的手动类型
func validKind(k string) bool {
	switch k {
	case "ps", "xbox", "switch", "pc", "phone", "tv", "router", "other":
		return true
	}
	return false
}

// deviceList：按最近活跃排序
func deviceList() []DeviceInfo {
	devStore.mu.Lock()
	defer devStore.mu.Unlock()
	out := make([]DeviceInfo, 0, len(devStore.devices))
	for _, d := range devStore.devices {
		applyMarkLocked(d)
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		/* 本机优先：加速目标常常就是这台机器自己（在虚拟机里跑本程序时），
		   按 LastSeen 排会让它掉到列表末尾，用户得翻半天 */
		li, lj := isLocalIP(out[i].IP), isLocalIP(out[j].IP)
		if li != lj {
			return li
		}
		return out[i].LastSeen > out[j].LastSeen
	})
	return out
}

// deviceFind：按 key / IP / MAC 找设备（加速绑定与状态还原用）
func deviceFind(ref string) *DeviceInfo {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	ref = strings.ToLower(ref)
	devStore.mu.Lock()
	defer devStore.mu.Unlock()
	if d, ok := devStore.devices[ref]; ok {
		applyMarkLocked(d)
		cp := *d
		return &cp
	}
	for _, d := range devStore.devices {
		if strings.EqualFold(d.IP, ref) || strings.EqualFold(d.MAC, ref) {
			applyMarkLocked(d)
			cp := *d
			return &cp
		}
	}
	return nil
}

// deviceIPByMAC：按 MAC 反查当前 IP（主机 DHCP 换 IP 后，绑定仍能命中）
func deviceIPByMAC(mac string) string {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return ""
	}
	for _, e := range readArpTable() {
		if strings.EqualFold(e[1], mac) {
			return e[0]
		}
	}
	// ARP 里没有时回落到嗅探到的最新 IP
	devStore.mu.Lock()
	defer devStore.mu.Unlock()
	if d, ok := devStore.devices[mac]; ok {
		return d.IP
	}
	return ""
}

/* ---------------------------------------------------------------- ARP */

var arpEntryRe = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)[\s\t]+([0-9a-fA-F:-]{17}|[0-9a-fA-F-]{14})`)

// readArpTable：跨平台读取 ARP 表（ip, mac）
func readArpTable() [][2]string {
	if runtime.GOOS == "windows" {
		/* 必须带超时：`arp -a` 在网卡多、ARP 表大或有虚拟/VPN 网卡时
		   会长时间不返回，而这个函数在请求路径里被同步调用——没超时就是
		   永久占着全局锁，整站 API 跟着冻住（线上真出现过）。 */
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "arp", "-a").Output()
		if err != nil {
			if ctx.Err() != nil {
				log.Printf("[arp] `arp -a` 超时（3s），本次按空表处理")
			}
			return nil
		}
		var res [][2]string
		for _, m := range arpEntryRe.FindAllStringSubmatch(string(out), -1) {
			ip := m[1]
			mac := normalizeMac(m[2])
			if mac == "" || mac == "ff:ff:ff:ff:ff:ff" || strings.HasPrefix(mac, "01:00:5e") || strings.HasPrefix(mac, "33:33") {
				continue
			}
			if pip := net.ParseIP(ip); pip == nil || pip.IsMulticast() || (pip.To4() != nil && pip.Equal(net.IPv4bcast)) {
				continue
			}
			res = append(res, [2]string{ip, mac})
		}
		return res
	}
	// Linux/OpenWrt：/proc/net/arp
	text, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	var res [][2]string
	for _, line := range strings.Split(string(text), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 6 || f[3] == "00:00:00:00:00:00" || f[3] == "ff:ff:ff:ff:ff:ff" || net.ParseIP(f[0]) == nil {
			continue
		}
		ip := net.ParseIP(f[0])
		if ip == nil || ip.IsMulticast() || (ip.To4() != nil && ip.Equal(net.IPv4bcast)) {
			continue
		}
		res = append(res, [2]string{f[0], normalizeMac(f[3])})
	}
	return res
}

func normalizeMac(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, "-", ":"))
	if len(s) != 17 {
		return ""
	}
	return s
}

// devicesRefresh：扫 ARP 表并入设备表
func devicesRefresh() {
	for _, e := range readArpTable() {
		deviceUpsert(e[0], e[1], "", "")
	}
}

/* ---------------------------------------------------------------- OUI 与类型猜测 */

// ouiVendors：常见厂商前缀（7 位 OUI 简表，覆盖家用场景主流设备）
var ouiVendors = map[string]string{
	"00:1a:2b": "Ayenda", "00:1b:63": "Apple", "00:03:93": "Apple", "00:05:02": "Apple",
	"00:0a:95": "Apple", "00:0d:93": "Apple", "00:10:fa": "Apple", "00:17:f2": "Apple",
	"04:0c:ce": "PEOPLEPLUSE", "08:66:98": "Wistron Neweb (Xbox 常用)", "30:f9:ed": "Microsoft (Xbox)",
	"28:18:78": "Microsoft (Xbox)", "7c:1e:52": "Microsoft (Xbox)", "98:fa:e8": "Microsoft (Xbox)",
	"00:04:20": "Sony (PlayStation)", "00:13:a9": "Sony (PlayStation)", "00:1f:a7": "Sony (PlayStation)",
	"00:24:36": "Sony (PlayStation)", "00:26:bb": "Sony (PlayStation)", "04:1b:ba": "Sony (PlayStation)",
	"08:21:ef": "Sony (PlayStation)", "30:05:5c": "Sony Interactive", "70:9e:29": "Sony Interactive",
	"ac:9b:0a": "Sony Interactive", "b8:27:ec": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
	"00:09:bf": "Nintendo", "00:1f:32": "Nintendo", "00:17:ab": "Nintendo",
	"04:03:d6": "Nintendo", "58:2f:40": "Nintendo", "98:b6:e9": "Nintendo",
	"b8:8d:12": "Nintendo", "e8:4e:84": "Nintendo Switch", "ec:2c:22": "Nintendo Switch",
	"40:b0:fa": "Huawei", "00:18:82": "Huawei", "00:1e:10": "Huawei",
	"00:25:9e": "Huawei", "00:46:4b": "Huawei", "10:1b:54": "Huawei", "18:de:d7": "Huawei",
	"20:2b:c1": "Huawei", "34:00:a3": "Huawei", "3c:97:0e": "Huawei", "44:6d:6c": "Huawei",
	"4c:8b:ef": "Huawei", "54:25:ea": "Huawei", "5c:c3:07": "Huawei", "60:de:44": "Huawei",
	"64:16:f0": "Huawei", "6c:b7:49": "Huawei", "78:1d:ba": "Huawei", "88:66:a5": "Huawei",
	"98:e7:f5": "Huawei", "a4:99:47": "Huawei", "b0:5b:67": "Huawei", "c8:0c:c8": "Huawei",
	"d4:40:f0": "Huawei", "d8:49:0b": "Huawei", "e8:cd:2d": "Huawei", "f4:63:1f": "Huawei",
	"fc:48:ef": "Huawei",
	"00:9a:cd": "HONOR", "10:47:80": "HONOR", "1c:56:fe": "HONOR",
	"58:60:5f": "HONOR", "6c:8d:c1": "HONOR", "98:2d:68": "HONOR", "b4:30:52": "HONOR",
	"00:64:53": "Xiaomi", "18:59:36": "Xiaomi", "20:82:c0": "Xiaomi", "28:6c:07": "Xiaomi",
	"30:74:96": "Xiaomi", "34:ce:00": "Xiaomi", "38:a4:ed": "Xiaomi", "3c:bd:d8": "Xiaomi",
	"40:31:3c": "Xiaomi", "44:23:7c": "Xiaomi", "4c:49:e3": "Xiaomi", "50:64:2b": "Xiaomi",
	"54:a5:1b": "Xiaomi", "58:44:98": "Xiaomi", "5c:b5:24": "Xiaomi", "64:09:80": "Xiaomi",
	"64:cc:2e": "Xiaomi", "6c:29:95": "Xiaomi", "74:23:44": "Xiaomi", "74:51:ba": "Xiaomi",
	"78:02:f8": "Xiaomi", "78:11:dc": "Xiaomi", "7c:1d:d9": "Xiaomi", "84:f3:eb": "Xiaomi",
	"8c:be:be": "Xiaomi", "94:65:9c": "Xiaomi", "9c:99:a0": "Xiaomi",
	"a4:77:33": "Xiaomi", "ac:c1:ee": "Xiaomi", "b0:e2:35": "Xiaomi", "c4:0b:cb": "Xiaomi",
	"d4:97:0b": "Xiaomi", "e4:46:da": "Xiaomi", "ec:d0:9f": "Xiaomi", "f0:b4:29": "Xiaomi",
	"f4:f5:d8": "Xiaomi", "f8:a4:5f": "Xiaomi", "fc:64:ba": "Xiaomi",
	"f4:f5:e8": "Google", "30:fd:38": "Google", "54:60:09": "Google", "f8:8f:ca": "Google",
	"00:26:37": "TP-Link", "14:cc:20": "TP-Link", "50:c7:bf": "TP-Link", "c0:25:e9": "TP-Link",
	"00:1d:7e": "Cisco-Linksys", "00:24:01": "Netgear", "9c:3d:cf": "Netgear",
	"00:1c:62": "ASUS", "04:d4:c4": "ASUS", "10:7b:44": "ASUS", "ac:9e:17": "ASUS",
	"fc:ec:da": "UBNT", "24:5a:4c": "UBNT", "78:8a:20": "UBNT",
	"d0:59:e4": "Fn-Link (小米电视)", "98:9e:63": "SDMC (电视盒子)", "00:17:c4": "SVA (电视)",
	"00:e5:de": "Microsoft", "00:15:5d": "Microsoft (Hyper-V)", "60:45:bd": "Microsoft",
}

// guessDeviceType：按 OUI/主机名猜测设备类型
func guessDeviceType(d *DeviceInfo) string {
	ouiPfx := ""
	if len(d.MAC) == 17 {
		ouiPfx = d.MAC[:8]
	}
	v := strings.ToLower(ouiVendors[ouiPfx]) + " " + strings.ToLower(d.Vendor) + " " + strings.ToLower(d.Hostname)
	switch {
	case strings.Contains(v, "playstation") || strings.Contains(v, "sony interactive") ||
		strings.Contains(v, "nintendo") || strings.Contains(v, "xbox"):
		return "console"
	case strings.Contains(v, "huawei") || strings.Contains(v, "honor") || strings.Contains(v, "xiaomi") ||
		strings.Contains(v, "iphone") || strings.Contains(v, "android") || strings.Contains(v, "ipad"):
		return "phone"
	case strings.Contains(v, "tp-link") || strings.Contains(v, "netgear") || strings.Contains(v, "asus") ||
		strings.Contains(v, "ubnt") || strings.Contains(v, "linksys") || strings.Contains(v, "raspberry"):
		return "router"
	case strings.Contains(v, "microsoft") || strings.Contains(v, "hyper-v") || strings.Contains(v, "windows") ||
		strings.Contains(v, "vmware") || strings.Contains(v, "virtualbox") || strings.Contains(v, "qemu") ||
		strings.Contains(v, "kvm") || strings.Contains(v, "parallels") || strings.Contains(v, "xen"):
		return "pc"
	case strings.Contains(v, "google") || strings.Contains(v, "sdmc") || strings.Contains(v, "电视") || strings.Contains(v, "tv"):
		return "tv"
	}
	// 主机名兜底
	hn := strings.ToLower(d.Hostname)
	switch {
	case strings.Contains(hn, "iphone") || strings.Contains(hn, "android") || strings.Contains(hn, "phone") ||
		strings.Contains(hn, "mi ") || strings.Contains(hn, "redmi") || strings.Contains(hn, "harmony"):
		return "phone"
	case strings.Contains(hn, "ps4") || strings.Contains(hn, "ps5") || strings.Contains(hn, "switch") ||
		strings.Contains(hn, "xbox"):
		return "console"
	case strings.Contains(hn, "desktop") || strings.Contains(hn, "pc-") || strings.Contains(hn, "win"):
		return "pc"
	}
	return "unknown"
}

// devicesAPI：/api/devices 处理
func devicesAPI() map[string]any {
	/* 第一次打开设备列表时同步扫一轮（≤1.2s）：否则用户先看到网关和本机两台，
	   几秒后列表突然多出一堆 —— 更糟的是他可能已经选了其中一台开始加速。
	   之后按 30s 节流在后台刷新，请求本身不等待。 */
	devicesScanSync(1200 * time.Millisecond)
	devicesScanAsync(false)

	list := deviceList()
	out := make([]map[string]any, 0, len(list))
	for _, d := range list {
		vendor := d.Vendor
		if vendor == "" {
			if v := virtualVendor(d.MAC); v != "" {
				vendor = v + " 虚拟机"
			} else if len(d.MAC) == 17 {
				if v, ok := ouiVendors[d.MAC[:8]]; ok {
					vendor = v
				}
			}
		}
		out = append(out, map[string]any{
			"key": d.Key, "ip": d.IP, "mac": d.MAC, "vendor": vendor,
			"guess": d.Guess, "kind": d.Kind, "name": d.Name, "manual": d.Manual,
			"hostname": d.Hostname, "domains": d.Domains, "last_seen": d.LastSeen,
			"virtual": virtualVendor(d.MAC) != "",
			"local":   isLocalIP(d.IP),
			"subnet":  subnetOf(d.IP),
		})
	}
	return map[string]any{"devices": out, "kinds": deviceKinds}
}

// deviceKinds：前端标记类型下拉的取值与显示名（顺序即展示顺序）
var deviceKinds = []map[string]string{
	{"kind": "ps", "name": "PlayStation"},
	{"kind": "xbox", "name": "Xbox"},
	{"kind": "switch", "name": "Switch"},
	{"kind": "console", "name": "其他主机"},
	{"kind": "pc", "name": "电脑"},
	{"kind": "phone", "name": "手机/平板"},
	{"kind": "tv", "name": "电视/盒子"},
	{"kind": "router", "name": "网络设备"},
	{"kind": "other", "name": "其他"},
}
