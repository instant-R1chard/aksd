/*
 * nodename.go - 独享节点友好名称本地生成
 *
 * 反编译 AKKernel 证实：上游 game_speed_ip 只返回原始名 "jxdl<IP>"，
 * 官方客户端显示的 "华东电信韩国独享1" 由客户端本地生成：
 *   <大区><运营商>独享<序号>  （序号 = 同一 <大区><运营商> 组内从 1 递增）
 * 大区来自省份 → 大区映射（华东/华北/华南/华中/西南/西北/东北），
 * 运营商来自 IP 归属（电信/联通/移动/广电），查询用离线 ip2region 库。
 */
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"wincore/xdb"
)

// 省份/城市名 → 大区（与官方客户端展示习惯一致）
var regionOf = map[string]string{
	"上海": "华东", "南京": "华东", "苏州": "华东", "无锡": "华东", "杭州": "华东",
	"宁波": "华东", "温州": "华东", "合肥": "华东", "福州": "华东", "厦门": "华东",
	"南昌": "华东", "济南": "华东", "青岛": "华东", "烟台": "华东", "徐州": "华东",
	"江苏": "华东", "浙江": "华东", "安徽": "华东", "福建": "华东", "江西": "华东",
	"山东": "华东",
	"北京": "华北", "天津": "华北", "石家庄": "华北", "太原": "华北", "呼和浩特": "华北",
	"河北": "华北", "山西": "华北", "内蒙古": "华北",
	"广州": "华南", "深圳": "华南", "东莞": "华南", "佛山": "华南", "南宁": "华南",
	"海口": "华南", "广东": "华南", "广西": "华南", "海南": "华南",
	"武汉": "华中", "长沙": "华中", "郑州": "华中", "湖北": "华中", "湖南": "华中", "河南": "华中",
	"成都": "西南", "重庆": "西南", "昆明": "西南", "贵阳": "西南", "拉萨": "西南",
	"四川": "西南", "贵州": "西南", "云南": "西南", "西藏": "西南",
	"西安": "西北", "兰州": "西北", "西宁": "西北", "银川": "西北", "乌鲁木齐": "西北",
	"陕西": "西北", "甘肃": "西北", "青海": "西北", "宁夏": "西北", "新疆": "西北",
	"哈尔滨": "东北", "长春": "东北", "沈阳": "东北", "大连": "东北",
	"黑龙江": "东北", "吉林": "东北", "辽宁": "东北",
}

var ispKeys = []string{"电信", "联通", "移动", "广电", "铁通"}

// NodeNamer：ip2region 查询器（内部缓冲整个 xdb，并发安全按需加锁）
type NodeNamer struct {
	mu   sync.Mutex
	xdbv []byte
	kt   *xdb.Searcher
}

var nodeNamer *NodeNamer
var nodeNamerOnce sync.Once

// initNodeNamer：启动时加载 data/ip2region.xdb（缺失时优雅降级为 IP 透传名）
func initNodeNamer(dataDir string) {
	nodeNamerOnce.Do(func() {
		path := filepath.Join(dataDir, "ip2region.xdb")
		buf, err := os.ReadFile(path)
		if err != nil {
			return // 无库：名称保持原始 jxdl<IP>
		}
		searcher, err := xdb.NewWithBuffer(buf)
		if err != nil {
			return
		}
		nodeNamer = &NodeNamer{xdbv: buf, kt: searcher}
	})
}

// lookupISP：返回 (省份或城市名, 运营商)，未命中返回 ("", "")
func lookupISP(ip string) (string, string) {
	n := nodeNamer
	if n == nil {
		return "", ""
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	region, err := n.kt.SearchByStr(ip)
	if err != nil || region == "" {
		return "", ""
	}
	// ip2region v2 格式：国家|区域|省份|城市|ISP，如
	// "中国|0|上海|上海|电信"
	parts := strings.Split(region, "|")
	var province, city, isp string
	if len(parts) >= 5 {
		province, city, isp = parts[2], parts[3], parts[4]
	} else if len(parts) >= 3 {
		province, isp = parts[2], parts[len(parts)-1]
	}
	if province == "0" {
		province = ""
	}
	if city == "0" {
		city = ""
	}
	isp = strings.TrimSpace(isp)
	switch {
	case strings.Contains(isp, "电信"):
		isp = "电信"
	case strings.Contains(isp, "联通"):
		isp = "联通"
	case strings.Contains(isp, "移动"):
		isp = "移动"
	case strings.Contains(isp, "广电"):
		isp = "广电"
	case strings.Contains(isp, "铁通"):
		isp = "移动"
	default:
		isp = ""
	}
	if province != "" {
		return province, isp
	}
	return city, isp
}

// renameExipNodes：对独享节点批量生成官方格式名称。
// 序号规则（对齐官方截图）：同一 <大区><运营商> 组内从 1 递增；
// 输入顺序保持上游顺序（延迟排序由前端完成）。
func renameExipNodes(nodes []any, areaName string) {
	counters := map[string]int{}
	for _, item := range nodes {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ip := pickStr(m, []string{"node_ip", "ip"})
		if ip == "" {
			if arr, ok2 := m["node_ip_list"].([]any); ok2 && len(arr) > 0 {
				ip = asString(arr[0])
			}
		}
		place, isp := lookupISP(ip)
		if place == "" && isp == "" {
			continue // 查不到归属：保留原名
		}
		place = strings.TrimSuffix(place, "省") // ip2region 返回"广东省"，官方显示"广东"
		big := regionOf[place]
		if big == "" {
			big = place
		}
		key := big + "|" + isp
		counters[key]++
		// 原始名（jxdl+IP）即官方 verify 的 nodeMachineId（抓包定案），美化前先保存
		if m["machine_id"] == nil || m["machine_id"] == "" {
			m["machine_id"] = pickStr(m, []string{"node_name", "name", "nodeName"})
		}
		// 官方格式：<大区><运营商>独享<序号>；区服名不拼入（官方截图节点名不含"亚服"）
		m["node_name"] = fmt.Sprintf("%s%s独享%d", big, isp, counters[key])
		if areaName != "" {
			m["area_name"] = areaName
		}
	}
}
