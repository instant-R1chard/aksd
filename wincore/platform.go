/*
 * platform.go - 部署形态适配（平台差异的单一入口）
 *
 * akd 同一个二进制要跑两种完全不同的环境：
 *
 *	Windows（开发者本机：单机加速 + 全功能调试）
 *	  - 前台 / 批处理启动，数据在 ./data，日志可写文件
 *	  - 数据面是 wintun 虚拟网卡 + 内嵌 gVisor 栈，只接管本机流量
 *	  - 前端资源通常不随二进制走，开发态直接读仓库里的 src/akd/www
 *
 *	OpenWrt（路由器：旁路由加速）
 *	  - procd 拉起，配置在 /etc/akd，缓存必须落 /tmp
 *	    （/etc 在 overlay 上，几百 MB 封面图写进去会撑爆 flash 并加速磨损）
 *	  - 数据面是 nft 打标 + 策略路由 + tun 设备，按局域网设备分流
 *	  - 前端在 /usr/share/akd/www，由本进程顺带提供，也能被 LuCI 嵌入
 *
 * 本文件只回答"部署形态"问题：路径、权限、谁来拉起、要不要内置控制台。
 * 数据面差异一律由 divert_*.go / egress_*.go 承担，业务代码里不应再出现
 * 运行期平台判断 —— 那是过去 forward.go 里散落十处的历史包袱。
 */
package main

import (
	"os"
	"strconv"
	"strings"
)

// platformInfo 描述"这个二进制跑在什么环境里"。
type platformInfo struct {
	Name     string // windows / openwrt / linux
	DataDir  string // 配置与状态（config.json / state.json）
	WebDir   string // 内置控制台静态资源目录；空串表示不提供
	CacheDir string // 可重建的缓存（封面图等），应落在 tmpfs
	// ListenAddr：HTTP 默认监听地址。Windows/Linux 调试态只绑回环（别把控制台
	// 暴露到局域网），OpenWrt 旁路由必须绑 0.0.0.0 才能从内网访问。
	ListenAddr string
	// LocalOnly 为 true 表示加速对象就是本机（Windows 单机形态）；
	// false 表示旁路由形态，需要按绑定的局域网设备分流。
	LocalOnly bool
}

// plat 在包初始化时确定，之后只读。测试与 main 都直接用它。
var plat = detectPlatform()

// detectPlatform：编译期默认值 + 运行期环境变量覆盖。
//
// 环境变量名与 C 版 init.d 传给 akd 的完全一致（AKD_DATA_DIR / AKD_WEB_DIR /
// AKD_CACHE_DIR / ...），所以 OpenWrt 上两个实现可以互换而不用改启动脚本。
func detectPlatform() platformInfo {
	p := platformDefaults()
	if v := strings.TrimSpace(os.Getenv("AKD_DATA_DIR")); v != "" {
		p.DataDir = v
	}
	// 显式关闭内置控制台：AKD_WEB_DIR=none（某些纯 LuCI 部署不想多开一个端口）
	if v := strings.TrimSpace(os.Getenv("AKD_WEB_DIR")); v != "" {
		if webDirOff(v) {
			p.WebDir = ""
		} else {
			p.WebDir = v
		}
	}
	if v := strings.TrimSpace(os.Getenv("AKD_CACHE_DIR")); v != "" {
		p.CacheDir = v
	}
	return p
}

// webDirOff：把 "none"/"off"/"-"/"0" 视为"不提供内置控制台"
func webDirOff(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "none", "off", "-", "0":
		return true
	}
	return false
}

// envStr / envBool / envInt 三件套：只给 main 读启动参数用，
// 保持"环境变量 < 命令行"的优先级（命令行显式指定优先）。
func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// webEnabled：是否提供内置控制台
func (p platformInfo) webEnabled() bool { return p.WebDir != "" }

// summary：写进启动横幅与 /api/status，排障时第一眼看这个就够
func (p platformInfo) summary() string {
	s := p.Name + "，数据 " + p.DataDir
	if p.webEnabled() {
		s += "，控制台 " + p.WebDir
	} else {
		s += "，无内置控制台"
	}
	if p.CacheDir != "" {
		s += "，缓存 " + p.CacheDir
	}
	if p.LocalOnly {
		s += "，仅本机"
	} else {
		s += "，旁路由"
	}
	return s
}
