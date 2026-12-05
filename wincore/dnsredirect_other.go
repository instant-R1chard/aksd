//go:build !windows

/*
 * dnsredirect_other.go - 非 Windows 平台的域名层占位
 *
 * Linux / OpenWrt 上「让应用用本机 DNS」不需要改系统配置：直接把 dnsmasq 的
 * upstream 指过来，或者让 akd 只做旁听（dnsmasq 的 log 里本来就有域名→IP）。
 * 这两条都属于部署侧配置，不该由进程在运行期偷偷改 /etc/resolv.conf ——
 * 那会把用户的 DNS 配置写坏，而且容器/只读根文件系统下必然失败。
 *
 * 所以这里全部是空实现：Linux 仍按 nft 的设备级规则工作，不需要域名层。
 * 后续要做 OpenWrt 的域名分流时，出口在下游（nftset），不在本文件。
 */
package main

func enableDNSRedirect(c *Core, upstream []string) {}

func disableDNSRedirect() {}

func recoverStaleDNS() {}

func dnsRedirectStatus() map[string]any {
	return map[string]any{"redirect": false, "learn": dnsLearnStatus()}
}
