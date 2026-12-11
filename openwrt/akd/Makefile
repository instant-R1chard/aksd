# SPDX-License-Identifier: GPL-2.0-only
#
# akd —— AK 加速器核心守护进程（二进制 + 内置 Web 控制台 + procd 服务）
#
# 核心包与 LuCI 插件分包：本包不包含任何 LuCI 视图/菜单/ACL，
# 只负责 /usr/sbin/akd、/usr/share/akd/www、/etc/init.d/akd、UCI 默认值。
#
# 该目录不能直接放入 SDK 使用：build_openwrt.sh 会先把它装配成
#   akd/
#     Makefile
#     src/     <- 仓库 src/akd（C 源码 + www）
#     files/   <- 仓库 openwrt/akd/files（init.d / uci-defaults）
# 再复制到 <sdk>/package/akd 编译。

include $(TOPDIR)/rules.mk

PKG_NAME:=akd
PKG_VERSION:=3.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=AK Team

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)
# 编译前自动构建 libcurl / libjson-c，保证 staging_dir 里有头文件和静态库
PKG_BUILD_DEPENDS:=libcurl libjson-c

include $(INCLUDE_DIR)/package.mk

define Package/akd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AK accelerator core daemon (akd)
  DEPENDS:=+libcurl +libjson-c +ca-bundle +libatomic +kmod-tun
endef

define Package/akd/description
  Reverse-engineered AK accelerator core daemon.
  Provides the JSON API, the built-in web console, local SOCKS5 and
  the procd service; the LuCI console is shipped by luci-app-akspeedy.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
	# tun2socks 由 CI 按 target 交叉编译后放进包目录；缺失就直接失败，
	# 避免再产出只能在用户自行安装 tun2socks 后才能工作的半成品包。
	@[ -f ./tun2socks ] || { echo "missing bundled tun2socks binary" >&2; exit 1; }
	$(INSTALL_BIN) ./tun2socks $(PKG_BUILD_DIR)/tun2socks
endef

# 直接用 SDK 的交叉编译器，避免依赖 SDK 是否自带 cmake
# -Os 对路由器更合适（体积换少量速度，热点在 I/O 上）；
# -ffunction-sections/-fdata-sections + --gc-sections 去掉未引用的函数与常量。
define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		-Os -ffunction-sections -fdata-sections \
		-fno-unwind-tables -fno-asynchronous-unwind-tables \
		-std=gnu99 -D_GNU_SOURCE \
		-I$(PKG_BUILD_DIR)/include \
		-o $(PKG_BUILD_DIR)/akd \
		$(PKG_BUILD_DIR)/src/*.c \
		$(TARGET_LDFLAGS) -Wl,--gc-sections -Wl,--as-needed \
		-lcurl -ljson-c -lpthread -latomic -s
	# 构建期预压缩文本资源：运行时直接发 .gz，压缩成本不落在路由器 CPU 上
	(cd $(PKG_BUILD_DIR)/www && for f in index.html style.css app.js; do [ -f $$f ] && gzip -9 -c $$f > $$f.gz; done; true)
endef

define Package/akd/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/akd $(1)/usr/sbin/akd

	# 内置 tun2socks：放私有路径，避免污染 PATH，也避免和用户自装版本混用。
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/tun2socks $(1)/usr/libexec/akd-tun2socks

	$(INSTALL_DIR) $(1)/usr/share/akd/www
	$(CP) $(PKG_BUILD_DIR)/www/. $(1)/usr/share/akd/www/

	# chnroute.txt：DNS 大陆直连判定数据（dns.c 从 /usr/share/akd/chnroute.txt 读取）
	$(INSTALL_DIR) $(1)/usr/share/akd
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/chnroute.txt $(1)/usr/share/akd/chnroute.txt

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/akd $(1)/etc/init.d/akd

	# 默认 UCI 配置必须在安装时落盘。
	# 仅靠 uci-defaults 不可靠： LuCI 的 uci.load('akd') 底层是
	# rpc.call('uci.get', { config: 'akd' })，/etc/config/akd 不存在时
	# rpcd 返回 ubus code 9 (UBUS_STATUS_FAILED)，整页 load 失败并弹 RPCError。
	# /etc/config/ 下的文件由 opkg 作为 conffile 管理，升级时保留用户改动。
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DATA) ./files/etc/config/akd $(1)/etc/config/akd

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/akd $(1)/etc/uci-defaults/akd
endef

$(eval $(call BuildPackage,akd))
