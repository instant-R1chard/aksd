# SPDX-License-Identifier: GPL-2.0-only
#
# luci-app-akd —— akd 守护进程 + LuCI 控制台（单包）
#
# 该目录不能直接放入 SDK 使用：build_openwrt.sh 会先把它装配成
#   luci-app-akd/
#     Makefile
#     src/        <- 仓库 src/akd（C 源码 + www）
#     luci-root/  <- 仓库 luci/root（init.d / UCI / 菜单 / ACL / 视图）
# 再复制到 <sdk>/package/luci-app-akd 编译。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-akd
PKG_VERSION:=3.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=AK Team

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)
# 编译前自动构建 libcurl / libjson-c，保证 staging_dir 里有头文件和静态库
PKG_BUILD_DEPENDS:=libcurl libjson-c

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-akd
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=AK accelerator client (akd daemon + LuCI console)
  DEPENDS:=+libcurl +libjson-c +ca-bundle +luci-base
endef

define Package/luci-app-akd/description
  Reverse-engineered AK accelerator client for OpenWrt.
  Ships the akd daemon (JSON API + local SOCKS5) and a LuCI entry
  that embeds the built-in web console.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

# 直接用 SDK 的交叉编译器，避免依赖 SDK 是否自带 cmake
define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu99 -D_GNU_SOURCE \
		-I$(PKG_BUILD_DIR)/include \
		-o $(PKG_BUILD_DIR)/akd \
		$(PKG_BUILD_DIR)/src/*.c \
		$(TARGET_LDFLAGS) -lcurl -ljson-c -lpthread
endef

define Package/luci-app-akd/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/akd $(1)/usr/sbin/akd

	$(INSTALL_DIR) $(1)/usr/share/akd/www
	$(CP) $(PKG_BUILD_DIR)/www/. $(1)/usr/share/akd/www/

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./luci-root/etc/init.d/akd $(1)/etc/init.d/akd

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./luci-root/etc/uci-defaults/akd $(1)/etc/uci-defaults/akd

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./luci-root/usr/share/rpcd/acl.d/luci-app-akd.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-akd.json

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./luci-root/usr/share/luci/menu.d/luci-app-akd.json \
		$(1)/usr/share/luci/menu.d/luci-app-akd.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/akd
	$(INSTALL_DATA) ./luci-root/www/luci-static/resources/view/akd/main.js \
		$(1)/www/luci-static/resources/view/akd/main.js
endef

$(eval $(call BuildPackage,luci-app-akd))
