# SPDX-License-Identifier: GPL-2.0-only
#
# luci-app-akspeedy —— 仅 LuCI 控制台（视图 / 菜单 / rpcd ACL）
#
# 核心二进制、内置 Web 控制台、procd 服务与 UCI 默认值都由 akd 包提供，
# 本包不安装任何二进制，只依赖 akd 并挂载 LuCI 入口：
#   LuCI：基础设置、服务启停/开机自启、日志、AK 登录态与时长计时快捷键
#   akd 内置 Web 控制台：登录鉴权、游戏库、区服/节点、加速启停
#
# 该目录不能直接放入 SDK 使用：build_package.sh 会先把它装配成
#   luci-app-akspeedy/
#     Makefile
#     luci-root/   <- 仓库 luci/root（菜单 / ACL / 视图）
# 再复制到 <sdk>/package/luci-app-akspeedy 编译。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-akspeedy
PKG_VERSION:=3.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=AK Team

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-akspeedy
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=AK accelerator LuCI console
  DEPENDS:=+akd +luci-base
endef

define Package/luci-app-akspeedy/description
  LuCI console for the AK accelerator core daemon (akd).
  Configure the service, start/stop it, read logs and control the AK
  account session; acceleration features stay in the akd web console.
endef

# 纯 JS/JSON 包，没有需要编译的源码。
# OpenWrt 默认的 Build/Compile 会去 build_dir 里 make，但该目录没有 Makefile，
# 导致 "No targets specified and no makefile found"。这里覆盖成空操作。
define Build/Prepare
endef

define Build/Compile
endef

define Package/luci-app-akspeedy/install
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./luci-root/usr/share/rpcd/acl.d/luci-app-akspeedy.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-akspeedy.json

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./luci-root/usr/share/luci/menu.d/luci-app-akspeedy.json \
		$(1)/usr/share/luci/menu.d/luci-app-akspeedy.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/akspeedy
	$(INSTALL_DATA) ./luci-root/www/luci-static/resources/view/akspeedy/main.js \
		$(1)/www/luci-static/resources/view/akspeedy/main.js

	# 安装后强制重载 rpcd ACL：覆盖升级时旧 ACL 组仍在缓存，且 rpcd
	# 不会自动感知 acl.d 变化；缺失这步会导致菜单 403 Forbidden。
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_DATA) ./luci-root/etc/uci-defaults/99-luci-app-akspeedy \
		$(1)/etc/uci-defaults/99-luci-app-akspeedy
endef

$(eval $(call BuildPackage,luci-app-akspeedy))
