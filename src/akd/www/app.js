/* AK 加速器控制台前端（akd 与 Windows 调试服务共用）
   界面依据原客户端 SOUI 皮肤还原，API 契约保持不变。 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  /* 版本号：全部在这里定义，HTML 里不放硬编码数字。
     前端版本 = 原端 2.0.3.75 基础上的自定义修改版，后缀 .mod 标明是改造版；
     内核版本 = akd 二进制版本，运行时会优先用 /api/status 回报的 version，
     这份常量只是后端没给（或断连）时的兜底。 */
  const FRONT_VERSION = "2.0.3.75.mod";
  const KERNEL_VERSION = "0.0.1";

  const state = {
    status: null,
    game: null,
    area: null,
    games: [],
    fullGames: [],
    groups: [],
    cat: "",
    keyword: "",
    view: "accel",
    recent: [],
    areas: [],
    nodes: [],
    node: null,
    line: "normal",
    /* 区服列表已按哪款游戏拉过（还原加速详情页时避免重复请求） */
    serversGameId: 0,
    sessBad: false,
    sessChecked: false,
    /* 会话已被至少一次成功请求确认有效；此后轮询/心跳再看到失效=可信的被踢转变 */
    sessConfirmed: false,
    /* 加速页内部：false=游戏详情，true=加速详情（官方 tabctrl4 两页） */
    showAccelDetail: false,
    /* 延迟图的历史采样（2s 一个点，最多一屏柱数，旧的在前） */
    delayHist: [],
    /* 本次加速要服务的设备（OpenWrt 上没有游戏进程，靠设备识别流量） */
    device: null,
    devices: [],
    deviceKinds: [],
    /* 已提示过「导流未生效」的组合，避免轮询重复弹 */
    divertNoted: "",
    /* 已提示过「数据面降级为 REDIRECT（仅 TCP）」的组合 */
    planeNoted: "",
    /* 已提示过「节点握手失败」的组合（启动时 pending 的兜底提示） */
    warmNoted: ""
  };

  /* ------------------------------------------------------------ 基础工具 */

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let toastTimer = null;
  function toast(msg, kind) {
    const el = $("toast");
    el.textContent = msg || "";
    el.className = "toast show" + (kind === "bad" ? " bad" : kind === "ok" ? " ok" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "toast"; }, 3600);
  }

  /* 通用确认框（官方 common_box 的等价物），返回 Promise<boolean>。
     原端在「切换加速」「停止加速」前都会拦一次 —— 这两个动作会让正在跑的游戏掉线，
     不能因为点错一下就直接执行。 */
  let confirmBusy = false;
  function askConfirm(opt) {
    const o = opt || {};
    return new Promise((resolve) => {
      const ok = $("cdOk"), cancel = $("cdCancel"), mask = $("confirmModal");
      if (!ok || !cancel || !mask) { resolve(window.confirm(o.title || "确认操作？")); return; }
      if (confirmBusy) { resolve(false); return; }
      confirmBusy = true;

      $("cdTitle").textContent = o.title || "提示";
      $("cdContent").textContent = o.content || "";
      ok.textContent = o.okText || "确定";
      cancel.textContent = o.cancelText || "取消";
      /* 危险动作（停止/切换）用红色主按钮，纯提示用中性色 */
      ok.className = "cd-btn" + (o.danger === false ? "" : " primary");
      show("confirmModal", true);

      const finish = (v) => {
        show("confirmModal", false);
        ok.removeEventListener("click", onOk);
        cancel.removeEventListener("click", onCancel);
        document.removeEventListener("keydown", onKey);
        confirmBusy = false;
        resolve(v);
      };
      const onOk = () => finish(true);
      const onCancel = () => finish(false);
      const onKey = (e) => {
        if (e.key === "Escape") finish(false);
        else if (e.key === "Enter") finish(true);
      };
      ok.addEventListener("click", onOk);
      cancel.addEventListener("click", onCancel);
      document.addEventListener("keydown", onKey);
    });
  }

  // 后端基址：默认同源相对路径（C 版 akd / LuCI 环境）。
  // Windows 调试时前端由 serve_www 独立伺服，可通过 index.html 里
  // 先于本脚本定义 window.AKD_API_BASE 指向纯后端核心（如 http://127.0.0.1:8080）。
  const API_BASE = String(window.AKD_API_BASE || "").replace(/\/+$/, "");

  /* 把核心下发的相对资源路径（/api/avatar、/api/gamepic/xxx）解析到后端基址。
   * 关键：前端由 serve_www(3000) 独立伺服时，相对路径会被浏览器打到 3000 自己身上，
   * serve_www 不实现 /api/*，于是头像等资源就是 404。 */
  function apiUrl(p) {
    const s = String(p || "");
    if (!s) return "";
    if (/^(https?:|data:|blob:)/i.test(s)) return s;
    if (s.charAt(0) === "/") return API_BASE + s;
    return s;
  }

  async function api(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    if (opts.body) opts.headers["Content-Type"] = "application/json";
    const res = await fetch(API_BASE + path, opts);
    let data = null;
    try { data = await res.json(); } catch (e) { /* ignore */ }
    if (!data) throw new Error("网络异常，请稍后重试");
    /* 全局会话事件拦截（所有接口的统一出口）：
       业务失败且消息明确指向登录态（登录失效/过期、其他设备登录）→ 按被踢处理。
       登录接口自身的失败（验证码错误、账号不存在等）不匹配该模式，不受影响。 */
    if (data.ok === false) {
      const msg = String(data.message || "");
      if (/其他设备|登录[^。]{0,8}(失效|过期)/.test(msg)) sessionKicked(msg);
    }
    return data;
  }

  function formatBytes(n) {
    n = Number(n || 0);
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return n.toFixed(i ? 1 : 0) + " " + units[i];
  }

  function formatDuration(sec) {
    sec = Math.max(0, Number(sec || 0));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return String(h).padStart(2, "0") + ":" + String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
  }

  async function withButton(btn, fn) {
    if (!btn) return fn();
    btn.disabled = true;
    try {
      return await fn();
    } finally {
      btn.disabled = false;
    }
  }

  function show(id, visible) {
    const el = $(id);
    if (el) el.classList.toggle("hidden", !visible);
  }

  /* ------------------------------------------------------------ 窗口适配 */

  /* 官方窗口固定 1258x840（root）→ 画布 1218x800（main_wnd 四周内缩 20）。
     整体等比缩放居中，不做重排：位置/尺寸全部来自 skin XML 的原始像素。 */
  function fitWindow() {
    const app = $("app");
    if (!app) return;
    const s = Math.min(window.innerWidth / 1258, window.innerHeight / 840);
    app.style.transform = "scale(" + s + ")";
  }

  /* ------------------------------------------------------------ 内页切换 */

  function showPage() {
    /* 官方 all_center_tab_ctrl 有四页：加速 / 游戏库 / 充值 / 活动中心；
       后两页为内嵌网页，授权前不存在，标签位留空不呈现。
       「加速」页内部是 my_accel_tab_ctrl（游戏详情 ⇄ 加速详情），横向滑动切换。 */
    const v = state.view;
    show("pageLibrary", v === "library");
    show("pageDevices", v === "devices");
    show("accelView", v === "accel");
    if (v === "accel") {
      const view = $("accelView");
      if (view) view.classList.toggle("to-accel", !!state.showAccelDetail);
    }
    /* game_pic_bkg 只属于「加速」页：游戏库/设备页回落到默认背景墙，
       否则会看到加速页那款游戏的插画被"复用"到别的页面上 */
    applyHero(v === "accel");
    refreshDeviceRow();
  }

  /* 游戏美术背景：选中游戏时用它自己的画，其它页面用官方默认 mantle 图 */
  function applyHero(accelPage) {
    const pic = $("gamePic");
    if (!pic) return;
    const url = accelPage && state.heroUrl ? state.heroUrl : DEFAULT_HERO;
    if (pic.dataset.hero === url) return;
    pic.dataset.hero = url;
    pic.style.backgroundImage = 'url("' + url + '")';
  }

  /* ------------------------- 设备视图：内网设备识别 + 手动标记 + 为它加速 ------------------------- */

  function escapeHtml(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  /* 设备类型：自动识别只能到 console，细分（PS/Xbox/Switch）由手动标记决定。
     host:true 的类型在加速详情页链路图里换成手柄图标（原端只有 PC，没有主机场景） */
  const DEV_KIND = {
    ps:      { name: "PlayStation", short: "PS", ico: "\u{1F3AE}", host: true },
    xbox:    { name: "Xbox",        short: "Xbox", ico: "\u{1F3AE}", host: true },
    switch:  { name: "Switch",      short: "Switch", ico: "\u{1F3AE}", host: true },
    console: { name: "其他主机",     short: "主机", ico: "\u{1F3AE}", host: true },
    pc:      { name: "电脑",         short: "电脑", ico: "\u{1F5A5}", host: false },
    phone:   { name: "手机/平板",     short: "手机", ico: "\u{1F4F1}", host: false },
    tv:      { name: "电视/盒子",     short: "电视", ico: "\u{1F4FA}", host: false },
    router:  { name: "网络设备",      short: "路由", ico: "\u{1F4E1}", host: false },
    other:   { name: "其他",         short: "设备", ico: "\u{2753}", host: false },
    unknown: { name: "未知",         short: "设备", ico: "\u{2753}", host: false }
  };
  const kindMeta = (k) => DEV_KIND[k] || DEV_KIND.unknown;
  const kindName = (k) => kindMeta(k).name;

  /* 设备显示名：自定义名 > mDNS 主机名 > IP */
  function deviceLabel(d) {
    return d.name || d.hostname || d.ip || "未知设备";
  }

  /* 当前加速中的设备 key（用于列表标记"加速中"） */
  function runningDeviceKey() {
    const accel = (state.status && state.status.accel) || {};
    if (!accel.running) return "";
    return String(accel.device_key || accel.device_mac || accel.device_ip || "");
  }

  function kindOptions(cur) {
    const list = state.deviceKinds && state.deviceKinds.length
      ? state.deviceKinds.map((k) => k.kind)
      : Object.keys(DEV_KIND).filter((k) => k !== "unknown");
    /* 「自动识别」= 不写类型标记。必须放在第一项，否则 select 会默认落到第一项上，
       把未知设备显示成 PlayStation —— 用户还会以为是已经识别出来的。 */
    const auto = '<option value=""' + (!cur || cur === "unknown" ? " selected" : "") + ">自动识别</option>";
    return auto + list.map((k) =>
      '<option value="' + k + '"' + (k === cur ? " selected" : "") + ">" + esc(kindName(k)) + "</option>"
    ).join("");
  }

  function renderDevices() {
    const box = $("devList");
    const list = state.devices || [];
    if (!list.length) {
      box.innerHTML = '<p class="empty">暂未发现设备：主机开机并联网后点「刷新」</p>';
      return;
    }
    const runKey = runningDeviceKey();
    box.innerHTML = list.map((d, i) => {
      const meta = kindMeta(d.kind);
      const vendor = d.vendor ? escapeHtml(d.vendor) : "";
      const domains = (d.domains || []).slice(0, 4).map(escapeHtml).join("、");
      const running = runKey && (runKey === String(d.key) || runKey === String(d.ip));
      const tags = [
        '<span class="dev-tag">' + esc(meta.name) + "</span>",
        d.local ? '<span class="dev-tag dev-tag-local">本机</span>' : "",
        d.virtual ? '<span class="dev-tag dev-tag-vm">虚拟机</span>' : "",
        d.manual ? '<span class="dev-tag dev-tag-manual">已标记</span>' : "",
        running ? '<span class="dev-tag dev-tag-run">加速中</span>' : ""
      ].join("");
      return '<div class="dev-card' + (running ? " is-running" : "") + '" data-i="' + i + '" data-key="' + esc(d.key) + '">' +
        '<div class="dev-icon">' + meta.ico + "</div>" +
        '<div class="dev-info">' +
          '<p class="dev-name"><span class="dev-title">' + esc(deviceLabel(d)) + "</span>" + tags +
            '<button class="dev-rename" type="button" title="重命名">\u270E</button>' +
          "</p>" +
          '<p class="dev-meta">IP ' + esc(d.ip) + " · MAC " + esc(d.mac || "—") + (vendor ? " · " + vendor : "") + "</p>" +
          (domains
            ? '<p class="dev-domains">已学习：' + domains + "</p>"
            : '<p class="dev-domains dev-dim">尚未学习到该设备的流量</p>') +
        "</div>" +
        '<div class="dev-ops">' +
          '<select class="dev-kind" title="' + (d.manual ? "手动标记" : "自动识别") + "：" + esc(meta.name) + '">' + kindOptions(d.kind) + "</select>" +
          '<button class="btn btn-sm dev-speed" type="button">为它加速</button>' +
        "</div>" +
      "</div>";
    }).join("");
  }

  async function fetchDevices() {
    try {
      const j = await api("/api/devices");
      state.devices = (j && j.data && j.data.devices) || [];
      state.deviceKinds = (j && j.data && j.data.kinds) || [];
      renderDevices();
      renderDevicePick();
    } catch (e) {
      $("devList").innerHTML = '<p class="empty">设备读取失败：' + escapeHtml(String(e.message || e)) + "</p>";
    }
  }

  /* 标记设备：name/kind 都传空 = 清除标记，回到自动识别 */
  async function markDevice(key, name, kind) {
    const body = { key: key };
    if (name != null) body.name = name;
    if (kind != null) body.kind = kind;
    const r = await api("/api/devices/mark", { method: "POST", body: JSON.stringify(body) });
    if (!r.ok) {
      toast(r.message || "保存失败", "bad");
      return false;
    }
    state.devices = (r.data && r.data.devices) || state.devices;
    state.deviceKinds = (r.data && r.data.kinds) || state.deviceKinds;
    renderDevices();
    renderDevicePick();
    /* 正在加速的就是这台：详情页标签跟着改名 */
    if (state.device && String(state.device.key) === String(key)) {
      const fresh = (state.devices || []).find((x) => String(x.key) === String(key));
      if (fresh) state.device = fresh;
      refreshDeviceRow();
      applyNetDeviceLabel();
    }
    toast(r.message || "已保存", "ok");
    return true;
  }

  /* 选中设备：正在加速别的设备就直接切过去，否则只记下来等"加速游戏" */
  async function chooseDevice(d) {
    const accel = (state.status && state.status.accel) || {};
    if (accel.running) {
      const same = String(accel.device_key || accel.device_ip || "") === String(d.key || d.ip || "");
      if (same) {
        state.device = d;
        closeDeviceModal();
        toast("正在为「" + deviceLabel(d) + "」加速", "ok");
        return;
      }
      const r = await api("/api/accel/device", {
        method: "POST",
        body: JSON.stringify({ device_key: d.key, device_ip: d.ip, device_mac: d.mac, device_name: deviceLabel(d), device_kind: d.kind })
      });
      if (!r.ok) {
        toast(r.message || "切换设备失败", "bad");
        return;
      }
      if (r.data) applyStatus(r.data);
      state.device = d;
      closeDeviceModal();
      refreshDeviceRow();
      applyNetDeviceLabel();
      renderDevices();
      toast("已切换为「" + deviceLabel(d) + "」", "ok");
      return;
    }
    state.device = d;
    closeDeviceModal();
    refreshDeviceRow();
    activateTab("accel");
    if (!state.games.length) loadGames($("gameKeyword").value.trim());
    toast("已选择设备「" + deviceLabel(d) + "」，选好游戏即可加速", "ok");
  }

  /* 加速页「加速设备」行 */
  function refreshDeviceRow() {
    const row = $("accelDeviceRow");
    if (!row) return;
    const accel = (state.status && state.status.accel) || {};
    let d = state.device;
    /* 后端有绑定时以它为准（刷新后 state.device 是空的） */
    if (accel.running && (accel.device_key || accel.device_ip)) {
      d = {
        key: accel.device_key, ip: accel.device_ip, mac: accel.device_mac,
        name: accel.device_name, kind: accel.device_kind
      };
      state.device = d;
    }
    const name = d ? deviceLabel(d) : "未选择";
    const em = $("accelDeviceName");
    if (em) em.textContent = name;
    const btn = $("btnPickDevice");
    if (btn) btn.textContent = d ? "更换" : "选择设备";
    row.classList.toggle("is-empty", !d);

    /* 数据面标识：开了加速但只走了 TCP，是这里最容易误判的故障，必须写在界面上 */
    const pl = $("accelPlane");
    if (pl) {
      /* 只有真正生效（active）才显示数据面标识：planned 时规则没下去，
         这时候标个 TUN 反而会让人以为已经生效 */
      const on = !!accel.running && accel.forward_mode === "active" && !!accel.forward_plane;
      pl.classList.toggle("on", on);
      if (on) {
        const tun = accel.forward_plane === "tun";
        pl.textContent = tun
          ? "TUN · 整机 TCP+UDP 都在隧道里"
          : "仅 TCP · 主机的 UDP 联机不会被加速";
        pl.classList.toggle("warn", !tun);
        /* 把"为什么只加速 TCP"说清楚：不是我们没做，是节点没有 UDP 中继端点。
           有实测结论（udp_verdict）时用它，没有时退回到数据面本身的解释。 */
        if (tun) {
          pl.title = "nft 打标 → tun0 → tun2socks → 节点";
        } else if (accel.udp_verdict && accel.udp_verdict !== "supported") {
          pl.title =
            "节点不具备 UDP 中继能力（" + accel.udp_verdict + "）：" +
            (accel.udp_note || "实测 ASSOCIATE 未给出中继端点") +
            "。客户端无法单方面补上，因此只加速 TCP。";
        } else {
          pl.title = "当前走 REDIRECT：只改写 TCP 目的端口，UDP 进不了隧道";
        }
      }
    }
  }

  /* 加速详情页链路图：首段由「电脑」改为实际设备（主机用图标区分） */
  function applyNetDeviceLabel() {
    const ico = $("netPcIco");
    const lab = $("netPcLabel");
    if (!ico || !lab) return;
    const d = state.device || {};
    const meta = kindMeta(d.kind);
    /* 自定义名 > mDNS 主机名 > IP；太长会压到箭头，截断显示 */
    let nm = d.name || d.hostname || d.ip || meta.short || "本机";
    if (nm.length > 9) nm = nm.slice(0, 8) + "…";
    lab.textContent = nm;
    ico.classList.toggle("net-host", !!meta.host);
  }

  /* ---------------- 设备选择弹窗 ---------------- */

  function openDeviceModal() {
    show("deviceModal", true);
    renderDevicePick();
    fetchDevices();
  }

  function closeDeviceModal() {
    show("deviceModal", false);
  }

  function renderDevicePick() {
    const box = $("devicePickList");
    if (!box) return;
    const list = state.devices || [];
    if (!list.length) {
      box.innerHTML = '<p class="empty">暂未发现设备：主机开机联网后点「刷新」</p>';
      return;
    }
    const accel = (state.status && state.status.accel) || {};
    const cur = accel.running ? String(accel.device_key || accel.device_ip || "") : (state.device ? String(state.device.key) : "");
    box.innerHTML = list.map((d, i) => {
      const meta = kindMeta(d.kind);
      const on = cur && (cur === String(d.key) || cur === String(d.ip));
      return '<div class="dev-pick-row' + (on ? " active" : "") + '" data-i="' + i + '">' +
        '<span class="dpr-ico">' + meta.ico + "</span>" +
        '<span class="dpr-main"><b>' + esc(deviceLabel(d)) + "</b>" +
          "<em>" + esc(meta.name) + " · " + esc(d.ip) +
            (d.local ? " · 本机" : "") + (d.virtual ? " · 虚拟机" : "") + "</em></span>" +
        (on ? '<span class="dpr-on">当前</span>' : "") +
      "</div>";
    }).join("");
    Array.from(box.children).forEach((row) => {
      row.addEventListener("click", () => {
        const d = (state.devices || [])[Number(row.dataset.i)];
        if (d) chooseDevice(d);
      });
    });
  }

  async function fetchLearnStats() {
    try {
      const j = await api("/api/learn");
      if (j && j.data) {
        state.learnStats = j.data;
      }
    } catch (_) { /* 统计失败不阻塞 */ }
  }

  /* 头像：图片预加载成功才切换；资源 404 时保留默认图，并负缓存避免反复探测 */
  function setAvatar(el, url) {
    url = apiUrl(url);
    if (!url) {
      el.style.backgroundImage = "";
      el.dataset.head = "";
      return;
    }
    if (el.dataset.head === url || el.dataset.headFail === url) return;
    el.dataset.head = url;
    const probe = new Image();
    probe.onload = () => {
      if (el.dataset.head === url) el.style.backgroundImage = 'url("' + url + '")';
    };
    probe.onerror = () => {
      if (el.dataset.head === url) {
        el.dataset.head = "";
        el.dataset.headFail = url;
      }
    };
    probe.src = url;
  }

  /* ------------------------------------------------------------ 状态 */

  function applyStatus(s) {
    if (!s) return;
    state.status = s;

    const on = !!s.logged_in;
    show("btnLoginOpen", !on);
    show("userAvatar", on);
    show("btnLogoutUser", on);

    const a = s.account || {};
    const name = a.nick || a.account || "AK";
    const av = $("userAvatar");
    av.title = name;
    setAvatar(av, a.head_image || "");

    const left = Number(a.left_minute || 0);
    $("userHours").textContent = String(Math.floor(left / 60));
    $("userMinutes").textContent = String(left % 60);
    /* user_expire_text 33,121：无时长且无到期时间时，官方显示「暂无加速时长」 */
    const exp = $("ucExpire");
    if (exp) {
      /* 官方 user_expire_text 只显示到日：会员到期 2026-12-31（后端给的是带时分秒的时间戳，截断） */
      const day = String(a.vip_expire || "").trim().slice(0, 10);
      exp.innerHTML = (!day && left <= 0)
        ? "暂无加速时长"
        : '会员到期 <em id="acctVip">' + esc(day || "--") + "</em>";
    }
    setUserAction(on);

    /* 加速绑定的设备：刷新页面 / 恢复加速后 state.device 是空的，全靠这里回填。
       未加速时也回填「上次用的设备」，下次加速不用再选一遍（同一台主机通常固定）。 */
    const acl = s.accel || {};
    if ((acl.device_key || acl.device_ip) && (acl.running || !state.device)) {
      state.device = {
        key: acl.device_key, ip: acl.device_ip, mac: acl.device_mac,
        name: acl.device_name, kind: acl.device_kind
      };
    }
    refreshDeviceRow();
    applyNetDeviceLabel();

    applyAccel(acl);
  }

  /* 北京时间（浏览器时区不一定是 UTC+8） */
  function beijingHour() {
    const now = new Date();
    return new Date(now.getTime() + (now.getTimezoneOffset() + 480) * 60000).getHours();
  }

  /* 免费时段 00:00-14:00：即使没有可用时长也无需手动恢复即可加速 */
  function inFreeWindow() {
    return beijingHour() < 14;
  }

  /* XML 同尺寸多态按钮：
     未登录 → 登录；已登录 → 计时中「暂停」 / 已暂停「恢复」
     「开通」是营销入口，按需求移除；暂停/恢复与有没有会员时长无关——
     非会员、免费时段同样要能暂停计时，否则会出现"整块按钮都不见了"。 */
  const USER_ACTION_IDS = ["userBuy", "userStart", "userStop"];

  function setUserAction(logged) {
    const a = (state.status && state.status.account) || {};
    const id = logged ? (a.timing ? "userStop" : "userStart") : "";
    USER_ACTION_IDS.forEach((k) => show(k, k === id));
  }

  /* unitWnd：数值与单位分开渲染（单位 12px，见 style.css .mu） */
  function setMetric(id, value, unit) {
    $(id).textContent = value;
    $(id + "Unit").textContent = value === "—" ? "" : (unit || "");
  }

  /* 加速统计格式化（官方格式：最近加速 2026-10-31 14:23:29 / 累计加速 5分钟） */
  function fmtAccelTime(ts) {
    const d = new Date(ts * 1000);
    const p = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) +
      " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  function fmtAccelTotal(sec) {
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
    if (h) return h + "小时" + m + "分钟";
    if (m) return m + "分钟";
    return Math.floor(sec) + "秒";
  }

  /* 最近加速 / 累计加速：严格按「当前选中的这款游戏」取数。
     后端 game_stats 是 { "游戏 id": {last_accel_at, total_accel_sec} }，逐游戏统计；
     没有选中游戏时一律显示「—」——以前回退到 accel.game_id，会把上一款加速过的
     游戏的数据挂在任意页面上，看起来像"全站同一份统计"。 */
  function renderAccelStats() {
    const accel = (state.status && state.status.accel) || {};
    const gid = state.game ? Number(state.game.id) : 0;
    const gs = gid ? ((accel.game_stats || {})[String(gid)] || {}) : {};

    const lastAt = Number(gs.last_accel_at || 0);
    const lastEl = $("accelLast");
    if (lastEl) lastEl.textContent = lastAt ? fmtAccelTime(lastAt) : "—";

    /* 正在加速的就是这款游戏时，累计要把本次已进行的时间算进去（还没落盘） */
    const runningThis = !!accel.running && Number(accel.game_id) === gid;
    const totalSec = Number(gs.total_accel_sec || 0) + (runningThis ? Number(accel.elapsed || 0) : 0);
    const totalEl = $("accelTotal");
    if (totalEl) totalEl.textContent = totalSec > 0 ? fmtAccelTotal(totalSec) : "—";
  }

  function applyAccel(accel) {
    const running = !!accel.running;

    /* 最近加速 / 累计加速（逐游戏统计，见 renderAccelStats） */
    renderAccelStats();

    /* 实时指标在有 /api/accel/latency 实测数据后再刷新；
       这里只做「有没有在加速」的基础态，避免轮询间隙闪回"—" */
    setMetric("metricPlat", running ? "1" : "—", "项");
    const flow = formatBytes((accel.bytes_up || 0) + (accel.bytes_down || 0)).split(" ");
    setMetric("metricFlow", running ? flow[0] : "—", flow[1] || "MB");
    if (!running) {
      setMetric("metricDelay", "—", "ms");
      setMetric("metricLoss", "—", "%");
      setNetLink("local", -1, -1);
      setNetLink("remote", -1, -1);
    }

    $("stopDuration").textContent = formatDuration(accel.elapsed || 0);
    /* 「启动游戏」按需求移除（OpenWrt 侧无法拉起游戏进程），只保留计时/停止按钮 */
    $("btnAccelStop").disabled = !running;

    /* 导流规则没真正下发时如实告诉用户：加速隧道建好了，但设备流量还没被导进来。
       一次加速只提示一次，避免每 2s 轮询都弹。 */
    if (running && accel.forward_mode === "planned" && state.divertNoted !== accel.game_id + "|" + (accel.device_ip || "")) {
      state.divertNoted = accel.game_id + "|" + (accel.device_ip || "");
      toast("导流规则未生效：" + (accel.forward_note || "当前环境不支持透明代理"), "bad");
    }
    if (!running) state.divertNoted = "";

    /* 数据面降级说明：隧道通了，但只有 TCP 进得去。主机联机对战是 UDP，
       这种情况必须说清楚——不能让用户把"开了加速还是卡"归到节点头上。 */
    const planeKey = accel.game_id + "|" + (accel.device_ip || "");
    if (running && accel.forward_mode === "active" && accel.forward_plane === "redirect" && state.planeNoted !== planeKey) {
      state.planeNoted = planeKey;
      const why = accel.udp_verdict && accel.udp_verdict !== "supported" ? "（节点未提供 UDP 中继）" : "";
      toast("当前为 TCP-only 模式（REDIRECT）：主机联机对战走 UDP，不会被加速" + why, "bad");
    }
    if (!running) state.planeNoted = "";

    /* 节点握手失败：隧道建起来了但节点连不上，这次加速其实没打通。
       启动时如果是 pending（2.5s 内没等到结论），这里补一次；每次加速只提示一次。 */
    const warmKey = accel.game_id + "|" + (accel.node_ip || "") + "|" + (accel.started_at || "");
    if (running && accel.node_warm_err && state.warmNoted !== warmKey) {
      state.warmNoted = warmKey;
      toast("节点当前连不上：" + accel.node_warm_err, "bad");
    }
    if (!running) state.warmNoted = "";

    updateNodeBar();
    if (!running) {
      state.delayHist = [];
      updateChart(false);
      stopLatencyPoll();
    } else {
      startLatencyPoll();
      updateChart(true);
      /* 刷新页面后没有选中态，但后端仍在加速：直接还原到该游戏的加速详情 */
      if (!state.showAccelDetail) restoreAccel();
    }
    showPage();
  }

  /* ------------------------------------------------------------ 实时链路质量 */
  /* 数据全部来自后端实测（/api/accel/latency）：
       实时延迟 / 实时丢包  = 设备 → 加速节点入口（与官方"本地网络"同一条链路）
       本地网络 Ping/Loss  = 同上
       加速网络 Ping/Loss  = 经隧道 CONNECT 到探测点的往返（节点出口段） */
  let latencyTimer = 0;

  function startLatencyPoll() {
    if (latencyTimer) return;
    latencyTimer = setInterval(pollLatency, 2000);
    pollLatency();
  }

  function stopLatencyPoll() {
    if (latencyTimer) clearInterval(latencyTimer);
    latencyTimer = 0;
  }

  async function pollLatency() {
    const accel = (state.status && state.status.accel) || {};
    if (!accel.running) { stopLatencyPoll(); return; }
    try {
      const r = await api("/api/accel/latency");
      if (r && r.ok && r.data) applyLatency(r.data);
    } catch (e) { /* 探测失败保持上一次显示，不弹错 */ }
  }

  function applyLatency(d) {
    const delay = Number(d.delay);
    const loss = Number(d.loss);
    const has = delay >= 0;
    setMetric("metricDelay", has ? String(delay) : "—", "ms");
    setMetric("metricLoss", loss >= 0 ? String(loss) : "—", "%");
    $("metricDelay").style.color = has ? delayColor(delay) : "";
    $("metricLoss").style.color = loss > 0 ? "#FF2929" : "";

    const local = d.local || {};
    const remote = d.remote || {};
    setNetLink("local", Number(local.ping), Number(local.loss));
    setNetLink("remote", Number(remote.ping), Number(remote.loss));

    if (has) {
      state.delayHist.push(delay);
      while (state.delayHist.length > chartBarCount()) state.delayHist.shift();
    }
    paintChart(state.delayHist, state.delayHist.length > 0);
  }

  /* 官方配色：accel_wnd_delay_green 其实是白色 #FFFFFF（黄 #FF7B00 / 红 #FF2929）；
     网络链路条用的是 nethelper_dlg_other_data_green #0BB973 */
  function delayColor(v) {
    return v <= 60 ? "#FFFFFF" : (v <= 100 ? "#FF7B00" : "#FF2929");
  }
  function netColor(v) {
    return v <= 60 ? "#0BB973" : (v <= 100 ? "#FF7B00" : "#FF2929");
  }

  /* 链路两段的 Ping / Loss（值为 -1 显示 —） */
  function setNetLink(which, ping, loss) {
    const p = which === "local" ? $("avgDelay") : $("netRemoteDelay");
    const l = which === "local" ? $("avgLoss") : $("netRemoteLoss");
    if (p) {
      p.textContent = ping >= 0 ? String(ping) : "—";
      p.style.color = ping >= 0 ? netColor(ping) : "";
    }
    if (l) {
      l.textContent = loss >= 0 ? loss + "%" : "—";
      l.style.color = loss > 0 ? "#FF2929" : "";
    }
  }

  /* 加速详情页的计时按钮状态 */
  function renderGameAccelState() {
    const accel = (state.status && state.status.accel) || {};
    const mine = accel.running && state.game && Number(accel.game_id) === Number(state.game.id);
    const stop = $("btnAccelStop");
    if (stop) stop.classList.toggle("is-on", !!mine);
  }

  function updateNodeBar() {
    const accel = (state.status && state.status.accel) || {};
    /* 区服节点行：官方只显示「区服 / 节点」，未选时留「选择区服」（无自造占位串） */
    let text = "选择区服";
    if (accel.running) {
      text = [state.area && state.area.name, accel.node_name || ("节点 " + accel.node_id)]
        .filter(Boolean).join(" / ") || text;
    } else if (state.node) {
      text = [state.area && state.area.name, state.node.name].filter(Boolean).join(" / ") || text;
    } else if (state.area) {
      text = state.area.name;
    }
    $("nodeBarText").textContent = text;
  }

  async function refreshStatus(silent) {
    try {
      const r = await api("/api/status");
      if (r.ok) {
        applyStatus(r.data);
        checkSession(r.data);
      } else if (!silent) toast(r.message, "bad");
    } catch (e) {
      if (!silent) console.error("[akd] 状态读取失败", e); toast("网络异常，请稍后重试", "bad");
    }
  }

  // 账户会话检测（覆盖不同场景）：
  //   场景 A 页面加载时会话已失效 → 启动后主动校验一次（等价官方心跳），确认真失败才提示；
  //   场景 B 使用中被踢（在官方客户端登录导致互踢 / token 过期）→ 轮询观察到
  //     「已确认有效 → 失效」的转变，这是服务端新判定的结果，可信，立即提示；
  //   场景 C 主动操作（加速/刷新/计时）被服务端拒 → api() 全局拦截统一处理；
  //   场景 D 长时间挂着 → 60s 周期心跳兜底（官方等价行为），被踢后一分钟内必提示。
  // 原来的问题：校验每页面只做一次，轮询只记录不提示，且校验失败响应不带
  // data（session.valid 为 undefined），提示分支永远走不到——被踢后全程静默。
  function checkSession(data) {
    if (!data) return;
    const sess = data.session || {};
    if (!data.logged_in) {
      state.sessBad = false;
      state.sessConfirmed = false;
      state.sessChecked = true;
      return;
    }
    if (state.sessConfirmed && sess.valid === false && !state.sessBad) {
      sessionKicked(sess.reason);
      return;
    }
    if (state.sessChecked) return;
    state.sessChecked = true;
    verifySession();
  }

  /* 会话失效统一出口（官方行为：提示后回到登录界面）。
     首次检测到才 toast，登录框已开着就不重复弹。 */
  function sessionKicked(reason) {
    const first = !state.sessBad;
    state.sessBad = true;
    state.sessChecked = true;
    if (first) toast(reason || "你的登录信息已失效，请重新登录", "bad");
    if ($("loginModal").classList.contains("hidden")) openLogin("phone");
  }

  let verifying = false;
  async function verifySession() {
    if (verifying) return;
    verifying = true;
    try {
      const r = await api("/api/account/check", { method: "POST" });
      const ss = (r && r.data && r.data.session) || {};
      if (r && r.ok) {
        state.sessBad = false;
        state.sessConfirmed = true;
        if (r.data) applyStatus(r.data);
        return;
      }
      /* 校验失败分两类：消息明确指向会话（失效/过期/其他设备）→ 按被踢处理；
         其他（网络异常、上游临时错误、未登录）→ 不提示，等下一轮心跳。 */
      const bad = ss.valid === false || /其他设备|登录[^。]{0,8}(失效|过期)/.test(String(r.message || ""));
      if (bad) {
        sessionKicked(ss.reason || r.message);
        if (r.data) applyStatus(r.data);
      }
      state.sessBad = bad;
    } catch (e) {
      /* 网络异常不当作登录失效 */
    } finally {
      verifying = false;
    }
  }

  /* 手动控制时长消耗：14:00-24:00 未暂停时，即使退出程序也会继续计时，
     直到次日 00:00 服务端自动暂停 */
  async function setTiming(on) {
    try {
      const r = await api("/api/account/timing", { method: "POST", body: JSON.stringify({ timing: !!on }) });
      if (r.ok) {
        if (r.data && r.data.account) {
          applyStatus(r.data);
        } else {
          if (state.status) {
            state.status.account = Object.assign({}, state.status.account, { timing: !!on });
          }
          setUserAction(true);
        }
        toast(r.message || (on ? "时长已恢复" : "时长已暂停"), "ok");
      } else {
        toast(r.message || "操作失败", "bad");
      }
    } catch (e) {
      toast(e.message, "bad");
    }
  }

  /* ------------------------------------------------------------ 延迟图表 */
  /* 官方 delayChart（30,424,-30,-60，padding_left 34）：柱宽 13、间距 4、直角、无坐标轴。
     颜色按每根柱子的延迟分档（原端 nethelper_dlg_delay_chart_* 配色，不是单色灰）：
       ≤60ms  #0BB973 green / ≤100ms #FF7B00 yellow / >100ms #FF2929 red
     没采样的柱位不画；未加速时是 #3B3B41（chart_line_color）的静态装饰波形。 */
  const CHART_MAX_MS = 120;
  const CHART_PITCH = 17;             /* 柱宽 13 + 间距 4 */
  const CHART_PAD_L = 34;             /* 官方 padding_left */
  const CHART_MIN_BARS = 12;
  const CHART_GOOD_MS = 60;
  const CHART_MID_MS = 100;
  const CHART_COLOR = { good: "#0BB973", mid: "#FF7B00", bad: "#FF2929" };
  let chartReady = false;
  let chartCount = 0;

  /* 柱数按容器实际宽度算：右侧工具栏移除后主面板从 698 撑到 938，
     固定 35 根会让右边空出一截，所以柱位跟着容器宽度走 */
  function chartBarCount() {
    const box = $("chartBars");
    if (!box || !box.clientWidth) return 35;
    return Math.max(CHART_MIN_BARS, Math.floor((box.clientWidth - CHART_PAD_L + 4) / CHART_PITCH));
  }

  function ensureChart() {
    const box = $("chartBars");
    if (!box) return;
    const need = chartBarCount();
    if (chartReady && need === chartCount) return;
    box.innerHTML = "";
    for (let i = 0; i < need; i++) {
      const bar = document.createElement("i");
      bar.className = "bar";
      box.appendChild(bar);
    }
    chartCount = need;
    chartReady = true;
  }

  /* 无实测数据时的装饰波形（固定图案，不做随机跳动） */
  function idleWave() {
    ensureChart();
    const out = [];
    for (let i = 0; i < chartCount; i++) {
      const v = 16 + Math.abs(Math.sin(i * 0.9) * 14) + Math.abs(Math.cos(i * 0.37) * 9);
      out.push(Math.round(v));
    }
    return out;
  }

  function chartLevelColor(v) {
    return v <= CHART_GOOD_MS ? CHART_COLOR.good : (v <= CHART_MID_MS ? CHART_COLOR.mid : CHART_COLOR.bad);
  }

  /* sample 数组按时间先后排列（旧的在前、新的在右），不足一屏时右边对齐、左边留空 */
  function paintChart(samples, hasData) {
    ensureChart();
    const box = $("chartBars");
    if (!box) return;
    box.classList.toggle("has-data", !!hasData);
    const bars = box.children;
    const offset = bars.length - samples.length;
    for (let i = 0; i < bars.length; i++) {
      const v = samples[i - offset];
      const has = v != null && !isNaN(v);
      const h = has ? Math.max(2, Math.min(100, (v / CHART_MAX_MS) * 100)) : 0;
      bars[i].style.height = h + "%";
      /* 只有实测数据才上色；未加速的装饰波形保持 chart_line_color 深灰 */
      bars[i].style.background = (hasData && has) ? chartLevelColor(v) : "";
    }
  }

  function updateChart(running) {
    if (!running) {
      paintChart(idleWave(), false);
      return;
    }
    paintChart(state.delayHist, state.delayHist.length > 0);
  }

  /* ------------------------------------------------------------ 登录 */

  function openLogin(mode) {
    show("loginModal", true);
    setLoginMode(mode || "phone");
  }

  function closeLogin() {
    show("loginModal", false);
  }

  function setLoginMode(mode) {
    document.querySelectorAll(".login-body").forEach((p) => {
      p.classList.toggle("hidden", p.dataset.panel !== mode);
    });
    $("loginTitle").textContent = mode === "qr" ? "微信登录" : "登录AK加速器";
  }

  /* 官方 login_error_tip 默认 visible=0：没有错误就整行隐藏，不显示任何说明性占位文案 */
  function loginError(msg) {
    const el = $("loginError");
    const text = msg || "";
    el.textContent = text;
    el.classList.toggle("bad", !!text);
    el.classList.toggle("hidden", !text);
  }

  function onLoginResult(r) {
    if (r.ok) {
      state.sessBad = false;
      state.sessConfirmed = true;
      applyStatus(r.data);
      toast(r.message || "登录成功", "ok");
      $("codeInput").value = "";
      loginError("");
      closeLogin();
    } else {
      loginError(r.message || "登录失败");
      toast(r.message || "登录失败", "bad");
    }
  }

  /* 官方客户端发送短信前会先过腾讯图形验证（appid 191855987，来自
     https://www.akspeedy.com/html/tencent-verification.html），
     没有 randstr/ticket 时服务端固定返回“验证码发送失败” */
  const CAPTCHA_APPID = "191855987";

  function requestCaptcha() {
    return new Promise((resolve, reject) => {
      if (typeof TencentCaptcha !== "function") {
        reject(new Error("网络异常，请稍后重试"));
        return;
      }
      const c = new TencentCaptcha(CAPTCHA_APPID, (res) => {
        if (res && res.ret === 0) {
          resolve({ randstr: res.randstr || "", ticket: res.ticket || "" });
        } else {
          reject(new Error((res && res.errorMessage) || "已取消图形验证"));
        }
      });
      c.show();
    });
  }

  /* 官方客户端发码成功后按钮进入 60s 倒计时（按钮 60x15、字号 12px，
     只够放 “59s”）：期间锁定不可点，避免重复弹图形验证与重复下发短信。 */
  const CODE_COUNTDOWN = 60;
  const SEND_TEXT = "发送验证码";
  let codeTimer = 0;

  function stopCodeCountdown() {
    if (codeTimer) clearInterval(codeTimer);
    codeTimer = 0;
  }

  function startCodeCountdown(btn) {
    stopCodeCountdown();
    let left = CODE_COUNTDOWN;
    btn.disabled = true;
    btn.classList.add("counting");
    btn.textContent = left + "s";
    codeTimer = setInterval(() => {
      left -= 1;
      if (left <= 0) {
        stopCodeCountdown();
        btn.disabled = false;
        btn.classList.remove("counting");
        btn.textContent = SEND_TEXT;
      } else {
        btn.textContent = left + "s";
      }
    }, 1000);
  }

  function resetSendButton(btn) {
    stopCodeCountdown();
    btn.disabled = false;
    btn.classList.remove("counting");
    btn.textContent = SEND_TEXT;
  }

  async function sendCode(btn) {
    /* 倒计时/发送中由本函数自己管 disabled，不能用 withButton：
       它会无条件把 btn.disabled 复原，把倒计时锁解开。 */
    if (!btn || btn.disabled) return;
    const phone = $("phoneInput").value.trim();
    if (!/^1\d{10}$/.test(phone)) return toast("请输入正确的手机号", "bad");

    let cap;
    /* 图形验证窗是异步弹窗，先锁住按钮，避免连点弹出两个验证窗 */
    btn.disabled = true;
    try {
      cap = await requestCaptcha();
    } catch (e) {
      resetSendButton(btn);
      const msg = String((e && e.message) || "图形验证失败");
      /* 用户主动关掉验证窗不算错误，静默退出，按钮保持可点 */
      if (/取消|cancel/i.test(msg)) return;
      loginError(msg);
      toast(msg, "bad");
      return;
    }

    btn.textContent = "发送中...";
    try {
      const r = await api("/api/login/code", {
        method: "POST",
        body: JSON.stringify({ phone, randstr: cap.randstr, ticket: cap.ticket })
      });
      if (r.ok) {
        loginError("");
        toast(r.message || "验证码已发送", "ok");
        $("codeInput").focus();
        startCodeCountdown(btn);
      } else {
        resetSendButton(btn);
        const msg = r.message || "验证码发送失败";
        loginError(msg);
        toast(msg, "bad");
      }
    } catch (e) {
      resetSendButton(btn);
      loginError(e.message);
      toast(e.message, "bad");
    }
  }

  async function phoneLogin(btn) {
    const phone = $("phoneInput").value.trim();
    const code = $("codeInput").value.trim();
    if (!phone) return toast("请输入手机号", "bad");
    if (!code) return toast("请输入验证码", "bad");
    await withButton(btn, async () => {
      try {
        const r = await api("/api/login/phone", { method: "POST", body: JSON.stringify({ phone, code }) });
        onLoginResult(r);
      } catch (e) { toast(e.message, "bad"); }
    });
  }

  async function logout() {
    try {
      const r = await api("/api/logout", { method: "POST", body: "{}" });
      if (r.ok) {
        applyStatus(r.data);
        toast("已退出登录", "ok");
      } else {
        toast(r.message, "bad");
      }
    } catch (e) { toast(e.message, "bad"); }
  }

  async function refreshAccount(silent) {
    try {
      const r = await api("/api/account/refresh", { method: "POST", body: "{}" });
      if (r.ok) {
        applyStatus(r.data);
        if (!silent) toast(r.message || "已刷新", "ok");
        /* 面板若开着，同步最新账户信息 */
        if (!$("userModal").classList.contains("hidden")) openUserModal();
      } else if (!silent) toast(r.message, "bad");
    } catch (e) { if (!silent) toast(e.message, "bad"); }
  }

  /* ------------------------------------------------------------ 游戏 / 区服 */

  function collectGames(node, out, seen) {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      node.forEach((x) => collectGames(x, out, seen));
      return out;
    }
    const name = node.game_name || node.gameName;
    const id = node.id != null ? node.id : node.game_id;
    if (name && id != null) {
      const key = String(id);
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ id: Number(id), name: String(name), keywords: node.keywords || "" });
      }
      return out;
    }
    Object.keys(node).forEach((k) => {
      const v = node[k];
      if (v && typeof v === "object") collectGames(v, out, seen);
    });
    return out;
  }

  /* 官方客户端 sidebar 只列“最近加速过”的游戏，完整列表在游戏库/搜索里 */
  const RECENT_KEY = "akd.recentGames";
  const RECENT_MAX = 8;

  function loadRecent() {
    try {
      const raw = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
      if (!Array.isArray(raw)) return [];
      return raw
        .filter((g) => g && g.id != null && g.name)
        .slice(0, RECENT_MAX)
        .map((g) => ({ id: Number(g.id), name: String(g.name), keywords: g.keywords || "" }));
    } catch (e) {
      return [];
    }
  }

  function addRecent(game) {
    state.recent = [{ id: game.id, name: game.name, keywords: game.keywords || "" }]
      .concat(state.recent.filter((g) => Number(g.id) !== Number(game.id)))
      .slice(0, RECENT_MAX);
    try { localStorage.setItem(RECENT_KEY, JSON.stringify(state.recent)); } catch (e) { /* ignore */ }
  }

  /* 侧栏删除（原端 my_game_del）：侧栏这份数据是本地「最近加速」，所以只动本地列表，
     不去调 user/client/game/delete 改服务端的「我的游戏」。正在加速的游戏不允许删，
     否则侧栏少了正在跑的那一项，加速详情就成了没有入口的孤儿页。 */
  function removeRecentGame(id) {
    const accel = (state.status && state.status.accel) || {};
    if (accel.running && Number(accel.game_id) === Number(id)) {
      /* 官方通用拦截文案（common_box_main_stop_accel） */
      toast("正在加速，请先停止加速", "bad");
      return;
    }
    const before = state.recent.length;
    state.recent = state.recent.filter((g) => Number(g.id) !== Number(id));
    if (state.recent.length === before) return;
    try { localStorage.setItem(RECENT_KEY, JSON.stringify(state.recent)); } catch (e) { /* ignore */ }
    renderSidebar();
    toast("已从列表移除", "ok");
  }

  /* 封面统一走本机守护进程的缓存接口：
       GET /api/gamepic/<id>?size=list|little
     首次由后端代下载并落盘（路由器上是 tmpfs，上限见 pic_cache_mb），
     之后命中本地缓存；浏览器侧再按 30 天缓存，二次打开 0 请求。
     直连 gdl-js CDN 的话，一次铺开近 400 张 _list.png ≈ 25MB 全部走 WAN。 */
  function coverUrl(id) {
    return apiUrl("/api/gamepic/" + encodeURIComponent(id) + "?size=list");
  }

  /* 底部栏 40x40 图标与官方一致使用 _little.png；缺失时保留默认图 */
  function footIconUrl(id) {
    return apiUrl("/api/gamepic/" + encodeURIComponent(id) + "?size=little");
  }

  function setFootLogo(game) {
    const el = document.querySelector(".foot-logo");
    if (!el) return;
    if (!game) {
      el.style.backgroundImage = "";
      return;
    }
    const url = footIconUrl(game.id);
    el.style.backgroundImage = "";
    const probe = new Image();
    probe.onload = () => {
      if (state.game && Number(state.game.id) === Number(game.id)) {
        el.style.backgroundImage = 'url("' + url + '")';
      }
    };
    probe.src = url;
  }

  function findGame(id) {
    return state.games.find((g) => Number(g.id) === Number(id))
      || state.fullGames.find((g) => Number(g.id) === Number(id))
      || state.recent.find((g) => Number(g.id) === Number(id))
      || null;
  }

  function renderGameList(games, emptyHtml) {
    const box = $("gameList");
    if (!games.length) {
      box.innerHTML = emptyHtml;
      return;
    }
    box.innerHTML = games.map((g) => {
      /* my_game_item 190x60：icon 12,15 30x30（marginSkin），文字 padding_left=50 / right=35。
         icon 用官方 CDN little 图，加载失败回退首字。
         字与图放在同一个 .ico 盒里，保证图标位始终占 30px，文字不会被压到图标上。 */
      const base = window.AKD_API_BASE || "";
      const icon = '<span class="ico">' +
        '<img class="ico-img" alt="" src="' + base + "/api/gamepic/" + g.id + '?size=little"' +
        ' onerror="this.style.display=\'none\';this.nextElementSibling.style.display=\'block\'">' +
        '<b class="ico-ch">' + esc(String(g.name).slice(0, 1).toUpperCase()) + "</b>" +
      "</span>";
      /* 官方 my_game_item 里还有两个 12x12 悬浮元素：my_game_del(164,24) 与
         my_game_accel(162,22)。删除按钮常驻 DOM、hover 才显示（visible=0 起步）。 */
      return '<div class="game-item" data-id="' + g.id + '">' +
        icon +
        '<span class="txt"><b>' + esc(g.name) + "</b></span>" +
        '<button class="gi-del" type="button" title="从列表移除" aria-label="从列表移除"></button>' +
      "</div>";
    }).join("");
    Array.from(box.children).forEach((el) => {
      el.addEventListener("click", () => {
        const game = findGame(el.dataset.id);
        if (game) selectGame(game);
      });
      const del = el.querySelector(".gi-del");
      if (del) {
        del.addEventListener("click", (ev) => {
          ev.stopPropagation();
          removeRecentGame(el.dataset.id);
        });
      }
    });
    if (state.game) markActiveGame(state.game.id);
  }

  function renderSidebar() {
    /* 侧栏是「我的游戏」（最近加速记录），永远显示完整列表，绝不受标题栏搜索词影响。
     *
     * 官方原端把搜索做成了覆盖工作区的独立界面：LAYOUT__XML_MAINWND 里
     * search_success_wnd 是 pos="0,0,-0,-0" 的结果页，自带「返回」与
     * 「共搜索到 N 个结果」（search_success_tip1/2），my_game 侧栏不参与过滤。
     *
     * 旧实现这里跟着 state.keyword 一起过滤，于是「搜索一个没加速过的游戏 →
     * 点进去」会让侧栏整片记录消失（用户以为是被加速搞没的，2026-11-03 报障）。
     * 搜索过滤只属于游戏库结果区，见 renderLibrary。 */
    renderGameList(state.recent, "");
  }

  /* 图像懒加载：卡片滚动到视口附近才真正发起图片请求（IntersectionObserver）。
     不依赖浏览器 loading="lazy" 启发式，避免打开游戏库瞬间并发加载大量封面。 */
  let lazyObserver = null;
  function lazyLoadImages(root) {
    const imgs = Array.from(root.querySelectorAll("img.lc-photo[data-src]"));
    if (!imgs.length) return;
    if (!("IntersectionObserver" in window)) {
      imgs.forEach((img) => { img.src = img.dataset.src; });
      return;
    }
    if (!lazyObserver) {
      lazyObserver = new IntersectionObserver((entries) => {
        entries.forEach((en) => {
          if (!en.isIntersecting) return;
          lazyObserver.unobserve(en.target);
          en.target.src = en.target.dataset.src;
        });
      }, { rootMargin: "300px 0px" });
    }
    imgs.forEach((img) => lazyObserver.observe(img));
  }

  /* 游戏库分片渲染：上游 465 条去重后 389 个游戏，一次性建 DOM 实测
     innerHTML 约 19ms、强制布局约 120ms（本机 x86），切分类/每次搜索都会再付一遍。
     这里先建首屏两屏，滚到底再续；点击走事件委托，不再给 389 张卡各绑一个监听。 */
  const LIB_PAGE = 48;
  let libAll = [];
  let libShown = 0;

  function libCardHtml(g) {
    return '<button class="lib-card" data-id="' + g.id + '" type="button">' +
      '<span class="lc-cover">' +
        '<span class="lc-letter">' + esc(String(g.name).slice(0, 1).toUpperCase()) + "</span>" +
        '<img class="lc-photo" data-src="' + esc(coverUrl(g.id)) + '" alt="" decoding="async" referrerpolicy="no-referrer" onerror="this.remove()">' +
      "</span>" +
      '<b class="lc-name">' + esc(g.name) + "</b>" +
      '<em class="lc-sub">' + esc(g.keywords || "") + "</em>" +
    "</button>";
  }

  /* 追加下一片；返回实际追加的条数 */
  function appendLibraryChunk() {
    const grid = $("libGrid");
    if (!grid || libShown >= libAll.length) return 0;
    const to = Math.min(libAll.length, libShown + LIB_PAGE);
    const start = grid.children.length;
    grid.insertAdjacentHTML("beforeend", libAll.slice(libShown, to).map(libCardHtml).join(""));
    /* 只对新增的卡片注册懒加载，避免每次都重扫整张列表 */
    for (let i = start; i < grid.children.length; i++) {
      lazyLoadImages(grid.children[i]);
    }
    const n = to - libShown;
    libShown = to;
    return n;
  }

  /* 首屏：一直补到内容超出一屏（或补满），最多 4 片兜底 */
  function fillLibraryFirstScreen() {
    const grid = $("libGrid");
    if (!grid) return;
    for (let i = 0; i < 4; i++) {
      if (appendLibraryChunk() === 0) return;
      if (grid.scrollHeight > grid.clientHeight + 200) return;
    }
  }

  function onLibraryScroll() {
    const grid = $("libGrid");
    if (!grid || state.view !== "library") return;
    if (grid.scrollTop + grid.clientHeight >= grid.scrollHeight - 900) {
      appendLibraryChunk();
    }
  }

  /* 游戏库：完整列表 + 与官方一致的一级分类筛选（热门/外服/国服/主机/平台） */
  function renderLibrary() {
    const bar = $("libFilters");
    const searching = !!state.keyword;
    /* 搜索结果页不显示分类栏：官方 search_success_wnd 里没有分类，只有
       「返回 / 共搜索到 N 个结果」这一行。 */
    bar.classList.toggle("hidden", searching);
    if (searching) {
      bar.innerHTML = "";
    } else {
      const cats = [{ id: "", name: "全部" }].concat(
        state.groups.map((g) => ({ id: String(g.id), name: String(g.name) }))
      );
      bar.innerHTML = cats.map((c) =>
        '<button class="lf-btn' + (String(state.cat) === String(c.id) ? " active" : "") +
        '" data-cat="' + esc(c.id) + '" type="button">' + esc(c.name) + "</button>"
      ).join("");
      Array.from(bar.children).forEach((btn) => {
        btn.addEventListener("click", () => {
          state.cat = btn.dataset.cat;
          renderLibrary();
        });
      });
    }

    let games = state.games;
    if (state.cat) {
      const group = state.groups.find((g) => String(g.id) === String(state.cat));
      games = group ? collectGames(group, [], new Set()) : [];
    }
    if (state.keyword) games = filterGames(games, state.keyword);

    renderSearchHead(searching ? games.length : -1);

    const grid = $("libGrid");
    if (!games.length) {
      libAll = [];
      libShown = 0;
      grid.innerHTML = '<p class="empty">' +
        (state.keyword ? "找不到要加速的游戏~"
          : state.games.length ? "该分类暂无游戏" : "页面加载中...") + "</p>";
      return;
    }
    libAll = games;
    libShown = 0;
    grid.innerHTML = "";
    grid.scrollTop = 0;
    fillLibraryFirstScreen();
  }

  /* renderSearchHead：搜索结果头（官方 search_success_wnd 的「返回 | 共搜索到 N 个结果」）。
     total < 0 表示当前不是搜索态，整条隐藏。 */
  function renderSearchHead(total) {
    const head = $("libSearchHead");
    if (!head) return;
    if (total < 0) {
      head.classList.add("hidden");
      head.innerHTML = "";
      return;
    }
    head.classList.remove("hidden");
    head.innerHTML =
      '<button class="ls-back" type="button">' + "返回" + "</button>" +
      '<span class="ls-tip">共搜索到<em class="ls-num">' + total + "</em>个结果</span>";
    const back = head.querySelector(".ls-back");
    if (back) {
      back.addEventListener("click", () => {
        const inp = $("gameKeyword");
        if (inp) inp.value = "";
        loadGames("");
        if (inp) inp.focus();
      });
    }
  }

  /* 游戏库搜索：上游 keywords 参数实测不生效（返回全量 465 个游戏）。
     与官方客户端一致（AK_DownloadAllGameDataList 全量列表一次下载后本地过滤），
     在完整列表上按 名称/keywords 本地过滤，即时响应。 */
  function filterGames(games, kw) {
    const k = String(kw || "").toLowerCase();
    if (!k) return games;
    return games.filter((g) =>
      String(g.name || "").toLowerCase().indexOf(k) !== -1 ||
      String(g.keywords || "").toLowerCase().indexOf(k) !== -1);
  }

  /* 直接写空态前先清掉分片游标，否则滚动监听会把旧列表续进错误提示里 */
  function libEmpty(html) {
    libAll = [];
    libShown = 0;
    $("libGrid").innerHTML = html;
  }

  async function loadGames(keyword) {
    try {
      const kw = String(keyword || "").trim();
      if (kw) {
        if (!state.fullGames.length) {
          const r0 = await api("/api/game/list");
          if (!r0.ok) {
            toast(r0.message || "列表加载失败，请重试！", "bad");
            return;
          }
          state.groups = (Array.isArray(r0.data) ? r0.data : []).filter((g) => g && g.name);
          state.fullGames = collectGames(r0.data, [], new Set());
        }
        state.keyword = kw;
        state.cat = "";
        state.games = filterGames(state.fullGames, kw);
        /* 只重绘游戏库（搜索结果区）：侧栏是「我的游戏」，不随搜索变化 */
        if (state.view === "library") renderLibrary();
        else activateTab("library");
        if (!state.games.length) toast("找不到要加速的游戏~", "bad");
        return;
      }
      const r = await api("/api/game/list");
      if (!r.ok) {
        toast(r.message || "列表加载失败，请重试！", "bad");
        if (state.view === "library") libEmpty('<p class="empty">' + esc(r.message) + "</p>");
        return;
      }
      state.groups = (Array.isArray(r.data) ? r.data : []).filter((g) => g && g.name);
      state.games = collectGames(r.data, [], new Set());
      state.keyword = "";
      state.fullGames = state.games;
      /* 刷新时先按 accel 状态还原出"临时游戏对象"（列表还没回来），
         列表到位后换成带 keywords 的完整对象，详情页的副标题才正常 */
      if (state.game && !state.game.keywords) {
        const real = findGame(state.game.id);
        if (real) {
          state.game = real;
          $("gameMeta").textContent = real.keywords || ("游戏 #" + real.id);
        }
      }
      if (state.view === "library") renderLibrary();
      renderSidebar();
    } catch (e) {
      if (state.view === "library") libEmpty('<p class="empty">' + esc(e.message) + "</p>");
      toast(e.message, "bad");
    }
  }

  function markActiveGame(id) {
    Array.from($("gameList").children).forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.id) === Number(id));
    });
  }

  function selectGame(game) {
    activateTab("accel");
    state.game = game;
    state.area = null;
    state.nodes = [];
    state.node = null;
    /* 从加速详情页回到游戏详情（官方 tabctrl4 反向滑动） */
    state.showAccelDetail = false;

    $("pageGame").classList.add("has-game");
    $("gameName").textContent = game.name;
    loadHero(game);
    loadAccelThumb(game);
    resetSpeedBox();
    $("gameNameAccel").textContent = game.name;
    $("gameMeta").textContent = game.keywords || ("游戏 #" + game.id);
    $("selectedGame").textContent = game.name;
    $("selectedNode").textContent = "";
    setFootLogo(game);
    $("nodeList").innerHTML = '<p class="empty">页面加载中...</p>';
    updateNodeBar();
    /* 统计行立刻切到这款游戏的数据，不等下一次状态轮询（15s），否则会挂着上一款的数字 */
    renderAccelStats();
    showPage();

    renderSidebar();
    /* 这款游戏正在加速（同一时间只加速一款）：官方切到它的标签页直接是加速详情 */
    if (runningAccelOf(game.id)) restoreAccel();
    else loadServers(game);
  }

  /* 当前正在加速的那款游戏（没有在加速或不是这款返回 null） */
  function runningAccelOf(id) {
    const accel = (state.status && state.status.accel) || {};
    if (!accel.running || !accel.game_id) return null;
    return Number(accel.game_id) === Number(id) ? accel : null;
  }

  /* 刷新 / 重新进入时还原加速详情页。
     原端把「正在加速的游戏」写进客户端状态，启动后进到该游戏的标签页即是它的
     加速详情（同一时间只加速一款游戏），这里按后端持久化的 accel 状态同样还原。 */
  function restoreAccel() {
    const accel = (state.status && state.status.accel) || {};
    if (!accel.running || !accel.game_id) return false;
    const id = Number(accel.game_id);
    if (state.game && Number(state.game.id) !== id) return false;

    if (!state.game) {
      const game = findGame(id) || { id, name: accel.game_name || ("游戏 #" + id), keywords: "" };
      state.game = game;
      loadHero(game);
      loadAccelThumb(game);
      $("pageGame").classList.add("has-game");
      $("gameName").textContent = game.name;
      $("gameNameAccel").textContent = game.name;
      $("gameMeta").textContent = game.keywords || ("游戏 #" + game.id);
      $("selectedGame").textContent = game.name;
      setFootLogo(game);
      /* 让左栏也能看到这款游戏并高亮（原端"我的游戏"里就有它） */
      if (!state.recent.some((g) => Number(g.id) === id)) addRecent(game);
      renderSidebar();
    }

    /* 加速服务的设备同样要还原：详情页标签、来源白名单都靠它 */
    if (accel.device_key || accel.device_ip) {
      state.device = {
        key: accel.device_key, ip: accel.device_ip, mac: accel.device_mac,
        name: accel.device_name, kind: accel.device_kind
      };
      refreshDeviceRow();
      applyNetDeviceLabel();
    }

    state.area = { id: Number(accel.area_id || 0), name: accel.area_name || "" };
    state.node = { id: Number(accel.node_id || 0), name: accel.node_name || "" };
    /* 加速所用的线路（普通/独享）也一并还原，否则「切换区服」会按默认线路过滤，
       把当前加速的这个独享区服从列表里滤掉 */
    if (accel.line === "exip" || accel.line === "normal") {
      state.line = accel.line;
      if ($("nodeLine")) $("nodeLine").value = state.line;
    }
    updateNodeBar();

    if (!state.showAccelDetail) {
      state.showAccelDetail = true;
      showPage();
    }
    startLatencyPoll();

    /* 还原出来的加速详情页，左侧区服列不能停在「页面加载中...」：
       原端「切换区服」弹窗里仍然列出全部区服、并停在当前加速所用的那一项。
       这里补一次区服/节点拉取，但保留还原出来的选中态（keep）。 */
    if (Number(state.serversGameId) !== id || !(state.areas || []).length) {
      loadServers(state.game, {
        areaId: Number(accel.area_id || 0),
        areaName: accel.area_name || "",
        nodeId: Number(accel.node_id || 0),
        nodeName: accel.node_name || ""
      });
    }
    return true;
  }

  /* 游戏美术背景 game_pic_bkg（118,57 1100x658）：官方本地缓存经 /api/gamepic/<id> 代理，
     加载失败保留默认 mantle 图，不出现空图/破图 */
  const DEFAULT_HERO = "/assets/mantle_bg.jpg";
  function loadHero(game) {
    if (!game) return;
    state.heroUrl = "";
    applyHero(state.view === "accel");
    const url = API_BASE + "/api/gamepic/" + game.id;
    const probe = new Image();
    probe.onload = () => {
      if (!state.game || Number(state.game.id) !== Number(game.id)) return;
      state.heroUrl = url;
      applyHero(state.view === "accel");
    };
    probe.src = url;
  }

  /* 加速详情页左侧游戏图 accel_game_img 30,30 160x220：同样用官方美术图，
     取不到时保留 gameitem_bg 默认底图 */
  function loadAccelThumb(game) {
    const el = $("accelThumb");
    if (!el || !game) return;
    el.style.backgroundImage = "";
    el.classList.remove("has-pic");
    const url = API_BASE + "/api/gamepic/" + game.id;
    const probe = new Image();
    probe.onload = () => {
      if (!state.game || Number(state.game.id) !== Number(game.id)) return;
      el.classList.add("has-pic");
      el.style.backgroundImage = 'url("' + url + '")';
    };
    probe.src = url;
  }

  function areaItem(box, id, name, active) {
    const item = document.createElement("div");
    item.className = "area-item" + (active ? " active" : "");
    item.dataset.id = id;
    item.dataset.name = name;
    item.textContent = name;
    item.addEventListener("click", () => {
      Array.from(box.children).forEach((c) => c.classList.toggle("active", c === item));
      state.area = { id, name };
      state.node = null;
      $("selectedNode").textContent = "";
      updateNodeBar();
      loadNodes();
    });
    box.appendChild(item);
    return item;
  }

  function areaMessage(box, text, retry) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = text;
    if (retry) {
      p.style.cursor = "pointer";
      p.title = "点击重试";
      p.addEventListener("click", retry);
    }
    box.appendChild(p);
  }

/* 区服完全来自 AK 服务端（默认列表 → 游戏详情游戏区服），不伪造本地静态区服。
   keep：还原加速详情页时传入当前加速的区服/节点，拉完列表后回到这项而不是落到第一个 */
async function loadServers(game, keep) {
  const box = $("areaList");
  box.innerHTML = '<p class="empty">页面加载中...</p>';
  state.area = keep && keep.areaId ? { id: Number(keep.areaId), name: keep.areaName || "" } : null;
  state.nodes = [];
  state.node = keep && keep.nodeId ? { id: Number(keep.nodeId), name: keep.nodeName || "" } : null;
  const keepNodeId = state.node ? state.node.id : 0;

    try {
      const r = await api("/api/game/servers?game_id=" + game.id);
      if (!r.ok) {
        box.innerHTML = "";
        areaMessage(box, r.message || "列表加载失败，请重试！", () => loadServers(game));
        $("nodeList").innerHTML = "";
        updateNodeBar();
        return;
      }

      const areas = Array.isArray(r.data) ? r.data : (r.data ? [r.data] : []);
      if (!areas.length) {
        box.innerHTML = "";
        areaMessage(box, "列表加载失败，请重试！", () => loadServers(game));
        $("nodeList").innerHTML = '';
        updateNodeBar();
        return;
      }

      state.areas = areas.map((a) => {
        const rawId = a.yb_game_area_id != null ? a.yb_game_area_id
          : (a.server_id != null ? a.server_id
          : (a.area_id != null ? a.area_id : a.id));
        const id = Number(rawId != null ? rawId : 0);
        const name = a.name || a.area_name || a.server_name || a.game_server_name || ("区服 " + id);
        return {
          id, name,
          independent_ip_num: Number(a.independent_ip_num || 0),
          /* 官方规则（原端 UI 文案证据）：is_all_server=1 = 全区服，
             节点列显示「当前为全区服加速，无需选择区服节点……」，加速免选节点 */
          is_all_server: Number(a.is_all_server || 0)
        };
      });
      state.serversGameId = game.id;
      renderAreas();
      loadNodes(keepNodeId);
    } catch (e) {
      box.innerHTML = "";
      console.error("[akd] 区服加载失败", e);
      areaMessage(box, "列表加载失败，请重试！", () => loadServers(game));
      $("nodeList").innerHTML = "";
      updateNodeBar();
    }
  }

  /* 是否全区服区服：优先查完整区服列表（还原详情页时 state.area 只有 id/name，
     等列表拉到后自然命中），未拉到时看选中时缓存的标记 */
  function isAllServerArea() {
    if (!state.area) return false;
    const src = (state.areas || []).find((a) => a.id === state.area.id);
    return !!(src ? src.is_all_server === 1 : state.area.is_all_server === 1);
  }

  /* 区服列按线路过滤：独享IP线路只列 independent_ip_num>0 的区服
     （官方：PUBG 普通=亚/俄/欧/美/东南亚，独享=亚/美/东南亚，与上游字段吻合）；
     当前选中区服被过滤掉时回落到第一个可用区服 */
  function renderAreas() {
    const box = $("areaList");
    const all = state.areas || [];
    const areas = state.line === "exip"
      ? all.filter((a) => a.independent_ip_num > 0)
      : all;
    box.innerHTML = "";
    if (!areas.length) {
      box.innerHTML = '<p class="empty">列表加载失败，请重试！</p>';
      state.area = null;
      $("nodeList").innerHTML = "";
      updateNodeBar();
      return;
    }
    let target = null;
    if (state.area) {
      target = areas.find((a) => Number(a.id) === Number(state.area.id)) || null;
    }
    if (!target) target = areas[0];
    areas.forEach((a) => {
      areaItem(box, a.id, a.name, a.id === target.id);
    });
    state.area = { id: target.id, name: target.name };
    updateNodeBar();
  }

  /* ------------------------------------------------------------ 节点 */

  function collectNodes(node, out) {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      node.forEach((x) => collectNodes(x, out));
      return out;
    }
    const ip = node.node_ip || node.ip || node.ip_addr || node.nodeIp;
    const id = node.node_id != null ? node.node_id : (node.id != null ? node.id : node.nodeId);
    if (ip && id != null) {
      const name = node.node_name || node.name || node.nodeName || ("节点 " + id);
      out.push({
        id: Number(id),
        name: String(name),
        ip: String(ip),
        tcp_port: Number(node.tcp_port || node.tcpPort || node.port || 0),
        machine_id: node.MachineId || node.machine_id || node.machineId || "",
        online: node.online !== false && node.status !== 0,
        delay: node.delay != null && node.delay !== "" ? String(node.delay) : "",
        packet: node.packet != null && node.packet !== "" ? String(node.packet) : ""
      });
      return out;
    }
    Object.keys(node).forEach((k) => {
      const v = node[k];
      if (v && typeof v === "object") collectNodes(v, out);
    });
    return out;
  }

  /* 节点延迟：官方做法为本机探测线路入口（TCP 握手），批量探测后按实测延迟升序重排 */
  async function probeDelays() {
    const list = state.nodes.filter((n) => n.ip).map((n) => ({ id: n.id, ip: n.ip, port: n.tcp_port || 0 }));
    if (!list.length) return;
    try {
      const r = await api("/api/node/ping", { method: "POST", body: JSON.stringify({ nodes: list }) });
      if (!r.ok || !Array.isArray(r.data)) return;
      const dm = {};
      r.data.forEach((x) => { dm[x.id] = Number(x.delay); });
      state.nodes.forEach((n) => {
        const d = dm[n.id];
        if (d != null && d >= 0) { n.delay = String(d); n.local = true; }
      });
      state.nodes.sort((a, b) => {
        const da = Number(a.delay || 0), db = Number(b.delay || 0);
        if (da && db) return da - db;
        if (da) return -1;
        if (db) return 1;
        return 0;
      });
      renderNodes();
    } catch (e) { /* 探测失败不影响列表展示 */ }
  }

  function renderNodes(filter) {
    const box = $("nodeList");
    const kw = String(filter || "").trim().toLowerCase();
    const list = kw
      ? state.nodes.filter((n) => n.name.toLowerCase().indexOf(kw) >= 0 || n.ip.indexOf(kw) >= 0)
      : state.nodes;
    if (!list.length) {
      box.innerHTML = '<p class="empty">' +
        (state.nodes.length ? "未找到结果" : "未找到结果") + "</p>";
      return;
    }
    const cacheTip = state.nodes.some((n) => n.cached)
      ? '<p class="empty" style="padding:6px 12px">以下为上次缓存的节点</p>'
      : "";
    box.innerHTML = cacheTip + list.map((n) => {
      const idx = state.nodes.indexOf(n);
      const active = state.node && state.node.id === n.id ? " active" : "";
      const d = Number(n.delay || 0);
      const dCls = n.delay ? (d <= 50 ? " d-good" : (d <= 100 ? " d-mid" : " d-bad")) : "";
      const badge = state.line === "exip" ? '<i class="node-exip"></i>' : "";
      /* 延迟：官方节点行是「信号格图标 + 数值」，未知时只显示文字「未知」，不画图标 */
      const delayIco = n.delay ? '<i class="node-delay-ico' + dCls + '"></i>' : "";
      const delayTxt = n.delay ? n.delay + "ms" : "未知";
      const delayCls = n.delay ? dCls.trim() : "";
      return '<div class="node-row' + active + '" data-idx="' + idx + '">' +
        '<span class="c1">' + badge + '<em>' + esc(n.name) + "</em></span>" +
        '<span class="c2">' + delayIco + '<em class="' + delayCls + '">' + delayTxt + "</em></span>" +
        '<span class="c3">' + (n.packet != null && n.packet !== "" ? n.packet + "%" : "--") + "</span>" +
        '<span class="c4' + (n.online ? " on" : "") + '">' + (n.online === false ? "已下线" : "空闲") + "</span>" +
        '<span class="c5">模式自动</span>' +
      "</div>";
    }).join("");

    Array.from(box.children).forEach((row) => {
      const pick = () => {
        const n = state.nodes[Number(row.dataset.idx)];
        if (!n) return;
        state.node = n;
        $("selectedNode").textContent = [(state.area && state.area.name) || "", n.name]
          .filter(Boolean).join(" / ");
        Array.from(box.children).forEach((c) => c.classList.toggle("active", c === row));
        updateNodeBar();
      };
      row.addEventListener("click", pick);
      row.addEventListener("dblclick", () => { pick(); closeNodeModal(); });
    });
  }

/* keepNodeId：还原加速详情页时传入，列表回来后重新选中当前加速所用节点
   （节点对象以最新列表里的为准；列表里没有就保留还原出来的名字，让底部仍显示它） */
async function loadNodes(keepNodeId) {
  if (!state.game) return toast("请先选择游戏", "bad");
  if (!state.area) {
    $("nodeList").innerHTML = "";
    return;
  }
  const keepId = Number(keepNodeId || (state.node && state.node.id) || 0);
  const areaId = state.area.id;

  /* 全区服（官方规则，原端 UI 文案证据）：节点列不展示节点表，只显示提示，
     加速免选节点（后端按实测延迟自动选点）。还原详情页时 keepId 是后端
     自动选出的节点，这里也不回显到节点表（官方全区服不展示节点） */
  if (isAllServerArea() && !keepId) {
    state.nodes = [];
    state.node = null;
    $("nodeList").innerHTML =
      '<div class="allserver-tip">' +
      "当前为全区服加速，无需选择区服节点" +
      "<br>游戏中可随意切换区服" +
      "<br>如需手动选择节点，请切换到单服加速" +
      "</div>";
    $("selectedNode").textContent = state.area.name;
    updateNodeBar();
    return;
  }
    $("nodeList").innerHTML = '<p class="empty">页面加载中...</p>';
    try {
      const r = await api("/api/node/list?game_id=" + state.game.id + "&area_id=" + areaId + "&line=" + state.line);
      if (!r.ok) {
        $("nodeList").innerHTML = '<p class="empty">' + esc(r.message || "节点加载失败，请重试！") + "</p>";
        toast(r.message || "节点加载失败，请重试！", "bad");
        return;
      }
      state.nodes = collectNodes(r.data, []);
      // 官方客户端按延迟升序排列节点（实测截图 38→60→61ms），未测速节点排在已测速之后
      state.nodes.sort((a, b) => {
        const da = Number(a.delay || 0), db = Number(b.delay || 0);
        if (da && db) return da - db;
        if (da) return -1;
        if (db) return 1;
        return 0;
      });
      const kept = keepId ? state.nodes.find((n) => n.id === keepId) : null;
      state.node = kept || (keepId && state.node && state.node.id === keepId ? state.node : null);
      $("selectedNode").textContent = state.node
        ? [(state.area && state.area.name) || "", state.node.name].filter(Boolean).join(" / ")
        : "";
      renderNodes();
      updateNodeBar();
      probeDelays();
    } catch (e) {
      $("nodeList").innerHTML = '<p class="empty">' + esc(e.message) + "</p>";
      toast(e.message, "bad");
    }
  }

  function openNodeModal() {
    if (!state.game) return toast("请先选择游戏", "bad");
    show("nodeModal", true);
    if (!state.nodes.length) loadNodes();
    else renderNodes($("nodeSearch").value);
  }

  function closeNodeModal() {
    show("nodeModal", false);
  }

  /* ------------------------------------------------------------ 加速 */

  /* 官方启动流程：按钮区被 game_speed_wnd 覆盖 → 「正在启动：%d%%」+ 进度条 +
     六项权益滚动动画；完成后 tabctrl4 横向滑入加速详情页。 */
  const progressTimer = { id: 0, val: 0, done: false };

  function setProgress(v) {
    progressTimer.val = v;
    const txt = $("spText");
    if (txt) txt.textContent = "正在启动：" + Math.round(v) + "%";
    const fill = $("spFill");
    if (fill) fill.style.width = v + "%";
  }

  function beginProgress() {
    clearInterval(progressTimer.id);
    progressTimer.done = false;
    show("gameCta", false);
    show("speedBox", true);
    setProgress(0);
    progressTimer.id = setInterval(() => {
      if (progressTimer.done) return;
      /* 逼近 90% 的前置进度，真实完成由接口返回决定 */
      const left = 90 - progressTimer.val;
      if (left <= 0) return;
      setProgress(Math.min(90, progressTimer.val + Math.max(0.6, left * 0.14)));
    }, 120);
  }

  function endProgress(ok) {
    progressTimer.done = true;
    clearInterval(progressTimer.id);
    if (ok) {
      setProgress(100);
      const img = document.querySelector("#speedBox .sp-equity img");
      if (img) img.style.animationPlayState = "paused";
      return new Promise((r) => setTimeout(r, 420));
    }
    resetSpeedBox();
    return Promise.resolve();
  }

  /* 回到「选择区服 / 加速游戏」状态（按钮与进度框互斥） */
  function resetSpeedBox() {
    clearInterval(progressTimer.id);
    progressTimer.done = true;
    show("speedBox", false);
    show("gameCta", true);
    setProgress(0);
    const img = document.querySelector("#speedBox .sp-equity img");
    if (img) img.style.animationPlayState = "running";
  }

  async function startAccel() {
    if (!state.status || !state.status.logged_in) {
      openLogin("phone");
      return toast("请重新登录", "bad");
    }
    if (!state.game) return toast("请先选择游戏", "bad");
    /* 全区服（is_all_server=1）免选节点——官方规则：全区服无需选择区服节点，
       后端按实测延迟自动择优；单服才要求先选节点 */
    const allServer = isAllServerArea();
    if (!allServer && !state.node) {
      openNodeModal();
      return toast("请先选择节点", "bad");
    }
    /* OpenWrt 端加速的对象是设备：没选设备就先让用户选（原端靠游戏进程识别，无需这一步） */
    if (!state.device) {
      openDeviceModal();
      return toast("请选择要加速的设备", "bad");
    }

    const dev = state.device;
    /* 先收起节点/设备选择弹窗：确认框要单独面对用户，别两个框叠在一起 */
    closeNodeModal();
    closeDeviceModal();

    /* 同一时间只加速一项。已经在加速时：
         - 目标完全一样 → 幂等，直接回到详情页（别重建隧道，正在跑的游戏会当场掉线）
         - 目标不同     → 先按原端拦一次「切换加速可能导致在运行游戏掉线」，
                          确认后由后端把旧项正常结算（上报时长/流量）再起新项 */
    const acl = (state.status && state.status.accel) || {};
    if (acl.running) {
      const sameTarget =
        String(acl.game_id) === String(state.game.id) &&
        String(acl.area_id || 0) === String(state.area ? state.area.id : 0) &&
        String(acl.node_id) === String(state.node ? state.node.id : 0) &&
        String(acl.device_key || acl.device_ip || "") === String(dev.key || dev.ip || "");
      if (sameTarget) {
        state.showAccelDetail = true;
        showPage();
        return toast("该游戏正在加速中", "ok");
      }
      const goOn = await askConfirm({
        title: "切换加速可能导致在运行游戏掉线",
        content: "当前正在加速「" + (acl.game_name || "其他游戏") + "」" +
          (acl.node_name ? "（" + acl.node_name + "）" : "") +
          "，确认要切换到「" + (state.game.name || "本游戏") + "」吗？",
        okText: "继续切换",
        cancelText: "取消"
      });
      if (!goOn) return;
    }

    /* appType：服务端按"接入端产品线"划分游戏目录与节点池（逆向+实测见
       re/docs/ak-business-reverse.md §6.1）。⚠️ 不能按游戏名猜：
       官方 PC 客户端加速 PC 游戏（星际战甲/PUBG）发的是 appType=2；
       但橡胶强盗用 2 报"暂无权限"、用 1/3/5 过权限后节点关又不过 ——
       正确的 game→appType 映射待实测矩阵定案。当前先不传，走后端默认 2。 */
    const payload = {
      game_id: state.game.id,
      area_id: state.area ? state.area.id : 0,
      node_id: state.node ? state.node.id : 0,
      game_name: state.game.name,
      area_name: state.area ? state.area.name : "",
      line: state.line,
      device_key: dev.key || "",
      device_ip: dev.ip || "",
      device_mac: dev.mac || "",
      device_name: dev.name || "",
      device_kind: dev.kind || ""
    };

    beginProgress();
    try {
      const r = await api("/api/accel/start", { method: "POST", body: JSON.stringify(payload) });
      const d = (r && r.data) || {};

      if (!r.ok) {
        await endProgress(false);
        toast(r.message || "游戏启动失败", "bad");
        refreshStatus(true);
        return;
      }

      /* 进度条不再"接口一回来就 100%"：
           ready=true   → 节点握手已确认，才算真正启动完成
           warm_err     → 隧道建起来了但节点连不上，这一项加速是无效的，不能报成功
           pending=true → 2.5s 内没等到握手结论，进入详情页并显示"校验中" */
      const warmErr = String(d.warm_err || "");
      const ok = !warmErr;
      await endProgress(ok);

      addRecent(state.game);
      renderSidebar();
      /* 原来的 applyStatus(r.data) 是错的：accel/start 的返回体不是 status 结构，
         会把 state.status 覆盖成半残对象（账号、游戏统计一起丢），
         于是"前端走完了、后端进度不一致"。改成拉一次真实状态。 */
      await refreshStatus(true);

      state.showAccelDetail = true;
      showPage();

      if (warmErr) {
        toast("节点握手失败：" + warmErr, "bad");
      } else if (d.report_ok === false) {
        toast("加速已建立，但服务端未记录本次加速（时长/流量统计会缺失）", "bad");
      } else if (d.pending) {
        toast("加速已建立，正在校验节点链路…", "ok");
      } else if (d.switched_from && d.switched_from.game_name) {
        toast("已从「" + d.switched_from.game_name + "」切换，" +
          (d.warm_ms ? "节点握手 " + d.warm_ms + "ms" : "加速中"), "ok");
      } else {
        toast(r.message || "加速成功，游戏启动中...", "ok");
      }
    } catch (e) {
      await endProgress(false);
      toast(e.message, "bad");
    } finally {
      renderGameAccelState();
    }
  }

  async function stopAccel() {
    /* 原端停止前也会拦一次：停止加速会让正在跑的游戏断连掉线 */
    const acl = (state.status && state.status.accel) || {};
    if (acl.running) {
      const goOn = await askConfirm({
        title: "停止加速可能导致游戏断连掉线",
        content: "当前正在加速「" + (acl.game_name || "游戏") + "」" +
          (acl.elapsed ? "，已加速 " + formatDuration(acl.elapsed) : "") +
          "。确认要继续操作吗？",
        okText: "停止加速",
        cancelText: "继续加速"
      });
      if (!goOn) return;
    }

    const stopBtn = $("btnAccelStop");
    if (stopBtn) stopBtn.disabled = true;
    try {
      const r = await api("/api/accel/stop", { method: "POST", body: "{}" });
      toast(r.message || (r.ok ? "已停止" : "停止失败"), r.ok ? "ok" : "bad");
      /* 同样不再用返回体冒充 status */
      await refreshStatus(true);
      if (r.ok) {
        /* 回到游戏详情（官方反向滑动） */
        state.showAccelDetail = false;
        showPage();
        resetSpeedBox();
      }
    } catch (e) { toast(e.message, "bad"); }
    finally { renderGameAccelState(); }
  }

  /* ------------------------------------------------------------ 设置 */

  /* 设置项仅预留：只展示当前账号与退出登录，不向用户暴露接口地址/端口等内部参数 */
  function openSettings() {
    /* 系统设置：只放版本信息（原端的开关在 OpenWrt 插件里没有作用） */
    const fv = $("frontVersion");
    const kv = $("kernelVersion");
    if (fv) fv.textContent = FRONT_VERSION;
    /* 内核版本以后端回报为准：升级 akd 之后不用再改前端常量 */
    if (kv) kv.textContent = String((state.status && state.status.version) || KERNEL_VERSION);
    show("settingsModal", true);
  }

  /* 手机号打码（官方格式 139*****974：前3后3，中间打星）；非 11 位手机号原样返回 */
  function maskAccount(s) {
    const str = String(s == null ? "" : s);
    if (/^1\d{10}$/.test(str)) return str.slice(0, 3) + "*****" + str.slice(-3);
    if (str.length > 6) return str.slice(0, 3) + "*****" + str.slice(-3);
    return str;
  }

  /* 会员卡横排翻页：官方 scrollview（viewSize 846 / 视口 518，卡 201 + 间距 14），
     左右箭头、滚轮、触摸板横向滑动都要能翻；到两端时箭头变暗。 */
  let syncCards = () => {};

  function bindUserCards() {
    const box = $("uCards");
    if (!box) return;
    const STEP = 215; // 201 + 14
    const prev = $("uCardsPrev");
    const next = $("uCardsNext");

    syncCards = () => {
      const max = Math.max(0, box.scrollWidth - box.clientWidth);
      if (prev) prev.classList.toggle("off", box.scrollLeft <= 1);
      if (next) next.classList.toggle("off", box.scrollLeft >= max - 1);
    };

    const go = (dir) => {
      box.scrollBy({ left: dir * STEP, behavior: "smooth" });
    };

    if (prev) prev.addEventListener("click", () => go(-1));
    if (next) next.addEventListener("click", () => go(1));
    box.addEventListener("scroll", syncCards, { passive: true });
    /* 鼠标滚轮竖向滚动 → 横向翻卡（官方是左右翻页，不做上下滚） */
    box.addEventListener("wheel", (e) => {
      if (Math.abs(e.deltaY) <= Math.abs(e.deltaX)) return;
      e.preventDefault();
      box.scrollLeft += e.deltaY;
    }, { passive: false });
    /* 鼠标按住拖动翻卡 */
    let dragX = 0, dragLeft = 0, dragging = false;
    box.addEventListener("mousedown", (e) => {
      dragging = true; dragX = e.clientX; dragLeft = box.scrollLeft;
      box.style.cursor = "grabbing";
    });
    window.addEventListener("mouseup", () => {
      if (!dragging) return;
      dragging = false; box.style.cursor = "";
    });
    box.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      box.scrollLeft = dragLeft - (e.clientX - dragX);
    });
    syncCards();
  }

  /* 用户面板（复刻官方「账号设置」布局）：身份行 + 会员卡 + 绑定项 */
  function openUserModal() {
    const st = state.status || {};
    const a = st.account || {};
    const on = !!st.logged_in;
    /* 昵称若为手机号则打码显示（官方格式 139*****974） */
    $("userNick").textContent = on ? maskAccount(a.nick || a.account || "AK") : "未登录";
    $("userUid").textContent = on ? (a.uid || "—") : "—";
    /* 会员卡状态：SVIP 卡显示时长余量；年卡/独享暂无数据源 */
    const left = a.left_minute || 0;
    const expired = on && a.vip_expire && (new Date(a.vip_expire) < new Date());
    /* 官方：%d时%d分 / 已冻结（sys_setting_user_stop_time_unfreeze）/ 暂无加速时长 */
    $("ucSvipState").textContent = !on ? "--"
      : expired ? "已冻结"
      : (a.user_type > 0 || a.vip_expire) ? Math.floor(left / 60) + "时" + (left % 60) + "分"
      : "暂无加速时长";
    /* 绑定项：实名/微信/Steam 无独立接口，按官方默认态展示；
       按钮文案跟随状态（官方 sys_setting_account_auth_btn / bind_wechat_btn） */
    $("urRealName").textContent = on ? "已实名" : "未实名";
    $("urWechat").textContent = on ? "已绑定" : "未绑定";
    $("urSteam").textContent = on ? "未绑定" : "未绑定";
    const setRowBtn = (act, text, disabled) => {
      const b = document.querySelector('#userModal [data-act="' + act + '"]');
      if (!b) return;
      b.textContent = text;
      b.disabled = !!disabled;
    };
    setRowBtn("realname", on ? "已认证" : "去认证", on);
    setRowBtn("unbind-wechat", on ? "解绑" : "去绑定", false);
    setRowBtn("bind-steam", "去绑定", false);
    if (on && a.head_image) $("userFace").src = apiUrl(a.head_image);
    else $("userFace").src = "/assets/account_head_default.png";
    /* 会员卡右上角到期日（官方 user_time_expire 只到日） */
    const day = String(a.vip_expire || "").trim().slice(0, 10);
    const expEl = $("ucSvipExp");
    if (expEl) expEl.textContent = day;
    show("btnLogoutUser", on);
    show("userModal", true);
    /* 弹窗刚从 hidden 变可见时 clientWidth 才有值，下一帧同步箭头状态 */
    requestAnimationFrame(() => { syncCards(); });
  }

  /* ------------------------------------------------------------ 绑定 */

  function activateTab(view) {
    state.view = view;
    Array.from(document.querySelectorAll(".mtab")).forEach((t) => {
      t.classList.toggle("active", t.dataset.view === view);
    });
    const devBtn = $("btnDevices");
    if (devBtn) devBtn.classList.toggle("active", view === "devices");
    showPage();
    if (view === "library") renderLibrary();
  }

  function bindTabs() {
    Array.from(document.querySelectorAll(".mtab")).forEach((tab) => {
      tab.addEventListener("click", () => {
        const view = tab.dataset.view;
        if (view === "library" && !state.games.length) {
          loadGames($("gameKeyword").value.trim());
        }
        if (view === "devices") {
          fetchDevices();
          fetchLearnStats();
        }
        activateTab(view);
        if (view === "accel") renderSidebar();
      });
    });

    /* 设备视图：类型标记 / 重命名 / 为它加速（事件委托，列表随时重绘） */
    const devList = $("devList");
    if (devList) {
      devList.addEventListener("change", (e) => {
        const sel = e.target.closest(".dev-kind");
        if (!sel) return;
        const card = sel.closest(".dev-card");
        const d = (state.devices || [])[Number(card.dataset.i)];
        if (!d) return;
        sel.disabled = true;
        markDevice(d.key, null, sel.value).finally(() => { sel.disabled = false; });
      });

      devList.addEventListener("click", (e) => {
        const card = e.target.closest(".dev-card");
        if (!card) return;
        const d = (state.devices || [])[Number(card.dataset.i)];
        if (!d) return;

        if (e.target.closest(".dev-speed")) {
          chooseDevice(d);
          return;
        }
        if (e.target.closest(".dev-rename")) {
          startRename(card, d);
        }
      });
    }

    /* 重命名：把标题换成输入框，回车/失焦保存，Esc 取消 */
    function startRename(card, d) {
      const title = card.querySelector(".dev-title");
      if (!title || card.querySelector(".dev-name-edit")) return;
      const input = document.createElement("input");
      input.className = "dev-name-edit";
      input.type = "text";
      input.maxLength = 24;
      input.value = d.name || "";
      input.placeholder = d.hostname || d.ip;
      title.replaceWith(input);
      input.focus();
      input.select();
      let done = false;
      const finish = (save) => {
        if (done) return;
        done = true;
        if (save) markDevice(d.key, input.value.trim(), null);
        else renderDevices();
      };
      input.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") finish(true);
        if (ev.key === "Escape") finish(false);
      });
      input.addEventListener("blur", () => finish(true));
    }

    const devRefresh = $("devRefresh");
    if (devRefresh) {
      devRefresh.addEventListener("click", () => {
        devRefresh.disabled = true;
        fetchDevices().finally(() => { devRefresh.disabled = false; });
      });
    }

    const devHelpBtn = $("devHelpBtn");
    if (devHelpBtn) {
      devHelpBtn.addEventListener("click", () => {
        $("devHelpBox").classList.toggle("hidden");
      });
    }

    /* 加速页「加速设备」行与设备弹窗 */
    const pickBtn = $("btnPickDevice");
    if (pickBtn) pickBtn.addEventListener("click", openDeviceModal);
    const closeDev = $("btnCloseDevicePick");
    if (closeDev) closeDev.addEventListener("click", closeDeviceModal);
    const deviceModal = $("deviceModal");
    if (deviceModal) {
      deviceModal.addEventListener("click", (e) => { if (e.target === deviceModal) closeDeviceModal(); });
    }
    const pickRefresh = $("btnDevicePickRefresh");
    if (pickRefresh) {
      pickRefresh.addEventListener("click", () => {
        pickRefresh.disabled = true;
        fetchDevices().finally(() => { pickRefresh.disabled = false; });
      });
    }
    const pickManage = $("btnDevicePickManage");
    if (pickManage) {
      pickManage.addEventListener("click", () => {
        closeDeviceModal();
        activateTab("devices");
        fetchDevices();
      });
    }

    let searchTimer = null;
    $("gameKeyword").addEventListener("input", (e) => {
      const kw = e.currentTarget.value.trim();
      activateTab("library");
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadGames(kw), 260);
    });
    $("gameKeyword").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        clearTimeout(searchTimer);
        activateTab("library");
        loadGames(e.currentTarget.value.trim());
      }
    });
  }

  function bindLoginModes() {
    Array.from(document.querySelectorAll("[data-mode]")).forEach((btn) => {
      btn.addEventListener("click", () => setLoginMode(btn.dataset.mode));
    });
  }

  function bind() {
    bindTabs();
    bindLoginModes();
    bindUserCards();

    /* 游戏库：点击委托 + 滚动续加载。列表由 renderLibrary 分片重建，
       所以监听只在这里绑一次，不能跟着每次重绘走。 */
    const libGrid = $("libGrid");
    if (libGrid) {
      libGrid.addEventListener("click", (e) => {
        const card = e.target.closest(".lib-card");
        if (!card) return;
        const game = findGame(card.dataset.id);
        if (game) selectGame(game);
      });
      libGrid.addEventListener("scroll", onLibraryScroll, { passive: true });
    }

    /* 头像兜底：远端/本地头像取不到时静默换默认图，不留破图与控制台 404 */
    const FACE_FALLBACK = "/assets/avatar_default.png";
    const faceEl = $("userFace");
    if (faceEl) faceEl.addEventListener("error", () => {
      if (!faceEl.getAttribute("src") || faceEl.getAttribute("src").endsWith("avatar_default.png")) return;
      faceEl.src = FACE_FALLBACK;
    });

    $("btnLoginOpen").addEventListener("click", () => openLogin("phone"));
    $("userAvatar").addEventListener("click", () => {
      if (state.status && state.status.logged_in) {
        /* 对齐官方：点击头像弹出用户信息面板；后台静默刷新账户（失败不打扰） */
        openUserModal();
        refreshAccount(true);
      } else openLogin("phone");
    });

    $("btnCloseLogin").addEventListener("click", closeLogin);
    $("loginModal").addEventListener("click", (e) => { if (e.target === $("loginModal")) closeLogin(); });

    $("btnSendCode").addEventListener("click", (e) => sendCode(e.currentTarget));
    $("btnPhoneLogin").addEventListener("click", (e) => phoneLogin(e.currentTarget));
    $("btnWechatMode").addEventListener("click", () => setLoginMode("qr"));

    $("userBuy").addEventListener("click", () => toast("请在 AK 官方客户端内开通", "bad"));
    $("userStart").addEventListener("click", () => setTiming(true));
    $("userStop").addEventListener("click", () => setTiming(false));

    $("btnPickArea").addEventListener("click", openNodeModal);
    $("btnSwitchArea").addEventListener("click", openNodeModal);
    $("btnGameSpeed").addEventListener("click", startAccel);

    $("btnNodeReload").addEventListener("click", loadNodes);
    $("btnCloseNode").addEventListener("click", closeNodeModal);
    $("nodeLine").addEventListener("change", () => {
      state.line = $("nodeLine").value;
      state.nodes = [];
      state.node = null;
      $("selectedNode").textContent = "";
      updateNodeBar();
      renderAreas();
      loadNodes();
    });
    $("nodeModal").addEventListener("click", (e) => { if (e.target === $("nodeModal")) closeNodeModal(); });
    $("nodeSearch").addEventListener("input", (e) => renderNodes(e.currentTarget.value));
    $("btnQuickAccel").addEventListener("click", () => { closeNodeModal(); startAccel(); });

    $("btnAccelStop").addEventListener("click", stopAccel);

    /* 左栏「内网设备」入口（官方此位为运营按钮，此处放自建能力） */
    const devBtn = $("btnDevices");
    if (devBtn) devBtn.addEventListener("click", () => {
      activateTab("devices");
      fetchDevices();
      fetchLearnStats();
    });

    /* 会员卡底部条：官方为内嵌网页/弹窗（授权前不存在），这里只提示 */
    $("pageGame").addEventListener("click", (e) => {
      const act = e.target.closest("[data-act]");
      if (!act) return;
      const a = act.dataset.act;
      if (a === "usercard") openUserModal();
      else toast("请在 AK 官方客户端内打开", "bad");
    });

    $("btnSettings").addEventListener("click", openSettings);

    /* 标题栏右侧窗口按钮：官方为原生窗口操作，Web 预览下给出说明 */
    const winTip = (id, msg) => {
      const el = $(id);
      if (el) el.addEventListener("click", () => toast(msg, "bad"));
    };
    winTip("btnClose", "请在系统托盘中退出加速器");

    /* 免费时间段提示（mygame_free_time_tip）是官方静态图，文字在素材里，恒定显示，
       不需要 JS 填文案，也不随免费时段显隐 */
    $("btnCloseSettings").addEventListener("click", () => show("settingsModal", false));
    $("settingsModal").addEventListener("click", (e) => {
      if (e.target === $("settingsModal")) show("settingsModal", false);
    });
    /* 官方 sysSettingDlg：左 tab「系统设置 / 账号设置」，账号页与用户面板同源 */
    Array.from(document.querySelectorAll(".ss-tab")).forEach((tab) => {
      tab.addEventListener("click", () => {
        if (tab.dataset.pane === "account") {
          show("settingsModal", false);
          openUserModal();
          return;
        }
        Array.from(document.querySelectorAll(".ss-tab")).forEach((x) => x.classList.toggle("active", x === tab));
      });
    });
    $("btnLogoutUser").addEventListener("click", logout);
    $("btnCloseUser").addEventListener("click", () => show("userModal", false));
    $("userModal").addEventListener("click", (e) => {
      if (e.target === $("userModal")) show("userModal", false);
    });
    /* 用户面板操作：充值/兑换等跳官方完成；UID 复制 */
    $("userModal").addEventListener("click", (e) => {
      const act = e.target.closest("[data-act]");
      if (!act) return;
      if (act.id === "uidCopy") {
        const uid = $("userUid").textContent;
        if (navigator.clipboard) navigator.clipboard.writeText(uid).then(() => toast("用户ID已复制，使用Crtl+V粘贴", "ok"));
        return;
      }
      const a = act.dataset.act;
      if (a === "recharge" || a === "cardpack" || a === "redeem") {
        toast("请在 AK 官方客户端内完成", "bad");
      } else {
        toast("请在 AK 官方客户端内操作", "bad");
      }
    });

    Array.from(document.querySelectorAll("[data-tip]")).forEach((el) => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        toast("协议内容请在 AK 官网查看", "bad");
      });
    });

    window.addEventListener("resize", fitWindow);
  }

  /* ------------------------------------------------------------ 启动 */

  fitWindow();
  ensureChart();
  updateChart(false);
  bind();
  state.recent = loadRecent();
  renderSidebar();
  refreshStatus(false);
  loadGames("");

  setInterval(() => refreshStatus(true), 15000);
  /* 主动会话心跳（官方等价行为）：每 60s 主动校验一次登录态，
     使用中被踢/过期最多 60s 内必有提示，不依赖轮询的被动转变 */
  setInterval(verifySession, 60000);


  // 加速时长本地走表（状态轮询只做校正）
  setInterval(() => {
    const a = state.status && state.status.accel;
    if (a && a.running) {
      a.elapsed = Number(a.elapsed || 0) + 1;
      $("stopDuration").textContent = formatDuration(a.elapsed);
    }
  }, 1000);
})();
