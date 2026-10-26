/* AK 加速器控制台前端（akd 与 Windows 调试服务共用）
   界面依据原客户端 SOUI 皮肤还原，API 契约保持不变。 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const state = {
    status: null,
    game: null,
    area: null,
    games: [],
    nodes: [],
    node: null,
    qrTimer: null,
    qrTicket: ""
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

  async function api(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    if (opts.body) opts.headers["Content-Type"] = "application/json";
    const res = await fetch(path, opts);
    let data = null;
    try { data = await res.json(); } catch (e) { /* ignore */ }
    if (!data) throw new Error("服务返回了非 JSON 响应（HTTP " + res.status + "）");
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

  /* ------------------------------------------------------------ 窗口缩放 */

  function fitWindow() {
    const stage = $("stage");
    const app = $("app");
    const scale = Math.min(1,
      (window.innerWidth - 32) / 1258,
      (window.innerHeight - 40) / 840);
    app.style.transform = "scale(" + scale + ")";
    stage.style.height = Math.ceil(840 * scale + 40) + "px";
  }

  /* ------------------------------------------------------------ 内页切换 */

  function showPage(running) {
    show("pageAccel", !!running);
    show("pageGame", !running);
  }

  /* ------------------------------------------------------------ 状态 */

  function applyStatus(s) {
    if (!s) return;
    state.status = s;

    const on = !!s.logged_in;
    show("btnLoginOpen", !on);
    show("userAvatar", on);
    show("btnLogout", on);

    const a = s.account || {};
    const name = a.nick || a.account || "AK";
    const av = $("userAvatar");
    av.title = name;

    const left = Number(a.left_minute || 0);
    $("userHours").textContent = String(Math.floor(left / 60));
    $("userMinutes").textContent = String(left % 60);
    $("acctVip").textContent = a.vip_expire || "—";
    $("freeTip").classList.toggle("hidden", !inFreeWindow());
    setUserAction(on);

    applyAccel(s.accel || {});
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
     未登录 → 登录；免费时段 → 无需操作
     14:00-24:00 无可用时长 → 开通；计时中 → 暂停；已暂停 → 恢复 */
  const USER_ACTION_IDS = ["userLogin", "userBuy", "userStart", "userStop"];

  function setUserAction(logged) {
    const a = (state.status && state.status.account) || {};
    let id = "userLogin";
    if (logged) {
      if (inFreeWindow()) id = "";
      else if (Number(a.left_minute || 0) <= 0) id = "userBuy";
      else id = a.timing ? "userStop" : "userStart";
    }
    USER_ACTION_IDS.forEach((k) => show(k, k === id));
  }

  /* unitWnd：数值与单位分开渲染（单位 12px，见 style.css .mu） */
  function setMetric(id, value, unit) {
    $(id).textContent = value;
    $(id + "Unit").textContent = value === "—" ? "" : (unit || "");
  }

  function applyAccel(accel) {
    const running = !!accel.running;

    setMetric("metricDelay", "—", "ms");
    setMetric("metricLoss", running ? "0" : "—", "%");
    setMetric("metricPlat", running ? "1" : "—", "项");
    const flow = formatBytes((accel.bytes_up || 0) + (accel.bytes_down || 0)).split(" ");
    setMetric("metricFlow", running ? flow[0] : "—", flow[1] || "MB");
    $("avgDelay").textContent = "—";
    $("avgLoss").textContent = running ? "0%" : "—";

    $("stopDuration").textContent = formatDuration(accel.elapsed || 0);
    $("btnAccelStart").disabled = running;
    $("btnAccelStop").disabled = !running;

    updateNodeBar();
    updateChart(running);
    showPage(running);
  }

  function updateNodeBar() {
    const accel = (state.status && state.status.accel) || {};
    let text = "未选择区服 / 节点";
    if (accel.running) {
      text = [state.area && state.area.name, accel.node_name || ("节点 " + accel.node_id)]
        .filter(Boolean).join(" / ");
    } else if (state.node) {
      text = [(state.area && state.area.name) || "默认区服", state.node.name].join(" / ");
    } else if (state.area) {
      text = state.area.name + " / 未选择节点";
    }
    $("nodeBarText").textContent = text;
  }

  async function refreshStatus(silent) {
    try {
      const r = await api("/api/status");
      if (r.ok) applyStatus(r.data);
      else if (!silent) toast(r.message, "bad");
    } catch (e) {
      if (!silent) toast("无法连接 akd：" + e.message, "bad");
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
        toast(r.message || (on ? "已恢复时长计时" : "已暂停时长计时"), "ok");
      } else {
        toast(r.message || "操作失败", "bad");
      }
    } catch (e) {
      toast(e.message, "bad");
    }
  }

  /* ------------------------------------------------------------ 延迟图表 */

  let chartReady = false;
  function ensureChart() {
    if (chartReady) return;
    const box = $("chartBars");
    box.innerHTML = "";
    for (let i = 0; i < 36; i++) {
      const bar = document.createElement("i");
      bar.className = "bar";
      box.appendChild(bar);
    }
    chartReady = true;
  }

  function updateChart(running) {
    ensureChart();
    const box = $("chartBars");
    box.classList.toggle("idle", !running);
    Array.from(box.children).forEach((bar, i) => {
      const base = running ? 34 + Math.round(Math.random() * 56) : 8 + Math.round(Math.random() * 12);
      const wave = Math.round(Math.sin(i / 3) * 8);
      bar.style.height = Math.max(6, Math.min(100, base + wave)) + "%";
    });
  }

  /* ------------------------------------------------------------ 登录 */

  function openLogin(mode) {
    show("loginModal", true);
    setLoginMode(mode || "phone");
  }

  function closeLogin() {
    show("loginModal", false);
    stopQrPolling(null);
  }

  function setLoginMode(mode) {
    document.querySelectorAll(".login-body").forEach((p) => {
      p.classList.toggle("hidden", p.dataset.panel !== mode);
    });
    $("loginTitle").textContent = mode === "qr" ? "微信登录" : "登录AK加速器";
    if (mode === "qr" && !state.qrTicket) qrStart($("qrRefresh"));
  }

  function loginError(msg) {
    const el = $("loginError");
    el.textContent = msg || "手机号仅用于登录 AK 账号";
    el.classList.toggle("bad", !!msg);
  }

  function onLoginResult(r) {
    if (r.ok) {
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

  async function sendCode(btn) {
    const phone = $("phoneInput").value.trim();
    if (!phone) return toast("请输入手机号", "bad");
    await withButton(btn, async () => {
      try {
        const r = await api("/api/login/code", { method: "POST", body: JSON.stringify({ phone }) });
        toast(r.message || (r.ok ? "验证码已发送" : "发送失败"), r.ok ? "ok" : "bad");
      } catch (e) { toast(e.message, "bad"); }
    });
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

  /* ------------------------------------------------------------ 扫码 */

  function qrReset() {
    state.qrTicket = "";
    const box = $("qrBox");
    box.classList.remove("ready");
    $("qrImage").removeAttribute("src");
    $("qrHint").textContent = "";
    show("qrMask", false);
    show("qrSuccess", false);
    show("qrLoading", true);
  }

  function stopQrPolling(message, kind) {
    if (state.qrTimer) {
      clearInterval(state.qrTimer);
      state.qrTimer = null;
    }
    if (message) {
      show("qrMask", true);
      show("qrSuccess", false);
      if (kind !== "expired") toast(message, kind || "ok");
    }
  }

  function startQrPolling(ticket) {
    stopQrPolling(null);
    let tries = 0;
    state.qrTimer = setInterval(async () => {
      tries++;
      if (tries > 80) {
        stopQrPolling("二维码已失效", "expired");
        return;
      }
      try {
        const r = await api("/api/login/qr/poll?ticket=" + encodeURIComponent(ticket));
        if (!r.ok) {
          if (/过期|expire/i.test(r.message || "")) stopQrPolling("二维码已失效", "expired");
          return;
        }
        const st = (r.data && r.data.state) || "waiting";
        if (st === "confirmed" || (r.data && r.data.logged_in)) {
          show("qrSuccess", true);
          stopQrPolling(null);
          if (r.data.status) applyStatus(r.data.status);
          else refreshStatus(true);
          toast("扫码登录成功", "ok");
          setTimeout(closeLogin, 600);
        } else if (st === "expired") {
          stopQrPolling("二维码已失效", "expired");
        }
      } catch (e) { /* 轮询失败静默重试 */ }
    }, 2500);
  }

  async function qrStart(btn) {
    qrReset();
    await withButton(btn, async () => {
      try {
        const r = await api("/api/login/qr/start", { method: "POST", body: "{}" });
        if (!r.ok) {
          toast(r.message || "获取二维码失败", "bad");
          return;
        }
        const ticket = (r.data && r.data.ticket) || "";
        state.qrTicket = ticket;
        if (ticket) {
          $("qrBox").classList.add("ready");
          $("qrHint").textContent = "请使用微信扫码";
          show("qrLoading", false);
          startQrPolling(ticket);
        } else {
          $("qrHint").textContent = "接口未返回二维码";
        }
      } catch (e) { toast(e.message, "bad"); }
    });
  }

  async function logout() {
    try {
      const r = await api("/api/logout", { method: "POST", body: "{}" });
      if (r.ok) {
        stopQrPolling(null);
        applyStatus(r.data);
        toast("已退出登录", "ok");
      } else {
        toast(r.message, "bad");
      }
    } catch (e) { toast(e.message, "bad"); }
  }

  async function refreshAccount() {
    try {
      const r = await api("/api/account/refresh", { method: "POST", body: "{}" });
      if (r.ok) { applyStatus(r.data); toast(r.message || "已刷新", "ok"); }
      else toast(r.message, "bad");
    } catch (e) { toast(e.message, "bad"); }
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

  function renderGames(games) {
    const box = $("gameList");
    if (!games.length) {
      box.innerHTML = '<p class="empty">没有找到游戏</p>';
      return;
    }
    box.innerHTML = games.map((g) =>
      '<div class="game-item" data-id="' + g.id + '">' +
        '<span class="ico">' + esc(String(g.name).slice(0, 1).toUpperCase()) + "</span>" +
        '<span class="txt"><b>' + esc(g.name) + "</b></span>" +
      "</div>"
    ).join("");
    Array.from(box.children).forEach((el) => {
      el.addEventListener("click", () => {
        const id = Number(el.dataset.id);
        const game = state.games.find((g) => g.id === id);
        if (game) selectGame(game);
      });
    });
    if (state.game) markActiveGame(state.game.id);
  }

  function markActiveGame(id) {
    Array.from($("gameList").children).forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.id) === id);
    });
  }

  async function loadGames(keyword) {
    $("gameList").innerHTML = '<p class="empty">加载中…</p>';
    try {
      const q = keyword ? "?keyword=" + encodeURIComponent(keyword) : "";
      const r = await api("/api/game/list" + q);
      if (!r.ok) {
        $("gameList").innerHTML = '<p class="empty">' + esc(r.message) + "</p>";
        toast(r.message || "游戏列表加载失败", "bad");
        return;
      }
      state.games = collectGames(r.data, [], new Set());
      renderGames(state.games);
      if (!state.games.length) toast("未解析到游戏数据", "bad");
    } catch (e) {
      $("gameList").innerHTML = '<p class="empty">' + esc(e.message) + "</p>";
      toast(e.message, "bad");
    }
  }

  function selectGame(game) {
    state.game = game;
    state.area = null;
    state.nodes = [];
    state.node = null;

    $("pageGame").classList.add("has-game");
    $("gameName").textContent = game.name;
    $("gameNameAccel").textContent = game.name;
    $("gameMeta").textContent = game.keywords || ("游戏 #" + game.id);
    $("selectedGame").textContent = game.name;
    $("selectedNode").textContent = "";
    $("nodeList").innerHTML = '<p class="empty">正在加载区服…</p>';
    updateNodeBar();
    showPage(false);

    markActiveGame(game.id);
    loadServers(game);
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

  function ensureDefaultArea(box) {
    areaItem(box, 0, "默认区服", true);
    state.area = { id: 0, name: "默认区服" };
  }

  async function loadServers(game) {
    try {
      const r = await api("/api/game/servers?game_id=" + game.id);
      let areas = [];
      if (r.ok && r.data) areas = Array.isArray(r.data) ? r.data : [r.data];
      const box = $("areaList");
      box.innerHTML = "";
      if (!areas.length) {
        ensureDefaultArea(box);
        updateNodeBar();
        loadNodes();
        return;
      }
      areas.forEach((a, idx) => {
        const id = Number(a.yb_game_area_id || a.id || 0);
        const name = a.name || a.area_name || ("区服 " + id);
        areaItem(box, id, name, idx === 0);
      });
      const first = box.firstElementChild;
      state.area = { id: Number(first.dataset.id), name: first.dataset.name };
      updateNodeBar();
      loadNodes();
    } catch (e) {
      const box = $("areaList");
      box.innerHTML = "";
      ensureDefaultArea(box);
      updateNodeBar();
      loadNodes();
    }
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
        online: node.online !== false && node.status !== 0
      });
      return out;
    }
    Object.keys(node).forEach((k) => {
      const v = node[k];
      if (v && typeof v === "object") collectNodes(v, out);
    });
    return out;
  }

  function renderNodes(filter) {
    const box = $("nodeList");
    const kw = String(filter || "").trim().toLowerCase();
    const list = kw
      ? state.nodes.filter((n) => n.name.toLowerCase().indexOf(kw) >= 0 || n.ip.indexOf(kw) >= 0)
      : state.nodes;
    if (!list.length) {
      box.innerHTML = '<p class="empty">' +
        (state.nodes.length ? "没有匹配的节点" : "没有可用节点") + "</p>";
      return;
    }
    box.innerHTML = list.map((n) => {
      const idx = state.nodes.indexOf(n);
      const active = state.node && state.node.id === n.id ? " active" : "";
      return '<div class="node-row' + active + '" data-idx="' + idx + '">' +
        '<span class="c1"><i class="node-exip"></i><em>' + esc(n.name) + "</em></span>" +
        '<span class="c2"><i class="node-delay-ico"></i><em>—</em></span>' +
        '<span class="c3">—</span>' +
        '<span class="c4' + (n.online ? " on" : "") + '">' + (n.online ? "可用" : "已下线") + "</span>" +
        '<span class="c5"></span>' +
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

  async function loadNodes() {
    if (!state.game) return toast("请先选择游戏", "bad");
    const areaId = state.area ? state.area.id : 0;
    $("nodeList").innerHTML = '<p class="empty">加载中…</p>';
    try {
      const r = await api("/api/node/list?game_id=" + state.game.id + "&area_id=" + areaId + "&exip=0");
      if (!r.ok) {
        $("nodeList").innerHTML = '<p class="empty">' + esc(r.message) + "</p>";
        toast(r.message || "节点列表加载失败", "bad");
        return;
      }
      state.nodes = collectNodes(r.data, []);
      state.node = null;
      $("selectedNode").textContent = "";
      renderNodes();
      updateNodeBar();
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

  async function startAccel() {
    if (!state.status || !state.status.logged_in) {
      openLogin("phone");
      return toast("请先登录", "bad");
    }
    if (!state.game) return toast("请先选择游戏", "bad");
    if (!state.node) {
      openNodeModal();
      return toast("请先选择节点", "bad");
    }

    const payload = {
      game_id: state.game.id,
      area_id: state.area ? state.area.id : 0,
      node_id: state.node.id,
      game_name: state.game.name,
      area_name: state.area ? state.area.name : ""
    };

    try {
      const r = await api("/api/accel/start", { method: "POST", body: JSON.stringify(payload) });
      toast(r.message || (r.ok ? "加速已启动" : "启动失败"), r.ok ? "ok" : "bad");
      if (r.ok && r.data) applyStatus(r.data);
      else refreshStatus(true);
    } catch (e) { toast(e.message, "bad"); }
  }

  async function stopAccel() {
    try {
      const r = await api("/api/accel/stop", { method: "POST", body: "{}" });
      toast(r.message || (r.ok ? "已停止" : "停止失败"), r.ok ? "ok" : "bad");
      if (r.ok && r.data) applyStatus(r.data);
      else refreshStatus(true);
    } catch (e) { toast(e.message, "bad"); }
  }

  /* ------------------------------------------------------------ 设置 */

  let configLoaded = false;

  async function loadConfig(force) {
    if (configLoaded && !force) return;
    try {
      const r = await api("/api/config");
      if (r.ok) {
        $("configText").value = JSON.stringify(r.data, null, 2);
        configLoaded = true;
      } else {
        toast(r.message, "bad");
      }
    } catch (e) { toast(e.message, "bad"); }
  }

  async function saveConfig() {
    let parsed = null;
    try {
      parsed = JSON.parse($("configText").value);
    } catch (e) {
      return toast("配置不是合法 JSON：" + e.message, "bad");
    }
    try {
      const r = await api("/api/config", { method: "POST", body: JSON.stringify(parsed) });
      if (r.ok) {
        $("configText").value = JSON.stringify(r.data, null, 2);
        toast(r.message || "配置已保存", "ok");
      } else {
        toast(r.message, "bad");
      }
    } catch (e) { toast(e.message, "bad"); }
  }

  /* ------------------------------------------------------------ 绑定 */

  function bindTabs() {
    const tabs = Array.from(document.querySelectorAll(".mtab"));
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        tabs.forEach((t) => t.classList.toggle("active", t === tab));
        const view = tab.dataset.view;
        if (view === "library") $("gameKeyword").focus();
        else showPage(false);
      });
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

    $("btnLoginOpen").addEventListener("click", () => openLogin("phone"));
    $("userAvatar").addEventListener("click", () => {
      if (state.status && state.status.logged_in) refreshAccount();
      else openLogin("phone");
    });

    $("btnCloseLogin").addEventListener("click", closeLogin);
    $("loginModal").addEventListener("click", (e) => { if (e.target === $("loginModal")) closeLogin(); });

    $("btnSendCode").addEventListener("click", (e) => sendCode(e.currentTarget));
    $("btnPhoneLogin").addEventListener("click", (e) => phoneLogin(e.currentTarget));
    $("btnWechatMode").addEventListener("click", () => setLoginMode("qr"));
    $("qrBox").addEventListener("click", () => { if (!state.qrTicket) qrStart($("qrRefresh")); });
    $("qrRefresh").addEventListener("click", (e) => { e.stopPropagation(); qrStart(e.currentTarget); });

    $("btnAllGame").addEventListener("click", () => loadGames(""));

    $("userLogin").addEventListener("click", () => openLogin("phone"));
    $("userBuy").addEventListener("click", () => toast("开通/充值需在 AK 官方客户端或网页完成", "bad"));
    $("userStart").addEventListener("click", () => setTiming(true));
    $("userStop").addEventListener("click", () => setTiming(false));

    $("gameKeyword").addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadGames(e.currentTarget.value.trim());
    });

    $("btnPickArea").addEventListener("click", openNodeModal);
    $("btnSwitchArea").addEventListener("click", openNodeModal);
    $("btnGameSpeed").addEventListener("click", startAccel);

    $("btnNodeReload").addEventListener("click", loadNodes);
    $("btnCloseNode").addEventListener("click", closeNodeModal);
    $("nodeModal").addEventListener("click", (e) => { if (e.target === $("nodeModal")) closeNodeModal(); });
    $("nodeSearch").addEventListener("input", (e) => renderNodes(e.currentTarget.value));
    $("btnQuickAccel").addEventListener("click", () => { closeNodeModal(); startAccel(); });

    $("btnAccelStart").addEventListener("click", startAccel);
    $("btnAccelStop").addEventListener("click", stopAccel);

    $("btnSettings").addEventListener("click", () => {
      show("settingsModal", true);
      loadConfig(false);
    });
    $("btnCloseSettings").addEventListener("click", () => show("settingsModal", false));
    $("settingsModal").addEventListener("click", (e) => {
      if (e.target === $("settingsModal")) show("settingsModal", false);
    });
    $("btnConfigLoad").addEventListener("click", () => loadConfig(true));
    $("btnConfigSave").addEventListener("click", saveConfig);
    $("btnLogout").addEventListener("click", logout);

    Array.from(document.querySelectorAll("[data-tip]")).forEach((el) => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        toast("该页面为内嵌网页，当前控制台未接入", "bad");
      });
    });

    window.addEventListener("beforeunload", () => stopQrPolling(null));
    window.addEventListener("resize", fitWindow);
  }

  /* ------------------------------------------------------------ 启动 */

  fitWindow();
  ensureChart();
  updateChart(false);
  bind();
  refreshStatus(false);
  loadGames("");

  setInterval(() => refreshStatus(true), 15000);

  // 加速时长本地走表（状态轮询只做校正）
  setInterval(() => {
    const a = state.status && state.status.accel;
    if (a && a.running) {
      a.elapsed = Number(a.elapsed || 0) + 1;
      $("stopDuration").textContent = formatDuration(a.elapsed);
    }
  }, 1000);
})();
