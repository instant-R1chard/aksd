'use strict';
'require view';
'require uci';
'require fs';
'require ui';

/*
 * AK 加速器 LuCI 控制面板
 *
 * 本页直接通过 akd 内置 HTTP API（http://<host>:<listen_port>/api/...）完成
 * 核心加速操作，无需跳转到内置 Web 控制台：
 *   - 选择加速设备        GET  /api/devices
 *   - 加速游戏列表/检索   GET  /api/game/list   （本地按名称/keywords 过滤）
 *   - 区服列表/检索       GET  /api/game/servers?game_id=
 *   - 节点列表/检索/测速  GET  /api/node/list?game_id=&area_id=&line=
 *                        POST /api/node/ping
 *   - 加速启停/状态观察   POST /api/accel/start|stop, GET /api/status,
 *                        GET  /api/accel/latency
 *   - 日志输出            logread -e akd
 * 另外保留：服务启停/开机自启、时长计时、Web/SOCKS 端口与调试配置。
 */

/* UCI 写入统一走 uci 模块（uci.set/uci.save）而非裸 rpc.declare：
 * 裸 rpc.call('uci.commit') 在新版 rpcd 下会因会话 ACL 上下文缺失返回
 * -32002 Access denied；uci 模块走 LuCI 标准 RPC 会话路径，权限正常。 */
var CFG = 'akd';
var SEC = 'main';
var AUTOSTART = '/etc/rc.d/S90akd';

/* uci.get 同步读取内部缓存；若 uci.load 失败（配置缺失 / rpcd 尚未就绪），
 * 缓存里没有 akd 配置时它可能抛错。统一走这个兜底读取，保证本页不会因
 * UCI 读取失败而整体崩溃——核心加速操作走的是 akd 内置 HTTP API。 */
function uciGet(option) {
	try {
		return uci.get(CFG, SEC, option);
	} catch (e) {
		return null;
	}
}

function getPort() {
	var p = parseInt(uciGet('listen_port'), 10);
	return p > 0 ? p : 8080;
}

function getBool(name, def) {
	var v = uciGet(name);
	return (v == null) ? def : (v === '1' || v === 'true');
}

function apiBase(port) {
	return 'http://' + window.location.hostname + ':' + port;
}

function request(port, path, opts) {
	var o = Object.assign({ headers: {} }, opts || {});
	if (o.body && !o.headers['Content-Type']) {
		o.headers['Content-Type'] = 'application/json';
	}
	return fetch(apiBase(port) + path, o).then(function(res) {
		return res.json().then(function(json) {
			return json;
		}, function() {
			throw new Error('HTTP ' + res.status);
		});
	});
}

function apiGet(port, path) {
	return request(port, path);
}

function apiPost(port, path, body) {
	return request(port, path, {
		method: 'POST',
		body: body == null ? '{}' : JSON.stringify(body)
	});
}

function fmtDuration(minutes) {
	var m = Math.max(0, Number(minutes || 0));
	return Math.floor(m / 60) + ' 时 ' + (m % 60) + ' 分';
}

function fmtBytes(n) {
	var b = Number(n || 0);
	if (b < 1024) return b + ' B';
	if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
	if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(1) + ' MB';
	return (b / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

function fmtElapsed(sec) {
	var s = Math.max(0, Number(sec || 0));
	var h = Math.floor(s / 3600);
	var m = Math.floor((s % 3600) / 60);
	var ss = Math.floor(s % 60);
	return (h ? h + ' 时 ' : '') + m + ' 分 ' + ss + ' 秒';
}

function esc(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/* 账号展示一律掩码：后端 nick 通常已是 139****5974 形式，
 * 即使误拿到完整手机号也在前端兜底掩码，绝不把明文拼进页面。 */
function maskAccount(s) {
	var v = String(s == null ? '' : s);
	if (!v) return '';
	if (v.indexOf('*') >= 0) return v;                 // 已是掩码形式
	if (/^1\d{10}$/.test(v)) return v.slice(0, 3) + '****' + v.slice(-4);
	if (v.length > 6) return v.slice(0, 2) + '****' + v.slice(-2);
	return v;
}

/* 后端游戏列表是「分组 → 二级分组 → game_list」的嵌套结构，
 * 这里递归摊平成 { id, name, keywords } 供检索/选择使用。 */
function collectGames(node, out, seen) {
	if (!node || typeof node !== 'object') return out;
	if (Array.isArray(node)) {
		for (var i = 0; i < node.length; i++) collectGames(node[i], out, seen);
		return out;
	}
	var name = node.game_name || node.gameName || node.name;
	var id = node.id != null ? node.id : node.game_id;
	if (name && id != null && !(node.second_game_list || node.game_list)) {
		var key = String(id);
		if (!seen[key]) {
			seen[key] = true;
			out.push({ id: Number(id), name: String(name), keywords: node.keywords || '' });
		}
		return out;
	}
	for (var k in node) {
		if (Object.prototype.hasOwnProperty.call(node, k) && node[k] && typeof node[k] === 'object') {
			collectGames(node[k], out, seen);
		}
	}
	return out;
}

/* 节点列表同样可能是嵌套结构，摊平成 { id, name, ip, tcp_port, delay, packet }。 */
function collectNodes(node, out, seen) {
	if (!node || typeof node !== 'object') return out;
	if (Array.isArray(node)) {
		for (var i = 0; i < node.length; i++) collectNodes(node[i], out, seen);
		return out;
	}
	var ip = node.node_ip || node.ip || node.ip_addr || node.nodeIp;
	var id = node.node_id != null ? node.node_id : (node.id != null ? node.id : node.nodeId);
	if (ip && id != null) {
		var key = String(id);
		if (!seen[key]) {
			seen[key] = true;
			out.push({
				id: Number(id),
				name: String(node.node_name || node.name || node.nodeName || ('节点 ' + id)),
				ip: String(ip),
				tcp_port: Number(node.tcp_port || node.tcpPort || node.port || 0),
				delay: node.delay != null && node.delay !== '' ? String(node.delay) : '',
				packet: node.packet != null && node.packet !== '' ? String(node.packet) : ''
			});
		}
		return out;
	}
	for (var k in node) {
		if (Object.prototype.hasOwnProperty.call(node, k) && node[k] && typeof node[k] === 'object') {
			collectNodes(node[k], out, seen);
		}
	}
	return out;
}

return view.extend({
	/* uci.load('akd') 底层是 rpc.call('uci.get', { config: 'akd' })：
	 * /etc/config/akd 缺失或 rpcd 未刷新 ACL 时会以 ubus code 9 reject，
	 * 导致整个 view load 失败并弹 RPCError。这里吞掉错误、用默认值兜底，
	 * 页面核心能力（设备/游戏/区服/节点/加速/日志）均不依赖 UCI 成功。 */
	load: function() {
		return uci.load(CFG).catch(function() { return null; });
	},

	render: function() {
		var port = getPort();
		var socks = uciGet('socks_port') || '1080';
		var enableSocks = getBool('enable_socks', true);
		var debug = getBool('debug', false);

		var self = { port: port };
		var S = {
			devices: [], kinds: [], device: null,
			games: [], game: null,
			areas: [], area: null,
			nodes: [], node: null,
			line: 'normal',
			status: null
		};
		var autoTimer = null;

		/* ---------- DOM 基元 ---------- */
		/* 消息改为 LuCI 原生弹窗（ui.showModal），不再用页内顶部 addNotification。
		 * 本函数只在用户主动操作（启停/保存/校验/测速/加速）时调用，自动刷新
		 * 不触发，故弹窗不会频繁打扰。老版本 LuCI 无 showModal 时回退到顶部条。 */
		function notify(text, type) {
			var isErr = (type === 'danger');
			var title = isErr ? '操作失败' : '提示';
			var content = E('p', {
				style: 'margin:6px 0;' + (isErr ? 'color:#c00;' : '')
			}, text);
			if (typeof ui.showModal === 'function') {
				/* LuCI/ui.showModal 签名：showModal(title, [内容元素...], 样式类)。
				 * 之前传的是单个元素 + options 对象，参数类型不对导致弹窗静默失败。
				 * 关闭按钮显式调用 ui.hideModal()。 */
				var closeBtn = E('button', {
					'class': 'btn cbi-button-action',
					click: function() { ui.hideModal(); }
				}, '关闭');
				ui.showModal(title, [
					content,
					E('div', { 'class': 'right' }, [ closeBtn ])
				], 'cbi-modal');
			} else {
				ui.addNotification(null, E('p', {}, text), type || null);
			}
		}

		function execError(err) {
			notify('执行失败：' + (err && err.message ? err.message : err), 'danger');
		}

		function pill(text, color) {
			return E('span', {
				class: 'akd-pill',
				style: (color ? 'color:' + color + ';' : '')
			}, text);
		}

		function smallBtn(label, cls, click) {
			return E('button', {
				class: 'cbi-button ' + (cls || 'cbi-button-action'),
				click: function(ev) { ev.preventDefault(); click(); }
			}, label);
		}

		/* 统一紧凑列表：LuCI 标准表格样式（cbi-section-table），一行一条，
		 * 点击选中高亮；对齐到列、有 hover 反馈，不再用一堆黑色小按钮平铺。 */
		function renderPickList(box, list, activeId, labelOf, subOf, onPick, emptyText) {
			box.innerHTML = '';
			if (!list.length) {
				box.appendChild(E('div', { class: 'akd-empty' }, emptyText));
				return;
			}
			var tbody = E('tbody');
			for (var i = 0; i < list.length; i++) {
				(function(item, idx) {
					var active = Number(activeId) === Number(item.id);
					var sub = subOf(item);
					var row = E('tr', {
						class: 'akd-pick-row' + (active ? ' selected' : ''),
						click: function(ev) { ev.preventDefault(); onPick(item); }
					}, [
						E('td', { class: 'akd-col-idx' }, String(idx + 1)),
						E('td', { class: 'akd-col-name' }, labelOf(item)),
						E('td', { class: 'akd-col-sub' }, sub || '')
					]);
					tbody.appendChild(row);
				})(list[i], i);
			}
			box.appendChild(E('table', { class: 'cbi-section-table akd-pick-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', { class: 'akd-col-idx' }, '#'),
					E('th', { class: 'akd-col-name' }, '名称'),
					E('th', { class: 'akd-col-sub' }, '信息')
				])),
				tbody
			]));
		}

		/* ---------- 服务状态 / 登录状态 ---------- */
		var runEl = E('p', { class: 'cbi-section-descr' }, '正在检测 akd 状态…');
		var loginBadgeEl = E('div', {
			style: 'font-size:15px;font-weight:600;margin:4px 0'
		}, '登录状态：检测中…');
		var acctEl = E('div', { class: 'cbi-section-descr', style: 'line-height:1.9' }, '');

		/* 双态按钮：启动/停止、恢复/暂停计时、开始/停止加速各自合并为一个按钮，
		 * 文案与配色随状态切换（见 updateToggleBtns / renderAccelStatus）。 */
		var serviceToggleBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: function(ev) {
				ev.preventDefault();
				execService([ serviceRunning ? 'stop' : 'start' ]);
			}
		}, '启动服务');
		var restartBtn = E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) { ev.preventDefault(); execService([ 'restart' ]); }
		}, '重启');
		var openBtn = E('a', {
			class: 'cbi-button cbi-button-action',
			href: apiBase(port) + '/',
			target: '_blank',
			rel: 'noopener'
		}, '打开内置控制台');

		var timingToggleBtn = E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) { ev.preventDefault(); setTiming(!timingRunning); }
		}, '暂停时长计时');

		var checkLoginBtn = E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) { ev.preventDefault(); checkLogin(); }
		}, '校验登录状态');
		var loginRefreshBtn = smallBtn('刷新登录状态', 'cbi-button-action', refreshStatus);
		var serviceRunning = false;   /* 由 refreshStatus 更新 */
		var timingRunning = true;     /* 由 renderLoginState 更新 */

		/* 根据当前状态刷新三个双态按钮的文案与配色 */
		function updateServiceToggle() {
			serviceToggleBtn.textContent = serviceRunning ? '停止服务' : '启动服务';
			serviceToggleBtn.className = 'cbi-button ' + (serviceRunning ? 'cbi-button-reset' : 'cbi-button-apply');
		}
		function updateTimingToggle() {
			timingToggleBtn.textContent = timingRunning ? '暂停时长计时' : '恢复时长计时';
			timingToggleBtn.className = 'cbi-button ' + (timingRunning ? 'cbi-button-action' : 'cbi-button-apply');
		}

		var autostartOn = false;
		var autoInput = E('input', {
			type: 'checkbox',
			change: function(ev) {
				var on = ev.currentTarget.checked;
				fs.exec('/etc/init.d/akd', [ on ? 'enable' : 'disable' ])
					.then(function() { notify(on ? '已设置开机自启' : '已关闭开机自启'); })
					.catch(execError);
			}
		});

		/* ---------- 加速控制面板 ---------- */
		/* 1. 加速设备 */
		var devSelect = E('select', { class: 'cbi-input-select', style: 'min-width:280px', change: onDeviceChange });
		var devInfo = E('div', { class: 'cbi-section-descr', style: 'margin-top:4px' }, '尚未选择设备');
		var devRefreshBtn = smallBtn('刷新设备', 'cbi-button-action', loadDevices);

		/* 2. 游戏库 + 检索 */
		var gameSearch = E('input', {
			type: 'text', class: 'cbi-input-text',
			placeholder: '检索游戏名称 / 关键词',
			style: 'min-width:260px',
			input: function() { renderGames(); }
		});
		var gameBox = E('div', {
			style: 'max-height:230px;overflow:auto;border:1px solid rgba(127,127,127,.25);' +
				'border-radius:4px;padding:4px;margin-top:6px'
		}, '点击「刷新游戏」加载…');
		var gameRefreshBtn = smallBtn('刷新游戏', 'cbi-button-action', loadGames);

		/* 3. 区服 + 节点（含检索） */
		var lineSelect = E('select', { class: 'cbi-input-select', change: onLineChange }, [
			E('option', { value: 'normal' }, '普通线路'),
			E('option', { value: 'exip' }, '独享IP线路')
		]);
		var areaSearch = E('input', {
			type: 'text', class: 'cbi-input-text', placeholder: '检索区服',
			style: 'min-width:180px', input: function() { renderAreas(); }
		});
		var nodeSearch = E('input', {
			type: 'text', class: 'cbi-input-text', placeholder: '检索节点 / IP',
			style: 'min-width:180px', input: function() { renderNodes(); }
		});
		var areaBox = E('div', {
			style: 'max-height:180px;overflow:auto;border:1px solid rgba(127,127,127,.25);' +
				'border-radius:4px;padding:4px;margin:6px 0'
		}, '选择游戏后加载区服');
		var nodeBox = E('div', {
			style: 'max-height:180px;overflow:auto;border:1px solid rgba(127,127,127,.25);' +
				'border-radius:4px;padding:4px;margin:6px 0'
		}, '选择区服后加载节点');
		var probeBtn = smallBtn('节点测速', 'cbi-button-action', probeNodes);

		/* 4. 加速状态 + 启停 */
		var accelStatusEl = E('div', { class: 'cbi-section-descr' }, '尚未加速');
		var accelMetricsEl = E('div', { class: 'cbi-section-descr', style: 'margin-top:6px' }, '');
		var accelToggleBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: function(ev) {
				ev.preventDefault();
				if (accelRunning) accelStop(); else accelStart();
			}
		}, '开始加速');
		var accelRunning = false;   /* 由 renderAccelStatus 更新 */
		var accelRefreshBtn = smallBtn('刷新状态', 'cbi-button-action', refreshAll);
		var autoChk = E('input', {
			type: 'checkbox', checked: 'checked',
			change: function(ev) { setupAuto(ev.currentTarget.checked); }
		});

		/* ---------- 基础设置 ---------- */
		var portInput = E('input', { type: 'text', class: 'cbi-input-text', value: port });
		var socksInput = E('input', { type: 'text', class: 'cbi-input-text', value: socks });
		var socksInputEnable = E('input', { type: 'checkbox', checked: enableSocks ? 'checked' : null });
		var debugInput = E('input', { type: 'checkbox', checked: debug ? 'checked' : null });

		/* ---------- 日志 ---------- */
		var logEl = E('pre', {
			style: 'font-family:monospace;white-space:pre-wrap;max-height:320px;' +
				'overflow:auto;background:rgba(127,127,127,.08);padding:8px;' +
				'border-radius:4px;margin:0;font-size:12px'
		}, '…');
		var logBtn = E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) { ev.preventDefault(); refreshLog(); }
		}, '刷新日志');
		var logAutoBtn = smallBtn('自动刷新', 'cbi-button-action', function() {
			refreshLog();
			notify('已刷新日志');
		});

		/* ---------- 服务/时长操作 ---------- */
		function execService(args) {
			return fs.exec('/etc/init.d/akd', args).then(function() {
				notify('指令已执行：/etc/init.d/akd ' + args.join(' '));
				setTimeout(refreshAll, 1500);
			}).catch(execError);
		}

		function setTiming(on) {
			return apiPost(self.port, '/api/account/timing', { timing: !!on }).then(function(r) {
				notify(r.message || (on ? '已恢复时长计时' : '已暂停时长计时'));
				refreshStatus();
			}).catch(function() {
				notify('操作失败：akd 未运行或未登录', 'danger');
			});
		}

		/* ---------- 设备 ---------- */
		function loadDevices() {
			devSelect.innerHTML = '';
			devSelect.appendChild(E('option', { value: '' }, '读取中…'));
			return apiGet(self.port, '/api/devices').then(function(r) {
				if (!r || !r.ok || !r.data) throw new Error((r && r.message) || '设备列表读取失败');
				S.devices = Array.isArray(r.data.devices) ? r.data.devices : [];
				S.kinds = Array.isArray(r.data.kinds) ? r.data.kinds : [];
				renderDevices();
			}).catch(function(err) {
				devSelect.innerHTML = '';
				devSelect.appendChild(E('option', { value: '' }, '读取失败'));
				devInfo.textContent = '设备列表读取失败：' + (err && err.message ? err.message : err);
			});
		}

		function deviceLabel(d) {
			return (d.name || d.hostname || ('设备 ' + d.ip)) +
				'（' + (d.ip || d.mac || d.key) + '）' +
				(d.kind ? ' [' + d.kind + ']' : '');
		}

		function renderDevices() {
			devSelect.innerHTML = '';
			devSelect.appendChild(E('option', { value: '' }, '— 请选择加速设备 —'));
			for (var i = 0; i < S.devices.length; i++) {
				var d = S.devices[i];
				devSelect.appendChild(E('option', { value: d.key || d.ip }, deviceLabel(d)));
			}
			/* 优先回显状态里的设备，其次回显已选设备 */
			var want = '';
			if (S.status && S.status.accel && S.status.accel.device_key) {
				want = S.status.accel.device_key;
			} else if (S.device) {
				want = S.device.key || S.device.ip;
			}
			if (want) {
				for (var j = 0; j < devSelect.children.length; j++) {
					if (devSelect.children[j].value === want) {
						devSelect.value = want;
						break;
					}
				}
			}
			updateDeviceInfo();
		}

		function findDevice(keyOrIp) {
			for (var i = 0; i < S.devices.length; i++) {
				var d = S.devices[i];
				if ((d.key && d.key === keyOrIp) || (d.ip && d.ip === keyOrIp)) return d;
			}
			return null;
		}

		function onDeviceChange() {
			var v = devSelect.value;
			var d = v ? findDevice(v) : null;
			S.device = d ? {
				key: d.key || '', ip: d.ip || '', mac: d.mac || '',
				name: d.name || '', kind: d.kind || ''
			} : null;
			updateDeviceInfo();
			/* 加速中切换设备：实时重绑引流 */
			if (S.status && S.status.accel && S.status.accel.running && S.device) {
				apiPost(self.port, '/api/accel/device', S.device).then(function(r) {
					notify(r.message || '已切换加速设备');
					refreshAll();
				}).catch(execError);
			}
		}

		function updateDeviceInfo() {
			if (!S.device) {
				devInfo.textContent = '尚未选择设备；加速时需指定一台内网设备。';
				return;
			}
			devInfo.innerHTML = '已选：<b>' + esc(S.device.name || S.device.ip) + '</b>' +
				'　IP：' + esc(S.device.ip || '—') +
				'　MAC：' + esc(S.device.mac || '—') +
				'　类型：' + esc(S.device.kind || '—');
		}

		/* ---------- 游戏 ---------- */
		function loadGames() {
			gameBox.innerHTML = '加载中…';
			return apiGet(self.port, '/api/game/list').then(function(r) {
				if (!r || !r.ok) throw new Error((r && r.message) || '游戏列表加载失败');
				S.games = collectGames(r.data, [], {});
				renderGames();
			}).catch(function(err) {
				gameBox.textContent = '游戏列表加载失败：' + (err && err.message ? err.message : err);
			});
		}

		function renderGames() {
			var kw = String(gameSearch.value || '').trim().toLowerCase();
			var list = S.games.filter(function(g) {
				return !kw || String(g.name).toLowerCase().indexOf(kw) !== -1 ||
					String(g.keywords || '').toLowerCase().indexOf(kw) !== -1;
			});
			renderPickList(gameBox, list, S.game ? S.game.id : null,
				function(g) { return g.name; },
				function(g) { return g.keywords ? String(g.keywords).slice(0, 28) : ''; },
				selectGame,
				S.games.length ? '没有匹配的游戏。' : '游戏列表为空，请点击右侧「刷新」。');
		}

		function selectGame(g) {
			S.game = g;
			S.area = null;
			S.nodes = [];
			S.node = null;
			areaBox.textContent = '正在加载区服…';
			nodeBox.textContent = '选择区服后加载节点';
			renderGames();
			renderAccelStatus();
			loadServers();
		}

		/* ---------- 区服 ---------- */
		function loadServers() {
			if (!S.game) {
				areaBox.textContent = '请先选择游戏';
				return;
			}
			return apiGet(self.port, '/api/game/servers?game_id=' + S.game.id).then(function(r) {
				if (!r || !r.ok) throw new Error((r && r.message) || '区服加载失败');
				var raw = Array.isArray(r.data) ? r.data : (r.data ? [ r.data ] : []);
				S.areas = raw.map(function(a) {
					var rawId = a.yb_game_area_id != null ? a.yb_game_area_id
						: (a.server_id != null ? a.server_id
						: (a.area_id != null ? a.area_id : a.id));
					var name = a.name || a.area_name || a.server_name || a.game_server_name ||
						('区服 ' + rawId);
					return {
						id: Number(rawId != null ? rawId : 0),
						name: String(name),
						independent_ip_num: Number(a.independent_ip_num || 0),
						is_all_server: Number(a.is_all_server || 0)
					};
				});
				renderAreas();
				loadNodes();
			}).catch(function(err) {
				areaBox.textContent = '区服加载失败：' + (err && err.message ? err.message : err);
			});
		}

		function renderAreas() {
			var kw = String(areaSearch.value || '').trim().toLowerCase();
			var list = S.areas.filter(function(a) {
				if (kw && String(a.name).toLowerCase().indexOf(kw) === -1) return false;
				/* 独享IP线路只列支持独享的区服 */
				if (S.line === 'exip' && !(a.independent_ip_num > 0)) return false;
				return true;
			});
			if (!list.length) {
				areaBox.innerHTML = '';
				areaBox.appendChild(E('div', { style: 'padding:10px;opacity:.6;text-align:center' },
					S.areas.length ? '没有匹配的区服。' : '该游戏暂无区服数据。'));
				S.area = null;
				return;
			}
			/* 保持已选中区服，否则回落到第一个 */
			var target = null;
			if (S.area) {
				for (var i = 0; i < list.length; i++) {
					if (Number(list[i].id) === Number(S.area.id)) { target = list[i]; break; }
				}
			}
			if (!target) target = list[0];
			S.area = target;
			renderPickList(areaBox, list, target.id,
				function(a) { return a.name; },
				function(a) {
					var bits = [];
					if (a.is_all_server === 1) bits.push('全区服');
					if (a.independent_ip_num > 0) bits.push('独享×' + a.independent_ip_num);
					return bits.join(' · ');
				},
				selectArea, '');
		}

		function selectArea(a) {
			S.area = a;
			S.node = null;
			/* 全区服：免选节点，节点列给提示 */
			if (a.is_all_server === 1) {
				S.nodes = [];
				nodeBox.textContent = '当前为全区服加速，无需选择节点（后端按延迟自动选点）。';
			} else {
				loadNodes();
			}
			renderAreas();
			renderAccelStatus();
		}

		/* ---------- 节点 ---------- */
		function loadNodes() {
			if (!S.game || !S.area) {
				nodeBox.textContent = '请先选择游戏与区服';
				return;
			}
			if (S.area.is_all_server === 1) {
				S.nodes = [];
				nodeBox.textContent = '当前为全区服加速，无需选择节点。';
				return;
			}
			nodeBox.textContent = '正在加载节点…';
			var exip = S.line === 'exip' ? '&exip=1' : '';
			return apiGet(self.port, '/api/node/list?game_id=' + S.game.id +
				'&area_id=' + S.area.id + '&line=' + S.line + exip).then(function(r) {
				if (!r || !r.ok) throw new Error((r && r.message) || '节点加载失败');
				S.nodes = collectNodes(r.data, [], {});
				renderNodes();
			}).catch(function(err) {
				nodeBox.textContent = '节点加载失败：' + (err && err.message ? err.message : err);
			});
		}

		function sortNodes() {
			S.nodes.sort(function(a, b) {
				var da = Number(a.delay || 0), db = Number(b.delay || 0);
				if (da && db) return da - db;
				if (da) return -1;
				if (db) return 1;
				return 0;
			});
		}

		function renderNodes() {
			var kw = String(nodeSearch.value || '').trim().toLowerCase();
			sortNodes();
			var list = S.nodes.filter(function(n) {
				return !kw || String(n.name).toLowerCase().indexOf(kw) !== -1 ||
					String(n.ip).toLowerCase().indexOf(kw) !== -1;
			});
			renderPickList(nodeBox, list, S.node ? S.node.id : null,
				function(n) { return n.name; },
				function(n) {
					var bits = [ n.ip + (n.tcp_port ? ':' + n.tcp_port : '') ];
					if (n.delay) bits.push(n.delay + 'ms');
					return bits.join(' · ');
				},
				selectNode,
				S.nodes.length ? '没有匹配的节点。' : '该区服暂无节点数据。');
		}

		function selectNode(n) {
			S.node = n;
			renderNodes();
			renderAccelStatus();
		}

		function probeNodes() {
			var list = [];
			for (var i = 0; i < S.nodes.length; i++) {
				var n = S.nodes[i];
				if (n.ip) list.push({ id: n.id, ip: n.ip, port: n.tcp_port || 0 });
			}
			if (!list.length) return notify('没有可测速的节点', 'danger');
			return apiPost(self.port, '/api/node/ping', { nodes: list }).then(function(r) {
				if (!r || !r.ok || !Array.isArray(r.data)) throw new Error((r && r.message) || '测速失败');
				var dm = {};
				for (var i = 0; i < r.data.length; i++) dm[r.data[i].id] = Number(r.data[i].delay);
				for (var j = 0; j < S.nodes.length; j++) {
					var d = dm[S.nodes[j].id];
					if (d != null && d >= 0) S.nodes[j].delay = String(d);
				}
				renderNodes();
				notify('节点测速完成');
			}).catch(function(err) {
				notify('节点测速失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		function onLineChange() {
			S.line = lineSelect.value;
			S.area = null;
			S.nodes = [];
			S.node = null;
			renderAreas();
			loadServers();
		}

		/* ---------- 加速启停/状态 ---------- */
		function accelStart() {
			if (!S.game) return notify('请先选择游戏', 'danger');
			if (!S.device) return notify('请先选择加速设备', 'danger');
			if (!S.area) return notify('请先选择区服', 'danger');
			if (S.area.is_all_server !== 1 && !S.node) return notify('请先选择节点', 'danger');

			var payload = {
				game_id: S.game.id,
				area_id: S.area.id,
				node_id: S.node ? S.node.id : 0,
				game_name: S.game.name,
				area_name: S.area.name,
				line: S.line,
				device_key: S.device.key || '',
				device_ip: S.device.ip || '',
				device_mac: S.device.mac || '',
				device_name: S.device.name || '',
				device_kind: S.device.kind || ''
			};
			accelToggleBtn.disabled = true;
			return apiPost(self.port, '/api/accel/start', payload).then(function(r) {
				accelToggleBtn.disabled = false;
				if (!r || !r.ok) throw new Error((r && r.message) || '加速启动失败');
				var d = r.data || {};
				var warmErr = String(d.warm_err || '');
				notify(warmErr ? ('加速已下发，但节点握手异常：' + warmErr) : '加速已启动',
					warmErr ? 'danger' : null);
				refreshAll();
			}).catch(function(err) {
				accelToggleBtn.disabled = false;
				notify('加速启动失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		function accelStop() {
			return apiPost(self.port, '/api/accel/stop', {}).then(function(r) {
				notify(r.message || '加速已停止');
				refreshAll();
			}).catch(function(err) {
				notify('停止失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		/* 主动会话校验：调官方心跳等价接口，把会话三态刷新到登录状态区 */
		function checkLogin() {
			return apiPost(self.port, '/api/account/check', {}).then(function(r) {
				if (!r || !r.data) throw new Error((r && r.message) || '校验失败');
				var st = r.data;
				S.status = st;
				renderLoginState(st);
				notify(r.message || '登录状态已校验', r.ok ? null : 'danger');
				/* 会话状态可能变化，顺带刷新加速状态与设备回显 */
				renderAccelStatus();
			}).catch(function(err) {
				notify('校验失败：' + (err && err.message ? err.message : err), 'danger');
			});
		}

		function renderLoginState(st) {
			var sess = st.session || {};
			var a = st.account || {};
			var state = sess.state || 'unchecked';
			var valid = sess.valid;
			var reason = sess.reason || '';

			if (!st.logged_in) {
				loginBadgeEl.innerHTML = '登录状态：<b style="color:#c00">未登录</b>';
				acctEl.innerHTML = '请到 <a href="' + esc(apiBase(self.port)) +
					'/" target="_blank" rel="noopener">内置控制台</a> 使用手机号 + 图形验证码登录。';
				return;
			}

			var badge, color, tip;
			if (state === 'ok' && valid === true) {
				badge = '已登录 · 会话有效'; color = '#0a0';
				tip = '会话校验通过，可正常加速。';
			} else if (state === 'kicked') {
				badge = '已被其他设备踢下线'; color = '#c00';
				tip = '账号在别处登录，本机会话已失效，请重新登录。';
			} else if (state === 'invalid') {
				badge = '登录已失效'; color = '#c00';
				tip = '请重新登录后再加速。';
			} else {
				badge = '已登录 · 会话未校验'; color = '#c80';
				tip = '点击「校验登录状态」确认会话有效性。';
			}
			loginBadgeEl.innerHTML = '登录状态：<b style="color:' + color + '">' + badge + '</b>';

			/* 只展示掩码账号，绝不把完整手机号拼进页面（敏感信息泄露）。
			 * 后端 status 也返回掩码 account，这里前端再做一层兜底。 */
			var shownAccount = a.nick || a.account;
			var rows = [
				'账号：<b>' + esc(shownAccount ? maskAccount(shownAccount) : '已登录') + '</b>',
				'剩余时长：<b>' + fmtDuration(a.left_minute) + '</b>',
				'计时：' + (a.timing ? '<b style="color:#0a0">运行中</b>' : '<b style="color:#c80">已暂停</b>'),
				'会话说明：' + esc(reason || tip)
			];
			acctEl.innerHTML = rows.join('<br>');
			/* 计时双态按钮：与后端 timing 状态同步 */
			timingRunning = !!a.timing;
			updateTimingToggle();
		}

		function refreshStatus() {
			return apiGet(self.port, '/api/status').then(function(r) {
				if (!r || !r.ok || !r.data) throw new Error((r && r.message) || '接口返回失败');
				var st = r.data;
				S.status = st;

				/* 服务状态区 */
				serviceRunning = true;
				updateServiceToggle();
				runEl.innerHTML = '服务状态：<b style="color:#0a0">运行中</b>（' +
					esc(apiBase(self.port)) + '）';
				renderLoginState(st);

				/* 加速中：从状态回填选择项，让面板与后端一致 */
				var ac = st.accel || {};
				if (ac.running) {
					if (ac.device_key) {
						var dev = findDevice(ac.device_key);
						if (dev) {
							S.device = {
								key: dev.key || '', ip: dev.ip || '', mac: dev.mac || '',
								name: dev.name || '', kind: dev.kind || ''
							};
						} else {
							S.device = {
								key: ac.device_key || '', ip: ac.device_ip || '', mac: ac.device_mac || '',
								name: ac.device_name || '', kind: ac.device_kind || ''
							};
						}
						updateDeviceInfo();
					}
					if (!S.game && ac.game_id) {
						S.game = { id: Number(ac.game_id), name: ac.game_name || ('游戏 ' + ac.game_id), keywords: '' };
					}
					if (ac.game_id && S.game && Number(S.game.id) !== Number(ac.game_id)) {
						S.game = { id: Number(ac.game_id), name: ac.game_name || ('游戏 ' + ac.game_id), keywords: '' };
					}
					if (ac.area_id && (!S.area || Number(S.area.id) !== Number(ac.area_id))) {
						S.area = { id: Number(ac.area_id), name: ac.area_name || ('区服 ' + ac.area_id),
							independent_ip_num: 0, is_all_server: 0 };
					}
					if (ac.node_id && (!S.node || Number(S.node.id) !== Number(ac.node_id))) {
						S.node = { id: Number(ac.node_id), name: ac.node_name || ('节点 ' + ac.node_id),
							ip: ac.node_ip || '', tcp_port: ac.tcp_port || 0, delay: '', packet: '' };
					}
					if (ac.line === 'exip' || ac.line === 'normal') {
						S.line = ac.line;
						lineSelect.value = ac.line;
					}
				}
				renderDevices();
				renderGames();
				renderAreas();
				renderNodes();
				renderAccelStatus();
			}).catch(function() {
				serviceRunning = false;
				updateServiceToggle();
				runEl.innerHTML = '服务状态：<b style="color:#c00">未运行或无法连接</b>（' +
					esc(apiBase(self.port)) + '），可点击“启动服务”。';
				acctEl.textContent = 'AK 账号：无法读取（需 akd 运行）。';
				S.status = null;
				accelStatusEl.innerHTML = '<b style="color:#c00">加速状态不可用</b>（akd 未运行）。';
				accelMetricsEl.textContent = '';
			});
		}

		function renderAccelStatus() {
			var ac = (S.status && S.status.accel) || {};
			accelRunning = !!ac.running;
			accelToggleBtn.textContent = accelRunning ? '停止加速' : '开始加速';
			accelToggleBtn.className = 'cbi-button ' + (accelRunning ? 'cbi-button-reset' : 'cbi-button-apply');
			if (!ac.running) {
				accelStatusEl.innerHTML = '<b style="color:#c80">未加速</b>' +
					(S.game ? '　当前选择：' + esc(S.game.name) : '');
				accelMetricsEl.textContent = '';
				return;
			}
			var bits = [
				'<b style="color:#0a0">● 加速中</b>',
				'游戏：' + esc(ac.game_name || (S.game && S.game.name) || '—'),
				'区服：' + esc(ac.area_name || (S.area && S.area.name) || '—'),
				'节点：' + esc(ac.node_name || (S.node && S.node.name) || '—') +
					(ac.node_ip ? '（' + esc(ac.node_ip) + '）' : ''),
				'设备：' + esc(ac.device_name || ac.device_ip || (S.device && S.device.name) || '—'),
				'线路：' + esc(ac.line || S.line),
				'已加速：' + fmtElapsed(ac.elapsed),
				'流量：↑' + fmtBytes(ac.bytes_up) + ' ↓' + fmtBytes(ac.bytes_down)
			];
			accelStatusEl.innerHTML = bits.join('　');

			var notes = [];
			if (ac.forward_mode) notes.push('转发模式：' + ac.forward_mode);
			if (ac.forward_plane) notes.push('数据面：' + ac.forward_plane);
			if (ac.node_warm_ms) notes.push('节点握手：' + ac.node_warm_ms + 'ms');
			if (ac.node_warm_err) notes.push('<span style="color:#c00">握手异常：' + esc(ac.node_warm_err) + '</span>');
			if (ac.udp_verdict) notes.push('UDP：' + esc(ac.udp_verdict));
			if (ac.udp_note) notes.push(esc(ac.udp_note));
			accelMetricsEl.innerHTML = notes.length ? notes.join('　') : '';
		}

		function refreshMetrics() {
			if (!S.status || !(S.status.accel && S.status.accel.running)) {
				accelMetricsEl.textContent = '';
				return;
			}
			return apiGet(self.port, '/api/accel/latency').then(function(r) {
				if (!r || !r.ok || !r.data) return;
				var d = r.data;
				var text = '链路：延迟 ' + (d.delay >= 0 ? d.delay + 'ms' : '—') +
					'　丢包 ' + (d.loss >= 0 ? d.loss + '%' : '—') +
					'　流量 ↑' + fmtBytes(d.flow_up) + ' ↓' + fmtBytes(d.flow_down);
				var notes = accelMetricsEl.innerHTML;
				accelMetricsEl.innerHTML = notes + (notes ? '<br>' : '') + esc(text);
			}).catch(function() { /* 指标刷新失败不影响主状态 */ });
		}

		function refreshLog() {
			return fs.exec('/sbin/logread', [ '-e', 'akd' ]).then(function(res) {
				var out = (res && res.stdout) ? res.stdout : '';
				logEl.textContent = out.trim() ? out :
					'（暂无 akd 日志；可在基础设置打开“调试日志”后复现问题）';
			}).catch(function(err) {
				logEl.textContent = '读取日志失败：' + (err && err.message ? err.message : err);
			});
		}

		function refreshAll() {
			refreshStatus().then(function() { refreshMetrics(); });
			refreshLog();
		}

		function setupAuto(on) {
			if (autoTimer) {
				clearInterval(autoTimer);
				autoTimer = null;
			}
			if (on) {
				autoTimer = setInterval(function() {
					refreshStatus().then(function() { refreshMetrics(); });
				}, 3000);
			}
		}

		function saveConfig() {
			var p = String(portInput.value || '').trim();
			var s = String(socksInput.value || '').trim();
			if (!/^\d+$/.test(p) || !/^\d+$/.test(s)) {
				notify('端口必须是数字', 'danger');
				return;
			}
			uci.set(CFG, SEC, 'listen_port', p);
			uci.set(CFG, SEC, 'socks_port', s);
			uci.set(CFG, SEC, 'enable_socks', socksInputEnable.checked ? '1' : '0');
			uci.set(CFG, SEC, 'debug', debugInput.checked ? '1' : '0');
			return uci.save()
				.then(function() {
					self.port = parseInt(p, 10) || 8080;
					notify('配置已保存，正在重启 akd…');
					return fs.exec('/etc/init.d/akd', [ 'restart' ]);
				})
				.then(function() { setTimeout(refreshAll, 1500); })
				.catch(execError);
		}

		var saveBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: function(ev) { ev.preventDefault(); saveConfig(); }
		}, '保存并应用');

		/* ---------- LuCI 原生外观：标签页 + 弹窗 + 表单行 ---------- */
		/* 标签栏：用 LuCI 标准 cbi-tab / cbi-tabmenu 语义类，切换只切显示，
		 * 所有面板在 render 时一次性构建，避免重复挂载定时器。 */
		var tabPanes = {};
		var tabLinks = {};
		function switchTab(name) {
			for (var k in tabPanes) {
				if (!tabPanes.hasOwnProperty(k)) continue;
				tabPanes[k].style.display = (k === name) ? '' : 'none';
				tabLinks[k].classList.toggle('cbi-tab-active', k === name);
			}
			if (name === 'log') refreshLog();
		}
		function tabMenu(tabs) {
			var menu = E('div', { class: 'cbi-tabmenu akd-tabmenu' });
			for (var i = 0; i < tabs.length; i++) {
				(function(key, title) {
					var link = E('button', {
						type: 'button',
						class: 'cbi-tab akd-tab' + (i === 0 ? ' cbi-tab-active' : ''),
						click: function(ev) { ev.preventDefault(); switchTab(key); }
					}, title);
					tabLinks[key] = link;
					menu.appendChild(link);
				})(tabs[i][0], tabs[i][1]);
			}
			return menu;
		}
		function pane(key, children) {
			var p = E('div', { class: 'akd-pane' }, children);
			tabPanes[key] = p;
			return p;
		}
		/* 表单行：LuCI cbi-value 语义（标题列 + 控件列），标签与控件严格对齐 */
		function field(title, control, descr) {
			var fieldEl = E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, title),
				E('div', { class: 'cbi-value-field' }, [
					control,
					descr ? E('div', { class: 'cbi-value-description' }, descr) : null
				])
			]);
			return fieldEl;
		}
		function section(title, children) {
			return E('div', { class: 'cbi-section' }, [
				E('h3', { class: 'cbi-section-title' }, title),
				E('div', { class: 'cbi-section-node' }, children)
			]);
		}
		/* 选择列表区块：标题行 + 检索框 + 表格容器 */
		function pickBlock(title, searchBox, refreshBtn, box, tip) {
			return E('div', { class: 'akd-pick-block' }, [
				E('div', { class: 'akd-pick-head' }, [
					E('strong', {}, title),
					E('span', { class: 'akd-pick-tools' }, [ searchBox, refreshBtn ])
				]),
				tip ? E('div', { class: 'cbi-value-description akd-pick-tip' }, tip) : null,
				box
			]);
		}

		/* ---------- 初始加载 ---------- */
		fs.stat(AUTOSTART).then(function() {
			autostartOn = true;
			autoInput.checked = true;
		}).catch(function() {
			autostartOn = false;
			autoInput.checked = false;
		});

		loadDevices();
		loadGames();
		refreshAll();
		setupAuto(true);

		/* 内嵌样式：本页自有类（akd-*）全部走 LuCI 主题变量，深浅色主题自适应。
		 * 不写死前景/背景色，保证与 OpenWrt/LuCI 原生控件观感一致。 */
		var akdStyle = E('style', {}, [
			'.akd-map{max-width:1080px}',
			'.akd-head{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap;margin-bottom:8px}',
			'.akd-head h2{margin:0}',
			'.akd-tabmenu{margin-bottom:12px}',
			'.akd-pane>.cbi-section{margin-bottom:12px}',
			'.akd-pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;background:var(--background-color-secondary,#eee)}',
			'.akd-grid2{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px}',
			'@media(max-width:760px){.akd-grid2{grid-template-columns:1fr}}',
			'.akd-col{min-width:0}',
			'.akd-inline{display:flex;align-items:center;gap:6px;flex-wrap:wrap}',
			'.akd-actions{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:6px}',
			'.akd-inline-check{display:inline-flex;align-items:center;gap:4px;margin-left:8px}',
			'.akd-autostart{margin-top:8px}',
			'.akd-pick-block{margin-bottom:10px}',
			'.akd-pick-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:4px}',
			'.akd-pick-tools{display:flex;align-items:center;gap:6px;flex-wrap:wrap}',
			'.akd-pick-tip{margin:0 0 4px}',
			'.akd-pick-table{width:100%;table-layout:fixed;border-collapse:collapse}',
			'.akd-pick-table th,.akd-pick-table td{padding:4px 8px;border-bottom:1px solid var(--border-color,#ddd);text-align:left}',
			'.akd-pick-table thead th{font-size:12px;opacity:.7}',
			'.akd-pick-table .akd-col-idx{width:34px;text-align:right;opacity:.5;font-variant-numeric:tabular-nums}',
			'.akd-pick-table .akd-col-sub{width:42%;opacity:.7;font-size:12px}',
			'.akd-pick-row{cursor:pointer}',
			'.akd-pick-row:hover td{background:var(--background-color-secondary,#f4f4f4)}',
			'.akd-pick-row.selected td{background:var(--background-color-primary,#e8f2ff);font-weight:600}',
			'.akd-empty{padding:12px;text-align:center;opacity:.6}',
			/* 步骤层级：设备 → 游戏 → 区服/节点 → 状态，视觉上逐级缩进 */
			'.akd-step{padding:10px 0;border-bottom:1px solid var(--border-color,#ddd)}',
			'.akd-step:last-child{border-bottom:0}',
			'.akd-step-head{display:flex;align-items:center;gap:8px;margin-bottom:6px}',
			'.akd-step-no{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;' +
				'border-radius:50%;background:var(--background-color-primary,#e8f2ff);font-size:12px;font-weight:600}',
			'.akd-step-tools{margin-left:auto;display:flex;align-items:center;gap:6px;flex-wrap:wrap}',
			'.akd-subtree{margin:8px 0 0 28px;padding-left:12px;border-left:2px solid var(--border-color,#ddd)}',
			'.akd-subtree-row{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:6px}',
			'.akd-subtree-hint{font-size:12px;opacity:.6}',
			'.akd-result .cbi-section-descr{margin:4px 0}'
		].join('\n'));

		/* ---------- 页面组装：LuCI 原生标签页 ---------- */
		return E('div', { class: 'cbi-map akd-map' }, [
			akdStyle,
			/* 标题 + 状态徽章 */
			E('div', { class: 'akd-head' }, [
				E('h2', {}, 'AK 加速器'),
				runEl,
				loginBadgeEl
			]),

			tabMenu([ [ 'accel', '加速面板' ], [ 'service', '服务与设置' ], [ 'log', '运行日志' ] ]),

			/* ===== 标签页 1：加速面板（游戏 → 区服 → 节点 层级联动） ===== */
			pane('accel', [
				section('账号与时长', [ acctEl ]),
				section('选择加速目标', [
					/* 层级：① 设备 → ② 游戏 → ③ 区服/节点，逐级展开；
					 * 加速状态作为结果并入本区块底部（不再单独一个 section）。 */
					E('div', { class: 'akd-step' }, [
						E('div', { class: 'akd-step-head' }, [
							E('span', { class: 'akd-step-no' }, '1'),
							E('strong', {}, '选择加速设备')
						]),
						E('div', { class: 'akd-inline' }, [ devSelect, devRefreshBtn ]),
						devInfo
					]),
					E('div', { class: 'akd-step' }, [
						E('div', { class: 'akd-step-head' }, [
							E('span', { class: 'akd-step-no' }, '2'),
							E('strong', {}, '选择游戏'),
							E('span', { class: 'akd-step-tools' }, [ gameSearch, gameRefreshBtn ])
						]),
						gameBox,
						/* ③ 区服/节点：选中游戏后才出现，作为游戏的下级展开 */
						E('div', { class: 'akd-subtree' }, [
							E('div', { class: 'akd-subtree-row' }, [
								field('线路', lineSelect),
								E('span', { class: 'akd-subtree-hint' }, '选择区服后自动列出节点')
							]),
							E('div', { class: 'akd-grid2' }, [
								E('div', { class: 'akd-col' }, pickBlock('区服', areaSearch, null, areaBox, null)),
								E('div', { class: 'akd-col' }, pickBlock('节点', nodeSearch, probeBtn, nodeBox, null))
							])
						])
					]),
					/* 加速状态：并入选择加速目标的结果区 */
					E('div', { class: 'akd-step akd-result' }, [
						E('div', { class: 'akd-step-head' }, [
							E('span', { class: 'akd-step-no' }, '3'),
							E('strong', {}, '加速状态')
						]),
						accelStatusEl,
						accelMetricsEl,
						E('div', { class: 'cbi-page-actions akd-actions' }, [
							accelToggleBtn, accelRefreshBtn,
							E('label', { class: 'akd-inline-check' }, [ autoChk, ' 自动刷新' ])
						])
					])
				])
			]),

			/* ===== 标签页 2：服务与设置 ===== */
			pane('service', [
				section('服务控制', [
					E('div', { class: 'akd-actions' }, [
						serviceToggleBtn, restartBtn, openBtn,
						checkLoginBtn, loginRefreshBtn, timingToggleBtn
					]),
					E('div', { class: 'akd-autostart' }, [
						E('label', {}, [ autoInput, ' 开机自启' ])
					])
				]),
				section('基础设置', [
					field('Web 端口', portInput, 'akd 内置 Web 控制台监听端口。'),
					field('SOCKS5 端口', socksInput, '本地 SOCKS5 代理端口。'),
					field('启用 SOCKS5', socksInputEnable),
					field('调试日志', debugInput, '开启后日志更详细（可在“运行日志”查看）。'),
					E('div', { class: 'cbi-page-actions akd-actions' }, saveBtn)
				])
			]),

			/* ===== 标签页 3：运行日志 ===== */
			pane('log', [
				section('akd 运行日志', [
					E('div', { class: 'akd-actions' }, [ logBtn, logAutoBtn ]),
					logEl
				])
			])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
