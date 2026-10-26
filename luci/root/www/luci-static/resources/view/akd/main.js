'use strict';
'require view';
'require rpc';
'require ui';

var callUciGet = rpc.declare({
	object: 'uci',
	method: 'get',
	params: [ 'config', 'section' ],
	expect: { values: {} }
});

return view.extend({
	load: function() {
		return callUciGet('akd', 'main').catch(function() {
			return { values: { listen_port: '8080' } };
		});
	},

	render: function(data) {
		var values = (data && data.values) || {};
		var port = values.listen_port || '8080';
		var url = 'http://' + window.location.hostname + ':' + port + '/';

		return E('div', { class: 'cbi-map' }, [
			E('h2', {}, _('AK 加速器')),
			E('div', { class: 'cbi-section' }, [
				E('p', { class: 'cbi-section-descr' }, [
					_('控制台由 akd 内置 Web 页面提供（端口 %s）。如果页面空白，请确认 akd 已启动。').format(port),
					' ',
					E('a', { href: url, target: '_blank', rel: 'noopener' }, _('在新窗口打开'))
				]),
				E('iframe', {
					src: url,
					style: 'width:100%;min-height:78vh;border:0;border-radius:10px;background:#0d1117'
				})
			])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
