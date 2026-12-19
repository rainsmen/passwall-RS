'use strict';
'require baseclass';
'require rpc';

var callReadRaw = rpc.declare({
	object: 'luci.passwall-rs',
	method: 'read',
	params: [ 'path' ]
});

var callRaw = rpc.declare({
	object: 'luci.passwall-rs',
	method: 'api',
	params: [ 'method', 'path', 'body' ]
});

var BACKEND_MESSAGES = [
	'Legacy PassWall nftables table (inet passwall) has active proxy rules. Stop /etc/init.d/passwall before starting passwall-rs.',
	'Standalone tachyon daemon (/etc/init.d/tachyon) is currently running. Stop it before starting passwall-rs to avoid DNS/TProxy conflicts.',
	'Legacy PassWall proxy processes (/tmp/etc/passwall/bin/) are currently running. Stop /etc/init.d/passwall first.',
	'No active proxy node configured',
	'Redirect mode with Tachyon requires ipt2socks, or switch tcp_proxy_way to tproxy.'
];

var GH_PROXY_PRESETS = [
	['', 'Direct (No mirror)'],
	['https://gh-proxy.org', 'https://gh-proxy.org'],
	['https://ghfast.top', 'https://ghfast.top'],
	['https://cdn.gh-proxy.org', 'https://cdn.gh-proxy.org'],
	['custom', 'Custom URL']
];

return baseclass.extend({
	asList: function(res) {
		if (Array.isArray(res)) return res;
		if (res && Array.isArray(res.items)) return res.items;
		throw new Error((res && res.error) || 'Invalid list response from daemon');
	},
	call: function(method, path, body) {
		var payload = (body === undefined || body === null) ? '' :
			(typeof body === 'string' ? body : JSON.stringify(body));
		return callRaw(method, path, payload).then(function(res) {
			if (res === null || res === undefined || typeof res !== 'object')
				return Promise.reject(new Error('Invalid or empty response from daemon'));
			if (Array.isArray(res.items) && Object.keys(res).length === 1)
				return res.items;
			return res;
		});
	},
	get: function(path) {
		return callReadRaw(path).then(function(res) {
			if (res === null || res === undefined || typeof res !== 'object')
				return Promise.reject(new Error('Invalid or empty response from daemon'));
			if (Array.isArray(res.items) && Object.keys(res).length === 1)
				return res.items;
			if (!Array.isArray(res) && (res.ok === false || (typeof res.error === 'string' && res.error.length > 0)))
				return Promise.reject(new Error(res.error || 'Failed to load data'));
			return res;
		});
	},
	post: function(path, body) { return this.call('POST', path, body); },
	put: function(path, body) {
		return this.call('PUT', path, body).then(function(res) {
			if (res && (res.ok === false || res.error))
				return Promise.reject(new Error(res.error || 'Save failed'));
			return res;
		});
	},
	del: function(path) {
		return this.call('DELETE', path, '').then(function(res) {
			if (res && (res.ok === false || res.error))
				return Promise.reject(new Error(res.error || 'Delete failed'));
			return res;
		});
	},
	translateMsg: function(msg) {
		if (!msg) return '';
		return String(msg).split(' | ').map(function(part) {
			var p = part.trim();
			var translated = _(p);
			if (translated !== p) return translated;
			for (var i = 0; i < BACKEND_MESSAGES.length; i++) {
				if (p === BACKEND_MESSAGES[i]) return _(BACKEND_MESSAGES[i]);
			}
			return p;
		}).join(' | ');
	},
	errText: function(err) {
		if (!err) return _('Request failed');
		var s = (typeof err === 'string') ? err : (err.message || err.error || String(err));
		if (/timeout|timed out/i.test(s))
			return _('Request timed out. If proxy is off, please select a GitHub mirror first.');
		return this.translateMsg(s);
	},
	buildGhProxyControl: function(currentUrl) {
		var val = (currentUrl || '').trim();
		var known = GH_PROXY_PRESETS.filter(function(p) { return p[0] !== 'custom'; }).map(function(p) { return p[0]; });
		var initPreset = known.indexOf(val) >= 0 ? val : 'custom';

		var sel = E('select', { 'class': 'cbi-input-select', 'style': 'margin-right:6px;' },
			GH_PROXY_PRESETS.map(function(p) {
				var label = (p[0] === '' || p[0] === 'custom') ? _(p[1]) : p[1];
				return E('option', { 'value': p[0], 'selected': initPreset === p[0] ? 'selected' : null }, label);
			})
		);
		var customIn = E('input', {
			'class': 'cbi-input-text',
			'value': val,
			'placeholder': 'https://gh-proxy.org',
			'style': initPreset === 'custom' ? 'min-width:240px;' : 'display:none;min-width:240px;'
		});
		sel.addEventListener('change', function() {
			if (sel.value === 'custom') {
				customIn.style.display = '';
				customIn.focus();
			} else {
				customIn.style.display = 'none';
				customIn.value = sel.value;
			}
		});
		return {
			el: E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;' }, [ sel, customIn ]),
			getValue: function() {
				return (sel.value === 'custom' ? customIn.value : sel.value).trim();
			}
		};
	},
	fmtMem: function(kb) {
		if (!kb) return '0 MB';
		return (kb / 1024).toFixed(2) + ' MB';
	},
	notify: function(ui, msg, type, autoCloseMs) {
		var kind = type || 'info';
		var el = ui.addNotification(null, E('p', {}, msg), kind);
		if (!el) return null;
		var closeEl = function() {
			if (el && el.parentNode) el.parentNode.removeChild(el);
		};
		var btn = el.querySelector('button');
		if (btn) {
			btn.className = 'btn cbi-button cbi-button-apply';
			btn.addEventListener('click', closeEl);
		}
		var delay = autoCloseMs !== undefined ? autoCloseMs : (kind === 'info' ? 4000 : 0);
		if (delay > 0) window.setTimeout(closeEl, delay);
		return el;
	}
});
