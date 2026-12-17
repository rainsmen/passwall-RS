'use strict';
'require baseclass';
'require rpc';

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

return baseclass.extend({
	call: function(method, path, body) {
		var payload = (body === undefined || body === null) ? '' :
			(typeof body === 'string' ? body : JSON.stringify(body));
		return callRaw(method, path, payload).then(function(res) {
			if (res && Array.isArray(res.items) && Object.keys(res).length === 1)
				return res.items;
			return res;
		});
	},
	get: function(path) { return this.call('GET', path, ''); },
	post: function(path, body) { return this.call('POST', path, body); },
	put: function(path, body) { return this.call('PUT', path, body); },
	del: function(path) { return this.call('DELETE', path, ''); },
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
	fmtMem: function(kb) {
		if (!kb) return '0 MB';
		return (kb / 1024).toFixed(2) + ' MB';
	}
});
