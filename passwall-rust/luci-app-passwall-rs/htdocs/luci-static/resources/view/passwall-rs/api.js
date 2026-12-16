'use strict';
'require baseclass';
'require rpc';

var callRaw = rpc.declare({
	object: 'luci.passwall-rs',
	method: 'api',
	params: [ 'method', 'path', 'body' ]
});

return baseclass.extend({
	call: function(method, path, body) {
		var payload = (body === undefined || body === null) ? '' :
			(typeof body === 'string' ? body : JSON.stringify(body));
		return callRaw(method, path, payload);
	},
	get: function(path) { return this.call('GET', path, ''); },
	post: function(path, body) { return this.call('POST', path, body); },
	put: function(path, body) { return this.call('PUT', path, body); },
	del: function(path) { return this.call('DELETE', path, ''); },
	fmtMem: function(kb) {
		if (!kb) return '0 MB';
		return (kb / 1024).toFixed(2) + ' MB';
	}
});
