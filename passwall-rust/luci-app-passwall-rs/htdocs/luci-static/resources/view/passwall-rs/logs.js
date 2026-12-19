'use strict';
'require view';
'require view.passwall-rs.client as api';

return view.extend({
	load: function() {
		return api.get('/api/v1/logs');
	},

	render: function(data) {
		var pre = E('pre', { 'style': 'max-height:480px;overflow:auto;padding:10px;background:#111;color:#eee;font-size:12px;' },
			(data && data.logs) || _('No logs yet.'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Runtime Logs')),
			E('div', { 'style': 'display:flex;gap:.5rem;margin-bottom:1rem;' }, [
				E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() {
					api.get('/api/v1/logs').then(function(r) {
						pre.textContent = (r && r.logs) || _('No logs yet.');
					}).catch(function(err) {
						pre.textContent = _('Failed to load logs: ') + api.errText(err);
					});
				} }, _('Refresh')),
				E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
					api.del('/api/v1/logs').then(function() {
						pre.textContent = _('No logs yet.');
					}).catch(function() {});
				} }, _('Clear Logs'))
			]),
			E('div', { 'class': 'cbi-section' }, [ pre ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
