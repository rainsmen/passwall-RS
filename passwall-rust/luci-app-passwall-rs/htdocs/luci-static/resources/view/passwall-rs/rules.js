'use strict';
'require view';
'require ui';
'require view.passwall-rs.api as api';

return view.extend({
	load: function() {
		return api.get('/api/v1/shunt-rules');
	},

	render: function(rules) {
		rules = Array.isArray(rules) ? rules : [];

		var updateBar = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:1rem;' },
			['gfwlist', 'chnroute', 'chnroute6', 'chnlist', 'geoip', 'geosite'].map(function(t) {
				return E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() {
					ui.showModal(_('Updating %s').format(t), [ E('p', { 'class': 'spinning' }, _('Downloading...')) ]);
					api.post('/api/v1/rules/update', { target: t }).then(function(r) {
						ui.hideModal();
						if (r && r.ok) ui.addNotification(null, E('p', {}, _('Updated: ') + r.path), 'info');
						else ui.addNotification(null, E('p', {}, (r && r.error) || _('Update failed')), 'danger');
					});
				} }, _('Update ') + t);
			})
		);

		var rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('ID')),
				E('th', { 'class': 'th' }, _('Remarks')),
				E('th', { 'class': 'th' }, _('Domains')),
				E('th', { 'class': 'th' }, _('IPs'))
			])
		];
		rules.forEach(function(r) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, r.id),
				E('td', { 'class': 'td' }, r.remarks || r.id),
				E('td', { 'class': 'td' }, String((r.domain_list || []).length)),
				E('td', { 'class': 'td' }, String((r.ip_list || []).length))
			]));
		});

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Shunt Rules & Rule Lists')),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Update Rule Files')), updateBar ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Shunt Rules') + ' (' + rules.length + ')'), E('table', { 'class': 'table' }, rows) ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
