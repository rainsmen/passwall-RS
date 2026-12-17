'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

return view.extend({
	load: function() {
		return api.get('/api/v1/subscriptions');
	},

	render: function(rawSubs) {
		var subs = api.asList(rawSubs);

		var rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Remark')),
				E('th', { 'class': 'th' }, _('URL')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		];

		subs.forEach(function(s, idx) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, s.remark || s.id),
				E('td', { 'class': 'td', 'style': 'word-break:break-all;' }, s.url || ''),
				E('td', { 'class': 'td' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'margin-right:4px;', 'click': function() {
						ui.showModal(_('Syncing...'), [ E('p', { 'class': 'spinning' }, _('Fetching subscription...')) ]);
						api.post('/api/v1/subscriptions/sync', { id: s.id }).then(function(r) {
							ui.hideModal();
							ui.addNotification(null, E('p', {}, _('Synced %d nodes.').format((r && r.synced_nodes) || 0)), 'info');
						}).catch(function(err) {
							ui.hideModal();
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Sync')),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						subs.splice(idx, 1);
						api.put('/api/v1/subscriptions', subs).then(function() { window.location.reload(); }).catch(function(err) {
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Delete'))
				])
			]));
		});

		var addBtn = E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function() {
			var remarkIn = E('input', { 'class': 'cbi-input-text', 'placeholder': 'MySub' });
			var urlIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'placeholder': 'https://...' });
			ui.showModal(_('Add Subscription'), [
				E('p', {}, [ E('label', {}, _('Remark')), E('br'), remarkIn ]),
				E('p', {}, [ E('label', {}, _('URL')), E('br'), urlIn ]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					' ',
					E('button', { 'class': 'btn cbi-button-apply', 'click': function() {
						subs.push({ id: 'sub_' + Date.now(), remark: remarkIn.value || 'sub', url: urlIn.value });
						api.put('/api/v1/subscriptions', subs).then(function() { ui.hideModal(); window.location.reload(); }).catch(function(err) {
							ui.hideModal();
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Save'))
				])
			]);
		} }, _('Add Subscription'));

		var syncAllBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
			ui.showModal(_('Syncing All...'), [ E('p', { 'class': 'spinning' }, _('Fetching subscriptions...')) ]);
			api.post('/api/v1/subscriptions/sync', {}).then(function(r) {
				ui.hideModal();
				ui.addNotification(null, E('p', {}, _('Synced %d nodes.').format((r && r.synced_nodes) || 0)), 'info');
			}).catch(function(err) {
				ui.hideModal();
				ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
			});
		} }, _('Sync All'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Subscriptions')),
			E('div', { 'style': 'display:flex;gap:.5rem;margin-bottom:1rem;' }, [ addBtn, syncAllBtn ]),
			E('div', { 'class': 'cbi-section' }, [ E('table', { 'class': 'table' }, rows) ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
