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

		var showSyncResult = function(r) {
			if (!r) {
				api.notify(ui, _('Subscription sync failed.'), 'danger');
				return;
			}
			var staleCnt = r.stale_count || 0;
			var okCnt = r.succeeded_count || 0;
			var unchCnt = r.unchanged_count || 0;
			var failCnt = r.failed_count != null ? r.failed_count : (r.failed || 0);
			var staleDetails = (r.results || []).filter(function(item) {
				return item && item.status === 'stale';
			}).map(function(item) {
				return (item.remark || item.id) + ': ' + api.translateMsg(item.error || 'stale');
			});

			if (r.ok === false || (typeof r.error === 'string' && r.error.length > 0)) {
				var msg = r.error ? api.translateMsg(r.error) : _('Subscription sync failed.');
				if (failCnt === 0 && staleCnt > 0) {
					api.notify(ui, _('Sync skipped (%d stale): ').format(staleCnt) + msg, 'warning');
				} else if (r.synced_nodes > 0) {
					api.notify(ui, _('Synced %d nodes, with errors: ').format(r.synced_nodes) + msg, 'danger');
				} else {
					api.notify(ui, msg, 'danger');
				}
				return;
			}

			if (staleCnt > 0) {
				api.notify(
					ui,
					_('Synced %d nodes (%d updated, %d unchanged, %d skipped as stale): ').format(
						r.synced_nodes || 0, okCnt, unchCnt, staleCnt
					) + staleDetails.join(' | '),
					'warning'
				);
			} else if (okCnt === 0 && unchCnt > 0) {
				api.notify(ui, _('Subscriptions up to date (%d nodes unchanged).').format(r.synced_nodes || 0), 'info');
			} else {
				api.notify(ui, _('Synced %d nodes.').format(r.synced_nodes || 0), 'info');
			}
		};

		subs.forEach(function(s, idx) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, s.remark || s.id),
				E('td', { 'class': 'td', 'style': 'word-break:break-all;' }, s.url || ''),
				E('td', { 'class': 'td' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'margin-right:4px;', 'click': function() {
						ui.showModal(_('Syncing...'), [ E('p', { 'class': 'spinning' }, _('Fetching subscription...')) ]);
						api.post('/api/v1/subscriptions/sync', { id: s.id }).then(function(r) {
							ui.hideModal();
							showSyncResult(r);
						}).catch(function(err) {
							ui.hideModal();
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Sync')),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						subs.splice(idx, 1);
						api.put('/api/v1/subscriptions', subs).then(function() { window.location.reload(); }).catch(function(err) {
							api.notify(ui, api.errText(err), 'danger');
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
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Save'))
				])
			]);
		} }, _('Add Subscription'));

		var syncAllBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
			ui.showModal(_('Syncing All...'), [ E('p', { 'class': 'spinning' }, _('Fetching subscriptions...')) ]);
			api.post('/api/v1/subscriptions/sync', {}).then(function(r) {
				ui.hideModal();
				showSyncResult(r);
			}).catch(function(err) {
				ui.hideModal();
				api.notify(ui, api.errText(err), 'danger');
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
