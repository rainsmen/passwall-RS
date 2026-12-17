'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

return view.extend({
	load: function() {
		return Promise.all([
			api.get('/api/v1/nodes'),
			api.get('/api/v1/config')
		]);
	},

	render: function(data) {
		var nodes = api.asList(data[0]);
		var cfg = data[1] || {};
		var pingCells = {};
		var urlCells = {};

		var rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Remarks')),
				E('th', { 'class': 'th' }, _('Core / Protocol')),
				E('th', { 'class': 'th' }, _('Address')),
				E('th', { 'class': 'th' }, _('Group')),
				E('th', { 'class': 'th' }, _('TCP Ping')),
				E('th', { 'class': 'th' }, _('URL Test')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		];

		nodes.forEach(function(n) {
			var pCell = E('td', { 'class': 'td' }, '-');
			var uCell = E('td', { 'class': 'td' }, '-');
			pingCells[n.id] = pCell;
			urlCells[n.id] = uCell;
			var activeTag = cfg.node === n.id ? E('span', { 'style': 'color:#28a745;font-weight:bold;margin-left:6px;' }, '[' + _('Active') + ']') : '';

			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ n.remarks || n.id, activeTag ]),
				E('td', { 'class': 'td' }, (n.core_type || '') + ' / ' + (n.protocol || '')),
				E('td', { 'class': 'td' }, n.address ? (n.address + ':' + n.port) : '-'),
				E('td', { 'class': 'td' }, n.group || 'default'),
				pCell,
				uCell,
				E('td', { 'class': 'td' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'style': 'margin-right:4px;', 'click': function() {
						uCell.textContent = '...';
						api.post('/api/v1/test/url', { id: n.id }).then(function(r) {
							var res = r && r.result;
							uCell.textContent = (res && res.ok) ? (res.rtt_ms + ' ms') : ((res && res.error) || _('Failed'));
						}).catch(function(err) {
							uCell.textContent = api.errText(err);
						});
					} }, _('URL Test')),
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'margin-right:4px;', 'click': function() {
						cfg.node = n.id;
						api.put('/api/v1/config', cfg).then(function() { return api.post('/api/v1/service/reload', {}); }).then(function(r) {
							if (r && r.error) ui.addNotification(null, E('p', {}, api.translateMsg(r.error)), 'danger');
							else window.location.reload();
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Use')),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						api.del('/api/v1/nodes/' + encodeURIComponent(n.id)).then(function() { window.location.reload(); }).catch(function(err) {
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Delete'))
				])
			]));
		});

		var importBtn = E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function() {
			var ta = E('textarea', { 'rows': 8, 'style': 'width:100%;', 'placeholder': 'vless://...\nhy2://...\nwireguard://...\nmasque://...' });
			ui.showModal(_('Import Share Links'), [
				ta,
				E('div', { 'class': 'right', 'style': 'margin-top:.75rem;' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					' ',
					E('button', { 'class': 'btn cbi-button-apply', 'click': function() {
						api.post('/api/v1/nodes/import-uri', { links: ta.value, group: '' }).then(function(r) {
							ui.hideModal();
							if (r && r.ok) window.location.reload();
							else ui.addNotification(null, E('p', {}, (r && api.translateMsg(r.error)) || _('Import failed')), 'danger');
						}).catch(function(err) {
							ui.hideModal();
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Import'))
				])
			]);
		} }, _('Import Share Links'));

		var pingAllBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() {
			Object.keys(pingCells).forEach(function(k) { pingCells[k].textContent = '...'; });
			api.post('/api/v1/test/ping', {}).then(function(r) {
				(r && r.results || []).forEach(function(item) {
					var cell = pingCells[item.node_id];
					if (cell) cell.textContent = item.ok ? (item.rtt_ms + ' ms') : (item.error === 'timeout' ? _('Timeout') : (item.error || _('Failed')));
				});
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
			});
		} }, _('TCP Ping All'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Node List') + ' (' + nodes.length + ')'),
			E('div', { 'style': 'display:flex;gap:.5rem;margin-bottom:1rem;' }, [ importBtn, pingAllBtn ]),
			E('div', { 'class': 'cbi-section' }, [ E('table', { 'class': 'table' }, rows) ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
