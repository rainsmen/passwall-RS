'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

var ACL_MODES = [
	['disable', 'No Proxy (Direct)'],
	['global', 'Global Proxy'],
	['chn_whitelist', 'Bypass China Mainland'],
	['gfwlist', 'GFW List Only'],
	['default', 'Follow Global']
];

function modeLabel(m) {
	for (var i = 0; i < ACL_MODES.length; i++) {
		if (ACL_MODES[i][0] === m) return _(ACL_MODES[i][1]);
	}
	return m || _('Follow Global');
}

function splitLines(s) {
	return String(s || '').split(/\r?\n/).map(function(x) { return x.trim(); }).filter(function(x) { return x.length > 0; });
}

return view.extend({
	load: function() {
		return Promise.all([
			api.get('/api/v1/acls'),
			api.get('/api/v1/config'),
			api.get('/api/v1/lan-clients')
		]);
	},

	render: function(data) {
		var acls = api.asList(data[0]);
		var cfg = data[1] || {};
		var clients = api.asList(data[2]);

		var enableCb = E('input', { 'type': 'checkbox', 'checked': cfg.acl_enable ? 'checked' : null });

		function saveAll(reloadAfter) {
			cfg.acl_enable = enableCb.checked;
			// Save version-checked config first so a 409 conflict never half-commits acls.json
			var p = api.put('/api/v1/config', cfg).then(function(res) {
				if (res && res._rev) cfg._rev = res._rev;
				return api.put('/api/v1/acls', acls);
			});
			if (!reloadAfter) {
				return p.then(function() {
					api.notify(ui, _('Access control settings saved.'), 'info');
				}).catch(function(err) {
					api.notify(ui, api.errText(err), 'danger');
				});
			}
			ui.showModal(_('Reloading...'), [ E('p', { 'class': 'spinning' }, _('Executing...')) ]);
			return p.then(function() {
				return api.post('/api/v1/service/reload', {});
			}).then(function(r) {
				ui.hideModal();
				if (r && r.error) api.notify(ui, api.translateMsg(r.error), 'danger');
				else window.location.reload();
			}).catch(function(err) {
				ui.hideModal();
				api.notify(ui, api.errText(err), 'danger');
			});
		}

		function openAclModal(existing, idx) {
			var isEdit = existing != null;
			var r = existing || {
				id: '',
				enabled: true,
				remarks: '',
				sources: [],
				mode: 'disable',
				use_global_config: true
			};

			var enCb = E('input', { 'type': 'checkbox', 'checked': r.enabled !== false ? 'checked' : null });
			var remIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': r.remarks || '', 'placeholder': _('e.g. Living Room TV / Work Laptop') });
			var modeSel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;' },
				ACL_MODES.map(function(m) {
					return E('option', { 'value': m[0], 'selected': (r.mode || 'disable') === m[0] ? 'selected' : null }, _(m[1]));
				})
			);
			var srcTa = E('textarea', {
				'rows': 4,
				'style': 'width:100%;font-family:monospace;font-size:12px;',
				'placeholder': '192.168.1.50\n192.168.1.100/32\naa:bb:cc:dd:ee:ff'
			}, (r.sources || []).join('\n'));

			var clientSel = E('select', { 'class': 'cbi-input-select', 'style': 'max-width:300px;' }, [
				E('option', { 'value': '' }, _('-- Pick Online LAN Device --'))
			].concat(clients.map(function(c, ci) {
				var name = c.hostname ? (c.hostname + ' - ') : '';
				return E('option', { 'value': String(ci) }, name + c.ip + ' (' + c.mac + ')');
			})));

			function appendSource(val) {
				if (!val) return;
				var lines = splitLines(srcTa.value);
				if (lines.indexOf(val) === -1) lines.push(val);
				srcTa.value = lines.join('\n');
			}

			var pickerBar = E('div', { 'style': 'display:flex;gap:.4rem;flex-wrap:wrap;align-items:center;margin:.4rem 0;' }, [
				clientSel,
				E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button', 'click': function() {
					var c = clients[parseInt(clientSel.value, 10)];
					if (c) {
						appendSource(c.ip);
						if (!remIn.value.trim() && c.hostname) remIn.value = c.hostname;
					}
				} }, _('+ Add IP')),
				E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'type': 'button', 'click': function() {
					var c = clients[parseInt(clientSel.value, 10)];
					if (c) {
						appendSource(c.mac);
						if (!remIn.value.trim() && c.hostname) remIn.value = c.hostname;
					}
				} }, _('+ Add MAC'))
			]);

			ui.showModal(isEdit ? _('Edit ACL Rule') : _('Add ACL Rule'), [
				E('p', {}, [ E('label', {}, [ enCb, ' ', _('Enable') ]) ]),
				E('p', {}, [ E('label', {}, _('Remarks')), E('br'), remIn ]),
				E('p', {}, [ E('label', {}, _('Proxy Policy')), E('br'), modeSel ]),
				E('p', {}, [ E('label', {}, _('Online LAN Devices')), pickerBar ]),
				E('p', {}, [ E('label', {}, _('Device IP / CIDR / MAC (one per line)')), E('br'), srcTa ]),
				E('div', { 'class': 'right', 'style': 'margin-top:.75rem;' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					' ',
					E('button', { 'class': 'btn cbi-button-apply', 'click': function() {
						var sources = splitLines(srcTa.value);
						if (!sources.length) {
							api.notify(ui, _('Please specify at least one IP, CIDR, or MAC address.'), 'danger');
							return;
						}
						var item = {
							id: r.id || ('acl_' + Date.now()),
							enabled: enCb.checked,
							remarks: remIn.value.trim() || sources[0],
							sources: sources,
							mode: modeSel.value,
							use_global_config: true
						};
						if (isEdit) acls[idx] = item;
						else acls.push(item);
						api.put('/api/v1/acls', acls).then(function() {
							ui.hideModal();
							window.location.reload();
						}).catch(function(err) {
							ui.hideModal();
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Save'))
				])
			]);
		}

		var rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Enable')),
				E('th', { 'class': 'th' }, _('Remarks')),
				E('th', { 'class': 'th' }, _('Device IP / MAC')),
				E('th', { 'class': 'th' }, _('Proxy Policy')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		];

		acls.forEach(function(r, idx) {
			var rowCb = E('input', {
				'type': 'checkbox',
				'checked': r.enabled ? 'checked' : null,
				'change': function() {
					var prev = r.enabled;
					r.enabled = rowCb.checked;
					api.put('/api/v1/acls', acls).catch(function(err) {
						r.enabled = prev;
						rowCb.checked = prev;
						api.notify(ui, api.errText(err), 'danger');
					});
				}
			});
			var badgeColor = r.mode === 'disable' ? '#6c757d' : (r.mode === 'global' ? '#d9822b' : '#28a745');
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, rowCb),
				E('td', { 'class': 'td' }, r.remarks || r.id),
				E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, (r.sources || []).join(', ')),
				E('td', { 'class': 'td' }, E('span', { 'style': 'color:' + badgeColor + ';font-weight:bold;' }, modeLabel(r.mode))),
				E('td', { 'class': 'td' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'style': 'margin-right:4px;', 'click': function() { openAclModal(r, idx); } }, _('Edit')),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						acls.splice(idx, 1);
						api.put('/api/v1/acls', acls).then(function() { window.location.reload(); }).catch(function(err) {
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Delete'))
				])
			]));
		});

		var topBar = E('div', { 'style': 'display:flex;gap:.75rem;flex-wrap:wrap;align-items:center;margin-bottom:1rem;' }, [
			E('label', { 'style': 'font-weight:bold;' }, [ enableCb, ' ', _('Enable Access Control') ]),
			E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function() { openAclModal(null, -1); } }, _('Add ACL Rule')),
			E('button', { 'class': 'btn cbi-button cbi-button-save', 'click': function() { saveAll(false); } }, _('Save Only')),
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() { saveAll(true); } }, _('Save & Reload'))
		]);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Access Control') + ' (' + acls.length + ')'),
			E('p', { 'style': 'font-size:12px;opacity:.8;' }, _('Control proxy policies per LAN device by IP, CIDR, or MAC address (e.g. Global Proxy for a console/PC, No Proxy for a TV/NAS). Enforced directly in nftables with zero extra memory overhead.')),
			topBar,
			E('div', { 'class': 'cbi-section' }, [ E('table', { 'class': 'table' }, rows) ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
