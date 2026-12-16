'use strict';
'require view';
'require ui';
'require view.passwall-rs.api as api';

return view.extend({
	load: function() {
		return Promise.all([
			api.get('/api/v1/status'),
			api.get('/api/v1/config'),
			api.get('/api/v1/nodes')
		]);
	},

	render: function(data) {
		var status = data[0] || {};
		var cfg = data[1] || {};
		var nodes = Array.isArray(data[2]) ? data[2] : [];

		var conflictBanner = '';
		if (status.conflicts && status.conflicts.has_conflict) {
			conflictBanner = E('div', { 'class': 'alert-message warning', 'style': 'margin-bottom:1rem;' }, [
				E('strong', {}, _('Conflict Detected: ')),
				E('span', {}, (status.conflicts.conflicts || []).join(' | '))
			]);
		}

		var procsText = (status.processes || []).map(function(p) {
			return p.name + ' (PID ' + p.pid + ', ' + api.fmtMem(p.rss_kb) + ')';
		}).join(' | ') || _('None');

		var statusTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '25%' }, _('Status')),
				E('td', { 'class': 'td left' }, status.running
					? E('span', { 'style': 'color:#28a745;font-weight:bold;' }, _('Running') + ' (' + (status.active_core || '') + ')')
					: E('span', { 'style': 'color:#dc3545;font-weight:bold;' }, _('Stopped')))
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Daemon Version / Memory')),
				E('td', { 'class': 'td left' }, 'passwall-rs ' + (status.version || '-') + ' | PID ' + (status.daemon_pid || '-') + ' | VmRSS ' + api.fmtMem(status.daemon_rss_kb))
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Last Reload Time')),
				E('td', { 'class': 'td left' }, status.reload_ms != null ? (status.reload_ms + ' ms') : '-')
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Managed Processes')),
				E('td', { 'class': 'td left' }, procsText)
			])
		]);

		var nodeSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-node-sel' }, [
			E('option', { 'value': '' }, _('-- Select Node --'))
		].concat(nodes.map(function(n) {
			var label = '[' + n.core_type + ' ' + n.protocol + '] ' + (n.remarks || n.id);
			return E('option', { 'value': n.id, 'selected': cfg.node === n.id ? 'selected' : null }, label);
		})));

		var waySel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-tcp-way' }, [
			E('option', { 'value': 'tproxy', 'selected': cfg.forwarding && cfg.forwarding.tcp_proxy_way === 'tproxy' ? 'selected' : null }, 'TProxy (' + _('Recommended for Tachyon') + ')'),
			E('option', { 'value': 'redirect', 'selected': cfg.forwarding && cfg.forwarding.tcp_proxy_way === 'redirect' ? 'selected' : null }, 'Redirect')
		]);

		var dnsModeSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-dns-mode' }, [
			['tachyon', 'Tachyon'],
			['sing-box', 'Sing-Box'],
			['xray', 'Xray']
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': cfg.dns && cfg.dns.mode === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var dnsProtoSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-dns-proto' }, [
			['doh', 'DoH'], ['http3', 'DoH3'], ['tls', 'DoT'], ['quic', 'DoQ'], ['tcp', 'TCP'], ['udp', 'UDP']
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': cfg.dns && cfg.dns.remote_protocol === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var dohInput = E('input', { 'class': 'cbi-input-text', 'id': 'pw-dns-doh', 'value': (cfg.dns && cfg.dns.remote_dns_doh) || 'https://1.1.1.1/dns-query' });
		var fakeCb = E('input', { 'type': 'checkbox', 'id': 'pw-dns-fake', 'checked': cfg.dns && cfg.dns.remote_fakedns ? 'checked' : null });
		var enableCb = E('input', { 'type': 'checkbox', 'id': 'pw-enabled', 'checked': cfg.enabled ? 'checked' : null });

		function doAction(endpoint, label) {
			ui.showModal(label, [ E('p', { 'class': 'spinning' }, _('Executing...')) ]);
			return api.post(endpoint, {}).then(function(res) {
				ui.hideModal();
				if (res && res.error) {
					ui.addNotification(null, E('p', {}, res.error), 'danger');
				} else {
					window.location.reload();
				}
			});
		}

		function saveConfig() {
			cfg.enabled = enableCb.checked;
			cfg.node = nodeSel.value || null;
			cfg.forwarding = cfg.forwarding || {};
			cfg.forwarding.tcp_proxy_way = waySel.value;
			cfg.dns = cfg.dns || {};
			cfg.dns.mode = dnsModeSel.value;
			cfg.dns.remote_protocol = dnsProtoSel.value;
			cfg.dns.remote_dns_doh = dohInput.value;
			cfg.dns.remote_fakedns = fakeCb.checked;
			return api.put('/api/v1/config', cfg).then(function(res) {
				if (res && res.error) {
					ui.addNotification(null, E('p', {}, res.error), 'danger');
				} else {
					ui.addNotification(null, E('p', {}, _('Configuration saved.')), 'info');
				}
			});
		}

		var actions = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin:1rem 0;' }, [
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() { saveConfig().then(function() { return doAction('/api/v1/service/start', _('Starting...')); }); } }, _('Save & Start')),
			E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() { return doAction('/api/v1/service/reload', _('Reloading...')); } }, _('Reload')),
			E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() { return doAction('/api/v1/service/stop', _('Stopping...')); } }, _('Stop')),
			E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'click': function() {
				return api.post('/api/v1/import-uci', { path: '/etc/config/passwall' }).then(function(res) {
					if (res && res.ok) {
						ui.addNotification(null, E('p', {}, _('Imported %d nodes and %d shunt rules from /etc/config/passwall.').format(res.nodes || 0, res.shunt_rules || 0)), 'info');
						window.location.reload();
					} else {
						ui.addNotification(null, E('p', {}, (res && res.error) || _('Import failed')), 'danger');
					}
				});
			} }, _('Import from PassWall UCI'))
		]);

		var formTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '25%' }, _('Auto-start on Boot')), E('td', { 'class': 'td left' }, enableCb) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Active Proxy Node')), E('td', { 'class': 'td left' }, nodeSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('TCP Proxy Way')), E('td', { 'class': 'td left' }, waySel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('DNS Core Mode')), E('td', { 'class': 'td left' }, dnsModeSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Remote DNS Protocol')), E('td', { 'class': 'td left' }, dnsProtoSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Remote DNS DoH')), E('td', { 'class': 'td left' }, dohInput) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'FakeDNS'), E('td', { 'class': 'td left' }, fakeCb) ])
		]);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'PassWall Rust'),
			conflictBanner,
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Runtime Status')), statusTable, actions ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Basic Settings')), formTable ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
