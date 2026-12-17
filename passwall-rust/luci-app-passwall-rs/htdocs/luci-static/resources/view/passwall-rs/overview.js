'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

var PRESETS = {
	chn_whitelist: { chn_list: 'direct', use_gfw_list: true, tcp_proxy_mode: 'proxy', udp_proxy_mode: 'proxy' },
	gfw: { chn_list: '0', use_gfw_list: true, tcp_proxy_mode: 'disable', udp_proxy_mode: 'disable' },
	global: { chn_list: '0', use_gfw_list: false, tcp_proxy_mode: 'proxy', udp_proxy_mode: 'proxy' },
	return_chn: { chn_list: 'proxy', use_gfw_list: false, tcp_proxy_mode: 'disable', udp_proxy_mode: 'disable' }
};

function detectPreset(p) {
	var chn = p.chn_list || 'direct';
	var gfw = p.use_gfw_list !== false;
	var tcp = p.tcp_proxy_mode || 'proxy';
	var udp = p.udp_proxy_mode || 'proxy';
	for (var k in PRESETS) {
		var t = PRESETS[k];
		if (t.chn_list === chn && t.use_gfw_list === gfw && t.tcp_proxy_mode === tcp && t.udp_proxy_mode === udp)
			return k;
	}
	return 'custom';
}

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
		var nodes = api.asList(data[2]);
		cfg.dns = cfg.dns || {};
		cfg.forwarding = cfg.forwarding || {};
		cfg.proxy = cfg.proxy || {};
		cfg.logging = cfg.logging || {};

		var conflictBanner = '';
		if (status.conflicts && status.conflicts.has_conflict) {
			conflictBanner = E('div', { 'class': 'alert-message warning', 'style': 'margin-bottom:1rem;' }, [
				E('strong', {}, _('Conflict Detected: ')),
				E('span', {}, (status.conflicts.conflicts || []).map(function(c) { return api.translateMsg(c); }).join(' | '))
			]);
		}

		var procsText = (status.processes || []).map(function(p) {
			return p.name + ' (PID ' + p.pid + ', ' + api.fmtMem(p.rss_kb) + ')';
		}).join(' | ') || _('None');

		// Connectivity badges (Baidu / Google / GitHub / YouTube)
		var siteDefs = [
			{ id: 'baidu', label: _('Baidu') },
			{ id: 'google', label: 'Google' },
			{ id: 'github', label: 'GitHub' },
			{ id: 'youtube', label: 'YouTube' }
		];
		var badgeMap = {};

		function updateBadge(id, state, text) {
			var b = badgeMap[id];
			if (!b) return;
			var color = '#888';
			var bg = 'rgba(128,128,128,.12)';
			if (state === 'ok') { color = '#28a745'; bg = 'rgba(40,167,69,.14)'; }
			else if (state === 'fail') { color = '#dc3545'; bg = 'rgba(220,53,69,.14)'; }
			else if (state === 'loading') { color = '#d9822b'; bg = 'rgba(217,130,43,.14)'; }
			b.pill.style.borderColor = color;
			b.pill.style.background = bg;
			b.dot.style.background = color;
			b.val.textContent = text;
		}

		function runSiteCheck(onlyId) {
			siteDefs.forEach(function(s) {
				if (!onlyId || onlyId === s.id) updateBadge(s.id, 'loading', _('Checking...'));
			});
			api.post('/api/v1/test/sites', onlyId ? { site: onlyId } : {}).then(function(r) {
				var list = (r && r.results) || [];
				list.forEach(function(item) {
					if (item.ok) updateBadge(item.id, 'ok', item.rtt_ms + ' ms');
					else updateBadge(item.id, 'fail', _('Unreachable'));
				});
			}).catch(function() {
				siteDefs.forEach(function(s) {
					if (!onlyId || onlyId === s.id) updateBadge(s.id, 'fail', _('Failed'));
				});
			});
		}

		var siteBadges = siteDefs.map(function(s) {
			var dot = E('span', { 'style': 'display:inline-block;width:8px;height:8px;border-radius:50%;background:#888;margin-right:6px;' });
			var val = E('span', { 'style': 'margin-left:6px;font-weight:600;' }, _('Click to test'));
			var pill = E('a', {
				'href': 'javascript:void(0)',
				'title': _('Click to re-test'),
				'style': 'display:inline-flex;align-items:center;padding:4px 10px;border-radius:14px;border:1px solid #888;background:rgba(128,128,128,.12);text-decoration:none;color:inherit;font-size:12px;',
				'click': function() { runSiteCheck(s.id); }
			}, [ dot, E('span', {}, s.label), val ]);
			badgeMap[s.id] = { pill: pill, dot: dot, val: val };
			return pill;
		});

		var checkAllSitesBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'padding:3px 10px;font-size:12px;',
			'click': function() { runSiteCheck(null); }
		}, _('Check Connectivity'));

		var connBar = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;' }, siteBadges.concat([ checkAllSitesBtn ]));

		var statusTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '25%' }, _('Status')),
				E('td', { 'class': 'td left' }, status.running
					? E('span', { 'style': 'color:#28a745;font-weight:bold;' }, _('Running') + ' (' + (status.active_core || '') + ')')
					: E('span', { 'style': 'color:#dc3545;font-weight:bold;' }, _('Stopped')))
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Connectivity Check')),
				E('td', { 'class': 'td left' }, connBar)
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
			E('option', { 'value': 'tproxy', 'selected': cfg.forwarding.tcp_proxy_way === 'tproxy' ? 'selected' : null }, 'TProxy (' + _('Recommended for Tachyon') + ')'),
			E('option', { 'value': 'redirect', 'selected': cfg.forwarding.tcp_proxy_way === 'redirect' ? 'selected' : null }, 'Redirect')
		]);

		var curPreset = detectPreset(cfg.proxy);
		var presetSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-proxy-preset' }, [
			['chn_whitelist', _('Bypass China Mainland (Recommended)')],
			['gfw', _('GFW List Only')],
			['global', _('Global Proxy')],
			['return_chn', _('Return to China (Proxy China List Only)')],
			['custom', _('Custom Combination')]
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': curPreset === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var chnListSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-chn-list' }, [
			['direct', _('Direct Connection')],
			['proxy', _('Proxy')],
			['0', _('Disable')]
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': (cfg.proxy.chn_list || 'direct') === pair[0] ? 'selected' : null }, pair[1]);
		}));
		var gfwCb = E('input', { 'type': 'checkbox', 'id': 'pw-use-gfw', 'checked': cfg.proxy.use_gfw_list !== false ? 'checked' : null });
		var tcpModeSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-tcp-mode' }, [
			['proxy', _('Proxy')],
			['disable', _('No Proxy')]
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': (cfg.proxy.tcp_proxy_mode || 'proxy') === pair[0] ? 'selected' : null }, pair[1]);
		}));
		var udpModeSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-udp-mode' }, [
			['proxy', _('Proxy')],
			['disable', _('No Proxy')]
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': (cfg.proxy.udp_proxy_mode || 'proxy') === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var showDetail = (curPreset === 'custom');
		var detailRows = [
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('China List')), E('td', { 'class': 'td left' }, chnListSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Use GFW List')), E('td', { 'class': 'td left' }, gfwCb) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('TCP Default Proxy Mode')), E('td', { 'class': 'td left' }, tcpModeSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('UDP Default Proxy Mode')), E('td', { 'class': 'td left' }, udpModeSel) ])
		];
		function applyDetailVis() {
			detailRows.forEach(function(tr) { tr.style.display = showDetail ? '' : 'none'; });
		}
		var toggleDetailLink = E('a', {
			'href': 'javascript:void(0)',
			'style': 'margin-left:10px;font-size:12px;',
			'click': function() {
				showDetail = !showDetail;
				toggleDetailLink.textContent = showDetail ? _('Hide detail options') : _('Show detail options');
				applyDetailVis();
			}
		}, showDetail ? _('Hide detail options') : _('Show detail options'));
		applyDetailVis();

		presetSel.addEventListener('change', function() {
			var p = PRESETS[presetSel.value];
			if (p) {
				chnListSel.value = p.chn_list;
				gfwCb.checked = p.use_gfw_list;
				tcpModeSel.value = p.tcp_proxy_mode;
				udpModeSel.value = p.udp_proxy_mode;
			} else if (presetSel.value === 'custom') {
				showDetail = true;
				toggleDetailLink.textContent = _('Hide detail options');
				applyDetailVis();
			}
		});
		function syncPresetFromFields() {
			presetSel.value = detectPreset({
				chn_list: chnListSel.value,
				use_gfw_list: gfwCb.checked,
				tcp_proxy_mode: tcpModeSel.value,
				udp_proxy_mode: udpModeSel.value
			});
		}
		chnListSel.addEventListener('change', syncPresetFromFields);
		gfwCb.addEventListener('change', syncPresetFromFields);
		tcpModeSel.addEventListener('change', syncPresetFromFields);
		udpModeSel.addEventListener('change', syncPresetFromFields);

		var dnsShuntSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-dns-shunt' }, [
			E('option', { 'value': 'chinadns-ng', 'selected': (cfg.dns.shunt || 'chinadns-ng') === 'chinadns-ng' ? 'selected' : null }, _('ChinaDNS-NG (Recommended)')),
			E('option', { 'value': 'dnsmasq', 'selected': cfg.dns.shunt === 'dnsmasq' ? 'selected' : null }, 'Dnsmasq')
		]);

		var chinadnsTagSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-chinadns-tag' }, [
			['none', _('Smart (Reject no-IP reply from Direct DNS)')],
			['none_noip', _('Smart (Accept no-IP reply from Direct DNS)')],
			['gfw', _('Default Remote DNS (GFW)')],
			['chn', _('Default Direct DNS (CHN)')]
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': (cfg.dns.chinadns_default_tag || 'none') === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var directDnsInput = E('input', { 'class': 'cbi-input-text', 'id': 'pw-direct-dns', 'value': cfg.dns.direct_dns || '223.5.5.5', 'placeholder': '223.5.5.5' });

		var dnsModeSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-dns-mode' }, [
			['tachyon', 'Tachyon'],
			['sing-box', 'Sing-Box'],
			['xray', 'Xray']
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': cfg.dns.mode === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var dnsProtoSel = E('select', { 'class': 'cbi-input-select', 'id': 'pw-dns-proto' }, [
			['doh', 'DoH'], ['http3', 'DoH3'], ['tls', 'DoT'], ['quic', 'DoQ'], ['tcp', 'TCP'], ['udp', 'UDP']
		].map(function(pair) {
			return E('option', { 'value': pair[0], 'selected': cfg.dns.remote_protocol === pair[0] ? 'selected' : null }, pair[1]);
		}));

		var dohInput = E('input', { 'class': 'cbi-input-text', 'id': 'pw-dns-doh', 'value': cfg.dns.remote_dns_doh || 'https://1.1.1.1/dns-query' });
		var remoteDnsInput = E('input', { 'class': 'cbi-input-text', 'id': 'pw-remote-dns', 'value': cfg.dns.remote_dns || '1.1.1.1', 'placeholder': '1.1.1.1' });
		var fakeCb = E('input', { 'type': 'checkbox', 'id': 'pw-dns-fake', 'checked': cfg.dns.remote_fakedns ? 'checked' : null });
		var filterIpv6Cb = E('input', { 'type': 'checkbox', 'id': 'pw-filter-ipv6', 'checked': cfg.dns.filter_proxy_ipv6 ? 'checked' : null });
		var logChinadnsCb = E('input', { 'type': 'checkbox', 'id': 'pw-log-chinadns', 'checked': cfg.logging.log_chinadns_ng ? 'checked' : null });
		var enableCb = E('input', { 'type': 'checkbox', 'id': 'pw-enabled', 'checked': cfg.enabled ? 'checked' : null });

		function doAction(endpoint, label) {
			ui.showModal(label, [ E('p', { 'class': 'spinning' }, _('Executing...')) ]);
			return api.post(endpoint, {}).then(function(res) {
				ui.hideModal();
				if (res && res.error) {
					ui.addNotification(null, E('p', {}, api.translateMsg(res.error)), 'danger');
				} else {
					window.location.reload();
				}
			}).catch(function(err) {
				ui.hideModal();
				ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
			});
		}

		function saveConfig() {
			cfg.enabled = enableCb.checked;
			cfg.node = nodeSel.value || null;
			cfg.forwarding.tcp_proxy_way = waySel.value;
			cfg.dns.shunt = dnsShuntSel.value;
			cfg.dns.chinadns_default_tag = chinadnsTagSel.value;
			cfg.dns.direct_dns = directDnsInput.value || '223.5.5.5';
			cfg.dns.mode = dnsModeSel.value;
			cfg.dns.remote_protocol = dnsProtoSel.value;
			cfg.dns.remote_dns = remoteDnsInput.value || '1.1.1.1';
			cfg.dns.remote_dns_doh = dohInput.value;
			cfg.dns.remote_fakedns = fakeCb.checked;
			cfg.dns.filter_proxy_ipv6 = filterIpv6Cb.checked;
			cfg.logging.log_chinadns_ng = logChinadnsCb.checked;
			cfg.proxy.preset = presetSel.value;
			cfg.proxy.chn_list = chnListSel.value;
			cfg.proxy.use_gfw_list = gfwCb.checked;
			cfg.proxy.tcp_proxy_mode = tcpModeSel.value;
			cfg.proxy.udp_proxy_mode = udpModeSel.value;
			return api.put('/api/v1/config', cfg).then(function(res) {
				if (res && res.error) {
					ui.addNotification(null, E('p', {}, api.translateMsg(res.error)), 'danger');
				} else {
					ui.addNotification(null, E('p', {}, _('Configuration saved.')), 'info');
				}
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
			});
		}

		var actions = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin:1rem 0;' }, [
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() { saveConfig().then(function() { return doAction('/api/v1/service/start', _('Starting...')); }); } }, _('Save & Start')),
			E('button', { 'class': 'btn cbi-button cbi-button-save', 'click': function() { saveConfig(); } }, _('Save Only')),
			E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() { return doAction('/api/v1/service/reload', _('Reloading...')); } }, _('Reload')),
			E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() { return doAction('/api/v1/service/stop', _('Stopping...')); } }, _('Stop')),
			E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'click': function() {
				return api.post('/api/v1/import-uci', { path: '/etc/config/passwall' }).then(function(res) {
					if (res && res.ok) {
						ui.addNotification(null, E('p', {}, _('Imported %d nodes and %d shunt rules from /etc/config/passwall.').format(res.nodes || 0, res.shunt_rules || 0)), 'info');
						window.location.reload();
					} else {
						ui.addNotification(null, E('p', {}, (res && api.translateMsg(res.error)) || _('Import failed')), 'danger');
					}
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
				});
			} }, _('Import from PassWall UCI'))
		]);

		var basicRows = [
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '25%' }, _('Auto-start on Boot')), E('td', { 'class': 'td left' }, enableCb) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Active Proxy Node')), E('td', { 'class': 'td left' }, nodeSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('TCP Proxy Way')), E('td', { 'class': 'td left' }, waySel) ]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Proxy Mode Preset')),
				E('td', { 'class': 'td left' }, [
					presetSel,
					toggleDetailLink,
					E('div', { 'style': 'font-size:12px;opacity:.75;margin-top:4px;' }, _('Preset automatically sets China List, GFW List, and TCP/UDP default modes (no conflict).'))
				])
			])
		].concat(detailRows);

		var basicTable = E('table', { 'class': 'table' }, basicRows);

		var dnsTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '25%' }, _('DNS Shunt')), E('td', { 'class': 'td left' }, dnsShuntSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('ChinaDNS-NG Default DNS')), E('td', { 'class': 'td left' }, chinadnsTagSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Direct DNS')), E('td', { 'class': 'td left' }, directDnsInput) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('DNS Core Mode')), E('td', { 'class': 'td left' }, dnsModeSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Remote DNS Protocol')), E('td', { 'class': 'td left' }, dnsProtoSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Remote DNS (TCP/UDP/DoT/DoQ)')), E('td', { 'class': 'td left' }, remoteDnsInput) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Remote DNS DoH')), E('td', { 'class': 'td left' }, dohInput) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'FakeDNS'), E('td', { 'class': 'td left' }, fakeCb) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Filter Proxy Host IPv6')), E('td', { 'class': 'td left' }, filterIpv6Cb) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Enable ChinaDNS-NG Log')), E('td', { 'class': 'td left' }, logChinadnsCb) ])
		]);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'PassWall Rust'),
			conflictBanner,
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Runtime Status')), statusTable, actions ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Basic Settings')), basicTable ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('DNS & ChinaDNS-NG Settings')), dnsTable ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
