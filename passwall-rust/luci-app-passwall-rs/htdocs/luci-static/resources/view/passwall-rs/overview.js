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

		// Connectivity cards with large inline SVG logos (PassWall-style status cards)
		var siteLogos = {
			baidu: '<svg width="26" height="26" viewBox="0 0 24 24" style="display:block;flex-shrink:0;" aria-hidden="true"><g fill="#2932E1"><ellipse cx="6.2" cy="8.8" rx="2.1" ry="2.8" transform="rotate(-14 6.2 8.8)"/><ellipse cx="10.4" cy="5.6" rx="2" ry="2.7" transform="rotate(-5 10.4 5.6)"/><ellipse cx="14.9" cy="5.8" rx="2" ry="2.7" transform="rotate(8 14.9 5.8)"/><ellipse cx="18.6" cy="9.4" rx="2.1" ry="2.8" transform="rotate(18 18.6 9.4)"/><path d="M12.2 10.2c-3.4 0-6.2 2.9-6.2 6.2 0 2.5 1.8 4.1 4.1 4.1 1 0 1.6-.3 2.1-.3.6 0 1.2.3 2.2.3 2.3 0 4-1.6 4-4.1 0-3.3-2.8-6.2-6.2-6.2z"/></g></svg>',
			google: '<svg width="26" height="26" viewBox="0 0 24 24" style="display:block;flex-shrink:0;" aria-hidden="true"><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/><path fill="#FBBC05" d="M5.84 14.09A6.97 6.97 0 0 1 5.49 12c0-.72.13-1.43.35-2.09V7.07H2.18A10.97 10.97 0 0 0 1 12c0 1.78.43 3.45 1.18 4.93l3.66-2.84z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/></svg>',
			github: '<svg width="26" height="26" viewBox="0 0 24 24" style="display:block;flex-shrink:0;" aria-hidden="true"><path fill="currentColor" d="M12 .5C5.65.5.5 5.65.5 12c0 5.09 3.29 9.4 7.86 10.92.58.11.79-.25.79-.55v-2.16c-3.2.7-3.87-1.36-3.87-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.71.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.8 1.19 1.83 1.19 3.09 0 4.42-2.69 5.39-5.26 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>',
			youtube: '<svg width="28" height="26" viewBox="0 0 24 24" style="display:block;flex-shrink:0;" aria-hidden="true"><path fill="#FF0000" d="M23.5 6.2a3.01 3.01 0 0 0-2.12-2.13C19.5 3.55 12 3.55 12 3.55s-7.5 0-9.38.52A3.01 3.01 0 0 0 .5 6.2C0 8.08 0 12 0 12s0 3.92.5 5.8a3.01 3.01 0 0 0 2.12 2.13c1.88.52 9.38.52 9.38.52s7.5 0 9.38-.52a3.01 3.01 0 0 0 2.12-2.13C24 15.92 24 12 24 12s0-3.92-.5-5.8z"/><path fill="#FFFFFF" d="M9.6 15.6V8.4l6.25 3.6-6.25 3.6z"/></svg>'
		};
		var siteDefs = [
			{ id: 'baidu', label: _('Baidu') },
			{ id: 'google', label: 'Google' },
			{ id: 'github', label: 'GitHub' },
			{ id: 'youtube', label: 'YouTube' }
		];
		var badgeMap = {};

		function updateBadge(id, state, text, tooltip) {
			var b = badgeMap[id];
			if (!b) return;
			var color = '#888';
			var bg = 'rgba(128,128,128,.08)';
			if (state === 'ok') { color = '#28a745'; bg = 'rgba(40,167,69,.10)'; }
			else if (state === 'fail') { color = '#dc3545'; bg = 'rgba(220,53,69,.10)'; }
			else if (state === 'loading') { color = '#d9822b'; bg = 'rgba(217,130,43,.10)'; }
			b.pill.style.borderColor = color;
			b.pill.style.background = bg;
			b.val.style.color = color;
			b.val.textContent = text;
			if (tooltip) b.pill.title = tooltip;
		}

		function runSiteCheck(onlyId) {
			siteDefs.forEach(function(s) {
				if (!onlyId || onlyId === s.id) updateBadge(s.id, 'loading', _('Checking...'));
			});
			api.post('/api/v1/test/sites', onlyId ? { site: onlyId } : {}).then(function(r) {
				if (!r || r.ok === false || (typeof r.error === 'string' && r.error.length > 0)) {
					siteDefs.forEach(function(s) {
						if (!onlyId || onlyId === s.id) updateBadge(s.id, 'fail', _('Failed'));
					});
					api.notify(ui, (r && api.translateMsg(r.error)) || _('Connectivity check failed'), 'danger');
					return;
				}
				var list = r.results || [];
				list.forEach(function(item) {
					if (item.ok) {
						var tip = _('HTTP RTT: %d ms | Handshake: %d ms (Click to re-test)').format(item.rtt_ms || 0, item.handshake_ms || 0);
						updateBadge(item.id, 'ok', item.rtt_ms + ' ms', tip);
					} else {
						updateBadge(item.id, 'fail', _('Unreachable'), _('Click to re-test'));
					}
				});
			}).catch(function() {
				siteDefs.forEach(function(s) {
					if (!onlyId || onlyId === s.id) updateBadge(s.id, 'fail', _('Failed'));
				});
			});
		}

		var siteBadges = siteDefs.map(function(s) {
			var iconWrap = E('span', { 'style': 'display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;' });
			iconWrap.innerHTML = siteLogos[s.id] || '';
			var nameEl = E('div', { 'style': 'font-size:13px;font-weight:600;line-height:1.2;' }, s.label);
			var val = E('div', { 'style': 'font-size:12px;font-weight:700;color:#888;line-height:1.3;margin-top:2px;' }, _('Click to test'));
			var pill = E('a', {
				'href': 'javascript:void(0)',
				'title': _('Click to re-test'),
				'style': 'display:inline-flex;align-items:center;gap:8px;min-width:128px;padding:7px 12px;border-radius:10px;border:1px solid rgba(128,128,128,.45);background:rgba(128,128,128,.08);text-decoration:none;color:inherit;',
				'click': function() { runSiteCheck(s.id); }
			}, [ iconWrap, E('div', {}, [ nameEl, val ]) ]);
			badgeMap[s.id] = { pill: pill, val: val };
			return pill;
		});

		var checkAllSitesBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'style': 'height:38px;padding:0 14px;font-size:13px;',
			'click': function() { runSiteCheck(null); }
		}, _('Check Connectivity'));

		var connBar = E('div', { 'style': 'display:flex;gap:.65rem;flex-wrap:wrap;align-items:center;' }, siteBadges.concat([ checkAllSitesBtn ]));

		var renderStateBadge = function(st) {
			var state = (st && st.state) ? String(st.state) : (st && st.running ? 'running' : 'stopped');
			var coreSuffix = (st && st.active_core) ? (' (' + st.active_core + ')') : '';
			if (st && st.network_cleanup_pending)
				return E('span', { 'style': 'color:#dc3545;font-weight:bold;' }, _('Stopped (Network cleanup incomplete)'));
			if (state === 'trial') {
				var rem = (st && st.trial_remaining_secs != null) ? (' ' + st.trial_remaining_secs + 's') : '';
				return E('span', { 'style': 'color:#17a2b8;font-weight:bold;' }, _('Trial') + rem + coreSuffix);
			}
			if (state === 'running')
				return E('span', { 'style': 'color:#28a745;font-weight:bold;' }, _('Running') + coreSuffix);
			if (state === 'degraded')
				return E('span', { 'style': 'color:#e67e22;font-weight:bold;' }, _('Degraded') + coreSuffix);
			if (state === 'recovering')
				return E('span', { 'style': 'color:#e67e22;font-weight:bold;' }, _('Recovering') + coreSuffix);
			if (state === 'starting')
				return E('span', { 'style': 'color:#17a2b8;font-weight:bold;' }, _('Starting...'));
			if (state === 'failed')
				return E('span', { 'style': 'color:#dc3545;font-weight:bold;' }, _('Failed'));
			return E('span', { 'style': 'color:#dc3545;font-weight:bold;' }, _('Stopped'));
		};

		var statusRows = [
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '25%' }, _('Status')),
				E('td', { 'class': 'td left' }, renderStateBadge(status))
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
		];
		if (status.network_cleanup_pending) {
			statusRows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Network Cleanup Pending')),
				E('td', { 'class': 'td left', 'style': 'color:#dc3545;font-weight:bold;word-break:break-word;' },
					_('Processes stopped, but PassWall-RS nftables/policy routes could not be fully removed. Click Stop again to retry cleanup.'))
			]));
		}
		if (status.using_fallback) {
			statusRows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Rollback Active')),
				E('td', { 'class': 'td left', 'style': 'color:#e67e22;font-weight:bold;word-break:break-word;' },
					_('Running last valid node: ') + (status.active_node || '-') +
					' (' + _('Saved draft: ') + (status.configured_node || '-') + ')')
			]));
		}
		if (status.last_error) {
			statusRows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Last Error')),
				E('td', { 'class': 'td left', 'style': 'color:#dc3545;word-break:break-word;' }, api.translateMsg(status.last_error))
			]));
		}
		var statusTable = E('table', { 'class': 'table' }, statusRows);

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
				if (res && (res.ok === false || res.error)) {
					api.notify(ui, api.translateMsg(res.error || 'Operation failed'), 'danger');
				} else {
					window.location.reload();
				}
			}).catch(function(err) {
				ui.hideModal();
				api.notify(ui, api.errText(err), 'danger');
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
				if (res && res._rev) cfg._rev = res._rev;
				if (res && (res.ok === false || res.error)) {
					var msg = api.translateMsg(res.error || 'Failed to save configuration');
					api.notify(ui, msg, 'danger');
					return Promise.reject(new Error(msg));
				}
				api.notify(ui, _('Configuration saved.'), 'info');
				return res;
			}).catch(function(err) {
				api.notify(ui, api.errText(err), 'danger');
				return Promise.reject(err);
			});
		}

		var actions = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin:1rem 0;' }, [
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() { saveConfig().then(function() { return doAction('/api/v1/service/start', _('Starting...')); }).catch(function() {}); } }, _('Save & Start')),
			E('button', { 'class': 'btn cbi-button cbi-button-save', 'click': function() { saveConfig().catch(function() {}); } }, _('Save Only')),
			E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() { return doAction('/api/v1/service/reload', _('Reloading...')); } }, _('Reload')),
			E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() { return doAction('/api/v1/service/stop', _('Stopping...')); } }, _('Stop')),
			E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'click': function() {
				var uciPath = '/etc/config/passwall';
				ui.showModal(_('Analyzing UCI Config...'), [ E('p', { 'class': 'spinning' }, _('Checking /etc/config/passwall...')) ]);
				return api.post('/api/v1/import-uci', { path: uciPath, dry_run: true }).then(function(preview) {
					ui.hideModal();
					if (!preview || preview.ok === false || preview.error) {
						api.notify(ui, (preview && api.translateMsg(preview.error)) || _('Import preview failed'), 'danger');
						return;
					}
					var pm = preview.preview_merge || {};
					var pr = preview.preview_replace || {};
					var rep = preview.report || {};
					var fmtDiff = function(d) {
						d = d || {};
						return '+' + (d.added || 0) + ' / ~' + (d.updated || 0) + ' / -' + (d.removed || 0);
					};
					var runImport = function(selectedMode) {
						ui.showModal(_('Importing...'), [ E('p', { 'class': 'spinning' }, _('Applying UCI configuration (auto-backup enabled)...')) ]);
						api.post('/api/v1/import-uci', { path: uciPath, mode: selectedMode }).then(function(res) {
							ui.hideModal();
							if (res && res.ok) {
								api.notify(ui, _('Imported (%s) %d nodes and %d shunt rules from /etc/config/passwall.').format(selectedMode, res.nodes || 0, res.shunt_rules || 0), 'info');
								window.location.reload();
							} else {
								api.notify(ui, (res && api.translateMsg(res.error)) || _('Import failed'), 'danger');
							}
						}).catch(function(err) {
							ui.hideModal();
							api.notify(ui, api.errText(err), 'danger');
						});
					};

					var bodyItems = [
						E('p', {}, _('Source: %s (Nodes: %d, Shunt Rules: %d, ACLs: %d, Socks: %d, Subscriptions: %d)').format(
							uciPath, rep.nodes || 0, rep.shunt_rules || 0, rep.acls || 0, rep.socks || 0, rep.subscriptions || 0
						)),
						E('table', { 'class': 'table' }, [
							E('tr', { 'class': 'tr table-titles' }, [
								E('th', { 'class': 'th' }, _('Mode')),
								E('th', { 'class': 'th' }, _('Nodes (+/~/-)')),
								E('th', { 'class': 'th' }, _('Shunt (+/~/-)')),
								E('th', { 'class': 'th' }, _('ACLs (+/~/-)')),
								E('th', { 'class': 'th' }, _('Subs (+/~/-)'))
							]),
							E('tr', { 'class': 'tr' }, [
								E('td', { 'class': 'td' }, E('strong', {}, _('Merge (Recommended)'))),
								E('td', { 'class': 'td' }, fmtDiff(pm.nodes)),
								E('td', { 'class': 'td' }, fmtDiff(pm.shunt_rules)),
								E('td', { 'class': 'td' }, fmtDiff(pm.acls)),
								E('td', { 'class': 'td' }, fmtDiff(pm.subscriptions))
							]),
							E('tr', { 'class': 'tr' }, [
								E('td', { 'class': 'td', 'style': 'color:#dc3545;' }, E('strong', {}, _('Replace (Overwrite)'))),
								E('td', { 'class': 'td' }, fmtDiff(pr.nodes)),
								E('td', { 'class': 'td' }, fmtDiff(pr.shunt_rules)),
								E('td', { 'class': 'td' }, fmtDiff(pr.acls)),
								E('td', { 'class': 'td' }, fmtDiff(pr.subscriptions))
							])
						]),
						E('p', { 'style': 'font-size:12px;opacity:.8;' }, _('A full backup will be created automatically before importing. Merge keeps existing items and overwrites same-ID entries; Replace overwrites the entire configuration.'))
					];
					if (rep.invalid_refs && rep.invalid_refs.length > 0) {
						bodyItems.push(E('p', { 'style': 'color:#e67e22;font-size:12px;' }, _('Warnings: ') + rep.invalid_refs.join(' | ')));
					}
					bodyItems.push(E('div', { 'class': 'right', 'style': 'display:flex;gap:.5rem;justify-content:flex-end;margin-top:1rem;' }, [
						E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
						E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() { runImport('merge'); } }, _('Merge Import')),
						E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() { runImport('replace'); } }, _('Replace All'))
					]));
					ui.showModal(_('Import from PassWall UCI'), bodyItems);
				}).catch(function(err) {
					ui.hideModal();
					api.notify(ui, api.errText(err), 'danger');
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
