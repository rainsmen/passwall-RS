'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

function splitLines(s) {
	return String(s || '').split(/\r?\n/).map(function(x) { return x.trim(); }).filter(function(x) { return x.length > 0; });
}

return view.extend({
	load: function() {
		return Promise.all([
			api.get('/api/v1/shunt-rules'),
			api.get('/api/v1/config'),
			api.get('/api/v1/rule-lists')
		]);
	},

	render: function(data) {
		var rules = api.asList(data[0]);
		var cfg = data[1] || {};
		var ruleLists = data[2] || {};
		cfg.apps = cfg.apps || {};
		cfg.rules = cfg.rules || {};

		// 1. Manual Rule Lists (Direct / Proxy / Block for Domain & IP)
		var listTabs = [
			{ key: 'direct_host', label: _('Direct Domains'), placeholder: 'example.cn\nmy-nas.local' },
			{ key: 'direct_ip', label: _('Direct IPs'), placeholder: '114.114.114.114\n223.5.5.0/24' },
			{ key: 'proxy_host', label: _('Proxy Domains'), placeholder: 'openai.com\nclaude.ai' },
			{ key: 'proxy_ip', label: _('Proxy IPs'), placeholder: '1.1.1.1\n8.8.8.0/24' },
			{ key: 'block_host', label: _('Block Domains'), placeholder: 'ads.example.com' },
			{ key: 'block_ip', label: _('Block IPs'), placeholder: '203.0.113.0/24' }
		];
		var activeKey = 'direct_host';
		var tabBtns = {};
		var listAreas = {};

		function switchTab(k) {
			activeKey = k;
			listTabs.forEach(function(t) {
				var on = (t.key === k);
				listAreas[t.key].style.display = on ? '' : 'none';
				tabBtns[t.key].className = on ? 'btn cbi-button cbi-button-apply' : 'btn cbi-button cbi-button-neutral';
			});
		}

		var tabBar = E('div', { 'style': 'display:flex;gap:.4rem;flex-wrap:wrap;margin-bottom:.6rem;' },
			listTabs.map(function(t) {
				var cnt = splitLines(ruleLists[t.key] || '').length;
				var btn = E('button', {
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function() { switchTab(t.key); }
				}, t.label + ' (' + cnt + ')');
				tabBtns[t.key] = btn;
				return btn;
			})
		);

		var areaWrap = E('div', {}, listTabs.map(function(t) {
			var ta = E('textarea', {
				'rows': 8,
				'style': 'width:100%;font-family:monospace;font-size:12px;',
				'placeholder': t.placeholder
			}, ruleLists[t.key] || '');
			ta.addEventListener('input', function() {
				tabBtns[t.key].textContent = t.label + ' (' + splitLines(ta.value).length + ')';
			});
			listAreas[t.key] = ta;
			return ta;
		}));
		switchTab(activeKey);

		function collectRuleLists() {
			var out = {};
			listTabs.forEach(function(t) { out[t.key] = listAreas[t.key].value; });
			return out;
		}

		var manualListActions = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.5rem;' }, [
			E('button', { 'class': 'btn cbi-button cbi-button-save', 'click': function() {
				api.put('/api/v1/rule-lists', collectRuleLists()).then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', {}, api.translateMsg(r.error)), 'danger');
					else ui.addNotification(null, E('p', {}, _('Manual rule lists saved.')), 'info');
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
				});
			} }, _('Save Rule Lists')),
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
				ui.showModal(_('Reloading...'), [ E('p', { 'class': 'spinning' }, _('Executing...')) ]);
				api.put('/api/v1/rule-lists', collectRuleLists()).then(function() {
					return api.post('/api/v1/service/reload', {});
				}).then(function(r) {
					ui.hideModal();
					if (r && r.error) ui.addNotification(null, E('p', {}, api.translateMsg(r.error)), 'danger');
					else ui.addNotification(null, E('p', {}, _('Rule lists saved and reloaded.')), 'info');
				}).catch(function(err) {
					ui.hideModal();
					ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
				});
			} }, _('Save & Reload'))
		]);

		// 2. Remote Rule Files Update & Mirror Settings
		var ghProxyCtl = api.buildGhProxyControl(cfg.apps.gh_proxy_url);

		var gfwUrlIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': (cfg.rules.gfwlist_url || [])[0] || '' });
		var chnRouteIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': (cfg.rules.chnroute_url || [])[0] || '' });
		var chnRoute6In = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': (cfg.rules.chnroute6_url || [])[0] || '' });
		var chnListIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': (cfg.rules.chnlist_url || [])[0] || '' });
		var geoipIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': cfg.rules.geoip_url || '' });
		var geositeIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': cfg.rules.geosite_url || '' });

		function saveRuleSettings() {
			cfg.apps.gh_proxy_url = ghProxyCtl.getValue();
			cfg.rules.gfwlist_url = gfwUrlIn.value.trim() ? [ gfwUrlIn.value.trim() ] : [];
			cfg.rules.chnroute_url = chnRouteIn.value.trim() ? [ chnRouteIn.value.trim() ] : [];
			cfg.rules.chnroute6_url = chnRoute6In.value.trim() ? [ chnRoute6In.value.trim() ] : [];
			cfg.rules.chnlist_url = chnListIn.value.trim() ? [ chnListIn.value.trim() ] : [];
			cfg.rules.geoip_url = geoipIn.value.trim();
			cfg.rules.geosite_url = geositeIn.value.trim();
			return api.put('/api/v1/config', cfg);
		}

		var mirrorTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '25%' }, _('GitHub Proxy')),
				E('td', { 'class': 'td left' }, [
					ghProxyCtl.el,
					E('div', { 'style': 'font-size:12px;opacity:.75;margin-top:4px;' }, _('When proxy is off, select a GitHub mirror (e.g. gh-proxy.org) before updating rules.'))
				])
			]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'GFWList URL'), E('td', { 'class': 'td left' }, gfwUrlIn) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'CHNRoute URL'), E('td', { 'class': 'td left' }, chnRouteIn) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'CHNRoute6 URL'), E('td', { 'class': 'td left' }, chnRoute6In) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'CHNList URL'), E('td', { 'class': 'td left' }, chnListIn) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'GeoIP URL'), E('td', { 'class': 'td left' }, geoipIn) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, 'GeoSite URL'), E('td', { 'class': 'td left' }, geositeIn) ])
		]);

		var saveUrlBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'margin-top:.5rem;', 'click': function() {
			saveRuleSettings().then(function() {
				ui.addNotification(null, E('p', {}, _('Rule settings saved.')), 'info');
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
			});
		} }, _('Save Rule Settings'));

		var updateBar = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:1rem;' },
			['gfwlist', 'chnroute', 'chnroute6', 'chnlist', 'geoip', 'geosite'].map(function(t) {
				return E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() {
					ui.showModal(_('Updating %s').format(t), [ E('p', { 'class': 'spinning' }, _('Downloading...')) ]);
					saveRuleSettings().then(function() {
						return api.post('/api/v1/rules/update', { target: t });
					}).then(function(r) {
						ui.hideModal();
						if (r && r.ok) {
							ui.addNotification(null, E('p', {}, _('Updated: ') + r.path), 'info');
						} else {
							var msg = (r && api.translateMsg(r.error)) || _('Update failed');
							if (!ghProxyCtl.getValue()) msg += ' — ' + _('Try selecting a GitHub mirror above when proxy is off.');
							ui.addNotification(null, E('p', {}, msg), 'danger');
						}
					}).catch(function(err) {
						ui.hideModal();
						ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
					});
				} }, _('Update ') + t);
			})
		);

		// 3. Shunt Rules
		function openRuleModal(existing, idx) {
			var isEdit = existing != null;
			var r = existing || { id: '', remarks: '', domain_list: [], ip_list: [] };
			var idIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': r.id || '', 'placeholder': 'Netflix / OpenAI / DirectCustom' });
			var remIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': r.remarks || '', 'placeholder': _('Rule display name') });
			var domTa = E('textarea', { 'rows': 5, 'style': 'width:100%;', 'placeholder': 'geosite:openai\nopenai.com\nchatgpt.com' }, (r.domain_list || []).join('\n'));
			var ipTa = E('textarea', { 'rows': 4, 'style': 'width:100%;', 'placeholder': 'geoip:cn\n1.1.1.1/32' }, (r.ip_list || []).join('\n'));

			ui.showModal(isEdit ? _('Edit Shunt Rule') : _('Add Shunt Rule'), [
				E('p', {}, [ E('label', {}, _('ID')), E('br'), idIn ]),
				E('p', {}, [ E('label', {}, _('Remarks')), E('br'), remIn ]),
				E('p', {}, [ E('label', {}, _('Domain List (one per line, supports geosite:tag)')), E('br'), domTa ]),
				E('p', {}, [ E('label', {}, _('IP List (one per line, supports geoip:tag / CIDR)')), E('br'), ipTa ]),
				E('div', { 'class': 'right', 'style': 'margin-top:.75rem;' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					' ',
					E('button', { 'class': 'btn cbi-button-apply', 'click': function() {
						var id = idIn.value.trim() || ('rule_' + Date.now());
						var item = {
							id: id,
							remarks: remIn.value.trim() || id,
							domain_list: splitLines(domTa.value),
							ip_list: splitLines(ipTa.value)
						};
						if (isEdit) rules[idx] = item;
						else rules.push(item);
						api.put('/api/v1/shunt-rules', rules).then(function() {
							ui.hideModal();
							window.location.reload();
						}).catch(function(err) {
							ui.hideModal();
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Save'))
				])
			]);
		}

		var rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('ID')),
				E('th', { 'class': 'th' }, _('Remarks')),
				E('th', { 'class': 'th' }, _('Domains')),
				E('th', { 'class': 'th' }, _('IPs')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		];
		rules.forEach(function(r, idx) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, r.id),
				E('td', { 'class': 'td' }, r.remarks || r.id),
				E('td', { 'class': 'td' }, String((r.domain_list || []).length)),
				E('td', { 'class': 'td' }, String((r.ip_list || []).length)),
				E('td', { 'class': 'td' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'style': 'margin-right:4px;', 'click': function() { openRuleModal(r, idx); } }, _('Edit')),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						rules.splice(idx, 1);
						api.put('/api/v1/shunt-rules', rules).then(function() { window.location.reload(); }).catch(function(err) {
							ui.addNotification(null, E('p', {}, api.errText(err)), 'danger');
						});
					} }, _('Delete'))
				])
			]));
		});

		var addRuleBtn = E('button', { 'class': 'btn cbi-button cbi-button-add', 'style': 'margin-bottom:.75rem;', 'click': function() { openRuleModal(null, -1); } }, _('Add Shunt Rule'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Shunt Rules & Rule Lists')),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Manual Rule Lists')),
				E('p', { 'style': 'font-size:12px;opacity:.8;' }, _('One domain or IP/CIDR per line (lines starting with # are comments). Domain rules take effect in ChinaDNS-NG/Dnsmasq, IP rules take effect in nftables.')),
				tabBar,
				areaWrap,
				manualListActions
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Update Rule Files')),
				updateBar,
				mirrorTable,
				saveUrlBtn
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Shunt Rules') + ' (' + rules.length + ')'),
				E('p', { 'style': 'font-size:12px;opacity:.8;' }, _('Shunt rules define domain/IP groups (e.g. OpenAI, Netflix, Direct, AD) used by Shunt nodes for fine-grained routing. Basic Bypass China mode works automatically via Overview without adding shunt rules.')),
				addRuleBtn,
				E('table', { 'class': 'table' }, rows)
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
