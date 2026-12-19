'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

var CORES = [
	['tachyon', 'Tachyon'],
	['sing-box', 'Sing-Box'],
	['xray', 'Xray'],
	['socks', 'Socks']
];

var PROTOCOLS = [
	['vless', 'VLESS'],
	['vmess', 'VMess'],
	['trojan', 'Trojan'],
	['shadowsocks', 'Shadowsocks'],
	['hysteria2', 'Hysteria2'],
	['tuic', 'TUIC'],
	['anytls', 'AnyTLS'],
	['naive', 'NaiveProxy'],
	['wireguard', 'WireGuard'],
	['amneziawg', 'AmneziaWG'],
	['masque', 'MASQUE (WARP)'],
	['socks', 'Socks'],
	['http', 'HTTP'],
	['_shunt', 'Shunt (_shunt)'],
	['_urltest', 'URLTest (_urltest)']
];

var SPECIAL_PROTOS = { '_shunt': true, '_urltest': true, '_balancing': true, '_iface': true };

function cloneObj(o) {
	return JSON.parse(JSON.stringify(o || {}));
}

function fmtRttSpan(ms) {
	var color = ms < 200 ? '#28a745' : (ms < 600 ? '#d9822b' : '#dc3545');
	return E('span', { 'style': 'color:' + color + ';font-weight:bold;' }, ms + ' ms');
}

return view.extend({
	load: function() {
		return Promise.all([
			api.get('/api/v1/nodes'),
			api.get('/api/v1/config'),
			api.get('/api/v1/shunt-rules')
		]);
	},

	render: function(data) {
		var nodes = api.asList(data[0]);
		var cfg = data[1] || {};
		var shuntRules = api.asList(data[2]);
		var pingCells = {};
		var urlCells = {};

		function openNodeEditor(origNode) {
			var isNew = !origNode;
			var draft = origNode ? cloneObj(origNode) : {
				id: '',
				remarks: '',
				group: '',
				add_mode: 0,
				core_type: 'tachyon',
				protocol: 'vless',
				address: '',
				port: 443
			};

			var remarksIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.remarks || '' });
			var groupIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.group || '', 'placeholder': 'default' });
			var coreSel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;' },
				CORES.map(function(c) { return E('option', { 'value': c[0], 'selected': draft.core_type === c[0] ? 'selected' : null }, c[1]); }));
			var protoSel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;' },
				PROTOCOLS.map(function(p) { return E('option', { 'value': p[0], 'selected': draft.protocol === p[0] ? 'selected' : null }, p[1]); }));
			var addrIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.address || '', 'placeholder': 'example.com / 1.2.3.4' });
			var portIn = E('input', { 'class': 'cbi-input-text', 'type': 'number', 'style': 'width:100%;', 'value': String(draft.port || 443) });

			// Auth fields
			var uuidIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.uuid || '' });
			var userIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.username || '' });
			var passIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.password || '' });
			var methodIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.method || draft.security || '', 'placeholder': 'aes-256-gcm / auto' });
			var flowIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': draft.flow || '', 'placeholder': 'xtls-rprx-vision' });
			var uotCb = E('input', { 'type': 'checkbox', 'checked': draft.uot ? 'checked' : null });

			// TLS / Reality
			var tls = draft.tls || {};
			var reality = tls.reality || {};
			var tlsCb = E('input', { 'type': 'checkbox', 'checked': tls.enabled ? 'checked' : null });
			var sniIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': tls.server_name || '' });
			var insecCb = E('input', { 'type': 'checkbox', 'checked': tls.insecure ? 'checked' : null });
			var alpnIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': (tls.alpn || []).join(','), 'placeholder': 'h2,http/1.1' });
			var fpIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': tls.fingerprint || '', 'placeholder': 'chrome' });
			var rPubIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': reality.public_key || '' });
			var rSidIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': reality.short_id || '' });

			// Transport
			var tr = draft.transport || {};
			var trTypeSel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;' },
				['', 'ws', 'grpc', 'httpupgrade', 'xhttp', 'http'].map(function(t) {
					return E('option', { 'value': t, 'selected': (tr.type || '') === t ? 'selected' : null }, t || 'TCP (None)');
				}));
			var trHostIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': tr.host || '' });
			var trPathIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': tr.path || tr.service_name || '', 'placeholder': '/ws or serviceName' });
			var trXModeIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': tr.mode || '', 'placeholder': 'auto / packet-up / stream-up' });

			// Hysteria2 / TUIC / Naive / WG / MASQUE
			var hy2 = draft.hysteria2 || {};
			var hy2ObfsIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': hy2.obfs_password || '', 'placeholder': 'salamander password' });
			var hy2HopIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': hy2.hop_ports || '', 'placeholder': '20000:50000' });
			var hy2UpIn = E('input', { 'class': 'cbi-input-text', 'type': 'number', 'style': 'width:100%;', 'value': hy2.up_mbps != null ? String(hy2.up_mbps) : '' });
			var hy2DownIn = E('input', { 'class': 'cbi-input-text', 'type': 'number', 'style': 'width:100%;', 'value': hy2.down_mbps != null ? String(hy2.down_mbps) : '' });

			var naive = draft.naive || {};
			var naiveQuicCb = E('input', { 'type': 'checkbox', 'checked': naive.quic ? 'checked' : null });

			var wg = draft.wireguard || {};
			var wgAddrIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': (wg.local_address || []).join(','), 'placeholder': '172.16.0.2/32' });
			var wgPrivIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': wg.private_key || '' });
			var wgPeerIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': wg.peer_public_key || '' });
			var wgResIn = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%;', 'value': wg.reserved || '', 'placeholder': '0,0,0' });
			var wgMtuIn = E('input', { 'class': 'cbi-input-text', 'type': 'number', 'style': 'width:100%;', 'value': wg.mtu != null ? String(wg.mtu) : '' });

			// Shunt config
			var shunt = draft.shunt || { default_node: '_direct', fakedns: false, rules: {} };
			var concreteNodes = nodes.filter(function(x) { return x.id !== draft.id && !SPECIAL_PROTOS[x.protocol]; });
			function buildTargetSelect(curVal, allowDefault) {
				var opts = [];
				if (allowDefault) opts.push(['_default', _('-- Follow Default --')]);
				opts.push(['_direct', _('Direct Connection')]);
				opts.push(['_blackhole', _('Blackhole (Drop)')]);
				concreteNodes.forEach(function(cn) {
					opts.push([cn.id, '[' + cn.core_type + ' ' + cn.protocol + '] ' + (cn.remarks || cn.id)]);
				});
				return E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;' }, opts.map(function(o) {
					return E('option', { 'value': o[0], 'selected': curVal === o[0] ? 'selected' : null }, o[1]);
				}));
			}
			var shuntDefSel = buildTargetSelect(shunt.default_node || '_direct', false);
			var shuntRuleSels = {};
			var shuntRows = [
				E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '35%' }, _('Default Outbound')), E('td', { 'class': 'td left' }, shuntDefSel) ])
			];
			shuntRules.forEach(function(sr) {
				var curT = (shunt.rules && shunt.rules[sr.id] && shunt.rules[sr.id].target) || '_default';
				var sel = buildTargetSelect(curT, true);
				shuntRuleSels[sr.id] = sel;
				shuntRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, sr.remarks || sr.id),
					E('td', { 'class': 'td left' }, sel)
				]));
			});

			function row(label, el) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '32%' }, label),
					E('td', { 'class': 'td left' }, el)
				]);
			}

			var addrRow = row(_('Address'), addrIn);
			var portRow = row(_('Port'), portIn);
			var uuidRow = row('UUID', uuidIn);
			var userRow = row(_('Username'), userIn);
			var passRow = row(_('Password'), passIn);
			var methodRow = row(_('Cipher / Security'), methodIn);
			var flowRow = row('Flow', flowIn);
			var uotRow = row('UDP over TCP (UoT)', uotCb);

			var tlsSection = E('div', {}, [
				E('h4', { 'style': 'margin:.6rem 0 .3rem;' }, 'TLS / Reality'),
				E('table', { 'class': 'table' }, [
					row(_('Enable TLS'), tlsCb),
					row('SNI (Server Name)', sniIn),
					row(_('Allow Insecure'), insecCb),
					row('ALPN', alpnIn),
					row('uTLS Fingerprint', fpIn),
					row('Reality PublicKey', rPubIn),
					row('Reality ShortID', rSidIn)
				])
			]);

			var trSection = E('div', {}, [
				E('h4', { 'style': 'margin:.6rem 0 .3rem;' }, _('Transport')),
				E('table', { 'class': 'table' }, [
					row(_('Transport Type'), trTypeSel),
					row('Host', trHostIn),
					row('Path / ServiceName', trPathIn),
					row('XHTTP Mode', trXModeIn)
				])
			]);

			var hy2Section = E('div', {}, [
				E('h4', { 'style': 'margin:.6rem 0 .3rem;' }, 'Hysteria2'),
				E('table', { 'class': 'table' }, [
					row('Obfs Password', hy2ObfsIn),
					row(_('Port Hopping'), hy2HopIn),
					row('Up Mbps', hy2UpIn),
					row('Down Mbps', hy2DownIn)
				])
			]);

			var naiveSection = E('div', {}, [
				E('h4', { 'style': 'margin:.6rem 0 .3rem;' }, 'NaiveProxy'),
				E('table', { 'class': 'table' }, [ row('QUIC', naiveQuicCb) ])
			]);

			var wgSection = E('div', {}, [
				E('h4', { 'style': 'margin:.6rem 0 .3rem;' }, 'WireGuard / AmneziaWG'),
				E('table', { 'class': 'table' }, [
					row('Local Address', wgAddrIn),
					row('Private Key', wgPrivIn),
					row('Peer Public Key', wgPeerIn),
					row('Reserved', wgResIn),
					row('MTU', wgMtuIn)
				])
			]);

			var shuntSection = E('div', {}, [
				E('h4', { 'style': 'margin:.6rem 0 .3rem;' }, _('Shunt Routing Rules')),
				E('table', { 'class': 'table' }, shuntRows)
			]);

			function updateVisibility() {
				var p = protoSel.value;
				var isShunt = (p === '_shunt');
				var isUrlTest = (p === '_urltest');
				var isWg = (p === 'wireguard' || p === 'amneziawg');
				var isHy2 = (p === 'hysteria2');
				var isNaive = (p === 'naive');
				addrRow.style.display = (isShunt || isUrlTest) ? 'none' : '';
				portRow.style.display = (isShunt || isUrlTest) ? 'none' : '';
				uuidRow.style.display = (p === 'vless' || p === 'vmess' || p === 'tuic') ? '' : 'none';
				userRow.style.display = (p === 'naive' || p === 'socks' || p === 'http') ? '' : 'none';
				passRow.style.display = (p === 'trojan' || p === 'shadowsocks' || p === 'hysteria2' || p === 'tuic' || p === 'anytls' || p === 'naive' || p === 'socks' || p === 'http') ? '' : 'none';
				methodRow.style.display = (p === 'shadowsocks' || p === 'vmess') ? '' : 'none';
				flowRow.style.display = (p === 'vless') ? '' : 'none';
				uotRow.style.display = (p === 'shadowsocks' || p === 'socks') ? '' : 'none';
				tlsSection.style.display = (isShunt || isUrlTest || isWg || p === 'socks' || p === 'masque') ? 'none' : '';
				trSection.style.display = (p === 'vless' || p === 'vmess' || p === 'trojan') ? '' : 'none';
				hy2Section.style.display = isHy2 ? '' : 'none';
				naiveSection.style.display = isNaive ? '' : 'none';
				wgSection.style.display = isWg ? '' : 'none';
				shuntSection.style.display = isShunt ? '' : 'none';
			}
			protoSel.addEventListener('change', updateVisibility);
			updateVisibility();

			var formBox = E('div', { 'style': 'max-height:60vh;overflow:auto;padding-right:4px;' }, [
				E('table', { 'class': 'table' }, [
					row(_('Remarks'), remarksIn),
					row(_('Group'), groupIn),
					row(_('Core'), coreSel),
					row(_('Protocol'), protoSel),
					addrRow, portRow, uuidRow, userRow, passRow, methodRow, flowRow, uotRow
				]),
				tlsSection, trSection, hy2Section, naiveSection, wgSection, shuntSection
			]);

			function buildNodeFromForm() {
				var n = cloneObj(draft);
				n.remarks = remarksIn.value.trim() || (addrIn.value.trim() + ':' + (portIn.value || '443'));
				n.group = groupIn.value.trim();
				n.core_type = coreSel.value;
				n.protocol = protoSel.value;
				n.address = addrIn.value.trim();
				n.port = parseInt(portIn.value, 10) || 443;
				n.uuid = uuidIn.value.trim() || null;
				n.username = userIn.value.trim() || null;
				n.password = passIn.value.trim() || null;
				if (n.protocol === 'shadowsocks') n.method = methodIn.value.trim() || null;
				else if (n.protocol === 'vmess') n.security = methodIn.value.trim() || null;
				n.flow = flowIn.value.trim() || null;
				n.uot = uotCb.checked;

				if (tlsCb.checked || sniIn.value.trim() || rPubIn.value.trim()) {
					n.tls = n.tls || {};
					n.tls.enabled = tlsCb.checked;
					n.tls.server_name = sniIn.value.trim() || null;
					n.tls.insecure = insecCb.checked;
					n.tls.alpn = alpnIn.value.trim() ? alpnIn.value.split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [];
					n.tls.fingerprint = fpIn.value.trim() || null;
					n.tls.utls = !!n.tls.fingerprint;
					if (rPubIn.value.trim()) {
						n.tls.reality = { enabled: true, public_key: rPubIn.value.trim(), short_id: rSidIn.value.trim() || null };
					} else {
						n.tls.reality = null;
					}
				} else if (n.tls) {
					n.tls.enabled = false;
				}

				if (trTypeSel.value) {
					n.transport = n.transport || {};
					n.transport.type = trTypeSel.value;
					n.transport.host = trHostIn.value.trim() || null;
					if (trTypeSel.value === 'grpc') {
						n.transport.service_name = trPathIn.value.trim() || null;
					} else {
						n.transport.path = trPathIn.value.trim() || null;
					}
					n.transport.mode = trXModeIn.value.trim() || null;
				} else {
					n.transport = null;
				}

				if (n.protocol === 'hysteria2') {
					n.hysteria2 = n.hysteria2 || {};
					n.hysteria2.obfs_type = hy2ObfsIn.value.trim() ? 'salamander' : null;
					n.hysteria2.obfs_password = hy2ObfsIn.value.trim() || null;
					n.hysteria2.hop_ports = hy2HopIn.value.trim() || null;
					n.hysteria2.up_mbps = hy2UpIn.value ? parseInt(hy2UpIn.value, 10) : null;
					n.hysteria2.down_mbps = hy2DownIn.value ? parseInt(hy2DownIn.value, 10) : null;
				}
				if (n.protocol === 'naive') {
					n.naive = n.naive || {};
					n.naive.quic = naiveQuicCb.checked;
				}
				if (n.protocol === 'wireguard' || n.protocol === 'amneziawg') {
					n.wireguard = n.wireguard || {};
					n.wireguard.local_address = wgAddrIn.value.split(',').map(function(x) { return x.trim(); }).filter(Boolean);
					n.wireguard.private_key = wgPrivIn.value.trim();
					n.wireguard.peer_public_key = wgPeerIn.value.trim();
					n.wireguard.reserved = wgResIn.value.trim() || null;
					n.wireguard.mtu = wgMtuIn.value ? parseInt(wgMtuIn.value, 10) : null;
				}
				if (n.protocol === '_shunt') {
					n.shunt = n.shunt || {};
					n.shunt.default_node = shuntDefSel.value || '_direct';
					n.shunt.rules = n.shunt.rules || {};
					Object.keys(shuntRuleSels).forEach(function(rid) {
						var target = shuntRuleSels[rid].value;
						if (target && target !== '_default') {
							n.shunt.rules[rid] = { target: target, proxy_tag: null, fakedns: false };
						} else {
							delete n.shunt.rules[rid];
						}
					});
				}
				return n;
			}

			var jsonMode = false;
			var jsonTa = E('textarea', { 'rows': 18, 'style': 'width:100%;font-family:monospace;font-size:12px;display:none;' });
			var modeSwitchBtn = E('button', {
				'class': 'btn cbi-button cbi-button-neutral',
				'style': 'margin-bottom:.5rem;',
				'click': function() {
					if (!jsonMode) {
						jsonTa.value = JSON.stringify(buildNodeFromForm(), null, 2);
						formBox.style.display = 'none';
						jsonTa.style.display = '';
						modeSwitchBtn.textContent = _('Switch to Form View');
						jsonMode = true;
					} else {
						try {
							draft = JSON.parse(jsonTa.value);
						} catch (e) {
							api.notify(ui, _('Invalid JSON: ') + e.message, 'danger');
							return;
						}
						jsonTa.style.display = 'none';
						formBox.style.display = '';
						modeSwitchBtn.textContent = _('Advanced JSON Mode');
						jsonMode = false;
					}
				}
			}, _('Advanced JSON Mode'));

			ui.showModal(isNew ? _('Add Node') : _('Edit Node') + ': ' + (draft.remarks || draft.id), [
				modeSwitchBtn,
				formBox,
				jsonTa,
				E('div', { 'class': 'right', 'style': 'margin-top:.75rem;' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					' ',
					E('button', { 'class': 'btn cbi-button-apply', 'click': function() {
						var payload;
						if (jsonMode) {
							try {
								payload = JSON.parse(jsonTa.value);
							} catch (e) {
								api.notify(ui, _('Invalid JSON: ') + e.message, 'danger');
								return;
							}
						} else {
							payload = buildNodeFromForm();
						}
						var req = isNew
							? api.post('/api/v1/nodes', payload)
							: api.put('/api/v1/nodes/' + encodeURIComponent(origNode.id), payload);
						req.then(function(r) {
							ui.hideModal();
							if (r && r.error) api.notify(ui, api.translateMsg(r.error), 'danger');
							else window.location.reload();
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
				E('th', { 'class': 'th' }, _('Remarks')),
				E('th', { 'class': 'th' }, _('Core / Protocol')),
				E('th', { 'class': 'th' }, _('Address')),
				E('th', { 'class': 'th' }, _('Group')),
				E('th', { 'class': 'th' }, _('TCP Ping')),
				E('th', { 'class': 'th' }, _('URL Test')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		];

		function runSingleUrlTest(nodeId) {
			var cell = urlCells[nodeId];
			if (!cell) return Promise.resolve();
			cell.textContent = '...';
			return api.post('/api/v1/test/url', { id: nodeId }).then(function(r) {
				var res = r && r.result;
				if (res && res.ok) {
					cell.textContent = '';
					var span = fmtRttSpan(res.rtt_ms);
					if (res.handshake_ms != null) span.title = _('Handshake: %d ms').format(res.handshake_ms);
					cell.appendChild(span);
				} else {
					cell.textContent = (res && res.error) || _('Failed');
				}
			}).catch(function(err) {
				cell.textContent = api.errText(err);
			});
		}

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
				E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'style': 'margin-right:4px;', 'click': function() {
						runSingleUrlTest(n.id);
					} }, _('URL Test')),
					E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'style': 'margin-right:4px;', 'click': function() {
						openNodeEditor(n);
					} }, _('Edit')),
					E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'margin-right:4px;', 'click': function() {
						cfg.node = n.id;
						api.put('/api/v1/config', cfg).then(function(res) {
							if (res && res._rev) cfg._rev = res._rev;
							return api.post('/api/v1/service/reload', {});
						}).then(function(r) {
							if (r && (r.ok === false || r.error)) api.notify(ui, api.translateMsg(r.error || 'Reload failed'), 'danger');
							else window.location.reload();
						}).catch(function(err) {
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Use')),
					E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function() {
						api.del('/api/v1/nodes/' + encodeURIComponent(n.id)).then(function() { window.location.reload(); }).catch(function(err) {
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Delete'))
				])
			]));
		});

		var addNodeBtn = E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function() {
			openNodeEditor(null);
		} }, _('Add Node'));

		var importBtn = E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'click': function() {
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
							else api.notify(ui, (r && api.translateMsg(r.error)) || _('Import failed'), 'danger');
						}).catch(function(err) {
							ui.hideModal();
							api.notify(ui, api.errText(err), 'danger');
						});
					} }, _('Import'))
				])
			]);
		} }, _('Import Share Links'));

		var pingAllBtn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() {
			Object.keys(pingCells).forEach(function(k) { pingCells[k].textContent = '...'; });
			api.post('/api/v1/test/ping', {}).then(function(r) {
				if (!r || r.ok === false || (typeof r.error === 'string' && r.error.length > 0)) {
					Object.keys(pingCells).forEach(function(k) { pingCells[k].textContent = _('Failed'); });
					api.notify(ui, (r && api.translateMsg(r.error)) || _('Ping failed'), 'danger');
					return;
				}
				(r.results || []).forEach(function(item) {
					var cell = pingCells[item.node_id];
					if (cell) {
						if (item.ok) { cell.textContent = ''; cell.appendChild(fmtRttSpan(item.rtt_ms)); }
						else cell.textContent = (item.error === 'timeout' ? _('Timeout') : (item.error || _('Failed')));
					}
				});
			}).catch(function(err) {
				Object.keys(pingCells).forEach(function(k) { pingCells[k].textContent = _('Failed'); });
				api.notify(ui, api.errText(err), 'danger');
			});
		} }, _('TCP Ping All'));

		var batchCancelled = false;
		var batchRunning = false;
		var urlAllBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
			if (batchRunning) {
				batchCancelled = true;
				return;
			}
			var queue = nodes.filter(function(n) { return !SPECIAL_PROTOS[n.protocol]; }).map(function(n) { return n.id; });
			if (!queue.length) return;
			batchCancelled = false;
			batchRunning = true;
			var total = queue.length;
			var done = 0;
			urlAllBtn.textContent = _('Stop URL Test') + ' (0/' + total + ')';
			queue.forEach(function(id) { if (urlCells[id]) urlCells[id].textContent = _('Queued'); });

			var idx = 0;
			function worker() {
				if (batchCancelled || idx >= queue.length) return Promise.resolve();
				var id = queue[idx++];
				return runSingleUrlTest(id).then(function() {
					done++;
					urlAllBtn.textContent = _('Stop URL Test') + ' (' + done + '/' + total + ')';
					return worker();
				});
			}
			Promise.all([ worker(), worker() ]).then(function() {
				batchRunning = false;
				urlAllBtn.textContent = _('URL Test All');
			});
		} }, _('URL Test All'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Node List') + ' (' + nodes.length + ')'),
			E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:1rem;' }, [ addNodeBtn, importBtn, pingAllBtn, urlAllBtn ]),
			E('div', { 'class': 'cbi-section' }, [ E('table', { 'class': 'table' }, rows) ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
