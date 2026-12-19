'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

function countEntries(s) {
	return String(s || '').split(/\r?\n/).map(function(x) { return x.trim(); }).filter(function(x) {
		return x.length > 0 && x.charAt(0) !== '#';
	}).length;
}

return view.extend({
	load: function() {
		return api.get('/api/v1/rule-lists');
	},

	render: function(ruleLists) {
		ruleLists = ruleLists || {};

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

		var tabBar = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:.75rem;' },
			listTabs.map(function(t) {
				var cnt = countEntries(ruleLists[t.key] || '');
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
				'rows': 16,
				'style': 'width:100%;font-family:monospace;font-size:12px;',
				'placeholder': t.placeholder
			}, ruleLists[t.key] || '');
			ta.addEventListener('input', function() {
				tabBtns[t.key].textContent = t.label + ' (' + countEntries(ta.value) + ')';
			});
			listAreas[t.key] = ta;
			return ta;
		}));
		switchTab(activeKey);

		function collectRuleLists() {
			var out = {};
			if (ruleLists._rev) out._rev = ruleLists._rev;
			listTabs.forEach(function(t) { out[t.key] = listAreas[t.key].value; });
			return out;
		}

		var actions = E('div', { 'style': 'display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.75rem;' }, [
			E('button', { 'class': 'btn cbi-button cbi-button-save', 'click': function() {
				api.put('/api/v1/rule-lists', collectRuleLists()).then(function(r) {
					if (r && r._rev) ruleLists._rev = r._rev;
					if (r && r.error) api.notify(ui, api.translateMsg(r.error), 'danger');
					else api.notify(ui, _('Manual rule lists saved.'), 'info');
				}).catch(function(err) {
					api.notify(ui, api.errText(err), 'danger');
				});
			} }, _('Save Rule Lists')),
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': function() {
				ui.showModal(_('Reloading...'), [ E('p', { 'class': 'spinning' }, _('Executing...')) ]);
				api.put('/api/v1/rule-lists', collectRuleLists()).then(function(r) {
					if (r && r._rev) ruleLists._rev = r._rev;
					return api.post('/api/v1/service/reload', {});
				}).then(function(r) {
					ui.hideModal();
					if (r && (r.ok === false || r.error)) api.notify(ui, api.translateMsg(r.error || 'Reload failed'), 'danger');
					else api.notify(ui, _('Rule lists saved and reloaded.'), 'info');
				}).catch(function(err) {
					ui.hideModal();
					api.notify(ui, api.errText(err), 'danger');
				});
			} }, _('Save & Reload'))
		]);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Rule List')),
			E('p', { 'style': 'font-size:12px;opacity:.8;' }, _('One domain or IP/CIDR per line (lines starting with # are comments). Domain rules take effect in ChinaDNS-NG/Dnsmasq, IP rules take effect in nftables.')),
			E('div', { 'class': 'cbi-section' }, [
				tabBar,
				areaWrap,
				actions
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
