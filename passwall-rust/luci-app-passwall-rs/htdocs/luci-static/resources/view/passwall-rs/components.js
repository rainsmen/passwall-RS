'use strict';
'require view';
'require ui';
'require view.passwall-rs.client as api';

return view.extend({
	load: function() {
		return Promise.all([
			api.get('/api/v1/components'),
			api.get('/api/v1/config')
		]);
	},

	render: function(data) {
		var comps = api.asList(data[0]);
		var cfg = data[1] || {};
		cfg.apps = cfg.apps || {};
		var tachyonInfo = comps.find(function(c) { return c.name === 'tachyon'; }) || {};

		var variantOpts = [
			E('option', { 'value': 'light', 'selected': cfg.apps.tachyon_variant === 'light' ? 'selected' : null }, _('Light (Router slim build)')),
			E('option', { 'value': 'standard', 'selected': cfg.apps.tachyon_variant === 'standard' ? 'selected' : null }, _('Standard (Full build)'))
		];
		if (tachyonInfo.supports_perf) {
			variantOpts.push(E('option', { 'value': 'perf', 'selected': cfg.apps.tachyon_variant === 'perf' ? 'selected' : null }, _('Perf (High-performance build)')));
		}
		var variantSel = E('select', { 'class': 'cbi-input-select' }, variantOpts);
		var betaCb = E('input', { 'type': 'checkbox', 'checked': cfg.apps.tachyon_prerelease ? 'checked' : null });
		var useProxyCb = E('input', { 'type': 'checkbox', 'checked': cfg.apps.use_proxy_for_updates !== false ? 'checked' : null });
		var ghProxyCtl = api.buildGhProxyControl(cfg.apps.gh_proxy_url);

		function syncComponentSettings() {
			cfg.apps.tachyon_variant = variantSel.value;
			cfg.apps.tachyon_prerelease = betaCb.checked;
			cfg.apps.use_proxy_for_updates = useProxyCb.checked;
			cfg.apps.gh_proxy_url = ghProxyCtl.getValue();
			return api.put('/api/v1/config', cfg).then(function(res) {
				if (res && res._rev) cfg._rev = res._rev;
				return res;
			});
		}

		var colgroup = E('colgroup', {}, [
			E('col', { 'style': 'width:14%;' }),
			E('col', { 'style': 'width:26%;' }),
			E('col', { 'style': 'width:14%;' }),
			E('col', { 'style': 'width:46%;' })
		]);

		var rows = [
			colgroup,
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th', 'style': 'text-align:left;' }, _('Component')),
				E('th', { 'class': 'th', 'style': 'text-align:left;' }, _('Path')),
				E('th', { 'class': 'th', 'style': 'text-align:left;' }, _('Version')),
				E('th', { 'class': 'th', 'style': 'text-align:left;' }, _('Actions'))
			])
		];

		comps.forEach(function(c) {
			var infoSpan = E('span', { 'style': 'margin-left:6px;min-width:0;word-break:break-word;font-size:12px;text-align:left;' }, '');
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'style': 'text-align:left;overflow-wrap:anywhere;' }, c.name),
				E('td', { 'class': 'td', 'style': 'text-align:left;overflow-wrap:anywhere;' }, c.path),
				E('td', { 'class': 'td', 'style': 'text-align:left;white-space:nowrap;' }, c.installed ? c.version : _('Not installed')),
				E('td', { 'class': 'td', 'style': 'text-align:left;' }, [
					E('div', { 'style': 'display:flex;align-items:center;justify-content:flex-start;gap:6px;flex-wrap:wrap;width:100%;' }, [
						E('button', { 'class': 'btn cbi-button cbi-button-action', 'style': 'flex-shrink:0;', 'click': function() {
							infoSpan.textContent = _('Checking...');
							syncComponentSettings().then(function() {
								return api.post('/api/v1/components/check', { component: c.name });
							}).then(function(r) {
								if (r && r.ok && r.data) {
									infoSpan.textContent = r.data.remote_version + (r.data.has_update ? (' (' + _('Update available') + ')') : (' (' + _('Latest') + ')'));
								} else {
									infoSpan.textContent = (r && api.translateMsg(r.error)) || _('Check failed');
								}
							}).catch(function(err) {
								infoSpan.textContent = api.errText(err);
							});
						} }, _('Check')),
						E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'flex-shrink:0;', 'click': function() {
							ui.showModal(_('Updating %s').format(c.name), [ E('p', { 'class': 'spinning' }, _('Downloading and verifying SHA256...')) ]);
							syncComponentSettings().then(function() {
								return api.post('/api/v1/components/update', { component: c.name });
							}).then(function(r) {
								ui.hideModal();
								if (r && r.ok) window.location.reload();
								else api.notify(ui, (r && api.translateMsg(r.error)) || _('Update failed'), 'danger');
							}).catch(function(err) {
								ui.hideModal();
								api.notify(ui, api.errText(err), 'danger');
							});
						} }, _('Update')),
						infoSpan
					])
				])
			]));
		});

		var helpBtn = E('a', {
			'href': 'javascript:void(0)',
			'style': 'display:inline-block;width:18px;height:18px;line-height:18px;text-align:center;border-radius:50%;border:1px solid currentColor;font-weight:bold;text-decoration:none;margin-left:6px;',
			'click': function() {
				ui.showModal(_('Tachyon Build Variant'), [
					E('p', {}, _('Light (~5.6MB): Slim router build without server inbounds and diagnostic tools. Recommended for 128MB/flash-constrained routers.')),
					E('p', {}, _('Standard (~6.5MB): Full build including client/server inbounds and tachyon-core inspect.')),
					E('p', {}, _('Perf (~11MB): High-throughput build, available on aarch64 and x86_64 only.')),
					E('div', { 'class': 'right' }, [ E('button', { 'class': 'btn cbi-button-apply', 'click': ui.hideModal }, _('OK')) ])
				]);
			}
		}, '?');

		var settingsTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '25%' }, [ _('Tachyon Build Variant'), helpBtn ]), E('td', { 'class': 'td left' }, variantSel) ]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Tachyon Include Pre-release (Beta)')), E('td', { 'class': 'td left' }, betaCb) ]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Use Proxy for Updates')),
				E('td', { 'class': 'td left' }, [
					E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px;cursor:pointer;' }, [
						useProxyCb,
						E('span', {}, _('Accelerate component downloads via local proxy when running'))
					])
				])
			]),
			E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('GitHub Proxy')), E('td', { 'class': 'td left' }, ghProxyCtl.el) ])
		]);

		var saveBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply', 'style': 'margin-top:.75rem;', 'click': function() {
			syncComponentSettings().then(function() {
				api.notify(ui, _('Component settings saved.'), 'info');
			}).catch(function(err) {
				api.notify(ui, api.errText(err), 'danger');
			});
		} }, _('Save Settings'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Components')),
			E('div', { 'class': 'cbi-section' }, [ E('table', { 'class': 'table', 'style': 'table-layout:fixed;width:100%;' }, rows) ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Update Options')), settingsTable, saveBtn ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
