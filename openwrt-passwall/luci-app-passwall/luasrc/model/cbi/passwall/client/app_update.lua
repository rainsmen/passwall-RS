local api = require "luci.passwall.api"

api.set_default_cbi()

local com = require "luci.passwall.com"

m = Map()

-- [[ App Settings ]]--
s = m:section(NamedSection, "@global_app[0]", "global_app", translate("App Update"))

s:appendTemplate("/app_update/app_version", {com = com})

o = s:option(Value, "gh_proxy_url", translate("GitHub Proxy"), translate("Use GitHub instead of proxy nodes for component updates."))
o.default = ""
o:value("", translate("Close(Not use)"))
o:value("https://gh-proxy.org")
o:value("https://v4.gh-proxy.org")
o:value("https://cdn.gh-proxy.org")
o:value("https://ghfast.top")

local tachyon_help_title = translate("Tachyon Build Variant")
local tachyon_help_detail = table.concat({
	translate("Light: Slim router build (~5.6MB). Removes server inbounds and diagnostic tools; recommended for 128MB/flash-constrained routers."),
	translate("Standard: Full build (~6.5MB). Includes client/server inbounds and built-in diagnostic tools (such as tachyon-core inspect)."),
	translate("Perf: High-performance build (~11MB). Optimized for higher throughput; only available on aarch64 and x86_64.")
}, "\n\n")
local tachyon_help_js = tachyon_help_detail:gsub("\\", "\\\\"):gsub("'", "\\'"):gsub('"', "&quot;"):gsub("\n", "\\n")
local tachyon_help_btn = string.format(
	' <a href="javascript:void(0);" onclick="alert(\'%s\');return false;" title="%s" style="display:inline-block;width:16px;height:16px;line-height:16px;text-align:center;border-radius:50%%;border:1px solid currentColor;font-size:12px;font-weight:bold;text-decoration:none;vertical-align:middle;margin-left:4px;">?</a>',
	tachyon_help_js,
	translate("Click to view variant differences")
)

o = s:option(ListValue, "tachyon_variant", tachyon_help_title .. tachyon_help_btn, translate("Choose which official tachyon-core prebuilt variant to download during component updates."))
o.default = "light"
o:value("light", translate("Light (Router slim build)"))
o:value("standard", translate("Standard (Full build)"))
if api.tachyon_supports_perf() then
	o:value("perf", translate("Perf (High-performance build)"))
end

o = s:option(Flag, "tachyon_prerelease", translate("Tachyon Include Pre-release (Beta)"), translate("When enabled, component updates will track GitHub pre-release/beta versions of tachyon-core instead of stable releases only."))
o.default = "0"

local k, v
for _, k in ipairs(com.order) do
	v = com[k]
	if k ~= "chinadns-ng" then
		o = s:option(Value, k:gsub("%-","_") .. "_file", translatef("%s App Path", v.name))
		o.default = v.default_path or ("/usr/bin/" .. k)
		o.placeholder = o.default
		function o:remove(section)
			self:write(section, self.default)
		end
	end
end

o = s:option(DummyValue, "tips", "　")
o.rawhtml = true
o.cfgvalue = function(t, n)
	return string.format('<font color="red">%s</font>', translate("if you want to run from memory, change the path, /tmp beginning then save the application and update it manually."))
end

return api.return_map(m)
