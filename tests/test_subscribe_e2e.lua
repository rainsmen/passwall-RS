#!/usr/bin/env lua
-- End-to-end test: real subscribe.lua URI parsing -> UCI nodes -> util_tachyon.lua -> tachyon-core check -c.

local ROOT = "/home/rainan/projects/passwall-rust"
local LUCI_ROOT = ROOT .. "/openwrt-passwall/luci-app-passwall"
local TACHYON_BIN = ROOT .. "/.tools/tachyon-bin/tachyon-core"
local TMP_OUT = "/tmp/passwall_tachyon_sub_e2e"

package.path = ROOT .. "/tests/?.lua;" .. package.path
local mock = require "mock_luci"
mock.install(LUCI_ROOT)

local api = require "luci.passwall.api"
local util_tachyon = require "luci.passwall.util_tachyon"
local jsonc = require "luci.jsonc"

os.execute("mkdir -p " .. TMP_OUT)

-- Add minimal nixio lock shim required by subscribe.lua
local nixio = package.loaded["nixio"]
nixio.open_flags = function() return 0 end
nixio.open = function()
	return {
		lock = function() return true end,
		write = function() return true end,
		read = function() return "" end,
		seek = function() return 0 end,
		close = function() end
	}
end

-- Pretend ONLY tachyon-core is installed (no sing-box, no xray) to verify full standalone takeover!
mock.set_bins({ ["/usr/bin/tachyon-core"] = true })

local TEST_WG_PRIV = "KL6DAAkh3Ryeb5J+nZzRpgEa/nxeTyOq6IY/6hCASnI="
local TEST_WG_PUB  = "BQyKkWmudnOmOA2c/J38o6ZYCyV1wdtHagNKfmXssGw="
local TEST_REALITY_PUB = "TPMsJpTd7BJ-mfp7k8Ekcvg-IZFgrC1Udg9xxz_LCF8"
local TEST_ECDSA_PRIV = "MHcCAQEEIFovvNIwp/jBq/QET6SkehulYkEOTxUvoiGrIM2TyS7YoAoGCCqGSM49AwEHoUQDQgAEg3vMuM5J8e7vYxVFum2KLSc6GueCvrvRL8O1NbTUyciBgzF4IfGQkYhfxA4yfhIYvtYHiH7KHiknPWcZK18h4A=="
local TEST_ECDSA_PUB  = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg3vMuM5J8e7vYxVFum2KLSc6GueCvrvRL8O1NbTUyciBgzF4IfGQkYhfxA4yfhIYvtYHiH7KHiknPWcZK18h4A=="

local uci_db = {
	passwall = {
		global = { [".type"] = "global", [".name"] = "global" },
		global_app = { [".type"] = "global_app", [".name"] = "global_app", tachyon_file = "/usr/bin/tachyon-core" },
		global_subscribe = { [".type"] = "global_subscribe", [".name"] = "global_subscribe", filter_keyword_mode = "0" },
		global_tachyon = { [".type"] = "global_tachyon", [".name"] = "global_tachyon" },
	}
}
mock.reset_uci(uci_db)

-- Ensure generated node IDs are unique during fast test execution
local id_counter = 0
api.gen_random_char = function()
	id_counter = id_counter + 1
	return "subnode_" .. id_counter
end

local links = table.concat({
	"vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=xhttp&path=%2Fx&host=x.example.com&mode=auto&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=" .. TEST_REALITY_PUB .. "&sid=abcd#Sub-VLESS-XHTTP",
	"trojan://pass123@trojan.example.com:443?security=tls&sni=trojan.example.com&type=grpc&serviceName=svc#Sub-Trojan-gRPC",
	"hy2://hy2pass@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=obfspw#Sub-HY2",
	"tuic://22222222-2222-2222-2222-222222222222:tuicpw@tuic.example.com:8443?sni=tuic.example.com&alpn=h3&congestion_control=bbr#Sub-TUIC",
	"anytls://anypw@anytls.example.com:443?sni=anytls.example.com&fp=chrome#Sub-AnyTLS",
	"naive+https://alice:secret@naive.example.com:443?sni=naive.example.com&uot=1#Sub-Naive",
	"wireguard://" .. api.UrlEncode(TEST_WG_PRIV) .. "@9.9.9.9:51820?publickey=" .. api.UrlEncode(TEST_WG_PUB) .. "&address=10.8.0.2/32&mtu=1280&jc=4&jmin=40&jmax=70&s1=20&s2=30&h1=100000&h2=200000&h3=300000&h4=400000#Sub-AWG",
	"masque://" .. api.UrlEncode(TEST_ECDSA_PRIV) .. "@162.159.198.1:443?publickey=" .. api.UrlEncode(TEST_ECDSA_PUB) .. "&address=172.16.0.2/32&sni=consumer-masque.cloudflareclient.com&alpn=h3#Sub-MASQUE-WARP",
}, "\n")

local lf = assert(io.open("/tmp/links.conf", "w"))
lf:write(links)
lf:close()

-- Load real subscribe.lua with clash_subconverter path redirected to repo copy
local sub_src = assert(io.open(LUCI_ROOT .. "/root/usr/share/passwall/subscribe.lua", "r")):read("*a")
sub_src = sub_src:gsub("^#![^\n]*\n", "")
sub_src = sub_src:gsub("/usr/share/passwall/clash_subconverter.lua", LUCI_ROOT .. "/root/usr/share/passwall/clash_subconverter.lua")

-- Provide minimal uci:section + revert shim for subscribe.lua
local cursor = package.loaded["luci.model.uci"].cursor()
cursor.revert = function() end
cursor.section = function(_, cfg, stype, name, values)
	uci_db[cfg] = uci_db[cfg] or {}
	local sec = { [".type"] = stype, [".name"] = name }
	for k, v in pairs(values or {}) do sec[k] = v end
	uci_db[cfg][name] = sec
end

_G.arg = { "add", "default" }
assert(loadstring(sub_src, "@subscribe.lua"))()

local passed, failed = 0, 0
local function check(name, cond, detail)
	if cond then
		passed = passed + 1
		print("[PASS] " .. name)
	else
		failed = failed + 1
		print("[FAIL] " .. name .. ": " .. tostring(detail or ""))
	end
end

local parsed_nodes = {}
for name, sec in pairs(uci_db.passwall) do
	if sec[".type"] == "nodes" then
		parsed_nodes[#parsed_nodes + 1] = sec
	end
end
table.sort(parsed_nodes, function(a, b) return (a.remarks or "") < (b.remarks or "") end)

check("subscribe.lua parsed all 8 URIs into Tachyon nodes", #parsed_nodes == 8, "got " .. tostring(#parsed_nodes))

for _, node in ipairs(parsed_nodes) do
	check("node type is Tachyon: " .. (node.remarks or "?"), node.type == "Tachyon", "type=" .. tostring(node.type))
	local cfg_json = util_tachyon.gen_config({
		flag = node[".name"],
		node = node[".name"],
		redir_port = "1041",
		tcp_proxy_way = "tproxy",
		no_run = "1"
	})
	local cfg_file = TMP_OUT .. "/" .. node[".name"] .. ".json"
	local f = assert(io.open(cfg_file, "w"))
	f:write(cfg_json)
	f:close()
	local p = io.popen(string.format("%q check -c %q 2>&1; echo __RC__$?", TACHYON_BIN, cfg_file))
	local out = p:read("*a") or ""
	p:close()
	local rc = tonumber(out:match("__RC__(%d+)%s*$"))
	check("subscribe -> util_tachyon -> tachyon-core check: " .. (node.remarks or node[".name"]), rc == 0, out:gsub("__RC__%d+%s*$", ""))
end

os.remove("/tmp/links.conf")
print(string.format("\nE2E Subscribe Summary: %d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
