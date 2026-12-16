#!/usr/bin/env lua
-- Golden fixture and unit test suite for PassWall Tachyon-Core integration.
-- Validates every generated configuration with the official `tachyon-core check -c`.

local ROOT = "/home/rainan/projects/passwall-rust"
local LUCI_ROOT = ROOT .. "/openwrt-passwall/luci-app-passwall"
local TACHYON_BIN = ROOT .. "/.tools/tachyon-bin/tachyon-core"
local GOLDEN_DIR = ROOT .. "/tests/golden"
local TMP_OUT = "/tmp/passwall_tachyon_tests"

package.path = ROOT .. "/tests/?.lua;" .. package.path
local mock = require "mock_luci"
mock.install(LUCI_ROOT)

local api = require "luci.passwall.api"
local com = require "luci.passwall.com"
local util_tachyon = require "luci.passwall.util_tachyon"
local jsonc = require "luci.jsonc"

os.execute("mkdir -p " .. TMP_OUT .. " " .. GOLDEN_DIR)

local passed, failed = 0, 0
local function check(name, cond, detail)
	if cond then
		passed = passed + 1
		print(string.format("[PASS] %s", name))
	else
		failed = failed + 1
		print(string.format("[FAIL] %s: %s", name, tostring(detail or "assertion failed")))
	end
end

local function tachyon_check_json(name, json_str)
	if not json_str or json_str == "" then
		check(name, false, "empty JSON output")
		return false
	end
	local safe_name = name:gsub("[^%w_%-]", "_") .. ".json"
	local cfg_file = GOLDEN_DIR .. "/" .. safe_name
	local f = assert(io.open(cfg_file, "w"))
	f:write(json_str .. "\n")
	f:close()
	local p = io.popen(string.format("%q check -c %q 2>&1; echo __RC__$?", TACHYON_BIN, cfg_file))
	local out = p:read("*a") or ""
	p:close()
	local rc = tonumber(out:match("__RC__(%d+)%s*$"))
	local clean_out = out:gsub("__RC__%d+%s*$", "")
	check("tachyon-core check: " .. name, rc == 0, clean_out)
	return rc == 0, cfg_file
end

-- ============================================================
-- 1. Unit tests: version comparison, arch support, component check
-- ============================================================
check("compare_versions: 0.7.6 < 0.7.7-beta.7", api.compare_versions("0.7.6", "<", "0.7.7-beta.7"))
check("compare_versions: 0.7.7-beta.6 < 0.7.7-beta.7", api.compare_versions("0.7.7-beta.6", "<", "0.7.7-beta.7"))
check("compare_versions: 0.7.7-beta.7 < 0.7.7", api.compare_versions("0.7.7-beta.7", "<", "0.7.7"))
check("compare_versions: 0.7.7 not < 0.7.7-beta.7", not api.compare_versions("0.7.7", "<", "0.7.7-beta.7"))
check("compare_versions: 0.7.7-beta.7 < 0.7.7-rc.1", api.compare_versions("0.7.7-beta.7", "<", "0.7.7-rc.1"))
check("compare_versions: OpenWrt 26.4.1-r1 < 26.4.1-r2", api.compare_versions("26.4.1-r1", "<", "26.4.1-r2"))

check("tachyon_supports_perf: aarch64", api.tachyon_supports_perf("aarch64") == true)
check("tachyon_supports_perf: x86_64", api.tachyon_supports_perf("x86_64") == true)
check("tachyon_supports_perf: armv7 is false", api.tachyon_supports_perf("armv7") == false)
check("tachyon_supports_perf: mipsel is false", api.tachyon_supports_perf("mipsel") == false)

-- Component update check tests (stable, beta, variant selection, perf fallback, SHA256SUMS fallback)
local fake_release_stable = jsonc.stringify({
	tag_name = "v0.7.6",
	html_url = "https://github.com/Dushnilin/tachyon-core/releases/tag/v0.7.6",
	assets = {
		{ name = "tachyon-core-aarch64-v0.7.6_light.tar.gz", browser_download_url = "https://dl/aarch64-light.tar.gz", size = 5414212, digest = "sha256:" .. string.rep("a", 64) },
		{ name = "tachyon-core-aarch64-v0.7.6.tar.gz", browser_download_url = "https://dl/aarch64-std.tar.gz", size = 6299503, digest = "sha256:" .. string.rep("b", 64) },
		{ name = "tachyon-core-aarch64-v0.7.6-perf.tar.gz", browser_download_url = "https://dl/aarch64-perf.tar.gz", size = 11374164, digest = "sha256:" .. string.rep("c", 64) },
		{ name = "tachyon-core-armv7-v0.7.6.tar.gz", browser_download_url = "https://dl/armv7-std.tar.gz", size = 6000000 },
		{ name = "SHA256SUMS", browser_download_url = "https://dl/SHA256SUMS", size = 1024 }
	}
})
local fake_release_beta = jsonc.stringify({
	{
		tag_name = "v0.7.7-beta.7",
		html_url = "https://github.com/Dushnilin/tachyon-core/releases/tag/v0.7.7-beta.7",
		assets = {
			{ name = "tachyon-core-aarch64-v0.7.7-beta.7_light.tar.gz", browser_download_url = "https://dl/beta-light.tar.gz", size = 5500000, digest = "sha256:" .. string.rep("d", 64) }
		}
	}
})
mock.set_curl_responses({
	["https://api.github.com/repos/Dushnilin/tachyon-core/releases/latest"] = fake_release_stable,
	["https://api.github.com/repos/Dushnilin/tachyon-core/releases?per_page=1"] = fake_release_beta,
	["https://dl/SHA256SUMS"] = string.rep("e", 64) .. "  ./tachyon-core-armv7-v0.7.6.tar.gz\n"
})

-- Test light variant on aarch64 (default)
mock.reset_uci({
	passwall = {
		global_app = { [".type"] = "global_app", [".name"] = "global_app", tachyon_file = "/usr/bin/tachyon-core", tachyon_variant = "light", tachyon_prerelease = "0" }
	}
})
local res = api.to_check("aarch64", "tachyon")
check("to_check aarch64 light", res.code == 0 and res.data.name == "tachyon-core-aarch64-v0.7.6_light.tar.gz", jsonc.stringify(res))

-- Test perf variant on aarch64
mock.reset_uci({
	passwall = {
		global_app = { [".type"] = "global_app", [".name"] = "global_app", tachyon_file = "/usr/bin/tachyon-core", tachyon_variant = "perf", tachyon_prerelease = "0" }
	}
})
res = api.to_check("aarch64", "tachyon")
check("to_check aarch64 perf", res.code == 0 and res.data.name == "tachyon-core-aarch64-v0.7.6-perf.tar.gz", jsonc.stringify(res))

-- Test perf fallback to standard on armv7 + SHA256SUMS fallback digest
res = api.to_check("armv7", "tachyon")
check("to_check armv7 perf->standard + SHA256SUMS", res.code == 0 and res.data.name == "tachyon-core-armv7-v0.7.6.tar.gz" and res.data.digest == ("sha256:" .. string.rep("e", 64)), jsonc.stringify(res))

-- Test beta channel on aarch64
mock.reset_uci({
	passwall = {
		global_app = { [".type"] = "global_app", [".name"] = "global_app", tachyon_file = "/usr/bin/tachyon-core", tachyon_variant = "light", tachyon_prerelease = "1" }
	}
})
res = api.to_check("aarch64", "tachyon")
check("to_check aarch64 beta", res.code == 0 and res.remote_version == "v0.7.7-beta.7" and res.data.name == "tachyon-core-aarch64-v0.7.7-beta.7_light.tar.gz", jsonc.stringify(res))

-- ============================================================
-- 2. Golden Protocol & Feature Fixtures validated by tachyon-core check -c
-- ============================================================
local TEST_WG_PRIV = "KL6DAAkh3Ryeb5J+nZzRpgEa/nxeTyOq6IY/6hCASnI="
local TEST_WG_PUB  = "BQyKkWmudnOmOA2c/J38o6ZYCyV1wdtHagNKfmXssGw="
local TEST_REALITY_PUB = "TPMsJpTd7BJ-mfp7k8Ekcvg-IZFgrC1Udg9xxz_LCF8"
local TEST_ECDSA_PRIV = "MHcCAQEEIFovvNIwp/jBq/QET6SkehulYkEOTxUvoiGrIM2TyS7YoAoGCCqGSM49AwEHoUQDQgAEg3vMuM5J8e7vYxVFum2KLSc6GueCvrvRL8O1NbTUyciBgzF4IfGQkYhfxA4yfhIYvtYHiH7KHiknPWcZK18h4A=="
local TEST_ECDSA_PUB  = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg3vMuM5J8e7vYxVFum2KLSc6GueCvrvRL8O1NbTUyciBgzF4IfGQkYhfxA4yfhIYvtYHiH7KHiknPWcZK18h4A=="

local base_nodes = {
	global_tachyon = { [".type"] = "global_tachyon", [".name"] = "global_tachyon" },
	global_rules = { [".type"] = "global_rules", [".name"] = "global_rules", v2ray_location_asset = "/usr/share/v2ray/" },

	n_vless_reality = {
		[".type"] = "nodes", [".name"] = "n_vless_reality", remarks = "VLESS-Reality",
		type = "Tachyon", protocol = "vless", address = "1.2.3.4", port = "443",
		uuid = "11111111-1111-1111-1111-111111111111", flow = "xtls-rprx-vision",
		tls = "1", tls_serverName = "www.cloudflare.com",
		utls = "1", fingerprint = "chrome",
		reality = "1", reality_publicKey = TEST_REALITY_PUB, reality_shortId = "abcd1234", reality_pq = "1"
	},
	n_vless_xhttp_xmux = {
		[".type"] = "nodes", [".name"] = "n_vless_xhttp_xmux", remarks = "VLESS-XHTTP-XMUX",
		type = "Tachyon", protocol = "vless", address = "xhttp.example.com", port = "443",
		uuid = "22222222-2222-2222-2222-222222222222",
		tls = "1", tls_serverName = "xhttp.example.com", utls = "1", fingerprint = "firefox",
		transport = "xhttp", xhttp_host = "xhttp.example.com", xhttp_path = "/xhttp",
		xhttp_mode = "auto", xhttp_padding_bytes = "100-1000", xhttp_no_grpc_header = "1",
		xhttp_xmux = "1", xhttp_xmux_max_concurrency = "16-32", xhttp_xmux_c_max_reuse_times = "64",
		xhttp_xmux_h_max_request_times = "600-900", xhttp_xmux_h_max_reusable_secs = "1800-3000",
		xhttp_xmux_h_keep_alive_period = "30"
	},
	n_vmess_ws = {
		[".type"] = "nodes", [".name"] = "n_vmess_ws", remarks = "VMess-WS",
		type = "Tachyon", protocol = "vmess", address = "vmess.example.com", port = "443",
		uuid = "33333333-3333-3333-3333-333333333333", security = "auto", alter_id = "0",
		global_padding = "1", authenticated_length = "1",
		tls = "1", tls_serverName = "vmess.example.com",
		transport = "ws", ws_path = "/ws?ed=2048", ws_host = "vmess.example.com",
		mux = "1", mux_type = "h2mux", mux_concurrency = "4", mux_padding = "1"
	},
	n_trojan_grpc = {
		[".type"] = "nodes", [".name"] = "n_trojan_grpc", remarks = "Trojan-gRPC",
		type = "Tachyon", protocol = "trojan", address = "trojan.example.com", port = "443",
		password = "secret-trojan-password",
		tls = "1", tls_serverName = "trojan.example.com", alpn = "h2",
		transport = "grpc", grpc_serviceName = "grpc-svc", grpc_health_check = "1",
		grpc_idle_timeout = "15s", grpc_health_check_timeout = "10s", grpc_permit_without_stream = "1"
	},
	n_trojan_httpupgrade = {
		[".type"] = "nodes", [".name"] = "n_trojan_httpupgrade", remarks = "Trojan-HTTPUpgrade",
		type = "Tachyon", protocol = "trojan", address = "hu.example.com", port = "443",
		password = "secret-password", tls = "1", tls_serverName = "hu.example.com",
		transport = "httpupgrade", httpupgrade_host = "hu.example.com", httpupgrade_path = "/up"
	},
	n_ss_2022_shadowtls = {
		[".type"] = "nodes", [".name"] = "n_ss_2022_shadowtls", remarks = "SS2022-ShadowTLS",
		type = "Tachyon", protocol = "shadowsocks", address = "5.6.7.8", port = "443",
		method = "2022-blake3-aes-128-gcm", password = "AAAAAAAAAAAAAAAAAAAAAA==",
		uot = "1", shadowtls = "1", shadowtls_version = "3", shadowtls_password = "stls-password",
		shadowtls_serverName = "www.bing.com", shadowtls_utls = "1", shadowtls_fingerprint = "chrome"
	},
	n_hysteria2 = {
		[".type"] = "nodes", [".name"] = "n_hysteria2", remarks = "HY2-Hop-Gecko",
		type = "Tachyon", protocol = "hysteria2", address = "hy2.example.com", port = "443",
		hysteria2_hop = "20000-30000", hysteria2_hop_interval = "20-40",
		hysteria2_up_mbps = "50", hysteria2_down_mbps = "200",
		hysteria2_auth_password = "hy2-password",
		hysteria2_obfs_type = "gecko", hysteria2_obfs_password = "obfs-password",
		hysteria2_obfs_MinPacketSize = "512", hysteria2_obfs_MaxPacketSize = "1200",
		hysteria2_idle_timeout = "30", hysteria2_keep_alive_period = "10",
		tls_serverName = "hy2.example.com", tls_allowInsecure = "1"
	},
	n_tuic = {
		[".type"] = "nodes", [".name"] = "n_tuic", remarks = "TUIC-v5",
		type = "Tachyon", protocol = "tuic", address = "tuic.example.com", port = "8443",
		uuid = "44444444-4444-4444-4444-444444444444", password = "tuic-password",
		tuic_congestion_control = "bbr", tuic_udp_relay_mode = "native",
		tuic_zero_rtt_handshake = "1", tuic_heartbeat = "10", tuic_alpn = "h3",
		tls_serverName = "tuic.example.com"
	},
	n_anytls = {
		[".type"] = "nodes", [".name"] = "n_anytls", remarks = "AnyTLS",
		type = "Tachyon", protocol = "anytls", address = "anytls.example.com", port = "443",
		password = "anytls-password", tls_serverName = "anytls.example.com",
		utls = "1", fingerprint = "chrome"
	},
	n_naive = {
		[".type"] = "nodes", [".name"] = "n_naive", remarks = "NaiveProxy",
		type = "Tachyon", protocol = "naive", address = "naive.example.com", port = "443",
		username = "alice", password = "secret", uot = "1",
		naive_quic = "1", naive_congestion_control = "bbr",
		tls_serverName = "naive.example.com",
		-- Verify util_tachyon strips forbidden insecure/disable_sni on naive!
		tls_allowInsecure = "1", tls_disable_sni = "1"
	},
	n_wireguard = {
		[".type"] = "nodes", [".name"] = "n_wireguard", remarks = "WireGuard",
		type = "Tachyon", protocol = "wireguard", address = "162.159.192.1", port = "2408",
		wireguard_local_address = { "172.16.0.2/32", "2606:4700:110::2/128" },
		wireguard_secret_key = TEST_WG_PRIV, wireguard_public_key = TEST_WG_PUB,
		wireguard_reserved = "12,34,56", wireguard_mtu = "1280", wireguard_keepAlive = "25"
	},
	n_amneziawg = {
		[".type"] = "nodes", [".name"] = "n_amneziawg", remarks = "AmneziaWG",
		type = "Tachyon", protocol = "amneziawg", address = "9.9.9.9", port = "51820",
		wireguard_local_address = { "10.8.0.2/32" },
		wireguard_secret_key = TEST_WG_PRIV, wireguard_public_key = TEST_WG_PUB,
		wireguard_mtu = "1280", wireguard_keepAlive = "25",
		awg_jc = "4", awg_jmin = "40", awg_jmax = "70",
		awg_s1 = "25", awg_s2 = "35", awg_s3 = "15", awg_s4 = "20",
		awg_h1 = "100000-200000", awg_h2 = "300000-400000",
		awg_h3 = "500000-600000", awg_h4 = "700000-800000"
	},
	n_masque_warp = {
		[".type"] = "nodes", [".name"] = "n_masque_warp", remarks = "MASQUE-WARP",
		type = "Tachyon", protocol = "masque", address = "162.159.198.1", port = "443",
		masque_profile = "cloudflare", masque_vhttp = "auto",
		masque_private_key = TEST_ECDSA_PRIV, masque_public_key = TEST_ECDSA_PUB,
		masque_ip = "172.16.0.2/32", masque_ipv6 = "2606:4700:110::2/128",
		masque_mtu = "1280", tls_serverName = "consumer-masque.cloudflareclient.com"
	},
	n_masque_std = {
		[".type"] = "nodes", [".name"] = "n_masque_std", remarks = "MASQUE-Standard",
		type = "Tachyon", protocol = "masque", address = "masque.example.com", port = "443",
		masque_profile = "standard", masque_vhttp = "h3",
		masque_uri = "https://masque.example.com/.well-known/masque/ip/*/*",
		masque_ip = "10.0.0.2/32", masque_mtu = "1280",
		tls_serverName = "masque.example.com"
	},
	n_socks = {
		[".type"] = "nodes", [".name"] = "n_socks", remarks = "Socks5",
		type = "Tachyon", protocol = "socks", address = "10.0.0.5", port = "1080",
		username = "u", password = "p", uot = "1"
	},
	n_http = {
		[".type"] = "nodes", [".name"] = "n_http", remarks = "HTTPS-Proxy",
		type = "Tachyon", protocol = "http", address = "proxy.example.com", port = "8443",
		username = "u", password = "p", tls = "1", tls_serverName = "proxy.example.com"
	},
	n_urltest = {
		[".type"] = "nodes", [".name"] = "n_urltest", remarks = "AutoBest",
		type = "Tachyon", protocol = "_urltest",
		urltest_node = { "n_vless_reality", "n_hysteria2", "n_anytls" },
		urltest_url = "https://www.gstatic.com/generate_204",
		urltest_interval = "3m", urltest_tolerance = "50", urltest_idle_timeout = "30m"
	},
	n_shunt = {
		[".type"] = "nodes", [".name"] = "n_shunt", remarks = "MainShunt",
		type = "Tachyon", protocol = "_shunt",
		default_node = "n_urltest", fakedns = "1", default_fakedns = "1",
		rule_direct = "_direct", rule_block = "_blackhole", rule_proxy = "n_vless_xhttp_xmux",
		rule_proxy_fakedns = "1"
	},
	rule_direct = {
		[".type"] = "shunt_rules", [".name"] = "rule_direct", remarks = "DirectRule",
		network = "tcp,udp", domain_list = "domain:cn\nfull:localhost", ip_list = "geoip:private\n223.5.5.5/32"
	},
	rule_block = {
		[".type"] = "shunt_rules", [".name"] = "rule_block", remarks = "BlockRule",
		domain_list = "domain:ads.example.com"
	},
	rule_proxy = {
		[".type"] = "shunt_rules", [".name"] = "rule_proxy", remarks = "ProxyRule",
		domain_list = "domain:openai.com\nregexp:^api\\..*\\.example\\.org$"
	}
}

mock.reset_uci({ passwall = base_nodes })

local protocol_fixtures = {
	"n_vless_reality",
	"n_vless_xhttp_xmux",
	"n_vmess_ws",
	"n_trojan_grpc",
	"n_trojan_httpupgrade",
	"n_ss_2022_shadowtls",
	"n_hysteria2",
	"n_tuic",
	"n_anytls",
	"n_naive",
	"n_wireguard",
	"n_amneziawg",
	"n_masque_warp",
	"n_masque_std",
	"n_socks",
	"n_http",
	"n_urltest",
}

for _, nid in ipairs(protocol_fixtures) do
	local out = util_tachyon.gen_config({
		flag = nid,
		node = nid,
		redir_port = "1041",
		tcp_proxy_way = "tproxy",
		local_socks_address = "127.0.0.1",
		local_socks_port = "1070",
		no_run = "1"
	})
	tachyon_check_json("protocol_" .. nid, out)
end

-- Shunt + Redirect/TProxy + Embedded DoH DNS + FakeDNS + Direct DNS
local shunt_doh_json = util_tachyon.gen_config({
	flag = "shunt_doh",
	node = "n_shunt",
	redir_port = "1041",
	tcp_proxy_way = "redirect",
	local_socks_address = "127.0.0.1",
	local_socks_port = "1070",
	local_http_address = "127.0.0.1",
	local_http_port = "1081",
	dns_listen_port = "15353",
	direct_dns_udp_server = "223.5.5.5",
	direct_dns_port = "53",
	direct_dns_query_strategy = "UseIPv4",
	remote_dns_doh = "https://1.1.1.1/dns-query",
	remote_dns_query_strategy = "UseIP",
	remote_dns_client_ip = "1.2.3.0/24",
	remote_rewrite_ttl = "60",
	no_run = "1"
})
tachyon_check_json("shunt_embedded_doh_fakedns", shunt_doh_json)

-- Standalone DNS (DoT / DoQ / DoH3) through local SOCKS
for _, mode_case in ipairs({
	{ name = "standalone_dns_dot", args = { remote_dns_tcp_server = "1.1.1.1", remote_dns_tcp_port = "853", remote_dns_tls = "1" } },
	{ name = "standalone_dns_doq", args = { remote_dns_udp_server = "dns.adguard-dns.com", remote_dns_udp_port = "853", remote_dns_quic = "1" } },
	{ name = "standalone_dns_doh3", args = { remote_dns_doh = "https://cloudflare-dns.com/dns-query,1.1.1.1", remote_dns_http3 = "1" } },
}) do
	local var = {
		flag = mode_case.name,
		dns_listen_port = "15354",
		dns_socks_address = "127.0.0.1",
		dns_socks_port = "1070",
		no_run = "1"
	}
	for k, v in pairs(mode_case.args) do var[k] = v end
	local out = util_tachyon.gen_config(var)
	tachyon_check_json(mode_case.name, out)
end

-- gen_proto_config (HTTP-to-SOCKS bridge + authenticated SOCKS/HTTP inbound)
local proto_json = util_tachyon.gen_proto_config({
	local_socks_address = "127.0.0.1",
	local_socks_port = "1080",
	local_socks_username = "u1",
	local_socks_password = "p1",
	local_http_address = "127.0.0.1",
	local_http_port = "1081",
	local_http_username = "u2",
	local_http_password = "p2",
	server_proto = "socks",
	server_address = "127.0.0.1",
	server_port = "1070",
})
tachyon_check_json("gen_proto_config", proto_json)

-- Chain proxy (preproxy + landing + custom node DoH resolver + ECH query + base64 xhttp_extra)
base_nodes.n_chain_preproxy = {
	[".type"] = "nodes", [".name"] = "n_chain_preproxy", remarks = "Chain-Preproxy",
	type = "Tachyon", protocol = "vless", address = "landing.example.com", port = "443",
	uuid = "55555555-5555-5555-5555-555555555555",
	tls = "1", tls_serverName = "landing.example.com",
	ech = "1", ech_query_server_name = "ech.example.com",
	domain_resolver = "https", domain_resolver_dns_https = "https://223.5.5.5/dns-query",
	domain_strategy = "prefer_ipv4",
	transport = "xhttp", xhttp_path = "/sub", xhttp_mode = "packet-up",
	xhttp_extra = api.base64Encode('{"noGRPCHeader":true}'),
	chain_proxy = "1", preproxy_node = "n_vless_reality"
}
base_nodes.n_chain_landing = {
	[".type"] = "nodes", [".name"] = "n_chain_landing", remarks = "Chain-Landing",
	type = "Tachyon", protocol = "anytls", address = "entry.example.com", port = "443",
	password = "pw", tls_serverName = "entry.example.com",
	chain_proxy = "2", to_node = "n_trojan_grpc"
}
base_nodes.n_iface_bind = {
	[".type"] = "nodes", [".name"] = "n_iface_bind", remarks = "Iface-Bind",
	type = "Tachyon", protocol = "trojan", address = "1.1.1.2", port = "443",
	password = "pw", tls = "1", tls_serverName = "iface.example.com",
	chain_proxy = "3", outbound_iface = "eth0"
}
mock.reset_uci({ passwall = base_nodes })

for _, cid in ipairs({ "n_chain_preproxy", "n_chain_landing", "n_iface_bind" }) do
	local out = util_tachyon.gen_config({
		flag = cid,
		node = cid,
		redir_port = "1041",
		tcp_proxy_way = "tproxy",
		no_run = "1"
	})
	tachyon_check_json("chain_" .. cid, out)
end

-- Verify api.get_core fallback priority: conservative when sing-box installed, auto-takeover by tachyon when alone
mock.reset_uci({
	passwall = {
		global_subscribe = { [".type"] = "global_subscribe", [".name"] = "global_subscribe" }
	}
})
check("get_core Auto conservative (sing-box > tachyon)", api.get_core("vless_type", {{false,"xray"},{true,"sing-box"},{true,"tachyon"}}) == "sing-box")
check("get_core Auto takeover when sing-box/xray absent", api.get_core("vless_type", {{false,"xray"},{false,"sing-box"},{true,"tachyon"}}) == "tachyon")

mock.reset_uci({
	passwall = {
		global_subscribe = { [".type"] = "global_subscribe", [".name"] = "global_subscribe", vless_type = "tachyon" }
	}
})
check("get_core explicit tachyon override", api.get_core("vless_type", {{true,"xray"},{true,"sing-box"},{true,"tachyon"}}) == "tachyon")

-- Verify node remarks formatting for Tachyon nodes
check("get_node_remarks Tachyon AmneziaWG", api.get_node_remarks(base_nodes.n_amneziawg) == "Tachyon AWG：[AmneziaWG]", api.get_node_remarks(base_nodes.n_amneziawg))
check("get_node_remarks Tachyon MASQUE", api.get_node_remarks(base_nodes.n_masque_warp) == "Tachyon MASQUE：[MASQUE-WARP]", api.get_node_remarks(base_nodes.n_masque_warp))
check("get_node_remarks Tachyon VLESS", api.get_node_remarks(base_nodes.n_vless_reality) == "Tachyon VLESS：[VLESS-Reality]", api.get_node_remarks(base_nodes.n_vless_reality))

print(string.format("\nSummary: %d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
