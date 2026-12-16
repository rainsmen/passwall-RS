local tachyon_bin = api.finded_com("tachyon")

if not tachyon_bin then
	return
end

-- [[ Tachyon ]]
local m, s1 = ...
local type_name = "Tachyon"

s1.fields["type"]:value(type_name, "Tachyon")
if not s1.fields["type"].default then
	s1.fields["type"].default = type_name
end

if s1.val["type"] ~= type_name then
	return
end

local s = NamedSection(m, arg[1], "tmp_" .. s1.sectiontype)
s.parent = s1
s.type_name = type_name
s.option_prefix = "tachyon_"
api.set_type_cbi(s)

local ss_method_new_list = {
	"none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"
}

local ss_method_old_list = {
	"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20",
}

local security_list = { "none", "auto", "aes-128-gcm", "chacha20-poly1305", "zero" }

o = s:option(ListValue, "protocol", translate("Protocol"))
o:value("vless", "VLESS")
o:value("vmess", "VMess")
o:value("trojan", "Trojan")
o:value("shadowsocks", "Shadowsocks")
o:value("hysteria2", "Hysteria2")
o:value("tuic", "TUIC")
o:value("anytls", "AnyTLS")
o:value("naive", "NaïveProxy")
o:value("wireguard", "WireGuard")
o:value("amneziawg", "AmneziaWG")
o:value("masque", "MASQUE")
o:value("socks", "Socks")
o:value("http", "HTTP")
o:value("_urltest", translate("URLTest"))
o:value("_shunt", translate("Shunt"))
o:value("_iface", translate("Custom Interface"))

local protocol_val = m:get(s.section, "protocol")
local formvalue_proto = s.fields["protocol"]:formvalue(s.section)
if formvalue_proto then
	protocol_val = formvalue_proto
end

local load_urltest_options = protocol_val == "_urltest"
local load_shunt_options = protocol_val == "_shunt"
local load_iface_options = protocol_val == "_iface"
local load_normal_options = true
if load_urltest_options or load_shunt_options or load_iface_options then
	load_normal_options = nil
end

local netdev_list = api.get_network_devices()
local node_list = api.get_node_list()

if load_urltest_options then -- [[ URLTest Start ]]
	o = s:option(ListValue, "node_add_mode", translate("Node Addition Method"))
	o:depends({ protocol = "_urltest" })
	o.default = "manual"
	o:value("manual", translate("Manual"))
	o:value("batch", translate("Batch"))

	o = s:option(MultiValue, "urltest_node", translate("URLTest node list"))
	o:depends({ node_add_mode = "manual" })
	o.widget = "checkbox"
	o.cast = "table"
	o.template = m:template_path("/cbi/nodes_multivalue")
	o.group = {}
	for k1, v1 in pairs(node_list) do
		if k1 == "socks_list" or k1 == "normal_list" then
			for _, v in ipairs(v1) do
				o:value(v.id, v.remark)
				o.group[#o.group + 1] = v.group or ""
			end
		end
	end

	o = s:option(MultiValue, "node_group", translate("Select Group"))
	o:depends({ node_add_mode = "batch" })
	o.widget = "checkbox"
	o:value("default", translate("default"))
	for k, _ in pairs(groups) do
		o:value(api.UrlEncode(k), k)
	end

	o = s:option(Value, "node_match_rule", translate("Node Matching Rules"))
	o:depends({ node_add_mode = "batch" })
	local descrStr = "Example: <code>^A && B && !C && D$</code><br>"
	descrStr = descrStr .. "This means the node remark must start with A (^), include B, exclude C (!), and end with D ($).<br>"
	descrStr = descrStr .. "Conditions are joined by <code>&&</code> (AND), and their order does not affect the result.<br>"
	descrStr = descrStr .. "Multiple groups can be separated by <code>||</code> (OR), matching succeeds if any group matches.<br>"
	descrStr = descrStr .. "Example: <code>A && B || C && D</code> means (A AND B) OR (C AND D)."
	o.description = translate(descrStr)

	o = s:option(Value, "urltest_url", translate("Probe URL"))
	o:depends({ protocol = "_urltest" })
	o:value("https://cp.cloudflare.com/", "Cloudflare")
	o:value("https://www.gstatic.com/generate_204", "Gstatic")
	o:value("https://www.google.com/generate_204", "Google")
	o:value("https://www.youtube.com/generate_204", "YouTube")
	o:value("https://connect.rom.miui.com/generate_204", "MIUI (CN)")
	o:value("https://connectivitycheck.platform.hicloud.com/generate_204", "HiCloud (CN)")
	o:value("https://wifi.vivo.com.cn/generate_204", "VIVO (CN)")
	o.default = o.keylist[2]
	o.description = translate("The URL used to detect the connection status.")

	o = s:option(Value, "urltest_interval", translate("Test interval"))
	o:depends({ protocol = "_urltest" })
	o.default = "3m"
	o.placeholder = "3m"
	o.description = translate("The interval between initiating probes.") .. "<br>" ..
		translate("The time format is numbers + units, such as '10s', '2h45m', and the supported time units are <code>s</code>, <code>m</code>, <code>h</code>, which correspond to seconds, minutes, and hours, respectively.") .. "<br>" ..
		translate("When the unit is not filled in, it defaults to seconds.") .. "<br>" ..
		translate("Test interval must be less or equal than idle timeout.")

	o = s:option(Value, "urltest_tolerance", translate("Test tolerance"), translate("The test tolerance in milliseconds."))
	o:depends({ protocol = "_urltest" })
	o.datatype = "uinteger"
	o.placeholder = "50"
	o.default = "50"

	o = s:option(Value, "urltest_idle_timeout", translate("Idle timeout"))
	o:depends({ protocol = "_urltest" })
	o.placeholder = "30m"
	o.default = "30m"
	o.description = translate("The idle timeout.") .. "<br>" ..
		translate("The time format is numbers + units, such as '10s', '2h45m', and the supported time units are <code>s</code>, <code>m</code>, <code>h</code>, which correspond to seconds, minutes, and hours, respectively.") .. "<br>" ..
		translate("When the unit is not filled in, it defaults to seconds.")

	o = s:option(Flag, "urltest_interrupt_exist_connections", translate("Interrupt existing connections"))
	o:depends({ protocol = "_urltest" })
	o.default = "0"
	o.description = translate("Interrupt existing connections when the selected outbound has changed.")
end -- [[ URLTest End ]]

if load_iface_options then -- [[ Custom Interface Start ]]
	o = s:option(Value, "iface", translate("Interface"))
	o:depends({ protocol = "_iface" })
	for _, d in ipairs(netdev_list) do
		o:value(d.name, d.label)
	end
end

if load_normal_options then

o = s:option(Value, "address", translate("Address (Support Domain Name)"))

o = s:option(Value, "port", translate("Port"))
o.datatype = "port"

o = s:option(Value, "uuid", translate("ID"))
o.password = true
o:depends({ protocol = "vmess" })
o:depends({ protocol = "vless" })
o:depends({ protocol = "tuic" })

o = s:option(Value, "username", translate("Username"))
o:depends({ protocol = "http" })
o:depends({ protocol = "socks" })
o:depends({ protocol = "naive" })

o = s:option(Value, "password", translate("Password"))
o.password = true
o:depends({ protocol = "http" })
o:depends({ protocol = "socks" })
o:depends({ protocol = "shadowsocks" })
o:depends({ protocol = "trojan" })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "anytls" })
o:depends({ protocol = "naive" })

-- [[ MASQUE (WARP / Standard RFC 9484) ]] --
o = s:option(ListValue, "masque_profile", translate("MASQUE Profile"))
o.default = "cloudflare"
o:value("cloudflare", "Cloudflare WARP")
o:value("standard", "Standard (RFC 9484)")
o:depends({ protocol = "masque" })

o = s:option(ListValue, "masque_vhttp", translate("MASQUE HTTP Version"))
o.default = "auto"
o:value("auto", "Auto")
o:value("h3", "HTTP/3")
o:value("h2", "HTTP/2 (Cloudflare)")
o:depends({ protocol = "masque" })

o = s:option(Value, "masque_uri", translate("MASQUE URI"))
o.placeholder = "https://cloudflareaccess.com"
o:depends({ protocol = "masque" })

o = s:option(Value, "masque_private_key", translate("Private Key") .. " (ECDSA DER Base64)")
o.password = true
o:depends({ protocol = "masque", masque_profile = "cloudflare" })

o = s:option(Value, "masque_public_key", translate("Public Key") .. " (PKIX DER Base64)")
o:depends({ protocol = "masque", masque_profile = "cloudflare" })

o = s:option(Value, "masque_ip", translate("Local IPv4"))
o.placeholder = "172.16.0.2/32"
o:depends({ protocol = "masque" })

o = s:option(Value, "masque_ipv6", translate("Local IPv6"))
o.placeholder = "2606:4700:110::2/128"
o:depends({ protocol = "masque" })

o = s:option(Value, "masque_mtu", translate("MTU"))
o.datatype = "uinteger"
o.default = "1280"
o.placeholder = "1280"
o:depends({ protocol = "masque" })

o = s:option(ListValue, "security", translate("Encrypt Method"))
for _, t in ipairs(security_list) do o:value(t) end
o:depends({ protocol = "vmess" })

o = s:option(ListValue, "ss_method", translate("Encrypt Method"))
o.rewrite_option = "method"
for _, t in ipairs(ss_method_new_list) do o:value(t) end
for _, t in ipairs(ss_method_old_list) do o:value(t) end
o:depends({ protocol = "shadowsocks" })

o = s:option(Flag, "uot", translate("UDP over TCP"))
o:depends({ protocol = "socks" })
o:depends({ protocol = "shadowsocks" })
o:depends({ protocol = "naive" })

o = s:option(Value, "alter_id", "Alter ID")
o.datatype = "uinteger"
o.default = "0"
o:depends({ protocol = "vmess" })

o = s:option(Flag, "global_padding", "global_padding", translate("Protocol parameter. Will waste traffic randomly if enabled."))
o.default = "0"
o:depends({ protocol = "vmess" })

o = s:option(Flag, "authenticated_length", "authenticated_length", translate("Protocol parameter. Enable length block encryption."))
o.default = "0"
o:depends({ protocol = "vmess" })

o = s:option(ListValue, "flow", translate("flow"))
o.default = ""
o:value("", translate("Disable"))
o:value("xtls-rprx-vision")
o:value("xtls-rprx-vision-udp443")
o:depends({ protocol = "vless", tls = true })

o = s:option(Value, "encryption", translate("Encryption"))
o.default = "none"
o.placeholder = "none"
o:depends({ protocol = "vless" })

-- [[ TUIC ]] --
o = s:option(ListValue, "tuic_congestion_control", translate("Congestion control algorithm"))
o.default = "cubic"
o:value("bbr", translate("BBR"))
o:value("cubic", translate("CUBIC"))
o:value("new_reno", translate("New Reno"))
o:depends({ protocol = "tuic" })

o = s:option(ListValue, "tuic_udp_relay_mode", translate("UDP relay mode"))
o.default = "native"
o:value("native", translate("native"))
o:value("quic", translate("QUIC"))
o:depends({ protocol = "tuic" })

o = s:option(Flag, "tuic_zero_rtt_handshake", translate("Enable 0-RTT QUIC handshake"))
o.default = "0"
o:depends({ protocol = "tuic" })

o = s:option(Value, "tuic_heartbeat", translate("Heartbeat interval(second)"))
o.datatype = "uinteger"
o.default = "3"
o:depends({ protocol = "tuic" })

o = s:option(ListValue, "tuic_alpn", translate("QUIC TLS ALPN"))
o.default = "default"
o:value("default", translate("Default"))
o:value("h3")
o:value("h2")
o:value("h3,h2")
o:value("http/1.1")
o:value("h2,http/1.1")
o:value("h3,h2,http/1.1")
o:depends({ protocol = "tuic" })

-- [[ Hysteria2 ]] --
o = s:option(Value, "hysteria2_hop", translate("Port hopping range"))
o.description = translate("Format as 1000:2000 or 1000-2000 Multiple groups are separated by commas (,).")
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_hop_interval", translate("Hop Interval(second)"), translate("Supports a fixed value or a random range (e.g., 30, 5-30), minimum 5."))
o.datatype = "or(uinteger,portrange)"
o.placeholder = "30"
o.default = "30"
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_auth_password", translate("Auth Password"))
o.password = true
o:depends({ protocol = "hysteria2" })

o = s:option(ListValue, "hysteria2_obfs_type", translate("Obfs Type"))
o:value("", translate("Disable"))
o:value("salamander")
o:value("gecko")
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_obfs_password", translate("Obfs Password"))
o:depends({ hysteria2_obfs_type = "salamander" })
o:depends({ hysteria2_obfs_type = "gecko" })

o = s:option(Value, "hysteria2_obfs_MinPacketSize", translate("Gecko Packet Size (min)"))
o.datatype = "uinteger"
o.placeholder = "512"
o.default = "512"
o:depends({ hysteria2_obfs_type = "gecko" })

o = s:option(Value, "hysteria2_obfs_MaxPacketSize", translate("Gecko Packet Size (max)"))
o.datatype = "uinteger"
o.placeholder = "1200"
o.default = "1200"
o:depends({ hysteria2_obfs_type = "gecko" })

o = s:option(Value, "hysteria2_up_mbps", translate("Max upload Mbps"))
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_down_mbps", translate("Max download Mbps"))
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_stream_recv_win", translate("QUIC stream receive window") .. " (MB)")
o.datatype = "range(1,1000)"
o.placeholder = "8"
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_conn_recv_win", translate("QUIC connection receive window") .. " (MB)")
o.datatype = "range(1,1000)"
o.placeholder = "20"
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_idle_timeout", translate("Idle Timeout"), translate("Units:seconds") .. " (4~120)")
o.datatype = "range(4,120)"
o:depends({ protocol = "hysteria2" })

o = s:option(Value, "hysteria2_keep_alive_period", translate("QUIC KeepAlive interval"), translate("Units:seconds") .. " (2~60)")
o.datatype = "range(2,60)"
o:depends({ protocol = "hysteria2" })

o = s:option(Flag, "hysteria2_disable_mtu_discovery", translate("Disable MTU detection"))
o.default = "0"
o:depends({ protocol = "hysteria2" })

-- [[ NaiveProxy ]] --
o = s:option(Value, "naive_insecure_concurrency", translate("Concurrent Tunnels"))
o.datatype = "uinteger"
o.placeholder = "0"
o.default = "0"
o:depends({ protocol = "naive" })

o = s:option(Flag, "naive_quic", translate("QUIC"))
o.default = "0"
o:depends({ protocol = "naive" })

o = s:option(ListValue, "naive_congestion_control", translate("Congestion control algorithm"))
o.default = "bbr"
o:value("bbr", translate("BBR"))
o:value("bbr2", translate("BBRv2"))
o:value("cubic", translate("CUBIC"))
o:value("reno", translate("New Reno"))
o:depends({ naive_quic = "1" })

-- [[ TLS ]] --
o = s:option(Flag, "tls", translate("TLS"))
o.default = "0"
o:depends({ protocol = "vmess" })
o:depends({ protocol = "vless" })
o:depends({ protocol = "http" })
o:depends({ protocol = "trojan" })
o:depends({ protocol = "shadowsocks" })
o:depends({ protocol = "anytls" })

o = s:option(ListValue, "alpn", translate("ALPN"))
o.default = "default"
o:value("default", translate("Default"))
o:value("h3")
o:value("h2")
o:value("h3,h2")
o:value("http/1.1")
o:value("h2,http/1.1")
o:value("h3,h2,http/1.1")
o:depends({ tls = true })

o = s:option(Flag, "tls_disable_sni", translate("Disable SNI"), translate("Do not send server name in ClientHello."))
o.default = "0"
o:depends({ tls = true })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "hysteria2" })
o:depends({ protocol = "masque" })

o = s:option(Value, "tls_serverName", "SNI " .. translate("Domain"))
o:depends({ tls = true })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "hysteria2" })
o:depends({ protocol = "naive" })
o:depends({ protocol = "masque" })

o = s:option(Flag, "tls_allowInsecure", translate("allowInsecure"), translate("Whether unsafe connections are allowed. When checked, Certificate validation will be skipped."))
o.default = "0"
o:depends({ tls = true })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "hysteria2" })
o:depends({ protocol = "masque" })

o = s:option(Value, "tls_pinSHA256", translate("TLS Chain Fingerprint (SHA256)"))
o:depends({ tls = true })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "hysteria2" })
o:depends({ protocol = "masque" })
o.description = translate("Once set, connects only when the server’s chain fingerprint matches.") ..
	string.format("<a href='javascript:void(0)' onclick='javascript:fetchCertSha256(this)'>%s</a>", "→ " .. translate("Fetch Manually"))

o = s:option(Flag, "tls_certificate", translate("TLS Certificate (PEM)"))
o.default = "0"
o:depends({ tls = true, reality = false })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "hysteria2" })
o:depends({ protocol = "naive" })
o:depends({ protocol = "masque" })

o = s:option(TextValue, "tls_certificate_pem", "　", translate("Full certificate (chain), PEM format."))
o.default = ""
o.rows = 5
o.wrap = "off"
o:depends({ tls_certificate = true })
o.cfgvalue = function(self, section)
	return (m:get(section, "tls_certificate_pem") or ""):gsub("\\n", "\n")
end
o.validate = function(self, value)
	value = api.trim(value):gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("[ \t]*\n[ \t]*", "\n"):gsub("\n+", "\n")
	return value:gsub("\n", "\\n")
end

o = s:option(Value, "cipherSuites", translate("Cipher Suites"), translate("Configures the list of supported cipher suites, separated by :"))
o:depends({ tls = true })
o:depends({ protocol = "masque" })

o = s:option(Flag, "ech", translate("ECH"))
o.default = "0"
o:depends({ tls = true, flow = "", reality = false })
o:depends({ protocol = "tuic" })
o:depends({ protocol = "hysteria2" })
o:depends({ protocol = "naive" })
o:depends({ protocol = "masque" })

o = s:option(TextValue, "ech_config", translate("ECH Config"))
o.default = ""
o.rows = 5
o.wrap = "off"
o:depends({ ech = true })
o.cfgvalue = function(self, section)
	return (m:get(section, "ech_config") or ""):gsub("\\n", "\n")
end
o.validate = function(self, value)
	value = api.trim(value):gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("[ \t]*\n[ \t]*", "\n"):gsub("\n+", "\n")
	return value:gsub("\n", "\\n")
end

o = s:option(Value, "ech_query_server_name", translate("ECH Query Domain"), translate("Overrides the domain name used for ECH HTTPS record queries."))
o:depends({ ech = true })

o = s:option(Flag, "utls", translate("uTLS"))
o.default = "0"
o:depends({ tls = true })

o = s:option(ListValue, "fingerprint", translate("Finger Print"))
o:value("chrome")
o:value("chrome_pq")
o:value("chrome_psk")
o:value("firefox")
o:value("edge")
o:value("safari")
o:value("360")
o:value("qq")
o:value("ios")
o:value("android")
o:value("random")
o:value("randomized")
o.default = "chrome"
o:depends({ utls = true })

-- [[ REALITY ]] --
o = s:option(Flag, "reality", translate("REALITY"))
o.default = "0"
o:depends({ protocol = "vless", tls = true })
o:depends({ protocol = "vmess", tls = true })
o:depends({ protocol = "shadowsocks", tls = true })
o:depends({ protocol = "trojan", tls = true })
o:depends({ protocol = "anytls", tls = true })
o:depends({ protocol = "http", tls = true })

o = s:option(Value, "reality_publicKey", translate("Public Key"))
o:depends({ reality = true })

o = s:option(Value, "reality_shortId", translate("Short Id"))
o:depends({ reality = true })

o = s:option(Flag, "reality_pq", translate("REALITY Post-Quantum (X25519MLKEM768)"))
o.default = "0"
o:depends({ reality = true })

-- [[ Transport ]] --
o = s:option(ListValue, "transport", translate("Transport"))
o:value("tcp", "TCP")
o:value("http", "HTTP")
o:value("ws", "WebSocket")
o:value("httpupgrade", "HTTPUpgrade")
o:value("xhttp", "XHTTP")
o:value("quic", "QUIC")
o:value("grpc", "gRPC")
o:depends({ protocol = "vmess" })
o:depends({ protocol = "vless" })
o:depends({ protocol = "trojan" })

-- [[ WireGuard & AmneziaWG ]] --
o = s:option(Value, "wireguard_public_key", translate("Public Key"))
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

o = s:option(Value, "wireguard_secret_key", translate("Private Key"))
o.password = true
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

o = s:option(Value, "wireguard_preSharedKey", translate("Pre shared key"))
o.password = true
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

o = s:option(DynamicList, "wireguard_local_address", translate("Local Address"))
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

o = s:option(Value, "wireguard_mtu", translate("MTU"))
o.default = "1408"
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

o = s:option(Value, "wireguard_reserved", translate("Reserved"), translate("Decimal numbers separated by \",\" or Base64-encoded strings."))
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

o = s:option(Value, "wireguard_keepAlive", translate("Keep Alive"))
o.default = "0"
o:depends({ protocol = "wireguard" })
o:depends({ protocol = "amneziawg" })

-- AmneziaWG 2.0 / 3.x obfuscation parameters
for _, item in ipairs({
	{ "awg_jc", "Jc (Junk Packet Count)", "uinteger" },
	{ "awg_jmin", "Jmin (Junk Min Size)", "uinteger" },
	{ "awg_jmax", "Jmax (Junk Max Size)", "uinteger" },
	{ "awg_s1", "S1 (Init Padding)", "uinteger" },
	{ "awg_s2", "S2 (Response Padding)", "uinteger" },
	{ "awg_s3", "S3 (Cookie Padding)", "uinteger" },
	{ "awg_s4", "S4 (Transport Padding)", "uinteger" },
	{ "awg_h1", "H1 (Init Magic Header)", nil },
	{ "awg_h2", "H2 (Response Magic Header)", nil },
	{ "awg_h3", "H3 (Underload Magic Header)", nil },
	{ "awg_h4", "H4 (Transport Magic Header)", nil },
	{ "awg_i1", "I1 (CPS Signature 1)", nil },
	{ "awg_i2", "I2 (CPS Signature 2)", nil },
	{ "awg_i3", "I3 (CPS Signature 3)", nil },
	{ "awg_i4", "I4 (CPS Signature 4)", nil },
	{ "awg_i5", "I5 (CPS Signature 5)", nil },
	{ "awg_header_protection_key", "AWG 3.x Header Protection Key", nil },
}) do
	o = s:option(Value, item[1], item[2])
	if item[3] then o.datatype = item[3] end
	o:depends({ protocol = "amneziawg" })
end

-- [[ TCP HTTP disguise ]] --
o = s:option(ListValue, "tcp_guise", translate("Camouflage Type"))
o:value("none", "none")
o:value("http", "http")
o:depends({ transport = "tcp" })

o = s:option(DynamicList, "tcp_guise_http_host", translate("HTTP Host"))
o:depends({ tcp_guise = "http" })

o = s:option(DynamicList, "tcp_guise_http_path", translate("HTTP Path"))
o.placeholder = "/"
o:depends({ tcp_guise = "http" })

-- [[ HTTP ]] --
o = s:option(DynamicList, "http_host", translate("HTTP Host"))
o:depends({ transport = "http" })

o = s:option(Value, "http_path", translate("HTTP Path"))
o.placeholder = "/"
o:depends({ transport = "http" })

o = s:option(Flag, "http_h2_health_check", translate("Health check"))
o:depends({ tls = true, transport = "http" })

o = s:option(Value, "http_h2_read_idle_timeout", translate("Idle timeout"))
o.default = "15"
o:depends({ http_h2_health_check = true })

o = s:option(Value, "http_h2_health_check_timeout", translate("Health check timeout"))
o.default = "15"
o:depends({ http_h2_health_check = true })

-- [[ WebSocket ]] --
o = s:option(Value, "ws_host", translate("WebSocket Host"))
o:depends({ transport = "ws" })

o = s:option(Value, "ws_path", translate("WebSocket Path"))
o.placeholder = "/"
o:depends({ transport = "ws" })

-- [[ HTTPUpgrade ]] --
o = s:option(Value, "httpupgrade_host", translate("HTTPUpgrade Host"))
o:depends({ transport = "httpupgrade" })

o = s:option(Value, "httpupgrade_path", translate("HTTPUpgrade Path"))
o.placeholder = "/"
o:depends({ transport = "httpupgrade" })

-- [[ XHTTP + XMUX ]] --
o = s:option(ListValue, "xhttp_mode", translate("XHTTP Mode"))
o.default = "auto"
o:value("auto", "auto")
o:value("packet-up", "packet-up")
o:value("stream-up", "stream-up")
o:value("stream-one", "stream-one")
o:depends({ transport = "xhttp" })

o = s:option(Value, "xhttp_host", translate("XHTTP Host"))
o:depends({ transport = "xhttp" })

o = s:option(Value, "xhttp_path", translate("XHTTP Path"))
o.placeholder = "/"
o:depends({ transport = "xhttp" })

o = s:option(Value, "xhttp_padding_bytes", translate("XHTTP Padding Bytes"))
o.placeholder = "100-1000"
o:depends({ transport = "xhttp" })

o = s:option(Flag, "xhttp_no_grpc_header", translate("XHTTP Disable gRPC Header"))
o.default = "0"
o:depends({ transport = "xhttp" })

o = s:option(TextValue, "xhttp_extra", translate("XHTTP Extra (JSON)"))
o.rows = 4
o.wrap = "off"
o:depends({ transport = "xhttp" })

o = s:option(Flag, "xhttp_xmux", translate("Enable XMUX"))
o.default = "0"
o:depends({ transport = "xhttp" })

o = s:option(Value, "xhttp_xmux_max_concurrency", "XMUX max_concurrency", translate("Fixed value or range (e.g. 16-32). Mutually exclusive with max_connections."))
o:depends({ xhttp_xmux = true })

o = s:option(Value, "xhttp_xmux_max_connections", "XMUX max_connections", translate("Used only when max_concurrency is empty."))
o:depends({ xhttp_xmux = true })

o = s:option(Value, "xhttp_xmux_c_max_reuse_times", "XMUX c_max_reuse_times")
o:depends({ xhttp_xmux = true })

o = s:option(Value, "xhttp_xmux_h_max_request_times", "XMUX h_max_request_times")
o:depends({ xhttp_xmux = true })

o = s:option(Value, "xhttp_xmux_h_max_reusable_secs", "XMUX h_max_reusable_secs")
o:depends({ xhttp_xmux = true })

o = s:option(Value, "xhttp_xmux_h_keep_alive_period", "XMUX h_keep_alive_period")
o.datatype = "uinteger"
o:depends({ xhttp_xmux = true })

-- [[ gRPC ]] --
o = s:option(Value, "grpc_serviceName", "ServiceName")
o:depends({ transport = "grpc" })

o = s:option(Flag, "grpc_health_check", translate("Health check"))
o:depends({ transport = "grpc" })

o = s:option(Value, "grpc_idle_timeout", translate("Idle timeout"))
o.default = "15"
o:depends({ grpc_health_check = true })

o = s:option(Value, "grpc_health_check_timeout", translate("Health check timeout"))
o.default = "15"
o:depends({ grpc_health_check = true })

o = s:option(Flag, "grpc_permit_without_stream", translate("Permit without stream"))
o.default = "0"
o:depends({ grpc_health_check = true })

-- [[ User-Agent ]] --
o = s:option(Value, "user_agent", translate("User-Agent"))
o.default = ""
o:value("", translate("default"))
o:value("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.131 Safari/537.36", "chrome")
o:value("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:90.0) Gecko/20100101 Firefox/90.0", "firefox")
o:value("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15", "safari")
o:value("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 Edg/91.0.864.70", "edge")
o:value("Go-http-client/1.1", "golang")
o:value("curl/7.68.0", "curl")
o:depends({ tcp_guise = "http" })
o:depends({ transport = "http" })
o:depends({ transport = "ws" })
o:depends({ transport = "httpupgrade" })
o:depends({ transport = "xhttp" })
o:depends({ protocol = "naive" })

-- [[ Mux ]] --
o = s:option(Flag, "mux", translate("Multiplex") .. " (Mux)")
o.rmempty = false
o:depends({ protocol = "vmess" })
o:depends({ protocol = "vless", flow = "" })
o:depends({ protocol = "shadowsocks", uot = "" })
o:depends({ protocol = "trojan" })

o = s:option(ListValue, "mux_type", translate("Mux protocol"))
o.default = "h2mux"
o:value("h2mux")
o:value("smux")
o:value("yamux")
o:depends({ mux = true })

o = s:option(Value, "mux_concurrency", translate("Mux concurrency"))
o.default = 4
o:depends({ mux = true, tcpbrutal = false })

o = s:option(Flag, "mux_padding", translate("Padding"))
o.default = "0"
o:depends({ mux = true })

o = s:option(Flag, "tcpbrutal", translate("TCP Brutal"))
o.default = "0"
o:depends({ mux = true })

o = s:option(Value, "tcpbrutal_up_mbps", translate("Max upload Mbps"))
o.default = "10"
o:depends({ tcpbrutal = true })

o = s:option(Value, "tcpbrutal_down_mbps", translate("Max download Mbps"))
o.default = "50"
o:depends({ tcpbrutal = true })

-- [[ ShadowTLS ]] --
o = s:option(Flag, "shadowtls", "ShadowTLS")
o.default = "0"
o:depends({ protocol = "vmess", tls = false })
o:depends({ protocol = "shadowsocks", tls = false })

o = s:option(ListValue, "shadowtls_version", "ShadowTLS " .. translate("Version"))
o.default = "3"
o:value("2", "ShadowTLS v2")
o:value("3", "ShadowTLS v3")
o:depends({ shadowtls = true })

o = s:option(Value, "shadowtls_password", "ShadowTLS " .. translate("Password"))
o.password = true
o:depends({ shadowtls = true })

o = s:option(Value, "shadowtls_serverName", "ShadowTLS " .. translate("Domain"))
o:depends({ shadowtls = true })

o = s:option(Flag, "shadowtls_utls", "ShadowTLS " .. translate("uTLS"))
o.default = "0"
o:depends({ shadowtls = true })

o = s:option(ListValue, "shadowtls_fingerprint", "ShadowTLS " .. translate("Finger Print"))
o:value("chrome")
o:value("firefox")
o:value("edge")
o:value("safari")
o:value("qq")
o:value("ios")
o:value("random")
o.default = "chrome"
o:depends({ shadowtls = true, shadowtls_utls = true })

-- [[ Node DNS & Domain Strategy ]] --
o = s:option(ListValue, "domain_resolver", translate("Domain DNS Resolve"))
o.description = translate("If the node address is a domain name, this DNS will be used for resolution.") .. "<br>" .. string.format('<font color="red">%s</font>',
	translate("Note: For node-specific DNS only. Keep Auto to avoid extra overhead."))
o:value("", translate("Auto"))
o:value("tcp", "TCP")
o:value("udp", "UDP")
o:value("https", "DoH")

o = s:option(Value, "domain_resolver_dns", "DNS")
o.datatype = "or(ipaddr,ipaddrport)"
o:value("114.114.114.114")
o:value("223.5.5.5:53")
o.default = o.keylist[1]
o:depends({ domain_resolver = "tcp" })
o:depends({ domain_resolver = "udp" })

o = s:option(Value, "domain_resolver_dns_https", "DNS")
o:value("https://120.53.53.53/dns-query", "DNSPod")
o:value("https://223.5.5.5/dns-query", "AliDNS")
o.default = o.keylist[1]
o:depends({ domain_resolver = "https" })

o = s:option(ListValue, "domain_strategy", translate("Domain Strategy"), translate("If is domain name, The requested domain name will be resolved to IP before connect."))
o.default = ""
o:value("", translate("Auto"))
o:value("prefer_ipv4", translate("Prefer IPv4"))
o:value("prefer_ipv6", translate("Prefer IPv6"))
o:value("ipv4_only", translate("IPv4 Only"))
o:value("ipv6_only", translate("IPv6 Only"))

local protocols = s.fields["protocol"].keylist
if #protocols > 0 then
	for _, v in ipairs(protocols) do
		if not v:find("^_") then
			local depends_condition = { protocol = v }
			s.fields["address"]:depends(depends_condition)
			s.fields["port"]:depends(depends_condition)
			s.fields["domain_resolver"]:depends(depends_condition)
			s.fields["domain_strategy"]:depends(depends_condition)
		end
	end
end
end
-- [[ Normal single node End ]]

if not load_shunt_options then
	o = s:option(ListValue, "chain_proxy", translate("Chain Proxy"))
	o:value("", translate("Close(Not use)"))
	if not (load_iface_options or load_urltest_options) then
		o:value("1", translate("Preproxy Node"))
		o:value("3", translate("Outbound Interface"))
	end
	o:value("2", translate("Landing Node"))

	o1 = s:option(ListValue, "preproxy_node", translate("Preproxy Node"), translate("Only support a layer of proxy."))
	o1:depends({ chain_proxy = "1" })
	o1.template = m:template_path("/cbi/nodes_listvalue")
	o1.group = {}

	o3 = s:option(Value, "outbound_iface", translate("Outbound Interface"))
	o3:depends({ chain_proxy = "3" })
	o3:value("", translate("All"))
	for _, d in ipairs(netdev_list) do
		o3:value(d.name, d.label)
	end

	o2 = s:option(ListValue, "to_node", translate("Landing Node"), translate("Only support a layer of proxy."))
	o2:depends({ chain_proxy = "2" })
	o2.template = m:template_path("/cbi/nodes_listvalue")
	o2.group = {}

	for k1, v1 in pairs(node_list) do
		if k1 ~= "shunt_list" and k1 ~= "iface_list" then
			for _, v in ipairs(v1) do
				if v.id ~= s.section then
					o1:value(v.id, v.remark)
					o1.group[#o1.group + 1] = (v.group and v.group ~= "") and v.group or translate("default")
					if k1 == "normal_list" then
						o2:value(v.id, v.remark)
						o2.group[#o2.group + 1] = (v.group and v.group ~= "") and v.group or translate("default")
					end
				end
			end
		end
	end
end

api.type_cbi_section(s1, s)

if load_shunt_options then
	local shunt_lua = loadfile("/usr/lib/lua/luci/model/cbi/passwall/client/include/shunt_options.lua")
	setfenv(shunt_lua, getfenv(1))(m, s1, {
		node = {
			[".name"] = s.section,
			type = type_name,
		},
		node_list = node_list,
	})
end
