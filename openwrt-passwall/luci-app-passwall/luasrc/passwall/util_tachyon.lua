module("luci.passwall.util_tachyon", package.seeall)
local api = require "luci.passwall.api"
local sys = api.sys
local jsonc = api.jsonc
local fs = api.fs
local CACHE_PATH = api.CACHE_PATH
local ECH_DNS_TAG = "ech-dns"

local GLOBAL = {
	DNS_SERVER = {},
	DNS_HOSTNAME = {},
	VPS_EXCLUDE = {}
}

local GEO_VAR = {
	OK = nil,
	DIR = nil,
	SITE_PATH = nil,
	IP_PATH = nil,
	SITE_TAGS = {},
	IP_TAGS = {},
	-- Share .srs cache directory with sing-box to save tmpfs RAM on 128MB routers.
	TO_SRS_PATH = CACHE_PATH .. "/singbox_srss/"
}

local function reset_state()
	GLOBAL = {
		DNS_SERVER = {},
		DNS_HOSTNAME = {},
		VPS_EXCLUDE = {}
	}
	GEO_VAR.SITE_TAGS = {}
	GEO_VAR.IP_TAGS = {}
end

function check_geoview()
	if not GEO_VAR.OK then
		GEO_VAR.OK = (api.finded_com("geoview") and api.compare_versions(api.get_app_version("geoview"), ">=", "0.1.10")) and 1 or 0
	end
	if GEO_VAR.OK == 0 then
		api.log("Warning: Geoview is missing or too old; Tachyon shunt rules cannot convert geoip/geosite.")
	else
		GEO_VAR.DIR = GEO_VAR.DIR or (api.uci_get_c("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"):match("^(.*)/")
		GEO_VAR.SITE_PATH = GEO_VAR.SITE_PATH or (GEO_VAR.DIR .. "/geosite.dat")
		GEO_VAR.IP_PATH = GEO_VAR.IP_PATH or (GEO_VAR.DIR .. "/geoip.dat")
		if not fs.access(GEO_VAR.TO_SRS_PATH) then
			fs.mkdir(GEO_VAR.TO_SRS_PATH)
		end
	end
	return GEO_VAR.OK
end

function geo_convert_srs(var)
	if check_geoview() ~= 1 then
		return
	end
	local geo_path = var["geo_path"]
	local prefix = var["prefix"]
	local rule_name = var["rule_name"]
	local output_srs_file = GEO_VAR.TO_SRS_PATH .. prefix .. "-" .. rule_name .. ".srs"
	local bin = api.finded_com("geoview")
	if not fs.access(output_srs_file) and bin then
		local cmd = string.format("%q -type %q -action convert -input %q -list %q -output %q -lowmem=true",
			bin, prefix, geo_path, rule_name, output_srs_file)
		local code, out = api.exec_call(cmd)
		if code ~= 0 or not fs.access(output_srs_file) then
			api.log(string.format("  - %s:%s convert to srs: failed! [%s]", prefix, rule_name, out))
		end
	end
end

local function convert_geofile()
	if check_geoview() ~= 1 then
		return
	end
	local function convert(file_path, prefix, tags)
		if next(tags) and fs.access(file_path) then
			for k in pairs(tags) do
				geo_convert_srs({["geo_path"] = file_path, ["prefix"] = prefix, ["rule_name"] = k})
			end
		end
	end
	convert(GEO_VAR.SITE_PATH, "geosite", GEO_VAR.SITE_TAGS)
	convert(GEO_VAR.IP_PATH, "geoip", GEO_VAR.IP_TAGS)
end

local function get_log_level(s)
	if s == "warning" then s = "warn" end
	return s
end

local function parse_int_or_range(val)
	if val == nil then return nil end
	local s = api.trim(tostring(val))
	if s == "" then return nil end
	if s:match("^%d+$") then
		return tonumber(s)
	end
	return s
end

local function parse_csv_list(val)
	if not val or val == "" then return nil end
	if type(val) == "table" then
		return #val > 0 and val or nil
	end
	local list = {}
	string.gsub(val, '[^,]+', function(w)
		w = api.trim(w)
		if w ~= "" then
			table.insert(list, w)
		end
	end)
	return #list > 0 and list or nil
end

local function add_ech_dns(dns, outbounds)
	local domains, seen = {}, {}
	for _, outbound in ipairs(outbounds) do
		local tls = outbound.tls
		local ech = tls and tls.ech
		if ech and ech.enabled and not ech.config then
			local query_name = ech.query_server_name or tls.server_name
			if not query_name or query_name == "" then
				query_name = outbound.server and api.datatypes.hostname(outbound.server) and outbound.server
			end
			if query_name then
				if not seen[query_name] then
					domains[#domains + 1] = query_name
					seen[query_name] = true
				end
				outbound.domain_resolver = outbound.domain_resolver or {}
				outbound.domain_resolver.server = ECH_DNS_TAG
			end
		end
	end
	if #domains > 0 then
		table.insert(dns.servers, {
			tag = ECH_DNS_TAG,
			type = "https",
			server = "223.5.5.5"
		})
		dns.rules = dns.rules or {}
		table.insert(dns.rules, 1, {
			domain = domains,
			server = ECH_DNS_TAG
		})
	end
end

-- Serialization seam: Phase 1 emits strictly validated JSON; keep isolated for future native tachyon/v1 YAML migration.
function serialize_config(config)
	if not config then return nil end
	return jsonc.stringify(config, 1)
end

local function build_xhttp_transport(node)
	local xhttp = {
		type = "xhttp",
		host = (node.xhttp_host and node.xhttp_host ~= "") and node.xhttp_host or nil,
		path = (node.xhttp_path and node.xhttp_path ~= "") and node.xhttp_path or "/",
		mode = (node.xhttp_mode and node.xhttp_mode ~= "") and node.xhttp_mode or nil,
		headers = (node.user_agent and node.user_agent ~= "") and {
			["User-Agent"] = node.user_agent
		} or nil,
		x_padding_bytes = (node.xhttp_padding_bytes and node.xhttp_padding_bytes ~= "") and node.xhttp_padding_bytes or nil,
		no_grpc_header = (node.xhttp_no_grpc_header == "1") and true or nil,
		sc_max_each_post_bytes = parse_int_or_range(node.xhttp_sc_max_each_post_bytes),
		sc_min_posts_interval_ms = parse_int_or_range(node.xhttp_sc_min_posts_interval_ms),
		sc_max_concurrent_posts = parse_int_or_range(node.xhttp_sc_max_concurrent_posts),
		sc_stream_up_server_secs = parse_int_or_range(node.xhttp_sc_stream_up_server_secs),
	}

	if node.xhttp_extra and api.trim(node.xhttp_extra) ~= "" then
		local raw_extra = api.trim(node.xhttp_extra)
		local parsed = jsonc.parse(raw_extra)
		if type(parsed) ~= "table" then
			parsed = jsonc.parse(api.base64Decode(raw_extra))
		end
		if type(parsed) == "table" then
			xhttp.extra = parsed
		end
	end

	if node.xhttp_xmux == "1" then
		local xmux = {}
		local max_conc = parse_int_or_range(node.xhttp_xmux_max_concurrency)
		local max_conn = parse_int_or_range(node.xhttp_xmux_max_connections)
		-- tachyon-core forbids setting both max_concurrency and max_connections in xmux.
		if max_conc then
			xmux.max_concurrency = max_conc
		elseif max_conn then
			xmux.max_connections = max_conn
		end
		xmux.c_max_reuse_times = parse_int_or_range(node.xhttp_xmux_c_max_reuse_times)
		xmux.h_max_request_times = parse_int_or_range(node.xhttp_xmux_h_max_request_times)
		xmux.h_max_reusable_secs = parse_int_or_range(node.xhttp_xmux_h_max_reusable_secs)
		xmux.h_keep_alive_period = tonumber(node.xhttp_xmux_h_keep_alive_period)
		if next(xmux) then
			xhttp.xmux = xmux
		end
	end

	return xhttp
end

function gen_outbound(flag, node, tag, proxy_table)
	local result = nil
	if node then
		node = api.clone(node)
		local node_id = node[".name"]
		if tag == nil then
			tag = node_id
		end
		local remarks = node.remarks

		local proxy_tag, fragment, record_fragment
		if proxy_table ~= nil and type(proxy_table) == "table" then
			proxy_tag = proxy_table.tag or nil
			local allow_frag = node.protocol ~= "naive" and node.protocol ~= "masque" and not node.hysteria2_realms
			fragment = (proxy_table.fragment and allow_frag) and true or nil
			record_fragment = (proxy_table.record_fragment and allow_frag) and true or nil
		end

		if node.type ~= "Tachyon" then
			if node.type == "Socks" then
				node.protocol = "socks"
				proxy_tag = "socks <- " .. node_id
			else
				local new_port
				local run_socks_instance = true
				if NO_RUN then
					TMP_PORT = TMP_PORT and TMP_PORT + 1 or 3001
					new_port = TMP_PORT
					run_socks_instance = nil
				else
					local relay_port = (proxy_tag and node.port) and tostring(node.port) or ""
					if relay_port == "" then
						local cache = api.get_socks_port_by_cache(node_id)
						if cache then
							new_port = cache
							run_socks_instance = nil
						end
					end
					if run_socks_instance then
						new_port = api.get_new_port()
						local config_file = string.format("nodesocks_%s_%s.json", node_id, new_port)
						if tag and node_id and not tag:find(node_id, 1, true) then
							config_file = string.format("nodesocks_%s_%s_%s.json", tag, node_id, new_port)
						end
						sys.call(string.format('/usr/share/passwall/app.sh run_socks "%s"> /dev/null',
							string.format("flag=%s node=%s bind=%s socks_port=%s config_file=%s relay_port=%s",
								new_port,
								node_id,
								"127.0.0.1",
								new_port,
								config_file,
								relay_port
							)
						))
						if relay_port == "" then
							api.set_socks_port_to_cache(node_id, new_port)
						end
					end
				end
				if new_port then
					node = {
						protocol = "socks",
						address = "127.0.0.1",
						port = new_port
					}
					proxy_tag = "socks <- " .. node_id
				end
			end
		else
			if proxy_tag then
				node.detour = proxy_tag
			end
		end

		if remarks then
			tag = tag .. ":" .. remarks
		end

		node.address = (node.address or ""):lower()

		result = {
			_id = node_id,
			_flag = flag,
			_flag_proxy_tag = proxy_tag,
			tag = tag,
			type = node.protocol,
			server = node.address,
			server_port = tonumber(node.port),
			domain_resolver = {
				server = "direct",
				strategy = node.domain_strategy
			},
			detour = node.detour,
		}

		if api.datatypes.hostname(node.address) and node.domain_resolver and (node.domain_resolver_dns or node.domain_resolver_dns_https) then
			local dns_proto = node.domain_resolver
			local server_address, server_port, server_path
			if dns_proto == "https" then
				local _a = api.parseDoH(node.domain_resolver_dns_https)
				if _a then
					server_address = _a.hostname
					server_port = _a.port or 443
					server_path = _a.pathname or ""
					if _a.hostname and api.datatypes.hostname(_a.hostname) then
						GLOBAL.DNS_HOSTNAME[_a.hostname] = true
					end
				end
			else
				server_address = node.domain_resolver_dns
				server_port = 53
				local split = api.split(server_address, ":")
				if #split > 1 then
					server_address = split[1]
					server_port = tonumber(split[#split])
				end
			end
			if server_address and server_address ~= "" then
				local dns_key = dns_proto .. "|" .. tostring(server_address) .. "|" .. tostring(server_port) .. "|" .. tostring(server_path or "")
				if not GLOBAL.DNS_SERVER[dns_key] then
					GLOBAL.DNS_SERVER[dns_key] = {
						server = {
							tag = "dns-node-" .. api.gen_random_char(),
							type = dns_proto,
							server = server_address,
							server_port = server_port,
							path = server_path,
							domain_resolver = "direct",
							detour = "direct"
						},
						domain = {}
					}
				end
				local exists
				for _, d in ipairs(GLOBAL.DNS_SERVER[dns_key].domain) do
					if d == node.address then exists = true; break end
				end
				if not exists then table.insert(GLOBAL.DNS_SERVER[dns_key].domain, node.address) end
				result.domain_resolver.server = GLOBAL.DNS_SERVER[dns_key].server.tag
				GLOBAL.VPS_EXCLUDE[node.address] = true
			end
		end

		local tls = nil
		if node.protocol == "masque" then
			node.alpn = nil
			node.utls = nil
			node.reality = nil
			node.transport = nil
			node.mux = nil
		end
		if node.protocol == "hysteria2" or node.protocol == "tuic" or node.protocol == "naive" or node.protocol == "anytls" or node.protocol == "shadowtls" or node.protocol == "masque" then
			node.tls = "1"
		end
		if node.tls == "1" then
			local alpn = nil
			if node.alpn and node.alpn ~= "default" and node.alpn ~= "" then
				alpn = parse_csv_list(node.alpn)
			end
			local is_naive = (node.protocol == "naive")
			tls = {
				enabled = true,
				-- tachyon-core strictly forbids disable_sni=true and insecure=true on naive outbounds.
				disable_sni = (not is_naive and node.tls_disable_sni == "1") and true or false,
				server_name = (node.tls_serverName and node.tls_serverName ~= "") and node.tls_serverName or nil,
				insecure = (not is_naive and node.tls_allowInsecure == "1") and true or false,
				alpn = alpn,
				fragment = fragment,
				record_fragment = record_fragment,
				certificate = (node.tls_certificate == "1" and node.tls_certificate_pem and node.tls_certificate_pem ~= "")
					and api.split(node.tls_certificate_pem:gsub("\\n", "\n"), "\n") or nil,
				cipher_suites = (node.cipherSuites and node.cipherSuites ~= "") and api.split(node.cipherSuites, ":") or nil,
				ech = (node.ech == "1") and (function()
					local function get_ech_domain(s)
						local domain, dns = s:match("^([^+]+)%+(.+)$")
						if not domain or not dns then return nil end
						if not (dns:match("^https?://") or dns:match("^tcp://") or dns:match("^udp://") or dns:match("^h2c://")) then
							return nil
						end
						if not domain:match("^[%w%-%.]+%.[%a]+$") then return nil end
						return domain
					end
					local ech = { enabled = true }
					local config = api.trim(node.ech_config)
					local qname = api.trim(node.ech_query_server_name)
					if config ~= "" and qname == "" then
						qname = get_ech_domain(config) or ""
						if qname == "" and not (config:match("%-+%s*BEGIN") and config:match("%-+%s*END")) then
							config = "-----BEGIN ECH CONFIGS-----\n" .. config:gsub("%s+", "") .. "\n-----END ECH CONFIGS-----"
						end
					end
					if qname ~= "" then
						ech.query_server_name = qname
					elseif config ~= "" then
						ech.config = api.split(config:gsub("\\n", "\n"), "\n")
					end
					return ech
				end)() or nil,
				utls = (node.utls == "1" or node.reality == "1") and {
					enabled = true,
					fingerprint = (node.fingerprint and node.fingerprint ~= "") and node.fingerprint or "chrome"
				} or nil,
				reality = (node.reality == "1") and {
					enabled = true,
					public_key = node.reality_publicKey,
					short_id = node.reality_shortId,
					support_x25519mlkem768 = (node.reality_pq == "1") and true or nil
				} or nil
			}
			if node.tls_pinSHA256 and node.tls_pinSHA256 ~= "" then
				tls.certificate_sha256 = { api.sha256_xray_sb(node.tls_pinSHA256) }
			end
		end

		local mux = nil
		if node.mux == "1" and node.transport ~= "xhttp" then
			mux = {
				enabled = true,
				protocol = (node.mux_type and node.mux_type ~= "") and node.mux_type or "h2mux",
				max_connections = ((node.tcpbrutal == "1") and 1) or tonumber(node.mux_concurrency) or 4,
				padding = (node.mux_padding == "1") and true or false,
				brutal = {
					enabled = (node.tcpbrutal == "1") and true or false,
					up_mbps = tonumber(node.tcpbrutal_up_mbps) or 10,
					down_mbps = tonumber(node.tcpbrutal_down_mbps) or 50,
				},
			}
		end

		local v2ray_transport = nil

		if node.transport == "tcp" and node.tcp_guise == "http" then
			local path = node.tcp_guise_http_path
			if type(path) == "table" then path = path[1] end
			v2ray_transport = {
				type = "http",
				host = (node.tcp_guise_http_host and node.tcp_guise_http_host ~= "") and node.tcp_guise_http_host or nil,
				path = (path and path ~= "") and path or "/",
				headers = (node.user_agent and node.user_agent ~= "") and {
					["User-Agent"] = node.user_agent
				} or nil,
			}
		end

		if node.transport == "http" then
			v2ray_transport = {
				type = "http",
				host = node.http_host or {},
				path = (node.http_path and node.http_path ~= "") and node.http_path or "/",
				headers = (node.user_agent and node.user_agent ~= "") and {
					["User-Agent"] = node.user_agent
				} or nil,
				idle_timeout = (node.http_h2_health_check == "1") and api.format_go_time(node.http_h2_read_idle_timeout, "15s") or nil,
				ping_timeout = (node.http_h2_health_check == "1") and api.format_go_time(node.http_h2_health_check_timeout, "15s") or nil,
			}
		end

		if node.transport == "ws" then
			v2ray_transport = {
				type = "ws",
				path = (node.ws_path and node.ws_path ~= "") and node.ws_path or "/",
				headers = (node.ws_host or node.user_agent) and {
					Host = node.ws_host,
					["User-Agent"] = node.user_agent
				} or nil,
			}
			local path, query = (node.ws_path or "/"):match("^(.-)%?(.*)$")
			local params, query_params = {}, {}
			for v in (query or ""):gmatch("[^&]+") do
				local t = api.split(api.UrlDecode(v), '=')
				params[t[1]] = t[2]
				if t[1] ~= "ed" and t[1] ~= "eh" then
					table.insert(query_params, v)
				end
			end
			local ed = tonumber(params.ed)
			if ed then
				v2ray_transport.path = path
				if #query_params > 0 then
					v2ray_transport.path = path .. "?" .. table.concat(query_params, "&")
				end
				v2ray_transport.max_early_data = ed
			end
			v2ray_transport.early_data_header_name = params.eh or "Sec-WebSocket-Protocol"
		end

		if node.transport == "httpupgrade" then
			v2ray_transport = {
				type = "httpupgrade",
				host = node.httpupgrade_host,
				path = (node.httpupgrade_path and node.httpupgrade_path ~= "") and node.httpupgrade_path or "/",
				headers = (node.user_agent and node.user_agent ~= "") and {
					["User-Agent"] = node.user_agent
				} or nil
			}
		end

		if node.transport == "quic" then
			v2ray_transport = {
				type = "quic"
			}
		end

		if node.transport == "grpc" then
			v2ray_transport = {
				type = "grpc",
				service_name = node.grpc_serviceName,
				idle_timeout = (node.grpc_health_check == "1") and api.format_go_time(node.grpc_idle_timeout, "15s") or nil,
				ping_timeout = (node.grpc_health_check == "1") and api.format_go_time(node.grpc_health_check_timeout, "15s") or nil,
				permit_without_stream = (node.grpc_permit_without_stream == "1") and true or nil,
			}
		end

		if node.transport == "xhttp" then
			v2ray_transport = build_xhttp_transport(node)
		end

		local protocol_table = nil

		if node.protocol == "socks" then
			protocol_table = {
				version = "5",
				username = (node.username and node.username ~= "" and node.password and node.password ~= "") and node.username or nil,
				password = (node.username and node.username ~= "" and node.password and node.password ~= "") and node.password or nil,
				udp_over_tcp = node.uot == "1" and {
					enabled = true,
					version = 2
				} or nil,
			}
		end

		if node.protocol == "http" then
			protocol_table = {
				username = (node.username and node.username ~= "" and node.password and node.password ~= "") and node.username or nil,
				password = (node.username and node.username ~= "" and node.password and node.password ~= "") and node.password or nil,
				tls = tls
			}
		end

		if node.protocol == "shadowsocks" then
			protocol_table = {
				method = node.method or nil,
				password = node.password or "",
				plugin = (node.plugin_enabled == "1" and node.plugin and node.plugin ~= "") and node.plugin or nil,
				plugin_opts = (node.plugin_enabled == "1" and node.plugin_opts and node.plugin_opts ~= "") and node.plugin_opts or nil,
				udp_over_tcp = node.uot == "1" and {
					enabled = true,
					version = 2
				} or nil,
				multiplex = mux,
			}
		end

		if node.protocol == "trojan" then
			protocol_table = {
				password = node.password,
				tls = tls,
				multiplex = mux,
				transport = v2ray_transport
			}
		end

		if node.protocol == "vmess" then
			protocol_table = {
				uuid = node.uuid,
				security = (node.security and node.security ~= "") and node.security or "auto",
				alter_id = node.alter_id and tonumber(node.alter_id) or 0,
				global_padding = (node.global_padding == "1") and true or false,
				authenticated_length = (node.authenticated_length == "1") and true or false,
				tls = tls,
				packet_encoding = "",
				multiplex = mux,
				transport = v2ray_transport,
			}
		end

		if node.protocol == "vless" then
			protocol_table = {
				uuid = node.uuid,
				flow = (node.tls == "1" and node.flow and node.flow ~= "") and node.flow or nil,
				encryption = (node.encryption and node.encryption ~= "" and node.encryption ~= "none") and node.encryption or nil,
				tls = tls,
				packet_encoding = "xudp",
				multiplex = mux,
				transport = v2ray_transport,
			}
		end

		if node.protocol == "wireguard" or node.protocol == "amneziawg" then
			local reserved = nil
			if node.wireguard_reserved and node.wireguard_reserved ~= "" then
				local bytes = {}
				if not node.wireguard_reserved:match("[^%d,]+") then
					node.wireguard_reserved:gsub("%d+", function(b)
						bytes[#bytes + 1] = tonumber(b)
					end)
				else
					local decoded = api.base64Decode(node.wireguard_reserved)
					for i = 1, #decoded do
						bytes[i] = decoded:byte(i)
					end
				end
				reserved = #bytes > 0 and bytes or nil
			end
			protocol_table = {
				type = "wireguard",
				local_address = node.wireguard_local_address,
				private_key = node.wireguard_secret_key,
				peer_public_key = node.wireguard_public_key,
				pre_shared_key = (node.wireguard_preSharedKey and node.wireguard_preSharedKey ~= "") and node.wireguard_preSharedKey or nil,
				reserved = reserved,
				mtu = tonumber(node.wireguard_mtu),
				persistent_keepalive_interval = tonumber(node.wireguard_keepAlive),
				-- AmneziaWG 2.0 / 3.x fields (auto-activated by tachyon-core when present on wireguard endpoint)
				_awg = {
					jc = tonumber(node.awg_jc),
					jmin = tonumber(node.awg_jmin),
					jmax = tonumber(node.awg_jmax),
					s1 = tonumber(node.awg_s1),
					s2 = tonumber(node.awg_s2),
					s3 = tonumber(node.awg_s3),
					s4 = tonumber(node.awg_s4),
					h1 = parse_int_or_range(node.awg_h1),
					h2 = parse_int_or_range(node.awg_h2),
					h3 = parse_int_or_range(node.awg_h3),
					h4 = parse_int_or_range(node.awg_h4),
					i1 = (node.awg_i1 and node.awg_i1 ~= "") and node.awg_i1 or nil,
					i2 = (node.awg_i2 and node.awg_i2 ~= "") and node.awg_i2 or nil,
					i3 = (node.awg_i3 and node.awg_i3 ~= "") and node.awg_i3 or nil,
					i4 = (node.awg_i4 and node.awg_i4 ~= "") and node.awg_i4 or nil,
					i5 = (node.awg_i5 and node.awg_i5 ~= "") and node.awg_i5 or nil,
					header_protection_key = (node.awg_header_protection_key and node.awg_header_protection_key ~= "") and node.awg_header_protection_key or nil,
				}
			}
		end

		if node.protocol == "shadowtls" then
			local ver = tonumber(node.shadowtls_version) or 3
			if ver < 2 then ver = 2 end
			protocol_table = {
				version = ver,
				password = node.password or "",
				tls = tls,
			}
		end

		if node.protocol == "tuic" then
			protocol_table = {
				uuid = node.uuid,
				password = node.password,
				congestion_control = (node.tuic_congestion_control and node.tuic_congestion_control ~= "") and node.tuic_congestion_control or "cubic",
				udp_relay_mode = (node.tuic_udp_relay_mode and node.tuic_udp_relay_mode ~= "") and node.tuic_udp_relay_mode or "native",
				udp_over_stream = false,
				zero_rtt_handshake = (node.tuic_zero_rtt_handshake == "1") and true or false,
				heartbeat = (tonumber(node.tuic_heartbeat) or 3) .. "s",
				tls = tls
			}
			local tuic_alpn = (node.tuic_alpn and node.tuic_alpn ~= "default" and node.tuic_alpn ~= "") and node.tuic_alpn or "h3"
			local alpn = parse_csv_list(tuic_alpn)
			if alpn then protocol_table.tls.alpn = alpn end
		end

		if node.protocol == "hysteria2" then
			local server_ports = {}
			if node.hysteria2_hop and node.hysteria2_hop ~= "" then
				local hop = string.gsub(node.hysteria2_hop, "-", ":")
				for range in hop:gmatch("([^,]+)") do
					range = api.trim(range)
					if range:match("^%d+:%d+$") then
						table.insert(server_ports, range)
					end
				end
				if next(server_ports) then
					result.server_port = nil
				end
			end
			if node.hysteria2_realms then
				server_ports = {}
			end
			local interval, interval_max
			if next(server_ports) then
				interval = "30s"
				local t = node.hysteria2_hop_interval or "30s"
				if t:find("-", 1, true) then
					local min, max = t:match("^(%d+)%-(%d+)$")
					min = tonumber(min)
					max = tonumber(max)
					if min and max then
						min = (min >= 5) and min or 5
						max = (max >= min) and max or min
						interval = min .. "s"
						interval_max = max .. "s"
					end
				else
					t = tonumber(t:match("^%d+"))
					t = (t and t >= 5) and t or 30
					interval = t .. "s"
				end
			end
			protocol_table = {
				server_ports = next(server_ports) and server_ports or nil,
				hop_interval = interval,
				hop_interval_max = interval_max,
				up_mbps = (node.hysteria2_up_mbps and tonumber(node.hysteria2_up_mbps)) and tonumber(node.hysteria2_up_mbps) or nil,
				down_mbps = (node.hysteria2_down_mbps and tonumber(node.hysteria2_down_mbps)) and tonumber(node.hysteria2_down_mbps) or nil,
				obfs = (function(t)
					if not t or t == "" then return nil end
					local o = {
						type = t,
						password = node.hysteria2_obfs_password
					}
					if t == "gecko" then
						local min = tonumber(node.hysteria2_obfs_MinPacketSize) or 512
						local max = tonumber(node.hysteria2_obfs_MaxPacketSize) or 1200
						if min <= 0 or min > max or max > 2048 then
							min = 512
							max = 1200
						end
						o.min_packet_size = min
						o.max_packet_size = max
					end
					return o
				end)(node.hysteria2_obfs_type),
				password = node.hysteria2_auth_password or nil,
				idle_timeout = (function(t)
					t = tonumber(tostring(t or "30"):match("^%d+"))
					return (t and t >= 4 and t <= 120) and (t .. "s") or "30s"
				end)(node.hysteria2_idle_timeout),
				keep_alive_period = (function(t)
					t = tonumber(tostring(t or "0"):match("^%d+"))
					return (t and t >= 2 and t <= 60) and (t .. "s") or nil
				end)(node.hysteria2_keep_alive_period),
				stream_receive_window = tonumber(node.hysteria2_stream_recv_win) and (tonumber(node.hysteria2_stream_recv_win) .. " MB") or nil,
				connection_receive_window = tonumber(node.hysteria2_conn_recv_win) and (tonumber(node.hysteria2_conn_recv_win) .. " MB") or nil,
				disable_path_mtu_discovery = (node.hysteria2_disable_mtu_discovery == "1") and true or false,
				tls = tls,
				realm = node.hysteria2_realms and (function()
					result.server = nil
					result.server_port = nil
					local realm = api.parse_realm_uri(node.hysteria2_realm_url)
					if realm then
						realm.server_url = (realm.scheme == "realm+http" and "http://" or "https://") .. realm.server_url
						realm.stun_servers = realm.stun_servers or node.hysteria2_realm_stun
						realm.scheme = nil
						realm.address = nil
						realm.port = nil
						realm.port_mapping = (node.hysteria2_realm_upnp == "1") and { enabled = true } or nil
						realm.http_client = "direct_http_client"
						return realm
					end
					return nil
				end)() or nil
			}
		end

		if node.protocol == "anytls" then
			protocol_table = {
				password = (node.password and node.password ~= "") and node.password or "",
				idle_session_check_interval = "30s",
				idle_session_timeout = "30s",
				min_idle_session = 5,
				tls = tls
			}
		end

		if node.protocol == "naive" then
			protocol_table = {
				username = (node.username and node.username ~= "") and node.username or "",
				password = (node.password and node.password ~= "") and node.password or "",
				insecure_concurrency = tonumber(node.naive_insecure_concurrency or 0) > 0 and tonumber(node.naive_insecure_concurrency) or 0,
				udp_over_tcp = node.uot == "1" and {
					enabled = true,
					version = 2
				} or false,
				extra_headers = (node.user_agent and node.user_agent ~= "") and {
					["User-Agent"] = node.user_agent
				} or nil,
				quic = (node.naive_quic == "1") and true or false,
				quic_congestion_control = (node.naive_quic == "1" and node.naive_congestion_control and node.naive_congestion_control ~= "") and node.naive_congestion_control or nil,
				tls = tls
			}
		end

		if node.protocol == "masque" then
			local profile = (node.masque_profile and node.masque_profile ~= "") and node.masque_profile or "cloudflare"
			local vhttp = (node.masque_vhttp and node.masque_vhttp ~= "") and node.masque_vhttp or "auto"
			local uri = (node.masque_uri and node.masque_uri ~= "") and node.masque_uri or nil
			if not uri and profile == "cloudflare" then
				uri = "https://cloudflareaccess.com"
			end
			local ip_v4 = (node.masque_ip and node.masque_ip ~= "") and node.masque_ip or nil
			local ip_v6 = (node.masque_ipv6 and node.masque_ipv6 ~= "") and node.masque_ipv6 or nil
			-- Support wireguard_local_address list fallback when imported from WARP/MASQUE links.
			if not ip_v4 and not ip_v6 and node.wireguard_local_address then
				local addrs = type(node.wireguard_local_address) == "table" and node.wireguard_local_address or parse_csv_list(node.wireguard_local_address)
				for _, addr in ipairs(addrs or {}) do
					if addr:find(":", 1, true) then
						ip_v6 = ip_v6 or addr
					else
						ip_v4 = ip_v4 or addr
					end
				end
			end
			protocol_table = {
				type = "masque",
				profile = profile,
				vhttp = vhttp,
				uri = uri,
				private_key = (node.masque_private_key and node.masque_private_key ~= "") and node.masque_private_key or (node.wireguard_secret_key ~= "" and node.wireguard_secret_key or nil),
				public_key = (node.masque_public_key and node.masque_public_key ~= "") and node.masque_public_key or (node.wireguard_public_key ~= "" and node.wireguard_public_key or nil),
				ip = ip_v4,
				ipv6 = ip_v6,
				mtu = tonumber(node.masque_mtu or node.wireguard_mtu) or 1280,
				tls = tls
			}
		end

		if protocol_table then
			for key, value in pairs(protocol_table) do
				result[key] = value
			end
		end
	end
	return result
end

function build_config(var)
	reset_state()

	local flag = var["flag"] or "default"
	local log = var["log"] or "0"
	local loglevel = var["loglevel"] or "warn"
	local logfile = var["logfile"] or "/dev/null"
	local node_id = var["node"]
	local server_host = var["server_host"]
	local server_port = var["server_port"]
	local tcp_proxy_way = var["tcp_proxy_way"]
	local redir_port = var["redir_port"]
	local local_socks_address = var["local_socks_address"] or "0.0.0.0"
	local local_socks_port = var["local_socks_port"]
	local local_socks_username = var["local_socks_username"]
	local local_socks_password = var["local_socks_password"]
	local local_http_address = var["local_http_address"] or "0.0.0.0"
	local local_http_port = var["local_http_port"]
	local local_http_username = var["local_http_username"]
	local local_http_password = var["local_http_password"]
	local dns_listen_port = var["dns_listen_port"]
	local direct_dns_port = var["direct_dns_port"]
	local direct_dns_udp_server = var["direct_dns_udp_server"]
	local direct_dns_tcp_server = var["direct_dns_tcp_server"]
	local direct_dns_query_strategy = var["direct_dns_query_strategy"]
	local remote_dns_udp_server = var["remote_dns_udp_server"]
	local remote_dns_udp_port = var["remote_dns_udp_port"]
	local remote_dns_quic = var["remote_dns_quic"]
	local remote_dns_tcp_server = var["remote_dns_tcp_server"]
	local remote_dns_tcp_port = var["remote_dns_tcp_port"]
	local remote_dns_tls = var["remote_dns_tls"]
	local remote_dns_doh = var["remote_dns_doh"]
	local remote_dns_http3 = var["remote_dns_http3"]
	local remote_dns_client_ip = var["remote_dns_client_ip"]
	local remote_dns_query_strategy = var["remote_dns_query_strategy"]
	local remote_dns_fake = var["remote_dns_fake"]
	local remote_rewrite_ttl = var["remote_rewrite_ttl"] or "30"
	local dns_cache = var["dns_cache"]
	local dns_socks_address = var["dns_socks_address"]
	local dns_socks_port = var["dns_socks_port"]
	local use_proxy_list = var["use_proxy_list"]
	local use_gfw_list = var["use_gfw_list"]
	local chn_list = var["chn_list"]
	local run_in_global = var["run_in_global"]
	NO_RUN = var["no_run"]

	local dns_domain_rules = {}
	local dns = nil
	local inbounds = {}
	local outbounds = {}
	local rule_set_table = {}
	local COMMON = {}
	local inner_fakedns = nil
	local hosts_predefined = nil

	local tachyon_settings = api.uci_get_c("@global_tachyon[0]") or {}

	local route = {
		rules = {}
	}

	local experimental = nil

	local function add_rule_set(tab)
		if tab and next(tab) and tab.tag and not rule_set_table[tab.tag] then
			rule_set_table[tab.tag] = tab
		end
	end

	local function parse_rule_set(w, rs)
		local result = nil
		if w and #w > 0 then
			if w:find("local:") == 1 or w:find("remote:") == 1 then
				local _type = w:sub(1, w:find(":") - 1)
				w = w:sub(w:find(":") + 1, #w)
				local format = nil
				local filename = w:sub(-w:reverse():find("/") + 1)
				local suffix = ""
				local find_doc = filename:reverse():find("%.")
				if find_doc then
					suffix = filename:sub(-find_doc + 1)
				end
				if suffix == "srs" then
					format = "binary"
				elseif suffix == "json" then
					format = "source"
				elseif suffix == "trs" or suffix == "tsr" then
					format = "trs"
				end
				if format then
					local rule_set_tag = filename:sub(1, filename:find("%.") - 1)
					if rule_set_tag and #rule_set_tag > 0 then
						if rs then
							rule_set_tag = "rs_" .. rule_set_tag
						end
						result = {
							type = _type,
							tag = rule_set_tag,
							format = format,
							path = _type == "local" and w or nil,
							url = _type == "remote" and w or nil,
							http_client = (_type == "remote") and "remote_http_client" or nil,
						}
					end
				end
			end
		end
		return result
	end

	local function geo_rule_set(prefix, rule_name)
		local output_srs_file = "local:" .. GEO_VAR.TO_SRS_PATH .. prefix .. "-" .. rule_name .. ".srs"
		return parse_rule_set(output_srs_file)
	end

	local function get_node_by_id(id)
		local section
		if type(id) == "table" then
			section = id
		elseif type(id) == "string" then
			if id == "" or id == "nil" then return nil end
			section = api.uci_get_c(id) or {}
		else
			return nil
		end
		if section[".type"] == "socks" then
			return {
				[".name"] = section[".name"],
				remarks = "socks[" .. tostring(section.port) .. "]",
				type = "Tachyon",
				protocol = "socks",
				address = "127.0.0.1",
				port = section.port,
				uot = "1"
			}
		end
		if section[".type"] == "nodes" then
			return section
		end
		return nil
	end

	local rules = {}
	local gen_outbound_get_tag

	local function gen_urltest_outbound(_node)
		local urltest_id = _node[".name"]
		local urltest_tag = "urltest-" .. urltest_id
		for _, v in ipairs(outbounds) do
			if v.tag == urltest_tag then
				return v, true
			end
		end
		local ut_nodes
		if _node.node_add_mode and _node.node_add_mode == "batch" then
			ut_nodes = api.get_batch_nodes(_node)
		else
			ut_nodes = _node.urltest_node
		end

		if not NO_RUN and run_in_global then
			api.log("  - Loading Tachyon URLTest node [" .. (_node.remarks or "") .. "], count: " .. #(ut_nodes or {}))
		end

		local valid_nodes = {}
		local valid_node_tags = {}
		for i = 1, #(ut_nodes or {}) do
			local ut_node_id = ut_nodes[i]
			local ut_node_tag = "ut-" .. ut_node_id
			local outboundTag
			for _, outbound in ipairs(outbounds) do
				if string.sub(outbound.tag, 1, #ut_node_tag) == ut_node_tag then
					outboundTag = outbound.tag
					break
				end
			end
			if not outboundTag then
				outboundTag = gen_outbound_get_tag(flag, ut_node_id, ut_node_tag, {
					fragment = tachyon_settings.fragment == "1" or nil,
					record_fragment = tachyon_settings.record_fragment == "1" or nil
				})
			end
			if outboundTag and not valid_node_tags[outboundTag] then
				valid_node_tags[outboundTag] = true
				valid_nodes[#valid_nodes + 1] = outboundTag
			end
		end
		if #valid_nodes == 0 then return nil end
		local outbound = {
			type = "urltest",
			tag = urltest_tag,
			outbounds = valid_nodes,
			url = (_node.urltest_url and _node.urltest_url ~= "") and _node.urltest_url or "https://www.gstatic.com/generate_204",
			interval = (api.format_go_time(_node.urltest_interval) ~= "0s") and api.format_go_time(_node.urltest_interval) or "3m",
			tolerance = (_node.urltest_tolerance and tonumber(_node.urltest_tolerance) > 0) and tonumber(_node.urltest_tolerance) or 50,
			idle_timeout = (api.format_go_time(_node.urltest_idle_timeout) ~= "0s") and api.format_go_time(_node.urltest_idle_timeout) or "30m",
			interrupt_exist_connections = (_node.urltest_interrupt_exist_connections == "true" or _node.urltest_interrupt_exist_connections == "1") and true or false
		}
		return outbound
	end

	local function set_outbound_detour(node, outbound, outbounds_table)
		if not node or not outbound or not outbounds_table then return nil end
		local default_outTag = outbound.tag
		local last_insert_outbound

		if node.shadowtls == "1" then
			local _node = {
				type = "Tachyon",
				protocol = "shadowtls",
				shadowtls_version = node.shadowtls_version,
				password = node.shadowtls_password,
				address = node.address,
				port = node.port,
				tls = "1",
				tls_serverName = node.shadowtls_serverName,
				utls = node.shadowtls_utls,
				fingerprint = node.shadowtls_fingerprint
			}
			local shadowtls_outbound = gen_outbound(nil, _node, outbound.tag .. "_shadowtls")
			if shadowtls_outbound then
				last_insert_outbound = shadowtls_outbound
				outbound.detour = outbound.tag .. "_shadowtls"
			end
		end

		if node.chain_proxy == "1" and node.preproxy_node then
			if not outbound["_flag_proxy_tag"] then
				local preproxy_node = get_node_by_id(node.preproxy_node)
				if preproxy_node then
					local preproxy_outbound, exist
					if preproxy_node.protocol == "_urltest" then
						preproxy_outbound, exist = gen_urltest_outbound(preproxy_node)
					else
						preproxy_outbound = gen_outbound(node[".name"], preproxy_node)
					end
					if preproxy_outbound then
						outbound.tag = preproxy_outbound.tag .. " -> " .. outbound.tag
						outbound.detour = preproxy_outbound.tag
						if not exist then
							last_insert_outbound = preproxy_outbound
						end
						default_outTag = outbound.tag
					end
				end
			end
		end

		if node.chain_proxy == "2" and node.to_node then
			local to_node = get_node_by_id(node.to_node)
			if to_node and to_node.protocol and to_node.protocol:find("^_") then
				to_node = nil
			end
			if to_node then
				local chained_tag = outbound.tag .. " -> " .. to_node[".name"] .. (to_node.remarks and (":" .. to_node.remarks) or "")
				for _, o in ipairs(outbounds_table) do
					if o.tag == chained_tag then return chained_tag, last_insert_outbound end
				end
				local to_outbound
				if to_node.type ~= "Tachyon" then
					local relay_tag = to_node[".name"]
					local new_port = NO_RUN and (TMP_PORT and TMP_PORT + 1 or 4001) or api.get_new_port()
					if NO_RUN then TMP_PORT = new_port end
					table.insert(inbounds, {
						type = "direct",
						tag = relay_tag,
						listen = "127.0.0.1",
						listen_port = new_port,
						override_address = to_node.address,
						override_port = tonumber(to_node.port),
					})
					table.insert(rules, 1, {
						action = "route",
						inbound = { relay_tag },
						outbound = outbound.tag,
					})
					to_node = api.clone(to_node)
					if to_node.tls_serverName == nil then
						to_node.tls_serverName = to_node.address
					end
					to_node.address = "127.0.0.1"
					to_node.port = new_port
					to_outbound = gen_outbound(node[".name"], to_node, relay_tag, {
						tag = relay_tag,
					})
				else
					to_outbound = gen_outbound(node[".name"], to_node)
				end
				if to_outbound then
					to_outbound.tag = outbound.tag .. " -> " .. to_outbound.tag
					if to_node.type == "Tachyon" then
						to_outbound.detour = outbound.tag
					end
					table.insert(outbounds_table, to_outbound)
					default_outTag = to_outbound.tag
				end
			end
		end

		if node.chain_proxy == "3" and node.outbound_iface then
			outbound.detour = nil
			outbound.bind_interface = node.outbound_iface
		end
		return default_outTag, last_insert_outbound
	end

	gen_outbound_get_tag = function(flag_name, target_node_id, tag, proxy_table)
		if not target_node_id or target_node_id == "nil" then return nil end
		local node = get_node_by_id(target_node_id)
		if not node then return nil end
		node = api.clone(node)
		if not tag then tag = node[".name"] end
		if proxy_table and (proxy_table.chain_proxy == "1" or proxy_table.chain_proxy == "2") then
			node.chain_proxy = proxy_table.chain_proxy
			node.preproxy_node = proxy_table.chain_proxy == "1" and proxy_table.preproxy_node or nil
			node.to_node = proxy_table.chain_proxy == "2" and proxy_table.to_node or nil
			proxy_table.chain_proxy = nil
			proxy_table.preproxy_node = nil
			proxy_table.to_node = nil
		end
		local outbound, exist
		if node.protocol == "_urltest" then
			outbound, exist = gen_urltest_outbound(node)
			if exist and not node.chain_proxy then
				return outbound.tag
			end
		elseif node.protocol == "_iface" then
			if node.iface then
				outbound = {
					tag = tag,
					type = "direct",
					bind_interface = node.iface,
					routing_mark = 255,
				}
				if not NO_RUN then
					sys.call(string.format("mkdir -p %s && touch %s/%s", api.TMP_IFACE_PATH, api.TMP_IFACE_PATH, node.iface))
				end
			end
		else
			for _, _outbound in ipairs(outbounds) do
				if _outbound["_flag_proxy_tag"] and _outbound["_flag_proxy_tag"]:find("socks <- " .. node[".name"], 1, true) then
					outbound = api.clone(_outbound)
					outbound.tag = tag
					break
				end
			end
			if not outbound then
				outbound = gen_outbound(flag_name, node, tag, proxy_table)
			end
		end
		if outbound then
			local default_outbound_tag, last_insert_outbound = set_outbound_detour(node, outbound, outbounds)
			if not exist then table.insert(outbounds, outbound) end
			if last_insert_outbound then
				table.insert(outbounds, last_insert_outbound)
			end
			return default_outbound_tag
		end
		return nil
	end

	if node_id then
		local node = get_node_by_id(node_id)
		if node then
			node = api.clone(node)
			if server_host and server_port then
				node.address = server_host
				node.port = server_port
			end
		end

		if local_socks_port then
			local inbound = {
				type = "socks",
				tag = "socks-in",
				listen = local_socks_address,
				listen_port = tonumber(local_socks_port),
			}
			if local_socks_username and local_socks_password and local_socks_username ~= "" and local_socks_password ~= "" then
				inbound.users = {
					{
						username = local_socks_username,
						password = local_socks_password
					}
				}
			end
			table.insert(inbounds, inbound)
			table.insert(route.rules, {
				action = "sniff",
				inbound = inbound.tag
			})
		end

		if local_http_port then
			local inbound = {
				type = "http",
				tag = "http-in",
				listen = local_http_address,
				listen_port = tonumber(local_http_port)
			}
			if local_http_username and local_http_password and local_http_username ~= "" and local_http_password ~= "" then
				inbound.users = {
					{
						username = local_http_username,
						password = local_http_password
					}
				}
			end
			table.insert(inbounds, inbound)
		end

		if redir_port then
			-- tachyon-core supports tproxy (TCP+UDP) and rejects the legacy redirect inbound type.
			local inbound_tproxy = {
				type = "tproxy",
				tag = "tproxy",
				listen = "::",
				listen_port = tonumber(redir_port),
			}
			table.insert(inbounds, inbound_tproxy)
			table.insert(route.rules, {
				action = "sniff",
				inbound = inbound_tproxy.tag
			})
		end

		if node and node.protocol == "_shunt" then
			inner_fakedns = node.fakedns or "0"

			local function gen_shunt_node(rule_name, _node_id)
				if not rule_name then return nil end
				if not _node_id then _node_id = node[rule_name] end
				if _node_id == "_direct" then
					return "direct"
				elseif _node_id == "_blackhole" then
					return "block"
				elseif _node_id == "_default" and rule_name ~= "default" then
					return "default"
				elseif _node_id then
					local proxy_table = {
						fragment = tachyon_settings.fragment == "1",
						record_fragment = tachyon_settings.record_fragment == "1",
					}
					local preproxy_node_id = node[rule_name .. "_proxy_tag"]
					if preproxy_node_id == _node_id then preproxy_node_id = nil end
					if preproxy_node_id then
						proxy_table.chain_proxy = "2"
						proxy_table.to_node = _node_id
						return gen_outbound_get_tag(flag, preproxy_node_id, rule_name, proxy_table)
					else
						return gen_outbound_get_tag(flag, _node_id, rule_name, proxy_table)
					end
				end
				return nil
			end

			local default_node_id = node.default_node or "_direct"
			COMMON.default_outbound_tag = gen_shunt_node("default", default_node_id)

			if inner_fakedns == "1" and node["default_fakedns"] == "1" then
				remote_dns_fake = true
			end

			local function foreach_shunt_rule(callback)
				api.uci_foreach_c("shunt_rules", callback)

				if use_gfw_list ~= "1" or chn_list ~= "0" then return end

				local function read_proxy_list(path)
					if use_proxy_list ~= "1" then return "" end
					local map, list = {}, {}
					local f = io.open(path)
					if f then
						for line in f:lines() do
							if line ~= "" and not line:find("#", 1, true) and not map[line] then
								map[line] = 1
								list[#list + 1] = line
							end
						end
						f:close()
					end
					return table.concat(list, "\n")
				end

				local domain_list = read_proxy_list("/etc/passwall/rules/proxy_host")
				local ip_list = read_proxy_list("/etc/passwall/rules/proxy_ip")

				local bin = api.finded_com("geoview")
				if bin then
					local geo_file = (api.uci_get_c("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"):match("^(.*)/") .. "/geosite.dat"
					local gfw_rule
					if sys.call('"' .. bin .. '" -type geosite -input "' .. geo_file .. '" 2>/dev/null | grep -q "^GFW$"') == 0 then
						gfw_rule = "geosite:gfw"
					elseif api.compare_versions(api.get_app_version("geoview"), ">=", "0.2.8") then
						local output = GEO_VAR.TO_SRS_PATH .. "geosite-gfw.srs"
						if not fs.access(output) then
							fs.mkdirr(GEO_VAR.TO_SRS_PATH)
							local cmd = string.format("%s -type geosite -action convert -input /usr/share/passwall/rules/gfwlist -list '*' -output %s -format srs",
								api.util.shellquote(bin), api.util.shellquote(output))
							if api.exec_call(cmd) ~= 0 then fs.unlink(output) end
						end
						gfw_rule = fs.access(output) and ("rule-set:local:" .. output) or nil
					end
					if gfw_rule then
						domain_list = (domain_list == "") and gfw_rule or (domain_list .. "\n" .. gfw_rule)
					end
				end

				if domain_list ~= "" or ip_list ~= "" then
					node["GFW_Mode_List"] = "_default"
					callback({
						[".name"] = "GFW_Mode_List",
						remarks = "GFW_Mode_List",
						domain_list = (domain_list ~= "") and domain_list or nil,
						ip_list = (ip_list ~= "") and ip_list or nil,
						group = node["shunt_group"]
					})
				end
			end

			foreach_shunt_rule(function(e)
				if node["shunt_group"] ~= e.group then
					return
				end
				local outboundTag = gen_shunt_node(e[".name"])
				if outboundTag and e.remarks then
					if outboundTag == "default" then
						outboundTag = COMMON.default_outbound_tag
					end
					local protocols = nil
					if e["protocol"] and e["protocol"] ~= "" then
						protocols = {}
						string.gsub(e["protocol"], '[^ ]+', function(w)
							table.insert(protocols, w)
						end)
					end

					local inboundTag = nil
					if e["inbound"] and e["inbound"] ~= "" then
						inboundTag = {}
						if e["inbound"]:find("tproxy") then
							if redir_port then
								table.insert(inboundTag, "tproxy")
							end
						end
						if e["inbound"]:find("socks") then
							if local_socks_port then
								table.insert(inboundTag, "socks-in")
							end
						end
					end

					local rule = {
						action = "route",
						inbound = inboundTag,
						outbound = outboundTag,
						protocol = protocols
					}

					if outboundTag == "block" then
						rule.action = "reject"
						rule.outbound = nil
					end

					if e.network then
						rule.network = parse_csv_list(e.network)
					end

					if e.source then
						local source_ip_cidr = {}
						local is_private = false
						string.gsub(e.source, '[^ ]+', function(w)
							if w:find("geoip") == 1 then
								local _geoip = w:sub(1 + #"geoip:")
								if _geoip == "private" then
									is_private = true
								end
							else
								table.insert(source_ip_cidr, w)
							end
						end)
						rule.source_ip_is_private = is_private and true or nil
						rule.source_ip_cidr = #source_ip_cidr > 0 and source_ip_cidr or nil
						if is_private or #source_ip_cidr > 0 then rule.rule_set_ip_cidr_match_source = true end
					end

					if e.port then
						local port = {}
						local port_range = {}
						string.gsub(e.port, '[^,]+', function(w)
							w = api.trim(w)
							if tonumber(w) and tonumber(w) >= 1 and tonumber(w) <= 65535 then
								table.insert(port, tonumber(w))
							elseif w ~= "" then
								table.insert(port_range, w)
							end
						end)
						rule.port = #port > 0 and port or nil
						rule.port_range = #port_range > 0 and port_range or nil
					end

					local rule_set = {}

					if e.domain_list then
						local domain_table = {
							shunt_tag = e[".name"],
							outboundTag = outboundTag,
							domain = {},
							domain_suffix = {},
							domain_keyword = {},
							domain_regex = {},
							rule_set = {},
							fakedns = nil,
							invert = e.invert == "1" and true or nil
						}
						string.gsub(e.domain_list, '[^\r\n]+', function(w)
							w = api.trim(w)
							if w == "" or w:find("#") == 1 then return end
							if w:find("geosite:") == 1 then
								local _geosite = w:sub(1 + #"geosite:")
								local t = geo_rule_set("geosite", _geosite)
								if t then
									GEO_VAR.SITE_TAGS[_geosite] = true
									add_rule_set(t)
									table.insert(rule_set, t.tag)
									table.insert(domain_table.rule_set, t.tag)
								end
							elseif w:find("regexp:") == 1 then
								table.insert(domain_table.domain_regex, w:sub(1 + #"regexp:"))
							elseif w:find("full:") == 1 then
								table.insert(domain_table.domain, w:sub(1 + #"full:"))
							elseif w:find("domain:") == 1 then
								table.insert(domain_table.domain_suffix, w:sub(1 + #"domain:"))
							elseif w:find("rule-set:", 1, true) == 1 or w:find("rs:") == 1 then
								w = w:sub(w:find(":") + 1, #w)
								local t = parse_rule_set(w, true)
								if t then
									add_rule_set(t)
									table.insert(rule_set, t.tag)
									table.insert(domain_table.rule_set, t.tag)
								end
							else
								table.insert(domain_table.domain_keyword, w)
							end
						end)
						rule.domain = #domain_table.domain > 0 and domain_table.domain or nil
						rule.domain_suffix = #domain_table.domain_suffix > 0 and domain_table.domain_suffix or nil
						rule.domain_keyword = #domain_table.domain_keyword > 0 and domain_table.domain_keyword or nil
						rule.domain_regex = #domain_table.domain_regex > 0 and domain_table.domain_regex or nil
						rule.rule_set = #domain_table.rule_set > 0 and domain_table.rule_set or nil
						if inner_fakedns == "1" and node[e[".name"] .. "_fakedns"] == "1" then
							domain_table.fakedns = true
						end

						if outboundTag and (rule.domain or rule.domain_suffix or rule.domain_keyword or rule.domain_regex or rule.rule_set) then
							table.insert(dns_domain_rules, api.clone(domain_table))
						end
					end

					if e.ip_list then
						local ip_cidr = {}
						local is_private = false
						string.gsub(e.ip_list, '[^\r\n]+', function(w)
							w = api.trim(w)
							if w == "" or w:find("#") == 1 then return end
							if w:find("geoip:") == 1 then
								local _geoip = w:sub(1 + #"geoip:")
								if _geoip == "private" then
									is_private = true
								else
									local t = geo_rule_set("geoip", _geoip)
									if t then
										GEO_VAR.IP_TAGS[_geoip] = true
										add_rule_set(t)
										table.insert(rule_set, t.tag)
									end
								end
							elseif w:find("rule-set:", 1, true) == 1 or w:find("rs:") == 1 then
								w = w:sub(w:find(":") + 1, #w)
								local t = parse_rule_set(w, true)
								if t then
									add_rule_set(t)
									table.insert(rule_set, t.tag)
								end
							else
								table.insert(ip_cidr, w)
							end
						end)

						rule.ip_is_private = is_private and true or nil
						rule.ip_cidr = #ip_cidr > 0 and ip_cidr or nil
					end

					rule.rule_set = #rule_set > 0 and rule_set or nil
					rule.invert = e.invert == "1" and true or nil

					table.insert(rules, rule)
				end
			end)

			-- Reject QUIC or UDP/443 traffic when sniffing did not resolve a domain.
			table.insert(rules, {
				type = "logical",
				mode = "and",
				rules = {
					{
						type = "logical",
						mode = "or",
						rules = {
							{ network = { "udp" }, port = { 443 } },
							{ protocol = { "quic" } }
						}
					},
					{
						domain_regex = { ".+" },
						invert = true
					}
				},
				action = "reject"
			})

			if use_gfw_list == "1" and chn_list == "0" then
				table.insert(rules, {
					action = "route",
					port_range = { "0:65535" },
					outbound = "direct"
				})
			end
		else
			COMMON.default_outbound_tag = gen_outbound_get_tag(flag, node or node_id, nil, {
				fragment = tachyon_settings.fragment == "1" or nil,
				record_fragment = tachyon_settings.record_fragment == "1" or nil,
			})
		end

		for index = 1, #rules do
			table.insert(route.rules, rules[index])
		end
	end

	if COMMON.default_outbound_tag then
		route.final = COMMON.default_outbound_tag
	end

	local has_direct_dns = false

	if dns_listen_port then
		dns = {
			servers = {},
			rules = {},
			disable_cache = (dns_cache and dns_cache == "0") and true or false,
			disable_expire = false,
			reverse_mapping = true,
		}

		local default_outTag = COMMON.default_outbound_tag

		if dns_socks_address and dns_socks_port then
			default_outTag = "dns_socks_out"
			table.insert(outbounds, 1, {
				type = "socks",
				tag = default_outTag,
				server = dns_socks_address,
				server_port = tonumber(dns_socks_port)
			})
		end

		local remote_strategy = "prefer_ipv6"
		if remote_dns_query_strategy == "UseIPv4" then
			remote_strategy = "ipv4_only"
		elseif remote_dns_query_strategy == "UseIPv6" then
			remote_strategy = "ipv6_only"
		end

		local remote_server = {
			tag = "remote",
			domain_resolver = "direct",
			detour = default_outTag,
		}
		local remote_server_domain_resolver = nil

		if remote_dns_udp_server then
			remote_server.type = "udp"
			remote_server.server = remote_dns_udp_server
			remote_server.server_port = tonumber(remote_dns_udp_port) or 53
			if remote_dns_quic then
				remote_server.type = "quic"
				remote_server.server_port = tonumber(remote_dns_udp_port) or 853
			end
		elseif remote_dns_tcp_server then
			remote_server.type = "tcp"
			remote_server.server = remote_dns_tcp_server
			remote_server.server_port = tonumber(remote_dns_tcp_port) or 53
			if remote_dns_tls then
				remote_server.type = "tls"
				remote_server.server_port = tonumber(remote_dns_tcp_port) or 853
			end
		elseif remote_dns_doh then
			local _a = api.parseDoH(remote_dns_doh)
			if _a then
				remote_server.type = remote_dns_http3 and "h3" or "https"
				remote_server.server = _a.hostname
				remote_server.server_port = _a.port or 443
				remote_server.path = _a.pathname or "/dns-query"

				if api.datatypes.hostname(_a.hostname) then
					if _a.hostip then
						hosts_predefined = hosts_predefined or {}
						hosts_predefined[_a.hostname] = _a.hostip
						remote_server_domain_resolver = "hosts"
					else
						GLOBAL.DNS_HOSTNAME[_a.hostname] = true
						remote_server_domain_resolver = "direct"
					end
				end
			end
		end

		if remote_server.server and api.is_local_ip(remote_server.server) then
			remote_server.detour = "direct"
		end

		if remote_server_domain_resolver then
			remote_server.domain_resolver = remote_server_domain_resolver
		end

		table.insert(dns.servers, remote_server)

		local fakedns_tag = "remote_fakeip"
		if remote_dns_fake or inner_fakedns == "1" then
			table.insert(dns.servers, {
				tag = fakedns_tag,
				type = "fakeip",
				inet4_range = "198.18.0.0/16",
				inet6_range = "2001:2::/48",
			})

			experimental = experimental or {}
			experimental.cache_file = {
				enabled = true,
				store_fakeip = true,
				path = api.CACHE_PATH .. "/tachyon_" .. flag .. ".db"
			}
		end

		local direct_strategy = "prefer_ipv6"
		if direct_dns_udp_server or direct_dns_tcp_server then
			local domain = {}
			if not NO_RUN then
				local nodes_domain_text = sys.exec([[uci show passwall | sed -n "s/.*\.address='\([^']*\)'/\1/p" | sort -u]])
				string.gsub(nodes_domain_text, '[^\r\n]+', function(w)
					w = (w or ""):lower()
					if not api.vps_domain_exclude(w) and api.datatypes.hostname(w) and not GLOBAL.VPS_EXCLUDE[w] then
						table.insert(domain, w)
					end
				end)
			end
			if #domain > 0 then
				table.insert(dns_domain_rules, 1, {
					outboundTag = "direct",
					domain = domain
				})
			end

			if direct_dns_query_strategy == "UseIPv4" then
				direct_strategy = "ipv4_only"
			elseif direct_dns_query_strategy == "UseIPv6" then
				direct_strategy = "ipv6_only"
			end

			local direct_dns_server, port, dtype
			if direct_dns_udp_server then
				port = tonumber(direct_dns_port) or 53
				direct_dns_server = direct_dns_udp_server
				dtype = "udp"
			elseif direct_dns_tcp_server then
				port = tonumber(direct_dns_port) or 53
				direct_dns_server = direct_dns_tcp_server
				dtype = "tcp"
			end

			table.insert(dns.servers, {
				tag = "direct",
				type = dtype,
				server = direct_dns_server,
				server_port = port,
				detour = "direct",
			})
			has_direct_dns = true
		end

		local default_dns_flag = "remote"
		if not (dns_socks_address and dns_socks_port) then
			if node_id and redir_port then
				local node = get_node_by_id(node_id)
				if node and node.protocol == "_shunt" and node.default_node == "_direct" then
					default_dns_flag = "direct"
				end
			else
				default_dns_flag = "direct"
			end
		end
		dns.final = default_dns_flag
		dns.strategy = "prefer_ipv6"

		if dns_domain_rules and #dns_domain_rules > 0 then
			for _, value in ipairs(dns_domain_rules) do
				if value.outboundTag and (value.domain or value.domain_suffix or value.domain_keyword or value.domain_regex or value.rule_set) then
					local dns_rule = {
						action = "route",
						server = value.outboundTag,
						domain = (value.domain and #value.domain > 0) and value.domain or nil,
						domain_suffix = (value.domain_suffix and #value.domain_suffix > 0) and value.domain_suffix or nil,
						domain_keyword = (value.domain_keyword and #value.domain_keyword > 0) and value.domain_keyword or nil,
						domain_regex = (value.domain_regex and #value.domain_regex > 0) and value.domain_regex or nil,
						rule_set = (value.rule_set and #value.rule_set > 0) and value.rule_set or nil,
						disable_cache = false,
						invert = value.invert,
					}
					if value.outboundTag == "block" then
						dns_rule.action = "predefined"
						dns_rule.rcode = "NOERROR"
						dns_rule.server = nil
						dns_rule.disable_cache = nil
					end
					if value.outboundTag == "direct" then
						local block_rule
						if direct_strategy == "ipv4_only" then
							block_rule = api.clone(dns_rule)
							block_rule.query_type = { "AAAA" }
						elseif direct_strategy == "ipv6_only" then
							block_rule = api.clone(dns_rule)
							block_rule.query_type = { "A" }
						end
						if block_rule then
							block_rule.action = "predefined"
							block_rule.rcode = "NOERROR"
							block_rule.disable_cache = nil
							block_rule.server = nil
							table.insert(dns.rules, block_rule)
						end
					end
					if value.outboundTag ~= "block" and value.outboundTag ~= "direct" then
						dns_rule.server = "remote"
						dns_rule.rewrite_ttl = tonumber(remote_rewrite_ttl)
						local block_rule
						if remote_strategy == "ipv4_only" then
							block_rule = api.clone(dns_rule)
							block_rule.query_type = { "AAAA" }
						elseif remote_strategy == "ipv6_only" then
							block_rule = api.clone(dns_rule)
							block_rule.query_type = { "A" }
						end
						if block_rule then
							block_rule.action = "predefined"
							block_rule.rcode = "NOERROR"
							block_rule.disable_cache = nil
							block_rule.server = nil
							block_rule.rewrite_ttl = nil
							table.insert(dns.rules, block_rule)
						end
						dns_rule.client_subnet = (remote_dns_client_ip and remote_dns_client_ip ~= "") and remote_dns_client_ip or nil
						if value.outboundTag ~= COMMON.default_outbound_tag and remote_server.server then
							local remote_dns_server = api.clone(remote_server)
							remote_dns_server.tag = value.shunt_tag
							local is_local = api.is_local_ip(remote_server.server)
							remote_dns_server.detour = is_local and "direct" or value.outboundTag
							table.insert(dns.servers, remote_dns_server)
							dns_rule.server = remote_dns_server.tag
						end
						if value.fakedns then
							local fakedns_dns_rule = api.clone(dns_rule)
							if remote_strategy == "ipv4_only" then
								fakedns_dns_rule.query_type = { "A" }
							elseif remote_strategy == "ipv6_only" then
								fakedns_dns_rule.query_type = { "AAAA" }
							else
								fakedns_dns_rule.query_type = { "A", "AAAA" }
							end
							fakedns_dns_rule.server = fakedns_tag
							fakedns_dns_rule.rewrite_ttl = 1
							fakedns_dns_rule.disable_cache = true
							fakedns_dns_rule.client_subnet = nil
							table.insert(dns.rules, fakedns_dns_rule)
						end
					end
					table.insert(dns.rules, dns_rule)
				end
			end
		end

		if default_dns_flag == "remote" then
			local block_rule
			local dns_rule_query_type = { "A", "AAAA" }
			if remote_strategy == "ipv4_only" then
				block_rule = {
					query_type = { "AAAA" },
					action = "predefined",
					rcode = "NOERROR"
				}
				dns_rule_query_type = { "A" }
			elseif remote_strategy == "ipv6_only" then
				block_rule = {
					query_type = { "A" },
					action = "predefined",
					rcode = "NOERROR"
				}
				dns_rule_query_type = { "AAAA" }
			end
			if block_rule then
				table.insert(dns.rules, block_rule)
			end
			if remote_dns_fake then
				table.insert(dns.rules, {
					query_type = dns_rule_query_type,
					server = fakedns_tag,
					disable_cache = true,
					rewrite_ttl = 1
				})
			end
			table.insert(dns.rules, {
				server = "remote",
				disable_cache = true,
				rewrite_ttl = tonumber(remote_rewrite_ttl)
			})
		end

		local dns_in_inbound = {
			type = "direct",
			tag = "dns-in",
			listen = "127.0.0.1",
			listen_port = tonumber(dns_listen_port),
		}
		table.insert(inbounds, dns_in_inbound)
		table.insert(route.rules, {
			action = "sniff",
			inbound = dns_in_inbound.tag
		})
		table.insert(route.rules, 1, {
			action = "hijack-dns",
			inbound = dns_in_inbound.tag
		})
	end

	if not dns then
		dns = {
			servers = {
				{
					type = "local",
					tag = "direct"
				}
			}
		}
		has_direct_dns = true
	elseif not has_direct_dns then
		-- Ensure "direct" DNS server always exists because default_domain_resolver and remote_server reference it.
		table.insert(dns.servers, {
			type = "local",
			tag = "direct"
		})
	end

	route.default_domain_resolver = "direct"

	if not dns.rules then dns.rules = {} end

	for _, v in pairs(GLOBAL.DNS_SERVER) do
		table.insert(dns.servers, v.server)
		table.insert(dns.rules, 1, {
			action = "route",
			server = v.server.tag,
			disable_cache = false,
			domain = v.domain,
		})
	end
	if next(GLOBAL.DNS_HOSTNAME) then
		local hostname = {}
		for line, _ in pairs(GLOBAL.DNS_HOSTNAME) do
			table.insert(hostname, line)
		end
		table.insert(dns.rules, 1, {
			query_type = { "A", "AAAA" },
			domain = hostname,
			server = "direct"
		})
	end

	add_ech_dns(dns, outbounds)

	table.insert(dns.servers, {
		tag = "hosts",
		type = "hosts",
		predefined = (hosts_predefined and next(hosts_predefined) ~= nil) and hosts_predefined or nil
	})
	table.insert(dns.rules, 1, {
		preferred_by = "hosts",
		action = "route",
		server = "hosts"
	})

	if COMMON.default_outbound_tag == "block" then
		route.final = nil
		table.insert(route.rules, {
			action = "reject"
		})
	end

	if next(rule_set_table) then
		route.rule_set = {}
		for _, v in pairs(rule_set_table) do
			table.insert(route.rule_set, v)
		end
	end

	local http_clients = nil
	if outbounds and #outbounds > 0 then
		local proxy_tag = COMMON.default_outbound_tag
		if proxy_tag == "block" or proxy_tag == "direct" or not proxy_tag then
			local first_node
			for _, v in ipairs(outbounds) do
				if not v["_flag_proxy_tag"] and not v.detour and v["_id"] and ((v.server and (v.server_port or v.server_ports)) or v.type == "urltest") then
					first_node = first_node or v.tag
					if v.type == "urltest" then
						proxy_tag = v.tag
						break
					end
				end
			end
			if proxy_tag == COMMON.default_outbound_tag or not proxy_tag then
				proxy_tag = first_node or "direct"
			end
		end
		http_clients = {
			{
				tag = "remote_http_client",
				detour = proxy_tag
			},
			{
				tag = "direct_http_client",
				detour = "direct"
			}
		}
	end

	if inbounds or outbounds then
		local config = {
			log = {
				disabled = (log == "0") and true or false,
				level = get_log_level(loglevel),
				timestamp = true,
				output = logfile,
			},
			dns = dns,
			inbounds = inbounds,
			outbounds = outbounds,
			route = route,
			experimental = experimental,
			http_clients = http_clients,
		}
		table.insert(outbounds, {
			type = "direct",
			tag = "direct",
			routing_mark = 255,
		})
		for index, value in ipairs(config.outbounds) do
			if not value["_flag_proxy_tag"] and not value.detour and value["_id"] and value.server and (value.server_port or value.server_ports) and not NO_RUN then
				sys.call(string.format("echo '%s' >> %s", value["_id"], api.TMP_PATH .. "/direct_node_list"))
			end
			if not value.detour and not value.bind_interface and value.server then
				value.detour = "direct"
			end
			if value.server and not api.datatypes.hostname(value.server) and not value.realm
				and value.domain_resolver and value.domain_resolver.server ~= ECH_DNS_TAG then
				value.domain_resolver = nil
			end
			for k, _ in pairs(config.outbounds[index]) do
				if k:find("_") == 1 and k ~= "_awg" then
					config.outbounds[index][k] = nil
				end
			end
		end

		-- Migrate wireguard (and AmneziaWG) outbounds into top-level endpoints[] as required by tachyon-core.
		local endpoints = {}
		for i = #config.outbounds, 1, -1 do
			local value = config.outbounds[i]
			if value.type == "wireguard" then
				local endpoint = {
					type = "wireguard",
					tag = value.tag,
					mtu = value.mtu,
					address = value.local_address,
					private_key = value.private_key,
					peers = {
						{
							address = value.server,
							port = value.server_port,
							public_key = value.peer_public_key,
							pre_shared_key = value.pre_shared_key,
							allowed_ips = { "0.0.0.0/0", "::/0" },
							persistent_keepalive_interval = value.persistent_keepalive_interval,
							reserved = value.reserved
						}
					},
					domain_resolver = value.domain_resolver,
					detour = value.detour
				}
				if type(value._awg) == "table" then
					for ak, av in pairs(value._awg) do
						if av ~= nil then
							endpoint[ak] = av
						end
					end
				end
				endpoints[#endpoints + 1] = endpoint
				table.remove(config.outbounds, i)
			else
				value._awg = nil
			end
		end
		if #endpoints > 0 then
			config.endpoints = endpoints
		end
		return config
	end
	return nil
end

function gen_config(var)
	local config = build_config(var)
	return serialize_config(config)
end

function build_proto_config(var)
	local local_socks_address = var["local_socks_address"] or "0.0.0.0"
	local local_socks_port = var["local_socks_port"]
	local local_socks_username = var["local_socks_username"]
	local local_socks_password = var["local_socks_password"]
	local local_http_address = var["local_http_address"] or "0.0.0.0"
	local local_http_port = var["local_http_port"]
	local local_http_username = var["local_http_username"]
	local local_http_password = var["local_http_password"]
	local server_proto = var["server_proto"]
	local server_address = var["server_address"]
	local server_port = var["server_port"]
	local server_username = var["server_username"]
	local server_password = var["server_password"]

	local inbounds = {}
	local outbounds = {}

	if local_socks_address and local_socks_port then
		local inbound = {
			type = "socks",
			tag = "socks-in",
			listen = local_socks_address,
			listen_port = tonumber(local_socks_port),
		}
		if local_socks_username and local_socks_password and local_socks_username ~= "" and local_socks_password ~= "" then
			inbound.users = {
				{
					username = local_socks_username,
					password = local_socks_password
				}
			}
		end
		table.insert(inbounds, inbound)
	end

	if local_http_address and local_http_port then
		local inbound = {
			type = "http",
			tag = "http-in",
			listen = local_http_address,
			listen_port = tonumber(local_http_port),
		}
		if local_http_username and local_http_password and local_http_username ~= "" and local_http_password ~= "" then
			inbound.users = {
				{
					username = local_http_username,
					password = local_http_password
				}
			}
		end
		table.insert(inbounds, inbound)
	end

	if server_proto and server_proto ~= "nil" and server_address and server_address ~= "nil" and server_port and server_port ~= "nil" then
		local outbound = {
			type = server_proto,
			tag = "out",
			server = server_address,
			server_port = tonumber(server_port),
			username = (server_username and server_username ~= "" and server_password and server_password ~= "") and server_username or nil,
			password = (server_username and server_username ~= "" and server_password and server_password ~= "") and server_password or nil,
		}
		table.insert(outbounds, outbound)
	end

	return {
		log = {
			disabled = true,
			level = "warn",
			timestamp = true,
		},
		inbounds = inbounds,
		outbounds = outbounds,
	}
end

function gen_proto_config(var)
	return serialize_config(build_proto_config(var))
end

_G.gen_config = gen_config
_G.gen_proto_config = gen_proto_config
_G.geo_convert_srs = geo_convert_srs

if arg and arg[1] then
	local func = _G[arg[1]]
	if func then
		local var = nil
		if arg[2] then
			var = jsonc.parse(arg[2])
		end
		print(func(var))
		if (next(GEO_VAR.SITE_TAGS) or next(GEO_VAR.IP_TAGS)) and not NO_RUN then
			convert_geofile()
		end
	end
end
