-- Minimal OpenWrt LuCI 5.1 runtime shims for local unit testing of PassWall Lua modules.
local M = {}

local uci_store = {}
local mock_arch = "aarch64"
local mock_curl = {}
local mock_bins = {}

function M.reset_uci(data)
	uci_store = data or {}
end

function M.set_arch(arch)
	mock_arch = arch
end

function M.set_curl_responses(map)
	mock_curl = map or {}
end

function M.set_bins(map)
	mock_bins = map or {}
end

-- Simple RFC 8259 JSON stringify/parse compatible with OpenWrt luci.jsonc.
local function escape_str(s)
	local replacements = {
		['\\'] = '\\\\',
		['"'] = '\\"',
		['\b'] = '\\b',
		['\f'] = '\\f',
		['\n'] = '\\n',
		['\r'] = '\\r',
		['\t'] = '\\t',
	}
	return '"' .. s:gsub('[\\"\b\f\n\r\t]', replacements):gsub('[%z\1-\31]', function(c)
		return string.format('\\u%04x', c:byte())
	end) .. '"'
end

local function is_array(t)
	local count = 0
	local max_i = 0
	for k, _ in pairs(t) do
		if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then
			return false
		end
		count = count + 1
		if k > max_i then max_i = k end
	end
	return count == max_i
end

local function json_stringify(val, pretty, indent)
	indent = indent or 0
	local t = type(val)
	if val == nil then
		return "null"
	elseif t == "boolean" then
		return val and "true" or "false"
	elseif t == "number" then
		if val ~= val or val == math.huge or val == -math.huge then
			return "null"
		end
		if math.floor(val) == val and math.abs(val) < 1e15 then
			return string.format("%.0f", val)
		end
		return tostring(val)
	elseif t == "string" then
		return escape_str(val)
	elseif t == "table" then
		local pad = pretty and string.rep("  ", indent + 1) or ""
		local pad_end = pretty and string.rep("  ", indent) or ""
		local nl = pretty and "\n" or ""
		local sp = pretty and " " or ""
		if is_array(val) then
			if #val == 0 then return "[]" end
			local parts = {}
			for i = 1, #val do
				parts[#parts + 1] = pad .. json_stringify(val[i], pretty, indent + 1)
			end
			return "[" .. nl .. table.concat(parts, "," .. nl) .. nl .. pad_end .. "]"
		else
			local keys = {}
			for k, _ in pairs(val) do
				keys[#keys + 1] = tostring(k)
			end
			table.sort(keys)
			local parts = {}
			for _, k in ipairs(keys) do
				local v = val[k]
				if v ~= nil then
					parts[#parts + 1] = pad .. escape_str(k) .. ":" .. sp .. json_stringify(v, pretty, indent + 1)
				end
			end
			if #parts == 0 then return "{}" end
			return "{" .. nl .. table.concat(parts, "," .. nl) .. nl .. pad_end .. "}"
		end
	end
	return "null"
end

-- Recursive-descent JSON parser.
local function json_parse(str)
	if type(str) ~= "string" then return nil end
	local pos = 1
	local len = #str

	local function skip_ws()
		while pos <= len do
			local b = str:byte(pos)
			if b == 32 or b == 9 or b == 10 or b == 13 then
				pos = pos + 1
			else
				break
			end
		end
	end

	local parse_value

	local function parse_string()
		pos = pos + 1 -- skip opening "
		local out = {}
		while pos <= len do
			local c = str:sub(pos, pos)
			if c == '"' then
				pos = pos + 1
				return table.concat(out)
			elseif c == '\\' then
				pos = pos + 1
				local esc = str:sub(pos, pos)
				if esc == '"' or esc == '\\' or esc == '/' then out[#out + 1] = esc
				elseif esc == 'b' then out[#out + 1] = '\b'
				elseif esc == 'f' then out[#out + 1] = '\f'
				elseif esc == 'n' then out[#out + 1] = '\n'
				elseif esc == 'r' then out[#out + 1] = '\r'
				elseif esc == 't' then out[#out + 1] = '\t'
				elseif esc == 'u' then
					local hex = str:sub(pos + 1, pos + 4)
					local code = tonumber(hex, 16) or 0
					out[#out + 1] = code < 128 and string.char(code) or "?"
					pos = pos + 4
				end
				pos = pos + 1
			else
				out[#out + 1] = c
				pos = pos + 1
			end
		end
		return nil
	end

	local function parse_number()
		local start = pos
		while pos <= len and str:sub(pos, pos):match("[%d%.%+%-%eE]") do
			pos = pos + 1
		end
		return tonumber(str:sub(start, pos - 1))
	end

	local function parse_array()
		pos = pos + 1 -- [
		local arr = {}
		skip_ws()
		if str:sub(pos, pos) == ']' then
			pos = pos + 1
			return arr
		end
		while pos <= len do
			skip_ws()
			arr[#arr + 1] = parse_value()
			skip_ws()
			local c = str:sub(pos, pos)
			if c == ',' then
				pos = pos + 1
			elseif c == ']' then
				pos = pos + 1
				return arr
			else
				return nil
			end
		end
		return nil
	end

	local function parse_object()
		pos = pos + 1 -- {
		local obj = {}
		skip_ws()
		if str:sub(pos, pos) == '}' then
			pos = pos + 1
			return obj
		end
		while pos <= len do
			skip_ws()
			if str:sub(pos, pos) ~= '"' then return nil end
			local k = parse_string()
			skip_ws()
			if str:sub(pos, pos) ~= ':' then return nil end
			pos = pos + 1
			skip_ws()
			obj[k] = parse_value()
			skip_ws()
			local c = str:sub(pos, pos)
			if c == ',' then
				pos = pos + 1
			elseif c == '}' then
				pos = pos + 1
				return obj
			else
				return nil
			end
		end
		return nil
	end

	parse_value = function()
		skip_ws()
		local c = str:sub(pos, pos)
		if c == '"' then return parse_string()
		elseif c == '{' then return parse_object()
		elseif c == '[' then return parse_array()
		elseif str:sub(pos, pos + 3) == 'true' then pos = pos + 4; return true
		elseif str:sub(pos, pos + 4) == 'false' then pos = pos + 5; return false
		elseif str:sub(pos, pos + 3) == 'null' then pos = pos + 4; return nil
		else return parse_number()
		end
	end

	local ok, res = pcall(parse_value)
	if not ok then return nil end
	return res
end

-- Base64 codec for nixio.bin.
local b64chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
local function b64encode(data)
	return ((data:gsub('.', function(x)
		local r, b = '', x:byte()
		for i = 8, 1, -1 do r = r .. (b % 2 ^ i - b % 2 ^ (i - 1) > 0 and '1' or '0') end
		return r
	end) .. '0000'):gsub('%d%d%d?%d?%d?%d?', function(x)
		if #x < 6 then return '' end
		local c = 0
		for i = 1, 6 do c = c + (x:sub(i, i) == '1' and 2 ^ (6 - i) or 0) end
		return b64chars:sub(c + 1, c + 1)
	end) .. ({ '', '==', '=' })[#data % 3 + 1])
end

local function b64decode(data)
	data = string.gsub(data, '[^' .. b64chars .. '=]', '')
	return (data:gsub('.', function(x)
		if x == '=' then return '' end
		local r, f = '', (b64chars:find(x) - 1)
		for i = 6, 1, -1 do r = r .. (f % 2 ^ i - f % 2 ^ (i - 1) > 0 and '1' or '0') end
		return r
	end):gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x)
		if #x ~= 8 then return '' end
		local c = 0
		for i = 1, 8 do c = c + (x:sub(i, i) == '1' and 2 ^ (8 - i) or 0) end
		return string.char(c)
	end))
end

-- Install string % operator used by LuCI / PassWall.
local smt = getmetatable("")
if not smt.__mod then
	smt.__mod = function(fmt, val)
		if type(val) == "table" then
			return string.format(fmt, unpack(val))
		end
		return string.format(fmt, val)
	end
end

function M.install(luci_root)
	package.path = luci_root .. "/luasrc/?.lua;" .. luci_root .. "/luasrc/?/init.lua;" .. package.path
	package.path = luci_root .. "/luasrc/passwall/?.lua;" .. package.path

	-- Register module aliases so `require "luci.passwall.*"` resolves directly from luci-app-passwall/luasrc/passwall/.
	package.loaders[#package.loaders + 1] = function(modname)
		local rel = modname:gsub("^luci%.", ""):gsub("%.", "/")
		local path = luci_root .. "/luasrc/" .. rel .. ".lua"
		local f = io.open(path, "r")
		if f then
			f:close()
			return assert(loadfile(path))
		end
	end

	local nixio_fs = {
		access = function(path)
			if not path then return false end
			if mock_bins[path] then return true end
			local f = io.open(path, "r")
			if f then f:close(); return true end
			return false
		end,
		readfile = function(path)
			local f = io.open(path, "r")
			if not f then return nil end
			local s = f:read("*a")
			f:close()
			return s
		end,
		writefile = function(path, data)
			local f = io.open(path, "w")
			if not f then return nil end
			f:write(data or "")
			f:close()
			return #(data or "")
		end,
		mkdir = function(path) os.execute("mkdir -p '" .. path .. "'") end,
		mkdirr = function(path) os.execute("mkdir -p '" .. path .. "'") end,
		chmod = function() end,
		unlink = function(path) os.remove(path) end,
		stat = function(path, field)
			local f = io.open(path, "r")
			if not f then return nil end
			local size = f:seek("end") or 0
			f:close()
			local st = { type = "reg", size = size, dev = 1, ino = 1, mtime = 1, ctime = 1 }
			return field and st[field] or st
		end,
		dirname = function(path) return path:match("^(.*)/[^/]+$") or "/" end,
	}

	package.loaded["nixio"] = {
		fs = nixio_fs,
		bin = { b64encode = b64encode, b64decode = b64decode },
		uname = function() return { machine = mock_arch } end,
	}
	package.loaded["nixio.fs"] = nixio_fs
	package.loaded["nixio.util"] = {}

	package.loaded["luci.jsonc"] = {
		stringify = json_stringify,
		parse = json_parse,
	}

	package.loaded["luci.sys"] = {
		call = function() return 0 end,
		exec = function(cmd)
			if cmd:match("^echo %-n %$%(type %-t %-p") then
				local p = cmd:match('"([^"]+)"')
				if p and mock_bins[p] then return p end
				return ""
			end
			if cmd:match("head /dev/urandom") then
				return "abcd1234"
			end
			return ""
		end,
	}

	package.loaded["luci.util"] = {
		shellquote = function(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end,
		split = function(str, pat, max, regex)
			local res = {}
			if not str or str == "" then return res end
			if not regex then
				local start = 1
				while true do
					local s, e = str:find(pat, start, true)
					if not s then
						res[#res + 1] = str:sub(start)
						break
					end
					res[#res + 1] = str:sub(start, s - 1)
					start = e + 1
				end
			else
				local start = 1
				while true do
					local s, e = str:find(pat, start)
					if not s then
						res[#res + 1] = str:sub(start)
						break
					end
					res[#res + 1] = str:sub(start, s - 1)
					start = e + 1
				end
			end
			return res
		end,
		exec = function() return "" end,
	}

	local function resolve_section(cfg, sec)
		local c = uci_store[cfg] or {}
		if sec:match("^@([%w_]+)%[(%d+)%]$") then
			local stype, idx = sec:match("^@([%w_]+)%[(%d+)%]$")
			idx = tonumber(idx)
			local found = 0
			for name, tbl in pairs(c) do
				if tbl[".type"] == stype then
					if found == idx then return tbl, name end
					found = found + 1
				end
			end
			return nil
		end
		return c[sec], sec
	end

	local cursor_obj = {
		get = function(_, cfg, sec, opt)
			local s = resolve_section(cfg, sec)
			if not s then return nil end
			if opt then return s[opt] end
			return s
		end,
		get_all = function(_, cfg, sec)
			if not sec then return uci_store[cfg] or {} end
			local s = resolve_section(cfg, sec)
			return s
		end,
		set = function(_, cfg, sec, opt, val)
			uci_store[cfg] = uci_store[cfg] or {}
			if val == nil then
				uci_store[cfg][sec] = { [".name"] = sec, [".type"] = opt }
			else
				local s = resolve_section(cfg, sec)
				if not s then
					uci_store[cfg][sec] = { [".name"] = sec }
					s = uci_store[cfg][sec]
				end
				s[opt] = val
			end
		end,
		set_list = function(self, cfg, sec, opt, val)
			self:set(cfg, sec, opt, val)
		end,
		delete = function(_, cfg, sec, opt)
			local s, name = resolve_section(cfg, sec)
			if not s then return end
			if opt then s[opt] = nil else uci_store[cfg][name] = nil end
		end,
		foreach = function(_, cfg, stype, fn)
			local c = uci_store[cfg] or {}
			local keys = {}
			for k, v in pairs(c) do
				if v[".type"] == stype then keys[#keys + 1] = k end
			end
			table.sort(keys)
			for _, k in ipairs(keys) do
				fn(c[k])
			end
		end,
		save = function() end,
		commit = function() end,
	}

	package.loaded["luci.model.uci"] = {
		cursor = function() return cursor_obj end
	}

	local function is_ipv4(s)
		if type(s) ~= "string" then return false end
		local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
		if not a then return false end
		a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
		return a <= 255 and b <= 255 and c <= 255 and d <= 255
	end

	local function is_ipv6(s)
		if type(s) ~= "string" then return false end
		return s:find(":", 1, true) ~= nil and s:match("^[%x:]+$") ~= nil
	end

	package.loaded["luci.cbi.datatypes"] = {
		ip4addr = is_ipv4,
		ip6addr = is_ipv6,
		ipaddr = function(s) return is_ipv4(s) or is_ipv6(s) end,
		hostname = function(s)
			if type(s) ~= "string" or s == "" then return false end
			if is_ipv4(s) or is_ipv6(s) then return false end
			return s:match("^[%w%-%.]+$") ~= nil and s:find("%.") ~= nil
		end,
		port = function(p)
			local n = tonumber(p)
			return n ~= nil and n >= 1 and n <= 65535
		end,
		macaddr = function(s) return type(s) == "string" and s:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") ~= nil end,
	}

	package.loaded["luci.i18n"] = {
		translate = function(s) return s end,
		translatef = function(s, ...) return string.format(s, ...) end,
	}

	package.loaded["luci.dispatcher"] = {
		build_url = function(u) return "/" .. u end
	}

	_G.luci = {
		sys = package.loaded["luci.sys"],
		util = package.loaded["luci.util"],
		jsonc = package.loaded["luci.jsonc"],
		i18n = package.loaded["luci.i18n"],
		dispatcher = package.loaded["luci.dispatcher"],
	}

	-- Override api.curl_auto / curl_direct when testing to_check offline.
	local api = require "luci.passwall.api"
	api.CACHE_PATH = "/tmp/passwall_test_cache"
	api.TMP_PATH = "/tmp/passwall_test_tmp"
	api.LOG_FILE = "/tmp/passwall_test.log"
	local orig_curl_auto = api.curl_auto
	local orig_curl_direct = api.curl_direct
	api.curl_auto = function(url, file, args)
		if mock_curl[url] then return 0, mock_curl[url] end
		return orig_curl_auto(url, file, args)
	end
	api.curl_direct = function(url, file, args)
		if mock_curl[url] then return 0, mock_curl[url] end
		return orig_curl_direct(url, file, args)
	end
end

return M
