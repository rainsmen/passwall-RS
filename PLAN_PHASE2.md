# PassWall Rust（`passwall-rs`）Phase 2 架构与实施计划

> 更新日期：2026-12-16
> 远程仓库：`https://github.com/rainsmen/passwall-RS`

## 一、目标与约束

- **Phase 2A（当前阶段）**：纯 Rust 后端守护进程/CLI（`passwall-rs`）+ 极薄 `rpcd/ucode` 桥接 + 现代 OpenWrt **LuCI JS** 前端。
- **Phase 2B（后续阶段）**：在同一个 Rust HTTP API 上直接内嵌独立轻量 Web UI（后端零重写），并演进无 `chinadns-ng` 精简原生数据面与 Linux 5.7+ `ebpf` 模式。
- **目标硬件与资源红线**：
  - 架构：`aarch64-unknown-linux-musl`（MT7981 主力）+ `armv7-unknown-linux-musleabihf`（ARM 硬路由），内存 ≥ 128MB。
  - 硬指标：静态 musl 二进制 **≤ 5 MB**、常驻 **VmRSS ≤ 10 MB**、服务重载 **≤ 1 秒**。
- **HTTP/TLS 策略**：控制面、Unix Socket API、并发 TCP 测速纯 Rust 实现；外部 HTTPS 下载（订阅/规则/组件）与经 SOCKS5 的 URL 测速复用路由器标配 `curl` + `ca-bundle`，避免打进重型 TLS/根证书库。
- **独立命名与冲突防护**：
  - 二进制 `/usr/bin/passwall-rs`、init 脚本 `/etc/init.d/passwall-rs`（`procd`）、配置目录 `/etc/passwall-rust/`、Unix Socket `/var/run/passwall-rs.sock`、nftables 表 `inet passwall_rs`、LuCI 菜单 `PassWall Rust`。
  - 启动前主动检测冲突（如 `inet passwall` 表或其他占用透明代理/DNS 的活动服务），检测到冲突时报错拒绝启动并在日志与状态页清晰提示，绝不静默关停其他代理服务。

## 二、存储与架构划分

### 1. 配置存储（`/etc/passwall-rust/`）
- `config.toml`：全局设置、DNS、代理模式、防火墙端口、组件路径与变体等。
- `nodes.json`、`subscriptions.json`、`shunt_rules.json`、`acls.json`、`socks.json`：高频批量读写集合。
- 所有写盘使用 `tmp file + fsync + atomic rename`，防止路由器意外断电损坏配置。
- 提供 `passwall-rs import-uci` 一键从旧 `/etc/config/passwall` 迁移节点、分流规则、ACL 与基础设置。

### 2. Cargo Workspace（`passwall-rust/`）
```
passwall-rust/
├── Cargo.toml                  # workspace + release profile (opt-level="z", lto=true, strip=true, panic="abort")
├── crates/
│   ├── pw-model/               # 统一数据模型、config.toml + *.json 原子存储、import-uci
│   ├── pw-core/                # CoreAdapter trait + tachyon-core / sing-box / xray 配置生成器
│   ├── pw-net/                 # 原子 nft -f 生成器、dnsmasq / chinadns-ng 渲染器、冲突检测
│   ├── pw-sub/                 # URI + Clash YAML 订阅解析、规则更新、组件更新、并发测速
│   └── pw-daemon/              # passwall-rs 单二进制（CLI + Unix Socket JSON API + Watchdog）
└── luci-app-passwall-rs/       # 极薄 rpcd/ucode 桥 + 现代 LuCI JS 前端 + 中英文 i18n + procd init
```

### 3. Phase 2A MVP 范围
- **包含**：
  - 三核心适配层（`tachyon-core`、`sing-box`、`xray`），覆盖 Phase 1 全部客户端协议（VLESS/REALITY/XHTTP+XMUX、VMess、Trojan、SS+ShadowTLS、HY2、TUIC、AnyTLS、Naive、WireGuard、AmneziaWG、MASQUE/WARP、Socks、HTTP、`_urltest`、`_shunt`、`_iface`、链式代理）。
  - 经典分流控制面：原子 `nft -f`（fw4 IPv4+IPv6 TProxy/Redirect）、`dnsmasq` + `chinadns-ng`、规则管理（gfwlist/chnlist/chnroute/geoip/geosite + `geoview` `.srs`）、订阅（URI + Clash YAML）、并发 TCP/URL 测速、组件在线更新（含 `tachyon` 变体/Beta/SHA256）、ACL 分机控制、Socks/HTTP 本地入站、内置子进程 watchdog。
  - 现代 LuCI JS 前端 + `rpcd/ucode` 桥 + 中英文 i18n + `procd` init 脚本。
- **延后到 Phase 2B+**：独立内嵌 Web UI、精简无 `chinadns-ng` 数据面与 `ebpf` 模式、Server-Side 服务端、HAProxy、SmartDNS、fw3 iptables、独立 `ss-rust`/`ssr`/`hysteria2`/`naive` 二进制胶水。

## 三、里程碑与验收标准

- **M1**：工具链 + Cargo workspace + `pw-model`（含 `import-uci`）+ `pw-core`（`tachyon`/`sing-box`/`xray` 三核心配置生成），通过本地单测 + Phase 1 黄金用例 + 真机 `tachyon-core`/`sing-box` `check -c` 校验。
- **M2**：`pw-net`（原子 `nft -f` + `dnsmasq`/`chinadns-ng` + 冲突检测）+ `pw-daemon`（Unix Socket JSON API + Watchdog），MT7981 真机跑通真实 TProxy/分流/DNS 流量，验证二进制 ≤ 5 MB、VmRSS ≤ 10 MB、重载 ≤ 1 秒。
- **M3**：`pw-sub`（URI/Clash YAML 订阅、规则管理与 `geoview` `.srs`、并发测速、组件在线更新）+ 对应 CLI/API 联调与单测验收。
- **M4**：`luci-app-passwall-rs`（`rpcd/ucode` 桥 + 现代 LuCI JS 全页面 + 中英文 i18n + `procd` init），在 MT7981 真机完成全页面与端到端实测。
