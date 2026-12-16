# PassWall Rust 演进计划（Phase 1：集成 tachyon-core）

> 更新日期：2026-12-16

## 一、总体路线与目标

- **终极目标**：用 Rust 重写并替代 OpenWrt PassWall。
- **Phase 1（当前阶段）**：不修改 PassWall 现有架构，新增 `tachyon-core` 作为与 `sing-box` / `xray` 平级的独立一等核心，打通日常替代 `sing-box` 所需的全部客户端能力与 LuCI 在线更新，通过本地自动化校验 + MT7981 真机实测验证。验证稳定后再评估移除 `sing-box` 以降低资源占用。
- **Phase 2（暂缓展开）**：待 Phase 1 在真机跑稳并拿到真实内存/CPU/体验数据后，再专门开启 Rust 外壳架构设计与实施。
- **目标硬件与系统**：
  - 硬件：MT7981（`aarch64`）为主，兼顾 `arm` 硬路由，内存 ≥ 128MB。
  - 系统：OpenWrt 23.05 / 24.10，`opkg` 优先（后续支持 `apk`），`fw4`（nftables）优先，沿用 PassWall 原有双栈防火墙不动。

## 二、仓库组织与约束

- **Monorepo 目录**：`/home/rainan/projects/passwall-rust`
  - `openwrt-passwall/`：基于 `Openwrt-Passwall/openwrt-passwall` `main` 最新 commit。
  - `tests/`：本地 Lua 单元测试与黄金 fixture 集（UCI 样本 → 生成 JSON → `tachyon-core check -c` 校验），兼作 Phase 2 Rust 重写的回归验收基线。
  - `.tools/`：本地测试用官方 `tachyon-core` 二进制（不入库）。
  - 后续 Phase 2 的 Rust 工程平级放置于 `passwall-rust/`。
- **分发约束**：
  - 严格遵守 `tachyon-core` 作者要求：仅使用官方预编译二进制，不自行从源码构建。
  - Phase 1 仅依靠 LuCI 在线组件更新，不新增 `openwrt-passwall-packages` 编译打包 Makefile。
- **改动隔离**：
  - 新增逻辑尽量收敛在独立文件（`util_tachyon.lua`、`1_tachyon.lua` 等），最小化对上游核心文件的侵入以便后续 rebase/合并上游更新。

## 三、Phase 1 详细设计规格

### 1. 组件在线更新（`com.lua` / `app_update.lua` / controller / view）
- **UCI 配置键**：
  - 组件 key：`tachyon`
  - 二进制默认路径：`/usr/bin/tachyon-core`（`@global_app[0].tachyon_file`）
  - 变体选项：`@global_app[0].tachyon_variant`（默认 `light`，可选 `light` / `standard` / `perf`）
  - 预发布开关：`@global_app[0].tachyon_prerelease`（默认 `0` 关闭；关闭走 `/releases/latest`，开启走 `/releases` 最新项含 Beta）
- **UI 与架构感知**：
  - 变体选项旁提供 `?` 点击帮助提示三个版本的区别：
    - `light`（路由器精简版，默认）：裁剪服务端入站与诊断工具，体积约 5.6MB，适合 Flash/内存受限设备；
    - `standard`（标准完整版）：含客户端、服务端入站及内置诊断工具（如 `tachyon-core inspect`），体积约 6.5MB；
    - `perf`（高性能版）：面向高吞吐优化构建，体积更大，仅提供 `aarch64` 和 `x86_64`。
  - 页面自动检测路由器架构，仅在 `aarch64` / `x86_64` 显示 `perf` 选项；后端下载逻辑增加兜底，不支持的架构自动回退 `standard` 并写日志提示。
- **代理与完整性校验**：
  - 复用 PassWall 现有 `gh_proxy_url`（GitHub 代理设置）处理 API 与资产下载。
  - 下载 `.tar.gz` 后，若系统存在 `sha256sum`，基于同版本官方 `SHA256SUMS` 进行强校验；缺少命令时记录警告并跳过。

### 2. 配置生成器（`util_tachyon.lua`）与命名约定
- 独立模块 `luasrc/passwall/util_tachyon.lua`（参考 `util_sing-box.lua` 但完全解耦）。
- Phase 1 输出严格通过 `tachyon-core check -c` 校验的 JSON，序列化层解耦，为 2027-01-01 后原生配置格式迁移预留清晰边界。
- 内部标识：节点 `type = "Tachyon"`，DNS/组件/订阅 key = `"tachyon"`。
- `.srs` 规则集缓存目录：复用 `CACHE_PATH/singbox_srss/` 以节省 128MB 路由器的 `/tmp` 内存。
- 国际化：源码保持英文原串，同步维护简体中文 `po/zh-cn/passwall.po`。

### 3. 协议与订阅支持范围
- **对标现有 `sing-box` 全部客户端能力**：VLESS、VMess、Trojan、Shadowsocks、Hysteria2、TUIC、AnyTLS、WireGuard、Socks、HTTP、ShadowTLS。
- **Phase 1 首批新增高价值扩展**：XHTTP（含 XMUX）、NaiveProxy、AmneziaWG、MASQUE（含 WARP）。
- **暂放 Phase 1.5+**：服务端（Server）、FPTN、Tor、SSH、OpenVPN、Tailscale、Mieru、Snell、`desync`、`ebpf` 入站。
- **订阅解析（`subscribe.lua` / `node_subscribe.lua` / `node_subscribe_config.lua` / `clash_subconverter.lua`）**：
  - `Auto` 模式保持保守（`sing-box` / `xray` 优先，`tachyon` 排后；若 `sing-box` 或 `xray` 卸载/未安装则由 `Tachyon` 自动接管）。
  - 解除 `tuic` / `anytls` / `naive` 对 `sing-box` 的硬编码，允许选 `Tachyon`。
  - 支持 `vless` / `vmess` / `trojan` + `xhttp`、`masque`（含 WARP）、`amneziawg` 解析为 `Tachyon` 节点。

### 4. 运行时全链路 5 项打通（无 `sing-box` / `xray` 亦可独立运行）
1. 全局与 SmartDNS 的 `dns_mode` 可选 `tachyon`（UDP/TCP/DoT/DoH/DoQ/DoH3、FakeDNS、ECS、Rewrite TTL、启动前 `tachyon-core check -c` 预检）；
2. 内置分流节点（`_shunt`）与分流 Tab（GFW 模式、QUIC 阻断、`geoview` `.srs` 转换）；
3. 自动测速优选节点（`_urltest`）；
4. ACL 分机规则（`acl_app` 独立节点与独立 DNS）；
5. 本地 Socks/HTTP 入站与桥接（`run_socks` / `gen_proto_config`）+ `monitor.sh` 进程守护 + `test.sh` 节点 URL 测速。

## 四、实施与验收步骤

1. **步骤 1 — 工作区与本地验证工具初始化**
   - Clone `Openwrt-Passwall/openwrt-passwall`（`main`）到 `openwrt-passwall/`。
   - 下载官方 `tachyon-core` `x86_64` 二进制到 `.tools/` 并校验 `SHA256SUMS`。
   - 核查上游代码细节及 `tachyon-core` 实测 schema 约束。
2. **步骤 2 — 组件在线更新模块**
   - 更新 `com.lua`、`api.lua`、`app_update.lua`、`controller/passwall.lua`、`view/passwall/app_update/app_version.htm`、`0_default_config`。
3. **步骤 3 — 配置生成器 `util_tachyon.lua`**
   - 实现全目标协议出站、传输层（含 XHTTP/XMUX）、WireGuard/AmneziaWG/MASQUE endpoint、DNS、Shunt、URLTest、TProxy/Redirect/Socks/HTTP 入站，并用 `tachyon-core check -c` 逐项验证。
4. **步骤 4 — LuCI 节点表单、订阅解析与中文翻译**
   - 新增 `1_tachyon.lua`，更新 `node_list.lua` / `node_config.lua` / `subscribe.lua` / `node_subscribe.lua` / `node_subscribe_config.lua` / `clash_subconverter.lua` 及 `po/zh-cn/passwall.po`。
5. **步骤 5 — 运行时全链路打通**
   - 更新 `app.sh`、`global.lua`、`acl_config.lua`、`shunt_options.lua`、`socks_config.lua`、`monitor.sh`、`test.sh` 等。
6. **步骤 6 — 自动化验收与交付**
   - 运行完整 Lua 单元测试 + 黄金 fixture 集（所有协议/模式 100% 通过 `tachyon-core check -c`）+ `luac` / `sh -n` 静态检查。
   - 输出交付说明与 MT7981 真机实测清单。
