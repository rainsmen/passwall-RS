# PassWall Rust (`passwall-RS`)

面向 OpenWrt 23.05 / 24.10（`fw4` nftables）及 MT7981（`aarch64`）/ `armv7` 等 128MB+ 硬路由的轻量级 PassWall 演进仓库，包含两个阶段的完整成果：

## 目录结构

- `openwrt-passwall/` — **Phase 1**：基于上游 `Openwrt-Passwall/openwrt-passwall`（基线 `ffe4bee6b55c`），在不修改原有架构前提下，新增 `tachyon-core` 作为与 `sing-box`/`xray` 平级的一等核心，完整支持组件在线更新（`light`/`standard`/`perf` 变体 + Beta 开关 + `?` 帮助 + SHA256 校验）、全协议表单（含 XHTTP+XMUX、AmneziaWG、MASQUE/WARP、NaiveProxy 等）、订阅自动接管及全链路运行。
- `passwall-rust/` — **Phase 2A**：全 Rust 控制面守护进程 `passwall-rs` + 现代 OpenWrt LuCI JS 前端（`luci-app-passwall-rs`）：
  - `crates/pw-model`：独立结构化配置（`/etc/passwall-rust/config.toml` + 分离 JSON 原子写入）与 `import-uci` 一键迁移；
  - `crates/pw-core`：`CoreAdapter` trait 与 `tachyon-core` / `sing-box` / `xray` 三核心配置生成器；
  - `crates/pw-net`：单次 `nft -f` 原子加载 `inet passwall_rs`、`dnsmasq` / `chinadns-ng` 配置渲染与服务冲突检测；
  - `crates/pw-sub`：URI + Clash YAML 订阅解析、并发 TCP/URL 测速、规则更新（含 `geoview` `.srs` 转换）与组件在线更新（纯 Rust SHA256 校验）；
  - `crates/pw-daemon`：单二进制 `passwall-rs`（CLI + Unix Socket HTTP/1.1 JSON API + 内置子进程 Watchdog）；
  - `luci-app-passwall-rs/`：极薄 `rpcd/ucode` 桥接 + 现代 LuCI JS 页面 + `procd` init 脚本 + OpenWrt `Makefile`。
- `tests/` — Phase 1 Lua 5.1.5 单元测试、端到端订阅解析测试与 25 份经 `tachyon-core check -c` 校验的黄金 JSON 用例。
- `PLAN.md` / `PLAN_PHASE2.md` — Phase 1 与 Phase 2 架构共识及实施计划。

## 快速构建（交叉编译静态 musl 二进制）

```bash
cd passwall-rust
# 运行全部单元测试与 tachyon-core check -c 黄金校验
cargo test --workspace

# 交叉编译 MT7981 (aarch64) 与 ARMv7 静态 musl 二进制（内置 rust-lld 链接，无需额外 C 工具链）
cargo build --release --target aarch64-unknown-linux-musl -p pw-daemon
cargo build --release --target armv7-unknown-linux-musleabihf -p pw-daemon
```
