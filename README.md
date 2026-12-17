# PassWall Rust (`passwall-RS`)

面向 OpenWrt 23.05 / 24.10（`fw4` nftables、`opkg`）及 MT7981（`aarch64`）/ `armv7` 等 ≥128MB 内存硬路由的轻量级 PassWall Rust 重构项目。

- **极致轻量**：`passwall-rs` 静态 musl 单二进制仅 **~1.7 MB**；TProxy 模式下守护进程常驻内存 **~1.4 MB**，整套（`passwall-rs` + `tachyon-core` + `chinadns-ng` + `dnsmasq`）常驻约 **12～14 MB**。
- **安全共存**：使用独立配置 `/etc/passwall-rust/`、独立防火墙表 `inet passwall_rs` 与冲突检测，不破坏已安装的旧版 PassWall，支持从 `/etc/config/passwall` 一键导入节点与分流规则。
- **不包含代理核心二进制**：遵循核心上游分发规范，Release 仅提供外壳与 LuCI `.ipk`；安装后在 LuCI → **组件管理** 在线拉取并 SHA256 校验 `tachyon-core` / `sing-box` / `xray` / `chinadns-ng` / `geoview`。

---

## 一键安装（OpenWrt 23.05 / 24.10）

### 方式 A：直连 GitHub 安装

```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)"
```

### 方式 B：国内无代理加速镜像安装（推荐）

```sh
GH_PROXY=https://gh-proxy.org sh -c "$(curl -fsSL https://gh-proxy.org/https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)"
```

> 也支持指定版本、跳过中文包或一键卸载（保留 `/etc/passwall-rust/` 配置）：
> ```sh
> # 指定版本
> VERSION=v0.1.0 GH_PROXY=https://gh-proxy.org sh -c "$(curl -fsSL https://gh-proxy.org/https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)"
>
> # 卸载（保留用户配置）
> sh -c "$(curl -fsSL https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)" -- --uninstall
> ```

### 方式 C：手动下载 Release `.ipk` 安装

前往 [GitHub Releases](https://github.com/rainsmen/passwall-RS/releases) 下载对应架构的 3 个 `.ipk`（不含核心二进制）：

- `passwall-rs_<version>_aarch64.ipk`（MT7981 / MT7986 / Rockchip / 树莓派等 64 位 ARM）或 `passwall-rs_<version>_armv7.ipk`
- `luci-app-passwall-rs_<version>_all.ipk`
- `luci-i18n-passwall-rs-zh-cn_<version>_all.ipk`（可选，简体中文语言包）

上传至路由器 `/tmp` 后执行：

```sh
opkg install /tmp/passwall-rs_*.ipk /tmp/luci-app-passwall-rs_*.ipk /tmp/luci-i18n-passwall-rs-zh-cn_*.ipk
```

安装完成后登录 LuCI → **服务 → PassWall Rust**，前往 **组件管理** 在线下载所需核心（推荐 `tachyon-core` + `chinadns-ng`）。

---

## 目录结构

- `openwrt-passwall/` — **Phase 1**：基于上游 `Openwrt-Passwall/openwrt-passwall`（基线 `ffe4bee6b55c`）新增 `tachyon-core` 一等核心支持。
- `passwall-rust/` — **Phase 2**：全 Rust 控制面守护进程 `passwall-rs` + 现代 OpenWrt LuCI JS 前端（`luci-app-passwall-rs`）：
  - `crates/pw-model`：独立结构化配置（`/etc/passwall-rust/config.toml` + 分离 JSON 原子写入）与 `import-uci` 一键迁移；
  - `crates/pw-core`：`CoreAdapter` trait 与 `tachyon-core` / `sing-box` / `xray` 三核心配置生成器；
  - `crates/pw-net`：单次 `nft -f` 原子加载 `inet passwall_rs`（含按设备 IP/CIDR/MAC 访问控制）、`dnsmasq` / `chinadns-ng` 配置渲染与服务冲突检测；
  - `crates/pw-sub`：URI + Clash YAML 订阅解析、并发 TCP / 精准 `curl` HTTP RTT 测速、规则更新（含 GitHub 镜像与快速超时）与组件在线更新（纯 Rust SHA256 校验）；
  - `crates/pw-daemon`：单二进制 `passwall-rs`（CLI + 非阻塞 Unix Socket HTTP/1.1 JSON API + Watchdog）；
  - `luci-app-passwall-rs/`：极薄 `rpcd/ucode` 桥接 + LuCI JS 页面（概览与连通性检测、节点编辑与批量测速、订阅、规则管理、规则列表、访问控制、组件管理、运行日志）+ `procd` init 脚本。
- `scripts/build_ipks.py` — 打包 OpenWrt `.ipk` 与 `SHA256SUMS` 脚本。
- `install.sh` — OpenWrt 一键安装 / 升级 / 卸载脚本。
- `tests/` — Phase 1 Lua 单元测试与黄金配置校验用例。
- `PLAN.md` / `PLAN_PHASE2.md` / `PLAN_SHUNT_GEO.md` — 架构计划与规则库存储优化评估文档。

---

## 本地构建与打包 `.ipk`

```bash
cd passwall-rust
# 运行全部单元测试与 tachyon-core check -c 黄金校验
cargo test --workspace

# 交叉编译 MT7981 (aarch64) 与 ARMv7 静态 musl 二进制（内置 rust-lld，无需额外 C 工具链）
cargo build --release --target aarch64-unknown-linux-musl -p pw-daemon
cargo build --release --target armv7-unknown-linux-musleabihf -p pw-daemon

# 打包 OpenWrt .ipk 与 SHA256SUMS 到 dist/（不含任何代理核心）
cd ..
python3 scripts/build_ipks.py --version 0.1.0-1
```
