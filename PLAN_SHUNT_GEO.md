# `_shunt` 规则库与 `geoview` 存储优化方案评估

> 状态：**评估归档（待决策，尚未实施）**  
> 日期：2026-12-17  
> 目标设备：OpenWrt 23.05 / 24.10（MT7981 aarch64 / armv7，≥128MB RAM，小 Flash / overlay 受限路由器）

---

## 一、背景与 MT7981 真机实测基线

### 1. 当前存储占用（未压缩实际文件大小）

| 组成部分 | 实测大小 | 说明 |
|---|---|---|
| 外壳 `passwall-rs`（静态 musl 二进制） | `1.63 MB` | aarch64 `1.63 MB` / armv7 `~1.7 MB` |
| LuCI 前端 + rpcd + init + 中文 `.lmo` | `0.13 MB` | 10 个 JS 视图、菜单、ACL、翻译 |
| 配置文件 (`/etc/passwall-rust/`) | `0.02 MB` | 节点、订阅、规则、全局配置 |
| `tachyon-core` (`v0.7.6`) | `9.50 MB` | `.tar.gz` 约 5.2 MB，解压 ELF 9.5 MB |
| `chinadns-ng` | `0.49 MB` | DNS 分流器 |
| 基础文本规则（`chnlist`/`chnroute`/`chnroute6`/`gfwlist`） | `1.48 MB` | 其中 `chnlist` 占 `1.33 MB` |
| **`geoview`** | **`6.87 MB`** | 仅 `_shunt` 转换 `.dat` → `.srs` 时需要 |
| **`geoip.dat` + `geosite.dat`** | **`27.08 MB`** | `geoip.dat` 15.87 MB + `geosite.dat` 11.20 MB，仅 `_shunt` 需要 |

- **日常精简组合（单节点 + 绕过中国大陆，不用 `_shunt`）**：`13.25 MB`（压缩分区实际约 `7～8 MB`）。
- **完整组合（含 `geoview` + 全量 `.dat`）**：`47.20 MB`（压缩分区实际约 `25～30 MB`），其中 `geoview` + `.dat` 合计 **`33.95 MB`（占总体积 72%）**。

### 2. 当前运行时内存占用（TProxy 模式实测）

| 进程 / 项 | 常驻内存 (`VmRSS`) | 说明 |
|---|---|---|
| `passwall-rs` 守护进程 | `1.38 MB` | 控制面 + API + 看门狗 |
| `tachyon-core`（主代理 + 内置远程 DNS） | `4.15 MB` | TProxy 单实例 |
| `chinadns-ng` | `3.13 MB` | 含 11 万条 `chnlist` + 4500 条 `gfwlist` |
| `dnsmasq`（专用实例） | `2.72 MB` | 本地 DNS 缓存 + `vps_hosts` / `block_host` |
| `geoview` | `0 MB`（常驻） | 按需短进程，转完 `.srs` 即退出 |
| `/tmp` 临时运行目录 (`tmpfs`) | `1.55 MB` | 合并规则文件与运行配置 |
| **合计** | **`12.93 MB`** | 大流量下约稳定在 `13～18 MB`（Redirect 模式会额外多 `~5 MB`） |

### 3. 问题本质

`tachyon-core` 与 `sing-box` 并不直接读取 `.dat`，它们真正加载的是单个标签对应的几十 KB～几百 KB 的 `rule_set`（`.srs` 二进制或 `.json` 源码）。当前为了兼容 Xray 的 `.dat` 格式，把全球 250+ 国家与上千站点全量 `.dat`（27 MB）和 Go 工具 `geoview`（6.9 MB）常驻在 Flash 里，只为了切出实际使用的 3～8 个标签。

---

## 二、5 种优化方案评估

### 方案一：按需直接下载预编译 `.srs` 规则集（去 `geoview` + 去 `.dat`）

- **机制**：
  - `_shunt` 引用 `geosite:<tag>` / `geoip:<tag>` 时，`passwall-rs` 直接按标签名从预编译 `.srs` 仓库（如 `MetaCubeX/meta-rules-dat` `sing` 分支、`SagerNet/sing-geosite` / `sing-geoip` 等，支持 GitHub 镜像加速）仅下载所需 `.srs` 并持久化到 `/etc/passwall-rust/srs/`。
  - 或在核心配置里生成 `type: "remote"` + `cache_file`，交由 `tachyon-core` 自行按周期拉取缓存。
- **存储占用**：`~50 KB ～ 500 KB`（较现状 `34 MB` 削减 **98%+**），可彻底卸载 `geoview` 与 `.dat`。
- **内存影响**：0 额外常驻内存，且无转换瞬时峰值。
- **优点**：最省 Flash 与内存，16 MB Flash / 128 MB RAM 路由器也能跑完整 `_shunt`；本地落盘后重启离线可用。
- **局限**：
  - 仅支持原生 `.srs` 核心（**Tachyon / Sing-Box**），Xray 不支持 `.srs`。
  - 极冷门或私人定制 tag 在第三方 `.srs` 仓库中可能缺失或命名有差异。

---

### 方案二：`passwall-rs` 内置纯 Rust 流式 `.dat` 提取器 + `/tmp` 阅后即焚

- **机制**：
  - `geoip.dat` / `geosite.dat` 的 Protobuf 结构简单（仅 2 层消息），在 `passwall-rs` 内实现 ~150 行零依赖 Rust 流式解析器，按需提取指定 tag 并直接输出 `tachyon-core`/`sing-box` 原生支持的 `format: "source"` JSON 规则集（或编码为 `.srs`）。
  - 更新规则时将 `.dat` 临时下载到 `/tmp`（tmpfs 内存盘），逐个流式提取 `_shunt` 实际用到的 tag 写入 `/etc/passwall-rust/srs/`，**提取完毕立刻删除 `/tmp/*.dat`**。
- **存储占用**：
  - `passwall-rs` 二进制仅增加 `~20～40 KB`，彻底移除 `6.87 MB` 的 `geoview`；
  - Flash 常驻仅保留提取后的目标标签规则（`~100 KB ～ 1 MB`），不再驻留 `27 MB` `.dat`。
- **内存影响**：平时 0 额外内存；仅在触发更新 `.dat` 的数秒内 `/tmp` 峰值增加 `~16 MB`（先下完解析删除 `geosite.dat` 再处理 `geoip.dat` 控制峰值）。
- **优点**：100% 兼容任意 `.dat` 源（Loyalsoldier、v2fly、自建私有 `.dat`），不依赖第三方 `.srs` 仓库命名与维护状态；离线重启可用。
- **局限**：每次新增一个此前未提取过的 `geosite:` tag 时，需要重新下载一次 `.dat` 做提取。

---

### 方案三：替换为精简版 `.dat` 规则库（零代码改动）

- **机制**：不改架构，直接在「规则管理」中把 GeoIP / GeoSite 地址换成精简版：
  - `GeoIP`：`Loyalsoldier/geoip` 的 `geoip-only-cn-private.dat`（仅 `~250 KB`，相比全量 `15.87 MB` 立省 `15.6 MB`）；
  - `GeoSite`：社区 lite 构建（约 `2～4 MB`，原全量 `11.2 MB`）。
- **存储占用**：`.dat` 从 `27.1 MB` 降至 `3～4.5 MB`，但仍需保留 `6.87 MB` 的 `geoview`，合计 **`10～11.5 MB`**。
- **优点**：无需开发，立即可用，且保留 Xray `_shunt` 兼容。
- **局限**：仍背负 `6.9 MB` `geoview`；lite 版可能缺少冷门流媒体/游戏分组。

---

### 方案四：纯手写域名 / IP 内联分流（不使用 `geosite:` / `geoip:`）

- **机制**：`_shunt` 分流规则只填写具体域名（如 `openai.com`、`chatgpt.com`、`netflix.com`）与 IP/CIDR，不写 `geosite:` / `geoip:` 前缀。`passwall-rs` 会直接生成内联 `domain_suffix` / `ip_cidr` 规则，完全不触发 `geoview` 和 `.dat`。
- **存储占用**：`0 MB`（仅数 KB 配置文本）。
- **优点**：最极致轻量、启动最快、零外部规则源依赖与误杀。
- **局限**：适合少量精准业务分流；面对全量广告/游戏/大型 CDN 域名集合时人工维护成本高。

---

### 方案五：外置存储 / 上位机 CI 裁剪（硬件或运维侧）

- **机制**：有 USB/TF 口的路由器将 `/usr/share/v2ray` 软链到外置存储；或使用个人 GitHub Actions 定时按需编译专属 `.srs` / 精简 `.dat`。
- **局限**：MT7981 等多数无 USB 口路由不适用，偏运维方案，不作为通用默认设计。

---

## 三、综合对比

| 方案 | Flash 常驻占用 | 需 `geoview`? | 128MB 内存压力 | 兼容 Xray `_shunt`? | 推荐度 |
|---|---|---|---|---|---|
| 现状（全量 `.dat` + `geoview`） | `34.0 MB` | 是 (`6.9 MB`) | 低 | 是 | — |
| **方案一：按需拉取预编译 `.srs`** | **`0.1～0.5 MB`** | **否** | **极低** | 否（仅 Tachyon/Sing-Box） | ★★★★★ |
| **方案二：Rust 流式解析 `.dat` + `/tmp` 阅后即焚** | **`0.1～1.0 MB`** | **否** | 更新瞬间 `+16 MB` | 否（产 `.srs`/`.json`） | ★★★★☆ |
| 方案三：换精简版 `.dat` | `10～11.5 MB` | 是 (`6.9 MB`) | 低 | 是 | ★★★☆☆ |
| 方案四：纯手写内联域名/IP | `0 MB` | **否** | **极低** | 是 | ★★★☆☆ |
| 方案五：USB / CI 裁剪 | `~0.5 MB` | 否 | 极低 | 可选 | ★★☆☆☆ |

---

## 四、推荐演进路线（待确认）

1. **长期最优架构：「方案一为主 + 方案二兜底」**
   - 默认对 `geosite:<tag>` / `geoip:<tag>` 走方案一按需下载预编译 `.srs` 到 `/etc/passwall-rust/srs/`（复用现有 GitHub 反代），彻底摆脱 `geoview`（6.9 MB）和 `27 MB` `.dat`，整套「外壳 + Tachyon + ChinaDNS-NG + 规则 + `_shunt`」存储可控制在 **`~13.5 MB`（压缩分区 ~8 MB）**。
   - 若用户使用自定义 `.dat` 源或遇到预编译仓库缺失的冷门 tag，则回退到方案二（`passwall-rs` 内置纯 Rust 流式解析器在 `/tmp` 提取并立即删除 `.dat`），依旧零依赖 `geoview`。
2. **当下零改动过渡手段**：
   - 将规则管理里的 `GeoIP URL` 改为 `https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip-only-cn-private.dat`，可立即节省 `~15.6 MB` Flash 空间。
