#!/usr/bin/env python3
"""Build OpenWrt opkg-compatible .ipk packages for passwall-rs (shell & LuCI only, no core binaries)."""

import argparse
import hashlib
import io
import json
import os
import stat
import struct
import tarfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PW_ROOT = REPO_ROOT / "passwall-rust"
LUCI_ROOT = PW_ROOT / "luci-app-passwall-rs"


def sfh_hash(data: bytes) -> int:
    l = len(data)
    if l == 0:
        return 0
    h = l & 0xFFFFFFFF
    rem = l & 3
    n = l >> 2
    idx = 0
    for _ in range(n):
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        tmp = (((data[idx + 2] | (data[idx + 3] << 8)) << 11) ^ h) & 0xFFFFFFFF
        h = ((h << 16) ^ tmp) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
        idx += 4
    if rem == 3:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        h = (h ^ ((h << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h ^ ((data[idx + 2] << 18) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
    elif rem == 2:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        h = (h ^ ((h << 11) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 17)) & 0xFFFFFFFF
    elif rem == 1:
        h = (h + data[idx]) & 0xFFFFFFFF
        h = (h ^ ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 1)) & 0xFFFFFFFF
    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    return h


def compile_po_to_lmo(po_path: Path) -> bytes:
    entries = {}
    cur_id, cur_str, mode = None, None, None
    for raw in po_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith('msgid "'):
            if cur_id:
                entries[cur_id] = cur_str or ""
            cur_id, cur_str, mode = json.loads(line[6:]), "", "id"
        elif line.startswith('msgstr "'):
            cur_str, mode = json.loads(line[7:]), "str"
        elif line.startswith('"') and line.endswith('"'):
            frag = json.loads(line)
            if mode == "id":
                cur_id += frag
            elif mode == "str":
                cur_str += frag
    if cur_id:
        entries[cur_id] = cur_str or ""

    def pad4(b: bytes) -> bytes:
        r = len(b) % 4
        return b if r == 0 else b + b"\x00" * (4 - r)

    records, payload = [], bytearray()
    for k, v in entries.items():
        if not v:
            continue
        kb, vb = k.encode("utf-8"), v.encode("utf-8")
        off = len(payload)
        payload.extend(pad4(vb))
        records.append((sfh_hash(kb), sfh_hash(vb), off, len(vb)))
    records.sort(key=lambda r: r[0])
    index_off = len(payload)
    out = bytearray(payload)
    for kid, vid, off, ln in records:
        out.extend(struct.pack(">IIII", kid, vid, off, ln))
    out.extend(struct.pack(">I", index_off))
    return bytes(out)


def make_targz(entries: list[tuple[str, bytes, int]], mtime: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        dirs_added = set()
        for rel_path, data, mode in entries:
            arcname = "./" + rel_path.lstrip("./")
            parent = os.path.dirname(arcname)
            parts = []
            while parent and parent not in (".", "./"):
                parts.append(parent)
                parent = os.path.dirname(parent)
            for d in reversed(parts):
                if d not in dirs_added:
                    ti = tarfile.TarInfo(d)
                    ti.type = tarfile.DIRTYPE
                    ti.mode = 0o755
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = "root"
                    ti.gname = "root"
                    ti.mtime = mtime
                    tf.addfile(ti)
                    dirs_added.add(d)
            ti = tarfile.TarInfo(arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = mtime
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_ipk(
    out_path: Path,
    control_fields: dict[str, str],
    data_files: list[tuple[str, bytes, int]],
    scripts: dict[str, str] | None = None,
    mtime: int | None = None,
) -> Path:
    now = mtime or int(time.time())
    data_tgz = make_targz(data_files, now)
    installed_size = sum(len(d) for _, d, _ in data_files)

    ctrl_lines = [f"{k}: {v}" for k, v in control_fields.items()]
    ctrl_lines.append(f"Installed-Size: {installed_size}")
    control_text = ("\n".join(ctrl_lines) + "\n").encode("utf-8")

    ctrl_entries: list[tuple[str, bytes, int]] = [("control", control_text, 0o644)]
    for name, body in (scripts or {}).items():
        ctrl_entries.append((name, body.encode("utf-8"), 0o755))
    control_tgz = make_targz(ctrl_entries, now)

    ipk_bytes = make_targz(
        [
            ("debian-binary", b"2.0\n", 0o644),
            ("control.tar.gz", control_tgz, 0o644),
            ("data.tar.gz", data_tgz, 0o644),
        ],
        now,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(ipk_bytes)
    return out_path


def main() -> None:
    ap = argparse.ArgumentParser(description="Build OpenWrt .ipk packages for passwall-rs")
    ap.add_argument("--version", default="0.1.1-1", help="Package version (default: 0.1.1-1)")
    ap.add_argument("--out-dir", default=str(REPO_ROOT / "dist"), help="Output directory")
    args = ap.parse_args()

    ver = args.version
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    mtime = int(time.time())

    built: list[Path] = []

    # 1. passwall-rs daemon/CLI packages (aarch64 & armv7, static musl, no proxy cores bundled)
    init_script = (LUCI_ROOT / "root/etc/init.d/passwall-rs").read_bytes()
    arch_specs = [
        (
            "aarch64",
            PW_ROOT / "target/aarch64-unknown-linux-musl/release/passwall-rs",
            "case \"$(uname -m)\" in aarch64|arm64) ;; *) echo 'Error: this package requires aarch64 CPU' >&2; exit 1 ;; esac",
        ),
        (
            "armv7",
            PW_ROOT / "target/armv7-unknown-linux-musleabihf/release/passwall-rs",
            "case \"$(uname -m)\" in armv7*) ;; *) echo 'Error: this package requires armv7 CPU' >&2; exit 1 ;; esac",
        ),
    ]

    for isa, bin_path, arch_guard in arch_specs:
        if not bin_path.exists():
            raise SystemExit(f"Missing binary: {bin_path} (build release targets first)")
        ipk = build_ipk(
            out_dir / f"passwall-rs_{ver}_{isa}.ipk",
            {
                "Package": "passwall-rs",
                "Version": ver,
                "Depends": "curl, ca-bundle, nftables, ip-full, kmod-nft-tproxy, kmod-nft-socket, kmod-nft-nat",
                "Section": "net",
                "Architecture": "all",
                "Maintainer": "passwall-RS",
                "Description": f"Rust control-plane daemon and CLI for PassWall ({isa} static musl, no proxy cores bundled)",
            },
            [
                ("usr/bin/passwall-rs", bin_path.read_bytes(), 0o755),
                ("etc/init.d/passwall-rs", init_script, 0o755),
            ],
            scripts={
                "preinst": f"#!/bin/sh\n[ -n \"${{IPKG_INSTROOT}}\" ] && exit 0\n{arch_guard}\nexit 0\n",
                "postinst": (
                    "#!/bin/sh\n"
                    "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
                    "mkdir -p /etc/passwall-rust/rules\n"
                    "/etc/init.d/passwall-rs enable >/dev/null 2>&1 || true\n"
                    "/etc/init.d/passwall-rs restart >/dev/null 2>&1 || true\n"
                    "exit 0\n"
                ),
                "prerm": (
                    "#!/bin/sh\n"
                    "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
                    "/etc/init.d/passwall-rs stop >/dev/null 2>&1 || true\n"
                    "/etc/init.d/passwall-rs disable >/dev/null 2>&1 || true\n"
                    "exit 0\n"
                ),
            },
            mtime=mtime,
        )
        built.append(ipk)

    # 2. luci-app-passwall-rs (Architecture: all)
    luci_files: list[tuple[str, bytes, int]] = [
        ("usr/share/rpcd/ucode/passwall-rs", (LUCI_ROOT / "root/usr/share/rpcd/ucode/passwall-rs").read_bytes(), 0o644),
        ("usr/share/rpcd/acl.d/luci-app-passwall-rs.json", (LUCI_ROOT / "root/usr/share/rpcd/acl.d/luci-app-passwall-rs.json").read_bytes(), 0o644),
        ("usr/share/luci/menu.d/luci-app-passwall-rs.json", (LUCI_ROOT / "root/usr/share/luci/menu.d/luci-app-passwall-rs.json").read_bytes(), 0o644),
    ]
    js_dir = LUCI_ROOT / "htdocs/luci-static/resources/view/passwall-rs"
    for js_file in sorted(js_dir.glob("*.js")):
        luci_files.append((f"www/luci-static/resources/view/passwall-rs/{js_file.name}", js_file.read_bytes(), 0o644))

    luci_ipk = build_ipk(
        out_dir / f"luci-app-passwall-rs_{ver}_all.ipk",
        {
            "Package": "luci-app-passwall-rs",
            "Version": ver,
            "Depends": "passwall-rs, luci-base, rpcd, rpcd-mod-ucode, ucode",
            "Section": "luci",
            "Architecture": "all",
            "Maintainer": "passwall-RS",
            "Description": "LuCI web interface for PassWall Rust",
        },
        luci_files,
        scripts={
            "postinst": (
                "#!/bin/sh\n"
                "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
                "rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true\n"
                "/etc/init.d/rpcd restart >/dev/null 2>&1 || true\n"
                "exit 0\n"
            ),
            "postrm": (
                "#!/bin/sh\n"
                "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
                "rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true\n"
                "/etc/init.d/rpcd restart >/dev/null 2>&1 || true\n"
                "exit 0\n"
            ),
        },
        mtime=mtime,
    )
    built.append(luci_ipk)

    # 3. luci-i18n-passwall-rs-zh-cn (Architecture: all)
    lmo_bytes = compile_po_to_lmo(LUCI_ROOT / "po/zh_Hans/passwall-rs.po")
    i18n_ipk = build_ipk(
        out_dir / f"luci-i18n-passwall-rs-zh-cn_{ver}_all.ipk",
        {
            "Package": "luci-i18n-passwall-rs-zh-cn",
            "Version": ver,
            "Depends": "luci-app-passwall-rs",
            "Section": "luci",
            "Architecture": "all",
            "Maintainer": "passwall-RS",
            "Description": "Simplified Chinese translation for luci-app-passwall-rs",
        },
        [("usr/lib/lua/luci/i18n/passwall-rs.zh-cn.lmo", lmo_bytes, 0o644)],
        scripts={
            "postinst": (
                "#!/bin/sh\n"
                "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
                "rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true\n"
                "exit 0\n"
            ),
        },
        mtime=mtime,
    )
    built.append(i18n_ipk)

    # 4. Generate SHA256SUMS
    sums = []
    for p in built:
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        sums.append(f"{h}  {p.name}")
        print(f"Built {p.name:42s} {p.stat().st_size:>9d} bytes  sha256={h[:16]}...")
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(sums) + "\n", encoding="utf-8")
    print(f"Wrote {sums_path}")


if __name__ == "__main__":
    main()
