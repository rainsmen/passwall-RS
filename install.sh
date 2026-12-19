#!/bin/sh
# PassWall Rust (passwall-RS) one-click installer for OpenWrt 23.05 / 24.10 (opkg)
# Installs ONLY passwall-rs shell + LuCI + zh-cn i18n (NO proxy core binaries bundled).
# Download proxy cores (tachyon-core / sing-box / xray / chinadns-ng / geoview) online in LuCI -> Components.
#
# Usage:
#   Direct:
#     sh -c "$(curl -fsSL https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)"
#   With GitHub mirror (recommended in China without proxy):
#     GH_PROXY=https://gh-proxy.org sh -c "$(curl -fsSL https://gh-proxy.org/https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)"
#   Uninstall (preserves /etc/passwall-rust/ config):
#     sh -c "$(curl -fsSL https://raw.githubusercontent.com/rainsmen/passwall-RS/main/install.sh)" -- --uninstall

set -e

REPO="rainsmen/passwall-RS"
VERSION="${VERSION:-latest}"
GH_PROXY="${GH_PROXY:-}"
INSTALL_ZH=1
DO_UNINSTALL=0

while [ $# -gt 0 ]; do
	case "$1" in
		--version|-v) VERSION="$2"; shift 2 ;;
		--proxy|-p) GH_PROXY="$2"; shift 2 ;;
		--no-zh) INSTALL_ZH=0; shift ;;
		--uninstall) DO_UNINSTALL=1; shift ;;
		--help|-h)
			echo "Usage: install.sh [--version vX.Y.Z|latest] [--proxy https://gh-proxy.org] [--no-zh] [--uninstall]"
			exit 0
			;;
		*) shift ;;
	esac
done

log() { printf "\033[1;32m[passwall-rs]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[passwall-rs]\033[0m %s\n" "$*" >&2; }
die() { printf "\033[1;31m[passwall-rs]\033[0m Error: %s\n" "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Please run as root."

if ! command -v opkg >/dev/null 2>&1; then
	die "opkg not found. This installer currently targets OpenWrt 23.05 / 24.10 (opkg)."
fi

if [ "$DO_UNINSTALL" -eq 1 ]; then
	log "Stopping and removing passwall-rs packages..."
	/etc/init.d/passwall-rs stop >/dev/null 2>&1 || true
	opkg remove luci-i18n-passwall-rs-zh-cn luci-app-passwall-rs passwall-rs 2>/dev/null || true
	rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
	log "Uninstalled cleanly. User configs in /etc/passwall-rust/ were preserved."
	exit 0
fi

command -v curl >/dev/null 2>&1 || die "curl is required. Install it first: opkg update && opkg install curl ca-bundle"

MACHINE="$(uname -m)"
case "$MACHINE" in
	aarch64|arm64) ARCH="aarch64" ;;
	armv7*) ARCH="armv7" ;;
	*) die "Unsupported CPU architecture: $MACHINE (currently supported: aarch64, armv7)" ;;
esac

apply_proxy() {
	url="$1"
	if [ -n "$GH_PROXY" ]; then
		p="${GH_PROXY%/}"
		echo "${p}/${url}"
	else
		echo "$url"
	fi
}

if [ "$VERSION" = "latest" ]; then
	log "Resolving latest release tag from GitHub ($REPO)..."
	TAG=""
	API_URL="https://api.github.com/repos/${REPO}/releases/latest"
	TAG="$(curl -fsSL --connect-timeout 8 --max-time 15 "$API_URL" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
	if [ -z "$TAG" ] && [ -n "$GH_PROXY" ]; then
		TAG="$(curl -fsSL --connect-timeout 8 --max-time 15 "$(apply_proxy "$API_URL")" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
	fi
	if [ -z "$TAG" ]; then
		# Fallback via /releases/latest redirect location
		LOC="$(curl -fsSLI --connect-timeout 8 --max-time 15 "$(apply_proxy "https://github.com/${REPO}/releases/latest")" 2>/dev/null | grep -i '^location:' | tail -n 1 | tr -d '\r')"
		TAG="${LOC##*/}"
	fi
	[ -n "$TAG" ] || die "Failed to determine latest release tag. Try setting GH_PROXY=https://gh-proxy.org or VERSION=v0.1.0."
else
	TAG="$VERSION"
fi

PKG_VER="${TAG#v}-1"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
OLD_UMASK="$(umask)"
umask 077
TMP_DIR="$(mktemp -d /tmp/pw_rs_install.XXXXXX)" || die "Failed to create secure temporary directory"
trap 'umask "$OLD_UMASK" 2>/dev/null || true; rm -rf "$TMP_DIR"' EXIT INT TERM

CORE_IPK="passwall-rs_${PKG_VER}_${ARCH}.ipk"
LUCI_IPK="luci-app-passwall-rs_${PKG_VER}_all.ipk"
ZH_IPK="luci-i18n-passwall-rs-zh-cn_${PKG_VER}_all.ipk"

log "Installing PassWall Rust ${TAG} (${ARCH})..."

download_file() {
	fname="$1"
	url="$(apply_proxy "${BASE_URL}/${fname}")"
	log "Downloading ${fname}..."
	curl -fSL --connect-timeout 8 --max-time 120 -o "${TMP_DIR}/${fname}" "$url" \
		|| die "Download failed: ${url} (ensure ca-bundle/ca-certificates is installed and system clock is accurate)"
}

download_file "SHA256SUMS"
download_file "$CORE_IPK"
download_file "$LUCI_IPK"
if [ "$INSTALL_ZH" -eq 1 ]; then
	download_file "$ZH_IPK"
fi

if command -v sha256sum >/dev/null 2>&1; then
	log "Verifying SHA256 checksums..."
	(
		cd "$TMP_DIR"
		for f in "$CORE_IPK" "$LUCI_IPK" $([ "$INSTALL_ZH" -eq 1 ] && echo "$ZH_IPK"); do
			expected="$(awk -v fn="$f" '$2 == fn {print $1}' SHA256SUMS)"
			actual="$(sha256sum "$f" | awk '{print $1}')"
			if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
				die "SHA256 mismatch for $f (expected=$expected actual=$actual)"
			fi
		done
	)
	log "SHA256 verification passed."
else
	warn "sha256sum not found, skipping checksum verification."
fi

# Restore original umask before opkg install and service restarts so system files keep normal permissions
umask "$OLD_UMASK"

# Stop running daemon cleanly before upgrading
/etc/init.d/passwall-rs stop >/dev/null 2>&1 || true

log "Installing .ipk packages via opkg..."
if [ "$INSTALL_ZH" -eq 1 ]; then
	opkg install --force-reinstall --force-overwrite "${TMP_DIR}/${CORE_IPK}" "${TMP_DIR}/${LUCI_IPK}" "${TMP_DIR}/${ZH_IPK}"
else
	opkg install --force-reinstall --force-overwrite "${TMP_DIR}/${CORE_IPK}" "${TMP_DIR}/${LUCI_IPK}"
fi

rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/rpcd restart >/dev/null 2>&1 || warn "Failed to restart rpcd; please restart rpcd manually."
/etc/init.d/passwall-rs enable >/dev/null 2>&1 || warn "Failed to enable passwall-rs service."
if ! /etc/init.d/passwall-rs restart; then
	die "passwall-rs installed, but service restart failed. Check /tmp/log/passwall-rs.log or run: /usr/bin/passwall-rs status"
fi

log "Installation complete!"
log "Open LuCI -> Services -> PassWall Rust (refresh browser with cache cleared if upgrading)."
log "Note: Proxy core binaries are NOT bundled. Install tachyon-core / chinadns-ng / geoview online in LuCI -> Components."
