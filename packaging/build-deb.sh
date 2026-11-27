#!/usr/bin/env bash
# Build dist/sentinel-defense_<version>_all.deb from this checkout.
# Needs only dpkg-deb (present on every Debian/Ubuntu system). No root required.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/packaging/deb"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/pyproject.toml")"
PKG="sentinel-defense"
OUT="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "Building $PKG $VERSION"

# Python package, loaded by /usr/bin/sentinel from a private path (no pip, no dist-packages clash)
install -d "$STAGE/usr/lib/sentinel"
(cd "$ROOT" && find sentinel -type f \( -name '*.py' -o -name '*.yar' -o -name '*.html' \) \
    -not -path '*/__pycache__/*' -print0 | xargs -0 -I{} install -D -m 0644 {} "$STAGE/usr/lib/sentinel/{}")

install -d "$STAGE/usr/bin"
cat > "$STAGE/usr/bin/sentinel" <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib/sentinel")
from sentinel.cli import main
raise SystemExit(main())
EOF
chmod 0755 "$STAGE/usr/bin/sentinel"

install -D -m 0644 "$SRC/sentinel.service" "$STAGE/usr/lib/systemd/system/sentinel.service"
install -D -m 0640 "$SRC/config.yaml" "$STAGE/etc/sentinel/config.yaml"
install -D -m 0644 "$SRC/io.github.athifuturelabs.Sentinel.desktop" \
    "$STAGE/usr/share/applications/io.github.athifuturelabs.Sentinel.desktop"
install -D -m 0644 "$SRC/io.github.athifuturelabs.Sentinel.svg" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps/io.github.athifuturelabs.Sentinel.svg"

DOC="$STAGE/usr/share/doc/$PKG"
install -D -m 0644 "$ROOT/README.md" "$DOC/README.md"
install -D -m 0644 "$ROOT/config.example.yaml" "$DOC/config.example.yaml"
cat > "$DOC/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Sentinel
Source: https://github.com/athifuturelabs/Sentinel

Files: *
Copyright: $(date +%Y) Sentinel contributors
License: see https://github.com/athifuturelabs/Sentinel
EOF

install -d "$STAGE/DEBIAN"
for s in postinst prerm postrm; do install -m 0755 "$SRC/$s" "$STAGE/DEBIAN/$s"; done
echo "/etc/sentinel/config.yaml" > "$STAGE/DEBIAN/conffiles"
SIZE_KB="$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)"
cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: admin
Priority: optional
Architecture: all
Maintainer: Sentinel Maintainers <noreply@users.noreply.github.com>
Installed-Size: $SIZE_KB
Depends: python3 (>= 3.10), python3-psutil, python3-yaml, adduser, passwd
Recommends: python3-yara, nftables, python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1 | gir1.2-webkit-6.0
Suggests: python3-scapy
Homepage: https://github.com/athifuturelabs/Sentinel
Description: host and network defense system with desktop dashboard
 Sentinel watches a Linux machine and its network: file integrity,
 suspicious processes and reverse shells, SSH brute force, backdoor
 ports, threat-intel IPs, YARA malware signatures and (optionally)
 packet-level attacks such as port scans and ARP spoofing.
 .
 It can block attackers with nftables, quarantine malware and audit
 the system's hardening. The Sentinel desktop app shows live alerts,
 blocked IPs, the audit and on-demand scans in a native window.
EOF

mkdir -p "$OUT"
DEB="$OUT/${PKG}_${VERSION}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$DEB" >/dev/null
echo "Built $DEB ($(du -h "$DEB" | cut -f1))"
