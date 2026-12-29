#!/usr/bin/env bash
# Packs a built binary as a Debian package, with the systemd unit and the
# example config. The binary is statically linked, so the package fits
# every Debian and Ubuntu release that runs systemd.
#
#   packaging/deb/build.sh <binary> <version> <amd64|arm64> <output dir> [config]
#
# The config the package ships is config-example.toml, unless another file
# is named: the package test uses that to upgrade to a changed one.
set -euo pipefail

binary=${1:?usage: build.sh <binary> <version> <arch> <output dir> [config]}
version=${2:?}
arch=${3:?}
out=${4:?}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
config=${5:-$root/config-example.toml}

# In Debian's ordering `1.0-rc.1` is newer than `1.0`; `1.0~rc.1` is older.
deb_version=${version/-/\~}

pkg=$(mktemp -d)
trap 'rm -rf "$pkg"' EXIT
chmod 0755 "$pkg"

install -D -m 0755 "$binary" "$pkg/usr/bin/rustscale"
install -D -m 0644 "$config" "$pkg/etc/rustscale/config.toml"
install -D -m 0644 "$root/LICENSE" "$pkg/usr/share/doc/rustscale/copyright"
install -D -m 0644 "$root/docs/install.md" "$pkg/usr/share/doc/rustscale/install.md"

# The unit as the archives carry it, pointed at where a package puts the
# binary.
unit=$pkg/usr/lib/systemd/system/rustscale.service
install -D -m 0644 "$root/packaging/systemd/rustscale.service" "$unit"
sed -i 's|^ExecStart=/usr/local/bin/rustscale |ExecStart=/usr/bin/rustscale |' "$unit"
grep -q '^ExecStart=/usr/bin/rustscale serve$' "$unit"

install -d -m 0755 "$pkg/DEBIAN"
install -m 0755 "$here/postinst" "$here/prerm" "$here/postrm" "$pkg/DEBIAN/"
echo /etc/rustscale/config.toml >"$pkg/DEBIAN/conffiles"
cat >"$pkg/DEBIAN/control" <<CONTROL
Package: rustscale
Version: $deb_version
Architecture: $arch
Maintainer: The rustscale authors <noreply@github.com>
Section: net
Priority: optional
Depends: passwd
Installed-Size: $(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
Homepage: $(sed -n 's/^repository = "\(.*\)"/\1/p' "$root/Cargo.toml")
Description: Self-hosted Tailscale control server
 rustscale is a memory-safe control server for Tailscale clients,
 written in Rust. This package holds the server, which is also its
 admin tool, a systemd unit and an example configuration.
CONTROL

mkdir -p "$out"
# The file keeps the version as tagged: GitHub renames release files that
# contain a `~`, which would no longer match their line in SHA256SUMS.
dpkg-deb --root-owner-group --build "$pkg" "$out/rustscale_${version}_${arch}.deb"
