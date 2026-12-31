#!/usr/bin/env bash
# Installs a built package on this machine and checks that it works the way
# docs/install.md says: the server is enabled but waits for its config,
# starts under systemd with the unit's confinement, takes admin commands,
# is restarted by an upgrade, stops cleanly, keeps its state, comes back
# after a removal, is purged without losing its state, and that its config
# stays unreadable to other users when an upgrade replaces it.
#
# Changes the machine it runs on: meant for a throwaway one, such as a CI
# runner. Needs root and a running systemd.
#
# The second package is the same build under a higher version and with a
# changed example config, to upgrade to.
#
#   sudo packaging/deb/test-install.sh <package.deb> <newer-package.deb>
set -Eeuo pipefail

deb=${1:?usage: test-install.sh <package.deb> <newer-package.deb>}
newer=${2:?usage: test-install.sh <package.deb> <newer-package.deb>}
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -d /run/systemd/system ] || { echo "needs a running systemd" >&2; exit 1; }

# The list is read whole before it is searched: a search that stops at the
# first match closes the pipe on a command that is still writing, which
# fails it.
has_user() {
    local users
    users=$(rustscale --output json users list)
    grep -q "\"$1\"" <<<"$users"
}

failed() {
    echo "FAILED; the server's log:" >&2
    journalctl -u rustscale --no-pager -n 50 >&2 || true
}
trap failed ERR

echo "== the package installs"
dpkg -i "$deb"
test "$(systemctl is-enabled rustscale)" = enabled
if systemctl is-active --quiet rustscale; then
    echo "the server was started before it was configured" >&2
    false
fi
test "$(stat -c '%U:%G %a' /etc/rustscale/config.toml)" = "root:rustscale 640"
rustscale configtest

echo "== the server starts under systemd"
# Paths stay at their defaults, so this checks the unit provides them. No
# relay list is fetched: the test must not need the internet.
cat >/etc/rustscale/config.toml <<CONFIG
server_url = "http://127.0.0.1:8080"

[derp]
urls = []

[auto_update]
check_client_versions = false
CONFIG
systemctl start rustscale
for _ in $(seq 1 50); do
    [ "$(curl -fsS http://127.0.0.1:8080/health 2>/dev/null)" = ok ] && break
    sleep 0.2
done
test "$(curl -fsS http://127.0.0.1:8080/health)" = ok
test "$(stat -c '%U' /var/lib/rustscale/db.sqlite)" = rustscale

echo "== admin commands work"
rustscale users create smoke
rustscale preauthkeys create --user smoke >/dev/null

echo "== an upgrade restarts the running server and keeps its config"
before=$(systemctl show rustscale --property=MainPID --value)
# The config was edited and the newer package brings a changed one, so dpkg
# asks which to keep; this answers with its default, the edited one.
dpkg -i --force-confold "$newer"
systemctl is-active --quiet rustscale
after=$(systemctl show rustscale --property=MainPID --value)
if [ "$after" = "$before" ]; then
    echo "the server was not restarted by the upgrade" >&2
    false
fi
test "$(systemctl is-enabled rustscale)" = enabled
grep -q '^server_url = "http://127.0.0.1:8080"$' /etc/rustscale/config.toml
test "$(stat -c '%U:%G %a' /etc/rustscale/config.toml)" = "root:rustscale 640"
for _ in $(seq 1 50); do
    [ -S /var/run/rustscale/rustscale.sock ] && break
    sleep 0.2
done
has_user smoke

echo "== the server stops when asked and keeps its state"
systemctl stop rustscale
test "$(systemctl show rustscale --property=Result --value)" = success
systemctl start rustscale
for _ in $(seq 1 50); do
    [ -S /var/run/rustscale/rustscale.sock ] && break
    sleep 0.2
done
has_user smoke

echo "== removing the package stops the server; installing it again restores it"
dpkg --remove rustscale
if systemctl is-active --quiet rustscale; then
    echo "the server still runs after the package was removed" >&2
    false
fi
dpkg -i "$newer"
test "$(systemctl is-enabled rustscale)" = enabled
grep -q '^server_url = "http://127.0.0.1:8080"$' /etc/rustscale/config.toml
systemctl start rustscale
for _ in $(seq 1 50); do
    [ -S /var/run/rustscale/rustscale.sock ] && break
    sleep 0.2
done
has_user smoke

echo "== purging the package stops the server and keeps its state"
dpkg --purge rustscale
test ! -e /etc/systemd/system/multi-user.target.wants/rustscale.service
if systemctl is-active --quiet rustscale; then
    echo "the server still runs after the package was removed" >&2
    false
fi
test ! -e /usr/bin/rustscale
test -f /var/lib/rustscale/db.sqlite

echo "== an upgrade that replaces an untouched config keeps it from other users"
dpkg -i "$deb"
dpkg -i "$newer"
if cmp -s /etc/rustscale/config.toml <(dpkg-deb --fsys-tarfile "$deb" | tar -xO ./etc/rustscale/config.toml); then
    echo "the upgrade did not bring its changed config, so this checked nothing" >&2
    false
fi
test "$(stat -c '%U:%G %a' /etc/rustscale/config.toml)" = "root:rustscale 640"
dpkg --purge rustscale

echo "ok"
