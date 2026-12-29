#!/usr/bin/env bash
# Run as root in a fresh AlmaLinux CI container with BuildRequires installed.
set -euo pipefail

prefix=${1:?Expected installation prefix}
options=()
if [[ $prefix != /usr ]]; then
  options+=(--define "_prefix $prefix")
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
spec=rpm/turnserver.spec
version=$(rpmspec -q --srpm --qf '%{VERSION}' "$spec")
mkdir "$work/SOURCES"
# The Actions runner owns the checkout while the RPM container runs as root.
git -c safe.directory="$PWD" ls-files -z | tar --null -T - --transform="flags=r;s,^,turnserver-$version/," \
  -czf "$work/SOURCES/$version.tar.gz"
rpmbuild -bb --define "_topdir $work" "${options[@]}" "$spec"

package=("$work"/RPMS/*/turnserver-"$version"-*.rpm)
rpm -qpR "${package[@]}" > "$work/requires"
if grep -i python "$work/requires"; then
  echo "Optional example probes introduced a Python dependency" >&2
  exit 1
fi

dnf install -y "${package[@]}"
getent passwd turnserver
getent group turnserver
test "$(stat -c '%U:%G' /var/db/turndb)" = turnserver:turnserver
test -f "$prefix/share/turnserver/scripts/relay_ttl_probe.py"
grep -F "ExecStart=$prefix/bin/turnserver " /usr/lib/systemd/system/turnserver.service

# The startup banner reports the compiled default even when help lists several paths.
timeout -k 5s 3s "$prefix/bin/turnserver" -n --no-tls --no-cli --relay-threads=1 \
  --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 --pidfile="$work/turnserver.pid" \
  --log-file=stdout > "$work/server.log" 2>&1 || test "$?" -eq 124
grep -E 'SQLite supported, default database location is /var/db/turndb$' "$work/server.log"
