#!/bin/sh
# Install the desktop app from a source checkout. The packages (pqcgate-ui in
# the apt/dnf/apk repositories) are the usual route; this is for other distros
# and for development.
#   ui/install.sh            for this user, in ~/.local
#   ui/install.sh --system   for everyone, in /usr/local (run as root)
# Needs GTK 4, libadwaita 1.1+, PyGObject and ruamel.yaml (or PyYAML), e.g.
#   Debian/Ubuntu: sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 python3-ruamel.yaml
#   Fedora:        sudo dnf install python3-gobject gtk4 libadwaita python3-ruamel-yaml
#   Alpine:        sudo apk add py3-gobject3 gtk4.0 libadwaita py3-ruamel.yaml
# and Go, to build the small helper (self-signed certificates, and through
# pkexec the system config and the service).
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" = "--system" ]; then prefix=/usr/local; else prefix=$HOME/.local; fi
share=$prefix/share
mkdir -p "$share/pqcgate-ui" "$prefix/bin" "$share/applications" "$share/icons/hicolor/scalable/apps"
rm -rf "$share/pqcgate-ui/pqcgate_ui"
cp -r "$here/pqcgate_ui" "$share/pqcgate-ui/"
rm -rf "$share/pqcgate-ui/pqcgate_ui/__pycache__"
install -m 755 "$here/pqcgate-ui" "$prefix/bin/pqcgate-ui"
install -m 644 "$here/io.github.silvieon.PqcGate.desktop" "$share/applications/"
install -m 644 "$here/io.github.silvieon.PqcGate.svg" "$share/icons/hicolor/scalable/apps/"
if command -v go >/dev/null && [ -f "$here/../go.mod" ]; then
  mkdir -p "$prefix/libexec/pqcgate-ui"
  (cd "$here/.." && CGO_ENABLED=0 go build -trimpath -o "$prefix/libexec/pqcgate-ui/pqcgate-ui-helper" ./cmd/pqcgate-ui)
  echo "helper: $prefix/libexec/pqcgate-ui/pqcgate-ui-helper"
else
  echo "Go not found: no helper, so no self-signed certificates, system config or service control" >&2
fi
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q "$share/icons/hicolor" 2>/dev/null || true
echo "installed: $prefix/bin/pqcgate-ui"
