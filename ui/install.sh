#!/bin/sh
# Install the GTK panel. Default: for this user (~/.local). With --system: /usr/local (run as root).
# Needs: python3-gi gir1.2-gtk-4.0 python3-ruamel.yaml (or python3-yaml)
#   Debian/Ubuntu: sudo apt install python3-gi gir1.2-gtk-4.0 python3-ruamel.yaml
#   Fedora:        sudo dnf install python3-gobject gtk4 python3-ruamel-yaml
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" = "--system" ]; then prefix=/usr/local; else prefix=$HOME/.local; fi
mkdir -p "$prefix/share/pqcgate" "$prefix/bin" "$prefix/share/applications"
rm -rf "$prefix/share/pqcgate/pqcgate_ui"
cp -r "$here/pqcgate_ui" "$prefix/share/pqcgate/"
cp -r "$here/themes" "$prefix/share/pqcgate/"
install -m 755 "$here/pqcgate-gtk" "$prefix/bin/pqcgate-gtk"
install -m 644 "$here/pqcgate-gtk.desktop" "$prefix/share/applications/pqcgate-gtk.desktop"
cfg=${XDG_CONFIG_HOME:-$HOME/.config}/pqcgate
echo "installed: $prefix/bin/pqcgate-gtk"
echo "theme it: copy $prefix/share/pqcgate/themes/dark-terminal.css to $cfg/ui.css, or write your own"
