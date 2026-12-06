#!/bin/sh
# Install (or remove) a desktop launcher for the sysguard GUI, for this user only.
#
#   packaging/install-launcher.sh              install ~/.local/share/applications/sysguard.desktop
#   packaging/install-launcher.sh --uninstall  remove it again
#
# If `sysguard-gui` is on your PATH (you ran `pip install .`) the launcher runs
# that. Otherwise it runs this source tree with python3, so it works straight
# from a git clone. Nothing outside your own applications directory is touched.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
template="$here/sysguard.desktop"
dest="${XDG_DATA_HOME:-$HOME/.local/share}/applications/sysguard.desktop"

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$dest"
    echo "Removed $dest"
    exit 0
fi
if [ $# -gt 0 ]; then
    echo "usage: $0 [--uninstall]" >&2
    exit 2
fi

if command -v sysguard-gui >/dev/null 2>&1; then
    exec_line=$(command -v sysguard-gui)
else
    py=$(command -v python3) || { echo "python3 not found on PATH" >&2; exit 1; }
    exec_line="env PYTHONPATH=$repo $py -m sysguard --gui"
fi

# The Exec key has its own quoting rules. Rather than get them subtly wrong,
# only write paths made of plainly safe characters.
for part in "$repo" "${py:-}" "$(command -v sysguard-gui 2>/dev/null || true)"; do
    if printf '%s' "$part" | grep -q '[^A-Za-z0-9_./+:@,-]'; then
        echo "Refusing to write a launcher: '$part' contains characters that need" >&2
        echo "quoting in a .desktop Exec line. Install with 'pip install .' instead," >&2
        echo "or copy packaging/sysguard.desktop by hand and edit its Exec= line." >&2
        exit 1
    fi
done

mkdir -p "$(dirname "$dest")"
awk -v e="$exec_line" '/^Exec=/ { print "Exec=" e; next } { print }' "$template" > "$dest"
chmod 644 "$dest"
command -v update-desktop-database >/dev/null 2>&1 \
    && update-desktop-database "$(dirname "$dest")" >/dev/null 2>&1 || true

echo "Installed $dest"
echo "  Exec=$exec_line"
echo "Remove it with: $0 --uninstall"
echo "Note: the launcher starts sysguard as you. For a complete scan run it with sudo."
