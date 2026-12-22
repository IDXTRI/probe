#!/bin/sh
# Pack a folder with the real mksquashfs. Usage: make_squashfs.sh SOURCE_TAR OUT_FOLDER   (run inside Linux or WSL)
set -e
work=$(mktemp -d)
mkdir "$work/root"
tar -xf "$1" -C "$work/root"
for comp in gzip xz lzma; do
  mksquashfs "$work/root" "$2/router-$comp.sqsh" -comp $comp -noappend -all-root -no-progress -mkfs-time 0 -all-time 0 >/dev/null
done
rm -r "$work"
