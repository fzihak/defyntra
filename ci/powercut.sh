#!/bin/bash
# Cuts the power of a virtual machine during rewinds. Only for a disposable CI
# runner with KVM. Usage: powercut.sh PROGRAM ext4|xfs
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for disposable CI machines"; exit 1; }
PROGRAM=$(realpath "$1"); FS=$2
[ -e /dev/kvm ] || { echo "no KVM here"; exit 1; }
apt-get -qq update && apt-get -qq install -y --no-install-recommends qemu-system-x86 xfsprogs cpio zstd >/dev/null
W=$(mktemp -d /dev/shm/powercut-XXXXXX); mkdir -p "$W/root/modules" "$W/work"

# The machine runs one program and nothing else.
cp "$PROGRAM" "$W/root/init"
for m in virtio_pci virtio_blk ext4 xfs; do
	modprobe --show-depends "$m" | awk '$1 == "insmod" { print $2 }'
done | awk '!seen[$0]++' | while read -r file; do
	name=$(basename "$file"); name=${name%.zst}
	case $file in *.zst) zstd -qdc "$file" ;; *) cat "$file" ;; esac > "$W/root/modules/$name"
	echo "$name" >> "$W/root/modules/order"
done
(cd "$W/root" && find . -mindepth 1 | cpio --quiet -o -H newc) > "$W/initramfs"

cd "$W/work"
time "$PROGRAM" run "$FS" "/boot/vmlinuz-$(uname -r)" "$W/initramfs"
echo PASS
