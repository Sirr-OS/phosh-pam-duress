#!/bin/bash

# Best-effort wipe: do NOT abort on a single failure, so the system still
# powers off at the end even if one step fails.

# Detect the block device backing the active LUKS volume instead of assuming
# a fixed partition; fall back to the original device if detection fails.
DEV=""
for name in $(dmsetup ls --target crypt 2>/dev/null | awk '{print $1}'); do
    DEV=$(cryptsetup status "$name" 2>/dev/null | awk '/device:/ {print $2}')
    [ -n "$DEV" ] && break
done
[ -z "$DEV" ] && DEV="/dev/mmcblk1p2"

# Remove all key slots from active volumes
cryptsetup erase "$DEV" --batch-mode

# Remove LUKS header
cryptsetup luksHeaderWipe "$DEV" --batch-mode

# Overwrite the beginning of the partition with random data
dd if=/dev/urandom of="$DEV" bs=512 count=8192 conv=notrunc

# Power off the system
systemctl poweroff
