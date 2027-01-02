#!/bin/sh
# The client of the labtest's vault suite (Arch, TPM, the LUKS image).
# Usage: vault-client.sh secureboot | enrol
#   secureboot  own keys by sbctl (Microsoft's beside them), the image rebuilt with
#               kira's hook and signed with systemd-boot; the next boot has Secure
#               Boot on (the vault releases nothing otherwise)
#   enrol       kira set up with the boot image's network, both slots sealed, slot 0
#               enrolled with the vault (VAULT_URL, VAULT_PIN, VAULT_TOKEN, the CA in
#               $LT_RUN_DIR/vault-ca.pem), a keyslot added with LUKS_PASSPHRASE and
#               marked (password in this TPM, salt from the vault), the key routed
#               through kira, the image rebuilt (sbctl signs, kira approves)
set -eu

luks_device() { lsblk -rno NAME,FSTYPE | awk '$2 == "crypto_LUKS" {print "/dev/" $1; exit}'; }

rebuild() {
    kver=$(ls /usr/lib/modules | sort -V | tail -n 1)
    mkinitcpio -k "$kver" --uki "$(ls /boot/EFI/Linux/*.efi)" --cmdline /etc/kernel/cmdline
}

case $1 in
secureboot)
    tr ' ' '\n' </proc/cmdline | grep -v '^BOOT_IMAGE' | tr '\n' ' ' >/etc/kernel/cmdline
    printf 'MODULES=()\nBINARIES=()\nFILES=()\nHOOKS=(base systemd autodetect modconf block keyboard sd-kira sd-encrypt filesystems fsck)\n' >/etc/mkinitcpio.conf
    sbctl create-keys
    sbctl enroll-keys -m
    rebuild
    for f in /boot/EFI/systemd/systemd-bootx64.efi /boot/EFI/BOOT/BOOTX64.EFI /boot/EFI/Linux/*.efi; do
        sbctl sign -s "$f"
    done
    sbctl verify
    ;;
enrol)
    sed -i 's/^#KIRA_NET=off/KIRA_NET=dhcp/' /etc/kira/control.conf
    kira setup --local
    kira slot add --totp </dev/null >/dev/null
    mkdir -p /run/kira
    printf 'y\n' | script -qec "kira vault enrol --url $VAULT_URL --pin $VAULT_PIN --token $VAULT_TOKEN --ca $LT_RUN_DIR/vault-ca.pem --out /run/kira/luks.key" /dev/null
    dev=$(luks_device)
    umask 077
    printf '%s' "$LUKS_PASSPHRASE" >/run/kira/luks.pass
    cryptsetup luksAddKey --key-file /run/kira/luks.pass "$dev" /run/kira/luks.key
    rm -f /run/kira/luks.pass /run/kira/luks.key
    slot=$(cryptsetup luksDump "$dev" | awk '/^[[:space:]]+[0-9]+: luks2/ {n = $1} END {sub(":", "", n); print n}')
    kira luks mark "$dev" --keyslot "$slot" --password tpm --salt vault --nvram 0
    uuid=$(blkid -s UUID -o value "$dev")
    echo "$(cat /etc/kernel/cmdline) rd.luks.name=$uuid=cryptroot rd.luks.key=$uuid=/run/kira/unlock.sock root=/dev/mapper/cryptroot" >/etc/kernel/cmdline.new
    mv /etc/kernel/cmdline.new /etc/kernel/cmdline
    rebuild 2>&1 | tee "$LT_RUN_DIR/rebuild.log"
    grep -q 'Vault: *in' "$LT_RUN_DIR/rebuild.log"
    grep -q 'kira: approval completed successfully' "$LT_RUN_DIR/rebuild.log"
    sbctl verify
    kira status
    ;;
*)
    echo "vault-client.sh secureboot | enrol" >&2
    exit 2
    ;;
esac
