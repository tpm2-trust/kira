#!/bin/sh
# Guest-side checks of kira's package (TAP 14 through labtest's helper).
# Usage: checks.sh installed|booted|removed
# Runs as root on a stock Debian 13 or Arch Linux machine without a TPM.
. "$LABTEST_LIB"

phase=$1
. /etc/os-release
distro=$ID
kver=$(ls /usr/lib/modules | sort -V | tail -n 1)
units=/usr/lib/systemd/system

# check DESCRIPTION COMMAND...: ok when the command exits 0, else the output's head.
check() {
    desc=$1
    shift
    if out=$("$@" 2>&1); then
        lt_ok "$desc"
    else
        lt_fail "$desc" got="$(printf '%s' "$out" | tr '\n' ' ' | head -c 300)"
    fi
}

# The initramfs with kira's hook, built into $LT_RUN_DIR; prints its file list.
initramfs_list() {
    img="$LT_RUN_DIR/initramfs-$phase.img"
    rm -f "$img"
    case $distro in
    debian)
        mkinitramfs -o "$img" "$kver" >&2 && lsinitramfs "$img"
        ;;
    arch)
        mkinitcpio -k "$kver" -A sd-kira -g "$img" >&2 && lsinitcpio "$img"
        ;;
    esac
}

no_crash() {
    # kira without a TPM and without setup: an error is fine, a Go panic is not.
    out=$("$@" 2>&1)
    case $out in
    *"panic:"* | *"goroutine "*) lt_fail "no crash: $*" got="$(printf '%s' "$out" | head -c 300)" ;;
    *) lt_ok "no crash: $*" ;;
    esac
}

# kira status on a sealed machine: both slots at their generation, signed by
# this machine's key; Secure Boot read from the firmware as $SECURE_BOOT says
# the VM has it (enforcing: no warning; setup-mode: the Setup Mode warning).
status_checks() {
    st=$(kira status 2>&1)
    for n in 0 1; do
        line=$(printf '%s\n' "$st" | grep -E "^  slot $n ")
        case $line in
        *"(matches)"*"signed by this machine's key"*) lt_ok "status: slot $n at its generation, signed" ;;
        *) lt_fail "status: slot $n at its generation, signed" got="$line" ;;
        esac
    done
    sb=$(printf '%s\n' "$st" | grep 'Secure Boot' || true)
    case $SECURE_BOOT:$sb in
    enforcing:) lt_ok "Secure Boot read as on (no warning)" ;;
    setup-mode:*"Setup Mode"*) lt_ok "Secure Boot read as in Setup Mode" ;;
    *) lt_fail "Secure Boot read as $SECURE_BOOT" got="$sb" ;;
    esac
}

case $phase in
installed)
    check "kira version" kira version
    check "kira help" kira help
    check "kira-boot is installed" test -x /usr/bin/kira-boot
    check "control.conf is installed" test -f /etc/kira/control.conf
    no_crash kira status
    no_crash kira slot list
    check "kira-late-close.service wanted by sysinit.target" \
        test -L "$units/sysinit.target.wants/kira-late-close.service"
    # shellcheck disable=SC2046
    check "systemd-analyze verify of kira's units" \
        systemd-analyze verify --man=no $(ls "$units"/kira*.service "$units"/kira*.socket 2>/dev/null)
    if list=$(initramfs_list); then
        lt_ok "initramfs built with kira's hook ($distro, $kver)"
        if printf '%s\n' "$list" | grep -q 'usr/bin/kira-boot$'; then
            lt_ok "the initramfs carries kira-boot"
        else
            lt_fail "the initramfs carries kira-boot" expected="usr/bin/kira-boot"
        fi
    else
        lt_fail "initramfs built with kira's hook ($distro, $kver)"
        lt_skip "the initramfs carries kira-boot" "no initramfs"
    fi
    ;;
booted)
    failed=$(systemctl --failed --plain --no-legend | grep -i kira || true)
    if [ -z "$failed" ]; then lt_ok "no kira unit failed in the boot"; else
        lt_fail "no kira unit failed in the boot" got="$failed"; fi
    check "kira-late-close.service ran" \
        sh -c 'systemctl show -p ActiveState,Result kira-late-close.service | grep -q "Result=success"'
    no_crash kira status
    ;;
removed)
    check "kira is gone" sh -c '! command -v kira'
    check "kira-boot is gone" test ! -e /usr/bin/kira-boot
    left=$(ls "$units"/kira* "$units"/*/kira* 2>/dev/null || true)
    if [ -z "$left" ]; then lt_ok "no kira unit left"; else lt_fail "no kira unit left" got="$left"; fi
    case $distro in
    debian) check "no kira file left in initramfs-tools" \
        sh -c '! ls /usr/share/initramfs-tools/hooks/kira /usr/share/initramfs-tools/scripts/*/kira* 2>/dev/null' ;;
    arch) check "no kira file left in initcpio" \
        sh -c '! ls /usr/lib/initcpio/*/sd-kira 2>/dev/null' ;;
    esac
    if [ "$distro" = debian ]; then
        check "an initramfs still builds" mkinitramfs -o "$LT_RUN_DIR/initramfs-removed.img" "$kver"
    else
        check "an initramfs still builds" mkinitcpio -k "$kver" -g "$LT_RUN_DIR/initramfs-removed.img"
    fi
    ;;
sealed)
    # A machine with a TPM: the signing key, both slots, their generation.
    check "kira setup --local" kira setup --local
    check "kira slot add --totp" sh -c 'kira slot add --totp </dev/null'
    list=$(kira slot list 2>&1)
    for n in 0 1; do
        if printf '%s\n' "$list" | grep -q "#$n (0x0180301$n): record KIRAslot$n"; then
            lt_ok "slot $n sealed"
        else
            lt_fail "slot $n sealed" got="$(printf '%s' "$list" | head -c 300)"
        fi
    done
    status_checks
    ;;
sealed-booted)
    status_checks
    out=$(kira slot approve --if-moved --unattended 2>&1)
    case $out in
    *"No slot's PCR 4 has moved"*) lt_ok "PCR 4 as predicted: no slot's PCR 4 moved" ;;
    *) lt_fail "PCR 4 as predicted: no slot's PCR 4 moved" got="$(printf '%s' "$out" | tail -c 300)" ;;
    esac
    ;;
*)
    echo "checks.sh: installed|booted|removed|sealed|sealed-booted" >&2
    exit 2
    ;;
esac
lt_done
