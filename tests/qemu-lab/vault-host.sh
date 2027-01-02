#!/bin/sh
# The vault host of the labtest's vault suite (Arch, TPM, Secure Boot on).
# Usage: vault-host.sh init ADDRESS | token | revoke
# A test machine's only: the approval PIN is a constant, and the backup, which
# init shows once, is read back from init's own output to confirm it.
set -eu
PIN=246813

case $1 in
init)
    install -m 0755 "$LT_RUN_DIR/kira-vault" /usr/local/bin/kira-vault
    fifo=$LT_RUN_DIR/init.fifo
    log=$LT_RUN_DIR/vault-init.log
    rm -f "$fifo" "$log"
    mkfifo "$fifo"
    (
        script -qec "kira-vault init --url https://$2:8443" /dev/null <"$fifo" >"$log" 2>&1
        echo "exit=$?" >>"$log"
    ) &
    exec 3>"$fifo"
    printf '%s\n' "$PIN" >&3
    sleep 1
    printf '%s\n' "$PIN" >&3
    i=0
    until grep -q 'Its last group' "$log"; do
        i=$((i + 1))
        [ "$i" -lt 120 ] || { echo "init asked no confirmation" >&2; exit 1; }
        sleep 1
    done
    last=$(tr -d '\r' <"$log" | grep -Eo '([A-Z0-9]{5}[- ]+){4,}[A-Z0-9]{5}' | tail -n 1 | grep -Eo '[A-Z0-9]{5}$')
    printf '%s\n' "$last" >&3
    i=0
    until grep -q '^exit=' "$log"; do
        i=$((i + 1))
        [ "$i" -lt 120 ] || { echo "init did not end" >&2; exit 1; }
        sleep 1
    done
    exec 3>&-
    grep -q '^exit=0' "$log" || { tr -d '\r' <"$log" | grep -v "$last" | tail -n 5 >&2; exit 1; }
    systemd-run --unit kira-vault --property=SupplementaryGroups=tss /usr/local/bin/kira-vault serve
    i=0
    until kira-vault status >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || { journalctl -u kira-vault --no-pager -n 20 >&2; exit 1; }
        sleep 1
    done
    kira-vault tls root >"$LT_RUN_DIR/vault-ca.pem"
    kira-vault status
    ;;
token)
    kira-vault token create --name client --ttl 2h
    ;;
revoke)
    dev=$(kira-vault devices | awk 'NR == 2 {print $1}')
    printf 'y\n' | script -qec "kira-vault device revoke $dev" /dev/null
    kira-vault devices | grep -q revoked
    ;;
*)
    echo "vault-host.sh init ADDRESS | token | revoke" >&2
    exit 2
    ;;
esac
