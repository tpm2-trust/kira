# Which PCRs kira seals to, and why

A slot is sealed to a **selection**: a list of PCRs, each with a **source** that says where
its expected value comes from. This page explains the sources, the rules for each, and why
kira's default selection for each kind of boot is what it is - each choice rests on a
security feature the machine already has. How a slot is added and approved:
[SLOT.md](SLOT.md); the measure point and the sealing itself: [SEALING.md](SEALING.md).

## What the PCRs measure

| PCR | Filled by | What it covers |
|---|---|---|
| 0 | the firmware | the firmware's own code |
| 2 | the firmware | option ROMs (code on extension cards) and other firmware drivers |
| 4 | the firmware | every EFI program it starts: the boot loader, the kernel or the unified kernel image, by their Authenticode hash |
| 7 | the firmware | the Secure Boot state and its keys (PK, KEK, db, dbx) and which certificate vouched for each program |
| 8, 9 | GRUB | 8: every GRUB command, the kernel command line included; 9: every file GRUB reads, kernel and initrd included |
| 11 | systemd-stub, then systemd | the sections of a unified kernel image (kernel, initrd, command line, os-release, ...), then systemd's boot phases (`enter-initrd`, ...) |
| 15 | kira, systemd | kira's close at the end of the code screen; every slot requires it to be zero |

## The sources

| Source | Written | The expected value is | Use it for | Rules |
|---|---|---|---|---|
| register | `7`, `7r` | the register as it is now | a value that does not change and cannot be computed (no event log) | PCRs 0-23 |
| event log | `0e`, `7e`, `8e` | replayed from the firmware's event log of this boot | values that stay the same at the next boot: firmware, option ROMs, Secure Boot state | PCRs 0-12; `4e` is refused (PCR 4 moves at every loader or kernel update) |
| image | `4u`, `11u`, `11u:/path` | computed from the files on disk **for the next boot** | what an update changes: the loader and kernel (4), the unified kernel image (11) | PCR 4 and 11 only; **11u only on a boot through systemd-stub** |
| signed | `11s`, `11s:/path` | any PCR 11 value the PCR key signed for `enter-initrd` | kernel updates without a new approval | PCR 11 only; **only with a systemd initrd** |

GRUB's PCRs 8 and 9 use the event-log source, with what changed on disk put in: `slot
approve` predicts them from `grub.cfg` and the files it loads
([BOOT-INTEGRATION.md](BOOT-INTEGRATION.md#pcr-8-and-9-are-predicted-for-the-next-boot)).

### PCR 11 from the image: when it is possible

PCR 11 from the image (`11u`, `11s`) is a prediction of what systemd-stub will measure, and
of what systemd extends after it, up to the code screen. It can only ever match when:

1. **The machine boots through systemd-stub.** Without a unified kernel image in the boot,
   nothing measures an image into PCR 11. `slot add` and `slot approve` refuse `11u` and
   `11s` then, and name what is possible: `11e` (this boot's event log), `11` (the
   register), and on GRUB PCRs `8e` and `9e`. Whether the boot went through the stub is
   read from the firmware's variables (systemd-stub's `StubInfo`), not from the files on
   disk: an `.efi` file proves nothing about what boots.
2. **The prediction has the steps the image's initrd takes.** A systemd initrd
   (mkinitcpio's `systemd` hook, dracut, mkosi) extends `enter-initrd` into PCR 11
   (`systemd-pcrphase-initrd.service`) before kira runs; an initramfs-tools initrd has no
   systemd and extends nothing. kira reads which from the image's own `.initrd` (the
   unit wired into a target), never from the running boot, whose initrd may be of another
   kind.
3. **For `11s`: the initrd extends `enter-initrd`.** The PCR key signs PCR 11 for that step;
   without it no signature can match, so `11s` is refused on an initrd without systemd, and
   the default selection keeps `11u` there.

If the image named is not the one the stub booted (it reports it in
`StubImageIdentifier`), kira says so and seals anyway: after a kernel update the next image
can have another name.

## kira's default selection, and the feature each part relies on

`slot add` without `--pcrs` reads this boot's event log and picks by what booted. Slot 0
binds the whole boot; slot 1, the fallback (with `--totp`), binds only the Secure Boot state
and the image, so a firmware update leaves one code that still says "this machine".

| What booted | Slot 0 | Slot 1 (fallback) |
|---|---|---|
| a unified kernel image | `0e,2e,4u,7e,11u` (or `11s`) | `7e,11u` |
| GRUB | `0e,2e,4u,7e,8e,9e` | `7e,8e,9e` |
| neither | `0e,2e,7e` | `0e,7e` |
| no event log (a software TPM) | `0,2,7` | `0,7` |

Why each part is there, and what it builds on:

- **PCR 7 (Secure Boot).** With Secure Boot on, the firmware starts only programs signed by
  a key in `db` and not listed in `dbx`, and PCR 7 records that policy and which certificate
  vouched for the loader. Sealing to 7 turns that check into a condition for the code: a
  boot with Secure Boot off, in Setup Mode, or with other keys shows none. This only proves
  something while Secure Boot is on and the keys are yours - with your own keys (sbctl) a
  medium signed for other systems changes PCR 7. kira warns when Secure Boot is off or in
  Setup Mode.
- **PCRs 0 and 2 (the firmware and option ROMs).** Secure Boot does not cover the firmware
  itself; these two bind the slot to this firmware build and its drivers, so a reflashed or
  replaced firmware shows no code in slot 0. They change at firmware updates; slot 1 is the
  code that survives one.
- **PCR 4 (what the firmware started), predicted.** Binds the exact loader and kernel
  binaries, beyond "signed by an allowed key" (PCR 7): an older, still-signed loader with a
  known flaw shows no code. Predicted for the next boot (`4u`) because every update moves it.
- **PCR 11 on a unified kernel image.** A UKI carries kernel, initrd and command line in one
  signed file: Secure Boot verifies all three, and systemd-stub measures each into PCR 11.
  Sealing to 11 makes a changed initrd or an edited command line (`rd.break`, `init=`)
  visible - the ways into a root shell before the passphrase. `11u` is predicted from the
  image on disk; `11s` trusts any image the PCR key signed, so a kernel update needs no
  approval.
- **PCRs 8 and 9 on GRUB.** GRUB is checked by Secure Boot, but **GRUB's command line and
  the initrd are not**: an entry edited at the console, or a replaced initrd, boots with PCRs
  0 and 7 unchanged. 8 and 9 measure exactly those, so on a GRUB boot every slot includes
  them and a selection without them is refused.
- **PCR 15 (the close), always.** Not in the selection: every slot object's policy requires
  PCR 15 to be zero, and kira extends it when the code screen ends. What the running system
  does later cannot open a slot before the next boot.

What a selection leaves out can change without changing the code. The selection that
covers the kernel, the initrd and the command line is the one that matters before a
passphrase: [SLOT.md, "Choosing PCRs"](SLOT.md#choosing-pcrs), and the hardening beside it
(boot-menu editor off, a firmware password): [SLOT.md, "Hardening the boot
path"](SLOT.md#hardening-the-boot-path).

