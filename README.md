# kira (Known Integrity Recognition Agent)

<p align="center">
  <img src=".github/kira_300x300.png" alt="kira logo" />
</p>

A TPM2 based tool to recognize modifications on your system !before! entering passphrases to unlock your disk.
Time-Based One-Time-Password Tokens calculated on Secrets, that the TPM2 reveals only when the device is in an unmodified state.

In plain words: someone with access to your laptop could replace its boot software with one that
records your disk passphrase. kira lets you see, **before you type the passphrase**, whether the
machine still boots exactly what you approved - and it can release the disk's key only on such a
boot. It is for people who encrypt their Linux disk (LUKS) and want to detect tampering with the boot.

<p align="center">
  <img src=".github/ssh.gif" alt="kira demo" />
</p>

**Successor/Extension to [tpm2-totp](https://github.com/tpm2-software/tpm2-totp).**

> [!CAUTION]
> kira is currently in **alpha**. Expect breaking changes between versions.

## What it does

A few terms first:

- **TPM** (Trusted Platform Module): the security chip in most PCs. It can keep secrets and hand
  them out only while the machine is in a given state.
- **PCRs** (Platform Configuration Registers): registers in the TPM into which the firmware and the
  boot loader record ("measure") every piece of the boot. Another boot gives other values.
- **TOTP**: the six-digit codes of an authenticator app, as used for two-factor logins.

Before you type a passphrase, kira shows whether this machine still boots what you approved.
The TPM only opens what kira keeps in it while the boot measurements match the values your
signing key approved; at the end of the code screen the boot closes (PCR 15), so the running
system cannot use any of it until the next boot.

```mermaid
flowchart LR
  FW["Firmware and boot loader<br/>measure the boot into the PCRs"] --> TPM["TPM<br/>opens only in the approved state"]
  TPM --> CHECK["A check you can trust<br/>code, phone or vault"]
  CHECK --> CLOSE["The boot closes<br/>PCR 15: nothing more until reboot"]
  CLOSE --> DISK["The disk's key<br/>as its LUKS2 token says"]
```

Three ways to check the boot - pick what fits the machine:

- **A code** on the boot screen (console, or over SSH): compare it with your authenticator app.
  It only matches when the TPM was in the approved state. [CODE](docs/CODE.md)
- **Your phone** (experimental): the [Marify](https://github.com/tpm2-trust/marify) app verifies
  the boot over Bluetooth LE, next to the machine, and can hold part of the disk's key. [PHONE](docs/PHONE.md)
- **A vault** (experimental): [kira-vault](https://github.com/tpm2-trust/kira-vault), a small server,
  checks the boot over the network and releases its part of the disk's key only to an approved
  boot - for unlocking without anyone at the keyboard. [VAULT](docs/VAULT.md)

The disk's normal LUKS passphrase always keeps working as a way in ([DISK-KEY](docs/DISK-KEY.md)).
The layers kira is built from, in detail: [ARCHITECTURE](docs/ARCHITECTURE.md#the-four-layers).

## What your code checks

kira picks what to check from how your machine boots, and builds each choice on a security
feature the machine already has. You don't have to choose - `kira control` and `slot add`
do it - but here is what you get:

| Your machine boots | kira checks | Because |
|---|---|---|
| a **unified kernel image** (systemd-boot and one signed file with kernel, initrd and command line) | the firmware, what it started, the Secure Boot state, and the image itself | Secure Boot verifies the whole image, and systemd-stub measures kernel, initrd and command line - a changed initrd or an edited command line shows no code |
| **GRUB** (the usual Debian install) | the firmware, what it started, the Secure Boot state, and GRUB's commands and the files it read | Secure Boot checks GRUB and the kernel but not GRUB's command line or the initrd, so kira checks those itself |
| neither | the firmware and the Secure Boot state | nothing else in the boot is measured |

A second code, the **fallback**, checks only the Secure Boot state and the kernel: after a
firmware update it still says "this is your machine" while the main code asks for a new
approval. Every check holds only while **Secure Boot is on with your own keys** - kira warns
when it is off or in Setup Mode.

For the curious: each check is a PCR with a letter for where its expected value comes from -
`r` the TPM register as it is, `e` the firmware's log of this boot, `u` computed from the
image on disk for the next boot, `s` signed by kira's PCR key. Which is which, the rules for
each (`11u` needs a boot through a unified kernel image, for example) and why kira recommends
what it does: [PCR-SELECTION](docs/PCR-SELECTION.md).

## How it fits

kira is one part of [tpm2-trust](https://github.com/tpm2-trust). It uses
[aSSH](https://github.com/tpm2-trust/assh) for the SSH server in the boot image and the SSH
CA (certificate authority) held in the TPM, [tpm2-verifier](https://github.com/tpm2-trust/tpm2-verifier)
for the TPM vendors' root certificates, and [go-uefi-slim](https://github.com/tpm2-trust/go-uefi-slim)
and [go-tui-slim](https://github.com/tpm2-trust/go-tui-slim) for EFI variables and its terminal screens;
the phone app and the vault speak with it through its shared `core/` module.
How the parts fit together, with [aSSH](assh/README.md), kira-vault and the Marify app: [ARCHITECTURE](docs/ARCHITECTURE.md).

## Requirements

- A TPM 2.0 and Linux with its kernel support
- Arch Linux or Debian (the hooks for mkinitcpio and initramfs-tools)
- To build: Go 1.26 or later

Details, and what a TPM with only a SHA-1 bank means: [INSTALL](docs/INSTALL.md), [SLOT](docs/SLOT.md).

## Quick start

```bash
git clone --recurse-submodules https://github.com/tpm2-trust/kira.git
cd kira
make build
sudo make install
sudo make install-mkinitcpio        # Arch; on Debian: install-initramfs-tools

sudo kira control              # guided: the boot chain, then what this machine combines
```

Or the code alone, by hand: `sudo kira setup`, `sudo kira slot add --totp` (scan the QR codes it
prints), rebuild the boot image, reboot, and compare the code on the code screen with your authenticator.

Packages for Arch and Debian, the disk's route and uninstalling: [INSTALL](docs/INSTALL.md), [BOOT-INTEGRATION](docs/BOOT-INTEGRATION.md).
Every command, by layer: [COMMANDS](docs/COMMANDS.md); on the machine, `kira help`.

## Security

- A matching code, phone or vault tells you the boot is the one your signing key approved; a
  change to the boot (a new kernel, firmware update) needs a new approval (`kira slot approve`,
  which the image hooks run) - see [SLOT](docs/SLOT.md).
- The phone, the vault and SSH in the boot image are **experimental**.

Report a vulnerability as [SECURITY.md](SECURITY.md) says. The cryptographic design, the threat model and the
trust boundaries are in [SECURITY-BACKGROUND](docs/SECURITY-BACKGROUND.md).

## Documentation

**Using it**
- [INSTALL](docs/INSTALL.md) - requirements, building, the Arch and Debian packages, uninstalling
- [CONTROL](docs/CONTROL.md) - `kira control`, the guided setup screen
- [PCR-SELECTION](docs/PCR-SELECTION.md) - what each check (PCR and source) is, and why kira picks it
- [COMMANDS](docs/COMMANDS.md) - the commands by layer
- [SLOT](docs/SLOT.md) - the slot: a boot state your signing key approved, and choosing its PCRs
- [CODE](docs/CODE.md) - the TOTP code only the approved boot can show
- [PHONE](docs/PHONE.md) - the phone (Marify) verifies the boot
- [VAULT](docs/VAULT.md) - the disk's salt from kira-vault
- [SSH](docs/SSH.md) - the code screen over SSH in the boot image
- [DISK-KEY](docs/DISK-KEY.md) - how a LUKS volume's key is made at boot

**When something is wrong**
- [TROUBLESHOOTING](docs/TROUBLESHOOTING.md) - codes that stop matching, common errors, exit status
- [DEBUG-BLE](docs/DEBUG-BLE.md) - the phone check at boot over Bluetooth LE
- [PLATFORM-OBSERVATIONS](docs/PLATFORM-OBSERVATIONS.md) - measured facts about the platforms

**How it works**
- [ARCHITECTURE](docs/ARCHITECTURE.md) - the layers, the projects, the two binaries, the boot
- [BOOT-INTEGRATION](docs/BOOT-INTEGRATION.md) - what the hooks put into the boot image on Arch and Debian
- [SEALING](docs/SEALING.md) - the measure point, SHA-1-only TPMs, own signing keys, several slots
- [PROTOCOL-BLE](docs/PROTOCOL-BLE.md) - the Bluetooth LE attestation protocol
- [SECURITY-BACKGROUND](docs/SECURITY-BACKGROUND.md) - the cryptographic design and the threat model
- [NV-INDICES](docs/NV-INDICES.md) - what kira, kira-vault and aSSH keep in the TPM

**Working on it**
- [PROJECT-STRUCTURE](docs/PROJECT-STRUCTURE.md) - where things are in the repository
- [TESTING](docs/TESTING.md) - the test depths and how to run them
- [AGENTS](AGENTS.md) - standing decisions for contributors

**Plans and records**
- [HISTORY](HISTORY.md) - what was superseded and why
- the `docs/PLAN-*.md` files - design plans
- [pentest 1](docs/pentest1/penetration_test_report.md), [pentest 2](docs/pentest2/) - penetration test reports

## History

This project is in development: **no backwards compatibility is maintained**, and blob formats, on-disk
layouts and CLI flags may change without a migration path. [HISTORY.md](HISTORY.md) records what was superseded and why.

## License

BSD 3-Clause, see [LICENSE](LICENSE).
