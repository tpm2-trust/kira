# kira's packages on stock machines (qemu-lab)

`labtest.yaml` installs the packages that `packaging/build-packages.sh` builds on
stock Debian 13 and Arch Linux machines of [qemu-lab](https://github.com/mrwiora/mcp-qemu-lab),
with the distribution's package manager, and checks:

- `kira version`, `kira help`; `kira status` and `kira slot list` without a TPM end
  in an error, not a crash;
- the units: `systemd-analyze verify`, `kira-late-close.service` wanted by
  `sysinit.target`;
- an initramfs built with kira's hook (initramfs-tools, mkinitcpio's `sd-kira`)
  carries `kira-boot`;
- the machine boots again with kira installed, no kira unit failed;
- removing the package leaves no file of kira's, and an initramfs still builds.

The `tpm` suite, on LUKS images with a TPM (Debian with Secure Boot enforcing, Arch in
Setup Mode; the runner types the passphrase at every boot):

- `setup --local` and `slot add --totp`: both slots sealed; `status` shows them at their
  generation, signed, and Secure Boot as the firmware has it;
- after a reboot: the same, and PCR 4 as predicted (`slot approve --if-moved`);
- Arch: the image rebuilt with kira's hook (mkinitcpio `--uki`, the post hook approves),
  and at the next boot the code screen on the serial console with both slots' codes and
  no PCR mismatch, the boot closed (PCR 15) after it;
- Debian (Setup Mode): a UKI built by `ukify` around an initramfs-tools initrd (kira's
  keyscript in crypttab), approved; `11s` refused for it (no systemd, no `enter-initrd`);
  at the next boot the code screen with both slots' codes and no PCR mismatch - PCR 11
  predicted without systemd's step.

```
packaging/build-packages.sh arch deb
qemu-lab test run tests/qemu-lab/labtest.yaml
```

Not covered: a boot without a UKI (every qemu-lab image boots one; `11u`'s refusal there
is in the unit tests), Debian with GRUB, the vault, the phone, SSH at boot, hibernation. Those are
`tools/vmtest.py`'s (docs/TESTING.md).
