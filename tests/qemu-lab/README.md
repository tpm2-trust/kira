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

```
packaging/build-packages.sh arch deb
qemu-lab test run tests/qemu-lab/labtest.yaml
```

Not covered: the TPM and the LUKS disk (labtest v1 machines have neither), the code
screen at boot (qemu-lab's images boot a unified kernel image whose initrd is not
rebuilt with kira's hook). Those are `tools/vmtest.py`'s (docs/TESTING.md).
