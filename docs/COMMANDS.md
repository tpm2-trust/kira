# Commands

An overview of `kira`'s commands on the installed system and `kira-boot`'s in the
boot image, by the layer they belong to. Each command's full page: `kira help <command>`.

Everything but the help needs root. `kira help` is one screen, `kira help <command>` a command's page.

| | |
|---|---|
| Guided | `control` |
| The slot | `setup` · `slot add\|approve\|info\|list\|status\|delete` · `status` |
| Who checks the boot | the code screen at boot · `phone ...` |
| The disk's key | `luks ...` · `phone salt ...` · `vault ...` |
| The boot image | `initramfs plan`; in the image `kira-boot`: `run`, `close`, `machine-id`, `unlock-key`, `ssh-child`, `gate-child` |
| By hand | `yubikey list` · `pcrtips` · `version` |

The guided way through all of it: [CONTROL.md](CONTROL.md). The layers: [ARCHITECTURE.md](ARCHITECTURE.md#the-four-layers).
