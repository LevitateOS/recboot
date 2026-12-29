# recboot

recboot keeps a computer able to start. It puts the boot loader on the EFI system partition (ESP), replaces it with a newer one only after the system has started well, keeps the previous one as a second choice, and leaves the boot loader of another system on the same disk alone. `recboot status` shows what is there, and whether Secure Boot is on.

It is on every installed LevitateOS, EmberOS and AcornOS system, for computers that start through UEFI. A service runs it once at each start, so normally you do not run it yourself.

This repository holds three programs:

| Program | What it does |
|---|---|
| `recboot` | the boot loader on the ESP, described below |
| `recinit-boot` | process 1 of the initramfs of an installed system: it finds, checks, unlocks and mounts the root, then starts the system. [recinit](https://github.com/LevitateOS/recinit) describes what it does |
| `rec-power` | `poweroff`, `reboot`, `halt` and `shutdown` on AcornOS: stops the services and turns the computer off without BusyBox's fixed waiting time |

## What it looks after

recboot owns what is on the ESP besides the boot entries, and the firmware variables of both:

- systemd-boot in `EFI/<ID>/systemd-boot<arch>.efi` and its previous copy
  `EFI/<ID>/systemd-boot<arch>.efi.previous`;
- the firmware's fallback path `EFI/BOOT/BOOT<ARCH>.EFI`, only while it is
  absent or holds this OS's loader;
- the firmware boot entries (`Boot####`, `BootOrder`): one for the loader and
  one for its previous copy, first in the boot order;
- systemd-boot's own variables (`LoaderEntryDefault`, `LoaderEntryOneShot`,
  `LoaderEntrySelected`), written through efivarfs and nowhere else;
- the ESP checks (mounted, vfat, ESP partition type) and the private mount
  (`umask=0077`).

The boot entries stay with their writers: recab writes the A/B entries,
recupdate the mutable ones. Both link this crate as a library. recboot is in
the base of every system, so every update brings its newest copy, on
installations with one root and with two. It never runs `bootctl` or
`efibootmgr`.

## Commands

```sh
recboot status [--json]                 # the ESP, the loaders, the fallback, the firmware entries, Secure Boot state
recboot refresh [--after-boot] [--json] # put the root's systemd-boot on the ESP when newer
```

`status` also reports the Secure Boot state: whether the firmware has it on,
off, in setup mode or unknown; whether this OS's Secure Boot key (staged on
the ESP as `EFI/<ID>/enroll-<ID>-key.cer`) is in the firmware's MOK list
(`enrolled`, `not-enrolled`, `no-key`, `unknown`); and the kernel's lockdown
level. `status --json` is schema 2 for these fields (added, never removed:
readers ignore fields they do not know).

`refresh` compares the booted root's `usr/lib/systemd/boot/efi/systemd-boot<arch>.efi`
with the ESP's: a newer one replaces it (the old one becomes `.previous`, the
fallback follows when it is ours), the first run moves recab 1.0's
`EFI/systemd/` loader into `EFI/<ID>/` and removes the old copy (one that a
firmware entry names stays, and so does that entry), and the
firmware entries are written again. It never downgrades. With
`--after-boot` it first waits (looking again at least every 2 seconds, for at most 30 minutes)
until the entry this boot started from is the boot default: a loader is only
replaced after a proven boot; when that never happens it changes nothing
(`loader: waited`), and it says so at once when this boot started no entry of
this OS. When the ESP's loader is damaged it is replaced and `.previous` is
kept; a damaged `.previous` gets no firmware entry. It also rewrites a mutable 1.0 system's ESP fstab line
(`fmask=0022,dmask=0022`) to `umask=0077` once.

The `recboot-refresh` service (`dist/recboot-refresh.service` for systemd,
`dist/recboot-refresh.openrc` for OpenRC) runs `recboot refresh --after-boot`
once per boot, after `recab-started`, on systems started through UEFI.

`refresh --json` prints `{schema_version, loader, firmware_entry, notes}`:
`loader` is `current`, `updated`, `migrated`, `waited` or `failed: <text>`;
`firmware_entry` is `ok`, `cannot-write: <text>` or null. A refusal exits 21,
a file this account may not read or write exits 13, any other failure exits 1.

## Which loader files are this OS's

A file counts as this OS's when it is the loader or `.previous` in
`EFI/<ID>/`, or its SHA-256 is listed for this OS in `shipped-loaders`
(`<sha256> <ID> <release> <file> <version>`). Another system's fallback loader
is never overwritten; `recab init --take-fallback` (and recsetup's
`--take-fallback`) moves it aside as `BOOT<ARCH>.EFI.<ID>-saved` first. The
release step refuses a release whose systemd-boot is not listed and prints the
line to add (`LEVITATE_ALLOW_UNLISTED_LOADER=1` overrides for a test build).

## Building

recboot is part of the [LevitateOS](https://github.com/LevitateOS/LevitateOS) workspace and is built from there. You need Rust 1.93 or newer and a C compiler, on x86_64 Linux.

```sh
git clone --recurse-submodules https://github.com/LevitateOS/LevitateOS.git
cd LevitateOS
cargo build --release -p recboot
./target/release/recboot --help
```

This builds all three programs. The systems carry them as static programs (`--target x86_64-unknown-linux-musl`); `recinit-boot` has to be static, because it runs before any library is there.

## Code

| File | |
|---|---|
| `src/esp.rs` | the ESP checks, at install level (refusals) and running level (warnings) |
| `src/vars.rs` | EFI variables through efivarfs |
| `src/firmware.rs` | `Boot####` load options (encode, decode) and `BootOrder` |
| `src/loader.rs` | the loader layout, ownership, install, refresh, the private ESP |
| `src/pe.rs` | reading systemd-boot's version from its `.sdmagic` section |
| `src/secure_boot.rs` | the Secure Boot state: firmware mode, the MOK list check, the lockdown level |
| `src/error.rs` | the two errors told apart: a refusal, and firmware variables that cannot be written |
| `src/os.rs` | the os-release `ID` and `NAME` |
| `src/main.rs` | the CLI |
| `src/bin/recinit_boot.rs` | `recinit-boot` |
| `src/bin/rec_power.rs` | `rec-power` |
| `shipped-loaders` | the boot loaders the released systems carried |
| `dist/` | the `recboot-refresh` service for systemd and OpenRC |

## Package

[recboot.rhai](recboot.rhai) is its Recipe package. There is one archive for systemd and one for OpenRC, each the installed tree: the trees LevitateOS's `install-tools` recipe makes of `recboot` (with [dist/](dist/)), `recinit-boot` and, for OpenRC, `rec-power`, and `usr/share/licenses/recboot/` with `LICENSE-MIT`, `LICENSE-APACHE` and the build's `THIRD-PARTY-LICENSES.txt`. The links that switch a service on are relative in the archive; Recipe refuses an absolute one.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.
