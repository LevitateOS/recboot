//! recinit-boot: native static-musl replacement for the busybox shell /init.
//!
//! Uses only `std` + `libc` so the static musl binary stays small and fast.
//! Preserves every contract, log line, warning, error message, and security
//! invariant of `tools/recinit/templates/init_installed.template`.
//!
//! It is process 1: when it ends, for whatever reason, the kernel panics. So
//! it does not go through Rust's own start (`no_main`), which aborts when the
//! kernel gave it no console and `/dev/null` is not there yet, and a panic
//! ends like every other failure ([`stop_here`]).
#![no_main]

use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, IntoRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const BLKROSET: libc::Ioctl = 0x125d;
const EXT2_SUPER_MAGIC: u16 = 0xEF53;
const EXT2_VALID_FS: u16 = 0x0001;
const EXT2_ERROR_FS: u16 = 0x0002;
const EXT3_FEATURE_INCOMPAT_RECOVER: u32 = 0x0004;
const EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;

fn env_str(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn env_words(key: &str) -> Vec<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

struct Config {
    kernel_release: String,
    boot_modules: Vec<String>,
    luks_keyboards: Vec<String>,
    modules_dir: String,
    switch_root_init: String,
    newroot: String,
    media_deadline_secs: u64,
    other_fsck_secs: u64,
    repair_modes_secs: u64,
    settings_dir: String,
    settings_upper: String,
    settings_work: String,
    settings_set_aside_dir: String,
    settings_moved_list: String,
    settings_requests: String,
    settings_saved_prefix: String,
    settings_save_point_prefix: String,
    booted_bind: String,
    settings_file: String,
    settings_shared: String,
    settings_temporary: String,
    settings_locked: String,
    settings_temporary_dir: String,
    settings_overlay_options: String,
    settings_account_files: Vec<String>,
    settings_account_files_with_root: Vec<String>,
    settings_set_aside: Vec<String>,
    settings_remove: Vec<String>,
    settings_hash_links: String,
    immutable_config: String,
    immutable_option: String,
    settings_temporary_option: String,
    fail_reboot_option: String,
    recipe: String,
    recipe_receipt: String,
    recipe_modes_checked: String,
    boot_banner: String,
}

impl Config {
    fn from_env() -> Self {
        Self {
            kernel_release: env_str("RECINIT_KERNEL_RELEASE", ""),
            boot_modules: env_words("RECINIT_BOOT_MODULES"),
            luks_keyboards: env_words("RECINIT_LUKS_KEYBOARDS"),
            modules_dir: env_str("RECINIT_MODULES_DIR", "/usr/lib/modules"),
            switch_root_init: env_str("RECINIT_SWITCH_ROOT_INIT", "/sbin/init"),
            newroot: env_str("RECINIT_NEWROOT", "/newroot"),
            media_deadline_secs: env_u64("RECINIT_MEDIA_DEADLINE_SECS", 30),
            other_fsck_secs: env_u64("RECINIT_OTHER_FSCK_SECS", 60),
            repair_modes_secs: env_u64("RECINIT_REPAIR_MODES_SECS", 30),
            settings_dir: env_str("RECINIT_SETTINGS_DIR", "var/lib/recab/etc"),
            settings_upper: env_str("RECINIT_SETTINGS_UPPER", "upper"),
            settings_work: env_str("RECINIT_SETTINGS_WORK", "work"),
            settings_set_aside_dir: env_str("RECINIT_SETTINGS_SET_ASIDE_DIR", "set-aside"),
            settings_moved_list: env_str("RECINIT_SETTINGS_MOVED_LIST", ".recab-moved"),
            settings_requests: env_str("RECINIT_SETTINGS_REQUESTS", "requests"),
            settings_saved_prefix: env_str("RECINIT_SETTINGS_SAVED_PREFIX", "before-"),
            settings_save_point_prefix: env_str("RECINIT_SETTINGS_SAVE_POINT_PREFIX", "saved-"),
            booted_bind: env_str("RECINIT_BOOTED_BIND", "/run/recab/booted"),
            settings_file: env_str("RECINIT_SETTINGS_FILE", "/run/recab/settings"),
            settings_shared: env_str("RECINIT_SETTINGS_SHARED", "shared"),
            settings_temporary: env_str("RECINIT_SETTINGS_TEMPORARY", "temporary"),
            settings_locked: env_str("RECINIT_SETTINGS_LOCKED", "locked"),
            settings_temporary_dir: env_str(
                "RECINIT_SETTINGS_TEMPORARY_DIR",
                "/run/recab/etc-temporary",
            ),
            settings_overlay_options: env_str(
                "RECINIT_SETTINGS_OVERLAY_OPTIONS",
                "index=off,metacopy=off,redirect_dir=off,xino=off",
            ),
            settings_account_files: env_words("RECINIT_SETTINGS_ACCOUNT_FILES"),
            settings_account_files_with_root: env_words("RECINIT_SETTINGS_ACCOUNT_FILES_WITH_ROOT"),
            settings_set_aside: env_words("RECINIT_SETTINGS_SET_ASIDE"),
            settings_remove: env_words("RECINIT_SETTINGS_REMOVE"),
            settings_hash_links: env_str("RECINIT_SETTINGS_HASH_LINKS", ""),
            immutable_config: env_str("RECINIT_IMMUTABLE_CONFIG", "usr/lib/recab/immutable"),
            immutable_option: env_str("RECINIT_IMMUTABLE_OPTION", "recab.immutable"),
            settings_temporary_option: env_str(
                "RECINIT_SETTINGS_TEMPORARY_OPTION",
                "recab.settings=temporary",
            ),
            fail_reboot_option: env_str("RECINIT_FAIL_REBOOT_OPTION", "rd.emergency=reboot"),
            recipe: env_str("RECINIT_RECIPE", "usr/bin/recipe"),
            recipe_receipt: env_str("RECINIT_RECIPE_RECEIPT", "usr/lib/recipe/system.json"),
            recipe_modes_checked: env_str(
                "RECINIT_RECIPE_MODES_CHECKED",
                "usr/lib/recipe/modes-checked",
            ),
            boot_banner: env_str(
                "RECINIT_BOOT_BANNER",
                "installed system initramfs starting...",
            ),
        }
    }
}

struct Cmdline {
    root: String,
    root_fstype: String,
    root_flags: String,
    fail_reboot: bool,
    immutable: bool,
    settings_temporary: bool,
    keymap: Option<String>,
    sig_enforce_off: bool,
    /// The kernel's own `sysctl.kernel.kexec_load_disabled=0` is given.
    kexec_left_on: bool,
}

fn valid_keymap_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn parse_cmdline(cfg: &Config) -> Cmdline {
    let raw = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let mut c = Cmdline {
        root: String::new(),
        root_fstype: String::new(),
        root_flags: String::new(),
        fail_reboot: false,
        immutable: false,
        settings_temporary: false,
        keymap: None,
        sig_enforce_off: false,
        kexec_left_on: false,
    };
    for param in raw.split_whitespace() {
        if let Some(v) = param.strip_prefix("root=") {
            c.root = v.to_string();
        } else if let Some(v) = param.strip_prefix("rootfstype=") {
            c.root_fstype = v.to_string();
        } else if let Some(v) = param.strip_prefix("rootflags=") {
            c.root_flags = v.to_string();
        } else if param == cfg.fail_reboot_option {
            c.fail_reboot = true;
        } else if param == cfg.immutable_option {
            c.immutable = true;
        } else if param == cfg.settings_temporary_option {
            c.settings_temporary = true;
        } else if param == "module.sig_enforce=0" {
            c.sig_enforce_off = true;
        } else if param == "sysctl.kernel.kexec_load_disabled=0" {
            c.kexec_left_on = true;
        } else if let Some(v) = param.strip_prefix("recinit.keymap=") {
            if valid_keymap_name(v) {
                c.keymap = Some(v.to_string());
            } else {
                say(&format!(
                    "WARNING: ignoring the console keymap '{v}': names are letters, digits, ., - and _"
                ));
            }
        }
    }
    c
}

/// To the kernel log. The device is opened for every line: the kernel lets one
/// open file log ten lines in five seconds and drops the rest without an
/// error. The first one stays open for the lines after `/dev` moved away.
fn msg(text: &str) {
    static KMSG: OnceLock<Mutex<Option<File>>> = OnceLock::new();
    let line = format!("initramfs: {text}\n");
    let open = || OpenOptions::new().write(true).open("/dev/kmsg").ok();
    let kept = KMSG.get_or_init(|| Mutex::new(open()));
    if let Some(mut file) = open() {
        if file.write_all(line.as_bytes()).is_ok() {
            return;
        }
    }
    if let Ok(mut kept) = kept.lock() {
        if kept.as_mut().is_some_and(|f| f.write_all(line.as_bytes()).is_ok()) {
            return;
        }
    }
    let _ = std::io::stdout().write_all(line.as_bytes());
}

fn say(text: &str) {
    let line = format!("initramfs: {text}\n");
    if let Ok(mut f) = OpenOptions::new().write(true).open("/dev/console") {
        let _ = f.write_all(line.as_bytes());
    }
    msg(text);
}

fn fail(cfg: &Config, cmd: &Cmdline, text: &str) -> ! {
    say(&format!("ERROR: {text}"));
    if cmd.fail_reboot {
        say(&format!("{} is set: rebooting.", cfg.fail_reboot_option));
        stop_here(true);
    }
    if cmd.immutable {
        say("If this root was just updated or picked once, switch the computer off and on: the boot default starts.");
        say("To start the other root, restart and pick it in the boot menu. To repair this root, start the other root and run 'recab copy'.");
    }
    // Some laptops' keyboards need a driver of their own to type here.
    load_modules(cfg, &cfg.luks_keyboards);
    stop_here(false)
}

/// The end of a boot that cannot go on: a restart, or a shell. Never returns,
/// also when there is no shell any more.
fn stop_here(reboot: bool) -> ! {
    if !reboot {
        say("Dropping to an emergency shell. Leaving it stops the machine.");
        let err = Command::new("/bin/busybox").arg("sh").exec();
        say(&format!("ERROR: the shell did not start ({err}); restarting in 10 seconds."));
        std::thread::sleep(Duration::from_secs(10));
    }
    loop {
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn uname_release() -> String {
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) != 0 {
            return String::new();
        }
        CStr::from_ptr(uts.release.as_ptr())
            .to_string_lossy()
            .into_owned()
    }
}

fn load_modules(cfg: &Config, paths: &[String]) {
    let empty = c"";
    for rel in paths {
        let full = format!("{}/{}/{}", cfg.modules_dir, cfg.kernel_release, rel);
        let file = match File::open(&full) {
            Ok(f) => f,
            Err(e) => {
                msg(&format!("WARNING: loading {} failed: {e}", rel.rsplit('/').next().unwrap_or(rel)));
                continue;
            }
        };
        let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), empty.as_ptr(), 0 as libc::c_int) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                msg(&format!(
                    "WARNING: loading {} failed: {err}",
                    rel.rsplit('/').next().unwrap_or(rel)
                ));
            }
        }
    }
}

fn load_keymap(layout: &str) -> bool {
    let path = format!("/usr/share/recinit/kmaps/{layout}.bmap");
    let Ok(file) = File::open(&path) else {
        return false;
    };
    Command::new("/bin/busybox")
        .arg("loadkmap")
        .stdin(Stdio::from(file))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn mount_fs(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: Option<&str>) -> Result<(), std::io::Error> {
    let c_src = CString::new(source).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let c_tgt = CString::new(target).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let c_fs = CString::new(fstype).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let c_data = match data {
        Some(d) => Some(CString::new(d).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?),
        None => None,
    };
    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr().cast());
    let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), flags, data_ptr) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn parse_mount_flags(opts: &str) -> (libc::c_ulong, String) {
    let mut flags: libc::c_ulong = 0;
    let mut extra = Vec::new();
    for opt in opts.split(',').filter(|s| !s.is_empty()) {
        match opt {
            "ro" => flags |= libc::MS_RDONLY,
            "rw" => flags &= !libc::MS_RDONLY,
            "nosuid" => flags |= libc::MS_NOSUID,
            "nodev" => flags |= libc::MS_NODEV,
            "noexec" => flags |= libc::MS_NOEXEC,
            "sync" => flags |= libc::MS_SYNCHRONOUS,
            "dirsync" => flags |= libc::MS_DIRSYNC,
            "noatime" => flags |= libc::MS_NOATIME,
            "nodiratime" => flags |= libc::MS_NODIRATIME,
            "relatime" => flags |= libc::MS_RELATIME,
            "strictatime" => flags |= libc::MS_STRICTATIME,
            // The kernel's own defaults, which are no options to it.
            "defaults" | "auto" | "suid" | "dev" | "exec" | "async" | "atime" | "diratime" => {}
            other => extra.push(other),
        }
    }
    (flags, extra.join(","))
}

fn set_blk_ro(dev: &str, ro: bool) -> Result<(), std::io::Error> {
    let file = OpenOptions::new().read(true).open(dev)?;
    let val: libc::c_int = if ro { 1 } else { 0 };
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKROSET, &val) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn is_block_device(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
}

// ---------------------------------------------------------------------------
// Native block-device discovery (replaces 8x `blkid -c /dev/null`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DevInfo {
    path: String,
    partuuid: Option<String>,
    uuid: Option<String>,
    label: Option<String>,
    fstype: Option<String>,
    ext4_clean: bool,
}

fn format_uuid_be(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// The partition's PARTUUID as the kernel read it from the partition table;
/// blkid's for a kernel that does not say (before 6.9).
fn partuuid(sys_dir: &Path, dev_path: &str) -> Option<String> {
    let uevent = fs::read_to_string(sys_dir.join("uevent")).unwrap_or_default();
    uevent
        .lines()
        .find_map(|l| l.strip_prefix("PARTUUID="))
        .map(str::to_string)
        .or_else(|| blkid_value(dev_path, "PARTUUID"))
        .map(|s| s.to_ascii_lowercase())
}

fn probe_fs(dev_path: &str) -> (Option<String>, Option<String>, Option<String>, bool) {
    let Ok(mut f) = File::open(dev_path) else {
        return (None, None, None, false);
    };
    let mut buf = [0u8; 2048];
    if f.read_exact(&mut buf).is_err() {
        return (None, None, None, false);
    }
    // LUKS1/LUKS2 magic at offset 0.
    if &buf[0..6] == b"LUKS\xba\xbe" {
        let uuid = std::str::from_utf8(&buf[168..208])
            .ok()
            .map(|s| s.trim_end_matches('\0').trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        return (Some("crypto_LUKS".into()), uuid, None, false);
    }
    // ext2/ext3/ext4 superblock at offset 1024.
    let sb = &buf[1024..2048];
    let magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
    if magic == EXT2_SUPER_MAGIC {
        let mnt_count = u16::from_le_bytes([sb[0x34], sb[0x35]]);
        let max_mnt_count = i16::from_le_bytes([sb[0x36], sb[0x37]]);
        let state = u16::from_le_bytes([sb[0x3A], sb[0x3B]]);
        let compat = u32::from_le_bytes([sb[0x5C], sb[0x5D], sb[0x5E], sb[0x5F]]);
        let incompat = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
        let uuid = Some(format_uuid_be(&sb[0x68..0x78]));
        let label_raw = &sb[0x78..0x88];
        let label = label_raw
            .split(|&b| b == 0)
            .next()
            .and_then(|s| std::str::from_utf8(s).ok())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let fstype = if (incompat & 0x0040) != 0 || (incompat & 0x0200) != 0 {
            "ext4"
        } else if (compat & 0x0004) != 0 {
            "ext3"
        } else {
            "ext2"
        };
        let u32_at = |at: usize| u32::from_le_bytes([sb[at], sb[at + 1], sb[at + 2], sb[at + 3]]);
        // Everything `e2fsck -p` looks at before it calls a filesystem clean.
        // What it reads beyond that (checksums, group descriptors) the kernel
        // checks when it mounts, and a mount that fails is followed by e2fsck.
        // One checked by date is left to e2fsck: no clock can be trusted here.
        let check_interval = u32_at(0x44);
        let ro_compat = u32_at(0x64);
        let last_orphan = u32_at(0xE8);
        let clean = check_interval == 0
            && last_orphan == 0
            && (ro_compat & EXT4_FEATURE_RO_COMPAT_ORPHAN_PRESENT) == 0
            && (state & EXT2_VALID_FS) != 0
            && (state & EXT2_ERROR_FS) == 0
            && (incompat & EXT3_FEATURE_INCOMPAT_RECOVER) == 0
            && (max_mnt_count <= 0 || mnt_count < max_mnt_count as u16);
        return (Some(fstype.into()), uuid, label, clean);
    }
    // Fallback: ask util-linux blkid once (-o export) for other filesystems.
    let (fstype, uuid, label) = blkid_export(dev_path);
    (fstype, uuid, label, false)
}

fn blkid_export(dev_path: &str) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(out) = Command::new("/usr/sbin/blkid")
        .args(["-c", "/dev/null", "-o", "export", "--", dev_path])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return (None, None, None);
    };
    if !out.status.success() {
        return (None, None, None);
    }
    let (mut fstype, mut uuid, mut label) = (None, None, None);
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(v) = line.strip_prefix("TYPE=") {
            if !v.is_empty() {
                fstype = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("UUID=") {
            if !v.is_empty() {
                uuid = Some(v.to_ascii_lowercase());
            }
        } else if let Some(v) = line.strip_prefix("LABEL=") {
            if !v.is_empty() {
                label = Some(v.to_string());
            }
        }
    }
    (fstype, uuid, label)
}

fn blkid_value(dev_path: &str, tag: &str) -> Option<String> {
    let out = Command::new("/usr/sbin/blkid")
        .args(["-c", "/dev/null", "-o", "value", "-s", tag, "--", dev_path])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn has_partitions(sys_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(sys_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if entry.path().join("partition").exists() {
            return true;
        }
    }
    false
}

fn scan_block_devices(need_fs: bool) -> Vec<DevInfo> {
    let mut devs = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/block") else {
        return devs;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    names.sort();

    for name in names {
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram") {
            continue;
        }
        let sys_dir = PathBuf::from("/sys/class/block").join(&name);
        let dm_name = fs::read_to_string(sys_dir.join("dm/name")).ok();
        let dev_path = if let Some(dm_name) = dm_name {
            let trimmed = dm_name.trim();
            let mapper = format!("/dev/mapper/{trimmed}");
            if Path::new(&mapper).exists() {
                mapper
            } else {
                format!("/dev/{name}")
            }
        } else {
            // sysfs writes the `/` of a device name as `!`.
            format!("/dev/{}", name.replace('!', "/"))
        };
        if !is_block_device(Path::new(&dev_path)) {
            continue;
        }

        let is_partition = sys_dir.join("partition").exists();
        // Skip whole disks that hold partitions: avoids probing them or spawning blkid.
        if !is_partition && !sys_dir.join("dm/name").exists() && has_partitions(&sys_dir) {
            continue;
        }
        let partuuid = is_partition.then(|| partuuid(&sys_dir, &dev_path)).flatten();

        let (fstype, uuid, label, ext4_clean) = if need_fs {
            probe_fs(&dev_path)
        } else {
            (None, None, None, false)
        };
        devs.push(DevInfo {
            path: dev_path,
            partuuid,
            uuid,
            label,
            fstype,
            ext4_clean,
        });
    }
    devs
}

fn match_tag<'a>(devs: &'a [DevInfo], spec: &str) -> Vec<&'a DevInfo> {
    if let Some(want) = spec.strip_prefix("PARTUUID=") {
        let want = want.to_ascii_lowercase();
        devs.iter()
            .filter(|d| d.partuuid.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(&want)))
            .collect()
    } else if let Some(want) = spec.strip_prefix("UUID=") {
        let want = want.to_ascii_lowercase();
        devs.iter()
            .filter(|d| d.uuid.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(&want)))
            .collect()
    } else if let Some(want) = spec.strip_prefix("LABEL=") {
        devs.iter()
            .filter(|d| d.label.as_deref() == Some(want))
            .collect()
    } else {
        Vec::new()
    }
}

fn find_device_native(
    cfg: &Config,
    cmd: &Cmdline,
    spec: &str,
    cached: &[DevInfo],
    fatal_ambiguous: bool,
) -> Option<String> {
    let matches = match_tag(cached, spec);
    if matches.len() == 1 {
        return Some(matches[0].path.clone());
    }
    if matches.len() > 1 {
        let list = matches.iter().map(|d| d.path.as_str()).collect::<Vec<_>>().join(" ");
        if fatal_ambiguous {
            fail(
                cfg,
                cmd,
                &format!(
                    "Partition identity is ambiguous: {spec} matches more than one device ({list} ); detach the cloned disk"
                ),
            );
        } else {
            msg(&format!(
                "WARNING: more than one partition is {spec} ({list} ); not mounting the other root"
            ));
            return None;
        }
    }
    None
}

fn wait_for_tag(cfg: &Config, cmd: &Cmdline, spec: &str, err_msg: &str) -> (String, Vec<DevInfo>) {
    let need_fs = !spec.starts_with("PARTUUID=");
    let deadline = Instant::now() + Duration::from_secs(cfg.media_deadline_secs);
    let mut backoff_ms = 10u64;
    loop {
        let devs = scan_block_devices(need_fs);
        if let Some(found) = find_device_native(cfg, cmd, spec, &devs, true) {
            return (found, devs);
        }
        if Instant::now() >= deadline {
            let summary = devs
                .iter()
                .map(|d| format!("{}:{}", d.path, d.partuuid.as_deref().unwrap_or("")))
                .collect::<Vec<_>>()
                .join(";");
            msg(&format!("Block devices: {summary}"));
            fail(cfg, cmd, err_msg);
        }
        std::thread::sleep(Duration::from_millis(backoff_ms));
        backoff_ms = (backoff_ms * 2).min(50);
    }
}

fn is_ext(fstype: &str) -> bool {
    matches!(fstype, "ext2" | "ext3" | "ext4")
}

/// `e2fsck -p` unless the superblock says `clean`.
fn check_ext4(dev_path: &str, clean: bool, limit: Option<u64>) -> i32 {
    if clean { 0 } else { e2fsck(dev_path, limit) }
}

/// The exit code of `child` (-1 for a signal), or `None` when it still runs
/// after `limit`.
fn exit_within(child: &mut Child, limit: Duration) -> Option<i32> {
    let deadline = Instant::now() + limit;
    let mut backoff_ms = 5u64;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.code().unwrap_or(-1)),
            Ok(None) if Instant::now() >= deadline => return None,
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
            Err(_) => return Some(-1),
        }
    }
}

/// A check without a limit that still runs after this long says so.
const FSCK_NOTE_AFTER: Duration = Duration::from_secs(5);

/// `e2fsck -p`, its exit code. After a `limit` of seconds it is asked to stop,
/// which lets it write what it repaired, and 5 seconds later killed: 124 or
/// 137. Without a limit (the root and /var) it runs to its end.
fn e2fsck(dev_path: &str, limit: Option<u64>) -> i32 {
    let mut child = match Command::new("/usr/sbin/e2fsck")
        .args(["-p", "--", dev_path])
        .stdin(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            msg(&format!("WARNING: e2fsck did not start: {err}"));
            return -1;
        }
    };
    let Some(secs) = limit else {
        if let Some(code) = exit_within(&mut child, FSCK_NOTE_AFTER) {
            return code;
        }
        say(&format!(
            "Checking the filesystem of {dev_path}. This may take long: do not switch the computer off."
        ));
        return child.wait().map_or(-1, |status| status.code().unwrap_or(-1));
    };
    if let Some(code) = exit_within(&mut child, Duration::from_secs(secs)) {
        return code;
    }
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    if exit_within(&mut child, Duration::from_secs(5)).is_some() {
        return 124;
    }
    let _ = child.kill();
    let _ = child.wait();
    137
}

// ---------------------------------------------------------------------------
// LUKS2 unlock
// ---------------------------------------------------------------------------

fn open_luks_key(dev: &str, name: &str, keyfile: &str) -> bool {
    if !Path::new(keyfile).is_file() {
        return false;
    }
    let _ = fs::create_dir_all("/run/cryptsetup");
    Command::new("/usr/sbin/cryptsetup")
        .env("DM_DISABLE_UDEV", "1")
        .args(["open", "--key-slot", "2", "--key-file", keyfile, "--", dev, name])
        .status()
        .is_ok_and(|s| s.success())
}

/// What the consoles that ask for one passphrase share.
#[derive(Default)]
struct Unlock {
    state: Mutex<UnlockState>,
    changed: Condvar,
}

#[derive(Default)]
struct UnlockState {
    /// The console the right passphrase was typed on.
    opened_by: Option<String>,
    refused: bool,
    /// A console stopped asking without the right passphrase: its tries are
    /// used up, or its input ended.
    gave_up: bool,
    /// cryptsetup did not start, or failed for another reason.
    fault: bool,
    /// The consoles that still ask.
    asking: usize,
    /// Their running cryptsetups.
    children: Vec<libc::pid_t>,
}

impl UnlockState {
    fn decided(&self) -> bool {
        self.opened_by.is_some() || self.refused
    }
}

impl Unlock {
    fn lock(&self) -> std::sync::MutexGuard<'_, UnlockState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn change(&self, how: impl FnOnce(&mut UnlockState)) {
        how(&mut self.lock());
        self.changed.notify_all();
    }

    /// Wait until `done`, at most `limit`.
    fn wait_until(&self, limit: Duration, done: impl Fn(&UnlockState) -> bool) {
        let deadline = Instant::now() + limit;
        let mut state = self.lock();
        while !done(&state) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// Ask for the passphrase on the screen and on every console the kernel
/// command line names, all at once. The first right answer counts. It fails
/// when the tries of the screen or of the main console are used up, or when no
/// console takes input. `Err(true)`: the passphrase was not given (the tries
/// are used up, or the input ended) on a container that can be read.
fn open_luks_prompt(cfg: &Config, dev: &str, name: &str, label: &str, initial_layout: &str) -> Result<(), bool> {
    let _ = fs::create_dir_all("/run/cryptsetup");
    let mut consoles = vec!["tty0".to_string()];
    let mut main_con = String::new();
    if let Ok(active) = fs::read_to_string("/sys/class/tty/console/active") {
        for con in active.split_whitespace() {
            main_con = con.to_string();
            if con != "tty0" {
                consoles.push(con.to_string());
            }
        }
    }
    load_modules(cfg, &cfg.luks_keyboards);
    msg(&format!(
        "{label} is encrypted; asking for its passphrase on: {}",
        consoles.join(" ")
    ));
    let saved_printk = fs::read_to_string("/proc/sys/kernel/printk").unwrap_or_default();
    let _ = fs::write("/proc/sys/kernel/printk", "1\n");

    let unlock = Arc::new(Unlock::default());
    unlock.lock().asking = consoles.len();
    for con in consoles.clone() {
        let (main_con, dev, name, label, layout) = (
            main_con.clone(),
            dev.to_string(),
            name.to_string(),
            label.to_string(),
            initial_layout.to_string(),
        );
        let shared = Arc::clone(&unlock);
        let started = std::thread::Builder::new().spawn(move || {
            ask_passphrase(&con, &main_con, &dev, &name, &label, &layout, &shared);
            shared.change(|state| state.asking -= 1);
        });
        if started.is_err() {
            unlock.change(|state| state.asking -= 1);
        }
    }
    unlock.wait_until(Duration::from_secs(u32::MAX.into()), |state| state.decided() || state.asking == 0);

    // End the consoles that still wait: cryptsetup turns their echo back on.
    let (opened_by, gave_up) = {
        let state = unlock.lock();
        for pid in &state.children {
            unsafe { libc::kill(*pid, libc::SIGTERM) };
        }
        (state.opened_by.clone(), state.gave_up && !state.fault)
    };
    unlock.wait_until(Duration::from_secs(2), |state| state.asking == 0);
    let survivors: Vec<libc::pid_t> = unlock.lock().children.clone();
    if !survivors.is_empty() {
        for pid in survivors {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        unlock.wait_until(Duration::from_secs(2), |state| state.asking == 0);
    }
    if let Some(winner) = &opened_by {
        for con in consoles.iter().filter(|con| *con != winner) {
            if let Ok(mut tty) = open_tty(con) {
                let _ = writeln!(tty, "{label} was unlocked on another console.");
            }
        }
    }
    if !saved_printk.is_empty() {
        let _ = fs::write("/proc/sys/kernel/printk", saved_printk);
    }
    if opened_by.is_some() {
        return Ok(());
    }
    // cryptsetup also exits 1 on a header it cannot read: that is a fault.
    Err(gave_up
        && Command::new("/usr/sbin/cryptsetup")
            .args(["isLuks", "--", dev])
            .status()
            .is_ok_and(|s| s.success()))
}

/// Never as process 1's controlling terminal: cryptsetup would then read every
/// passphrase from that one.
fn open_tty(con: &str) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(format!("/dev/{con}"))
}

/// Ask on `/dev/<con>` up to six times. On the screen every other try uses
/// the US keyboard layout: the passphrase may have been set with either.
fn ask_passphrase(
    con: &str,
    main_con: &str,
    dev: &str,
    name: &str,
    label: &str,
    initial_layout: &str,
    unlock: &Unlock,
) {
    let Ok(mut tty) = open_tty(con) else {
        return;
    };
    let mut layout = initial_layout.to_string();
    let _ = writeln!(
        tty,
        "\n{label} is encrypted. Type its passphrase or the recovery key and press Enter.\n\
         Nothing shows while you type; opening it takes a few seconds."
    );
    for try_no in 1..=6 {
        if con != "tty0" {
            let _ = writeln!(tty, "Try {try_no} of 6.");
        } else if try_no == 1 || initial_layout == "us" {
            let _ = writeln!(tty, "Try {try_no} of 6. Keyboard layout: {layout}");
        } else {
            let _ = writeln!(
                tty,
                "Try {try_no} of 6. Keyboard layout now: {layout}. Type the same keys again: the passphrase may have been set with this layout."
            );
        }
        let (Ok(input), Ok(output), Ok(errors)) = (tty.try_clone(), tty.try_clone(), tty.try_clone()) else {
            return;
        };
        let mut child = {
            // Started under the lock, so none starts after the others are ended.
            let mut state = unlock.lock();
            if state.decided() {
                return;
            }
            let child = Command::new("/usr/sbin/cryptsetup")
                .env("DM_DISABLE_UDEV", "1")
                .args(["open", "--tries", "1", "--", dev, name])
                .stdin(Stdio::from(input))
                .stdout(Stdio::from(output))
                .stderr(Stdio::from(errors))
                .spawn();
            match child {
                Ok(child) => {
                    state.children.push(child.id() as libc::pid_t);
                    child
                }
                Err(err) => {
                    let _ = writeln!(tty, "cryptsetup did not start: {err}");
                    state.fault = true;
                    return;
                }
            }
        };
        let rc = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let decided = {
            let mut state = unlock.lock();
            state.children.retain(|pid| *pid != child.id() as libc::pid_t);
            state.decided()
        };
        if rc == 0 {
            let _ = writeln!(tty, "{label} is unlocked; the system starts.");
            unlock.change(|state| state.opened_by = Some(con.to_string()));
            return;
        }
        if decided {
            return;
        }
        match rc {
            2 => {}
            // On the screen an ended input (Ctrl-D) is one try.
            1 if con == "tty0" => {}
            // Nothing can be read here: no such serial port, or the input ended.
            1 => {
                unlock.change(|state| state.gave_up = true);
                return;
            }
            _ => {
                unlock.change(|state| state.fault = true);
                let _ = writeln!(tty, "cryptsetup could not open {dev} (exit {rc}).");
                break;
            }
        }
        if con == "tty0" && initial_layout != "us" {
            layout = if layout == "us" { initial_layout.to_string() } else { "us".to_string() };
            if !load_keymap(&layout) {
                let _ = writeln!(tty, "WARNING: the keyboard layout {layout} could not be loaded.");
            }
        }
    }
    let _ = writeln!(tty, "{label} was not unlocked.");
    unlock.change(|state| {
        state.gave_up = true;
        if con == "tty0" || con == main_con {
            state.refused = true;
        }
    });
}

// ---------------------------------------------------------------------------
// Repair modes and unmount helper
// ---------------------------------------------------------------------------

fn leave_root(cfg: &Config, dev: &str, fstype: &str, root_flags: &str) {
    let c_newroot = CString::new(cfg.newroot.as_str()).unwrap();
    for tries in 0..4 {
        if unsafe { libc::umount(c_newroot.as_ptr()) } == 0 {
            return;
        }
        if tries == 3 {
            msg(&format!("WARNING: {dev} stays in use; detaching it read-only"));
            let (flags, data) = parse_mount_flags(root_flags);
            let data_opt = (!data.is_empty()).then_some(data.as_str());
            if mount_fs(dev, &cfg.newroot, fstype, flags | libc::MS_REMOUNT | libc::MS_RDONLY, data_opt).is_err() {
                msg(&format!("WARNING: making {dev} read-only failed"));
            }
            if unsafe { libc::umount2(c_newroot.as_ptr(), libc::MNT_DETACH) } != 0 {
                msg(&format!("WARNING: detaching {dev} failed"));
            }
            return;
        }
        if unsafe { libc::getpid() } == 1 {
            unsafe { libc::kill(-1, libc::SIGKILL) };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn repair_modes(cfg: &Config, dev: &str, fstype: &str, root_flags: &str) -> bool {
    let opts = if root_flags.is_empty() {
        "ro".to_string()
    } else {
        format!("{root_flags},ro")
    };
    let (flags, data) = parse_mount_flags(&opts);
    let data_opt = (!data.is_empty()).then_some(data.as_str());
    if mount_fs(dev, &cfg.newroot, fstype, flags | libc::MS_RDONLY, data_opt).is_err() {
        msg(&format!(
            "WARNING: {dev} could not be mounted to look for lost set-user-ID bits"
        ));
        return false;
    }
    let recipe = format!("{}/{}", cfg.newroot, cfg.recipe);
    let receipt = format!("{}/{}", cfg.newroot, cfg.recipe_receipt);
    let checked = format!("{}/{}", cfg.newroot, cfg.recipe_modes_checked);
    let is_exec = fs::metadata(&recipe).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0));
    if is_exec && Path::new(&receipt).is_file() && !Path::new(&checked).exists() {
        msg("Looking for set-user-ID and set-group-ID bits an older Recipe lost (once for this root)...");
        if mount_fs(dev, &cfg.newroot, fstype, (flags & !libc::MS_RDONLY) | libc::MS_REMOUNT, data_opt).is_ok() {
            let secs = cfg.repair_modes_secs.to_string();
            let status = Command::new("/bin/busybox")
                .args([
                    "timeout",
                    "-k",
                    "5",
                    &secs,
                    "busybox",
                    "chroot",
                    &cfg.newroot,
                    &format!("/{}", cfg.recipe),
                    "--system",
                    "--root",
                    "/",
                    "repair-modes",
                ])
                .stdin(Stdio::null())
                .status();
            let rc = status.ok().and_then(|s| s.code()).unwrap_or(-1);
            if !Path::new(&checked).exists() {
                msg(&format!(
                    "WARNING: this root was not looked through (recipe exit {rc}); sudo and su may not work. The next boot tries again."
                ));
            }
            unsafe { libc::sync() };
        } else {
            msg(&format!("WARNING: {dev} could not be made writable for the repair"));
        }
        leave_root(cfg, dev, fstype, root_flags);
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Recursive copy helper (cp -a equivalent for roothome / settings restore)
// ---------------------------------------------------------------------------

fn copy_all(src: &Path, dst: &Path) -> Result<(), String> {
    Command::new("/bin/busybox")
        .args(["cp", "-a"])
        .arg(src)
        .arg(dst)
        .status()
        .map_err(|e| e.to_string())
        .and_then(|s| if s.success() { Ok(()) } else { Err(format!("cp -a exit {s}")) })
}

/// Put the extended attributes of `src` and everything in it on its copy
/// `dst`: BusyBox `cp -a` leaves them out, and with them an overlay's mark
/// that a folder hides the shipped one, and ACLs.
fn copy_xattrs(src: &Path, dst: &Path) -> std::io::Result<()> {
    let c_path = |path: &Path| {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
    };
    let size = |n: isize| usize::try_from(n).map_err(|_| std::io::Error::last_os_error());
    let (from, to) = (c_path(src)?, c_path(dst)?);
    let len = size(unsafe { libc::llistxattr(from.as_ptr(), std::ptr::null_mut(), 0) })?;
    let mut names = vec![0u8; len];
    let len = size(unsafe { libc::llistxattr(from.as_ptr(), names.as_mut_ptr().cast(), len) })?;
    for name in names[..len].split_inclusive(|b| *b == 0) {
        let name = CStr::from_bytes_with_nul(name)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let len = size(unsafe {
            libc::lgetxattr(from.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0)
        })?;
        let mut value = vec![0u8; len];
        let len = size(unsafe {
            libc::lgetxattr(from.as_ptr(), name.as_ptr(), value.as_mut_ptr().cast(), len)
        })?;
        if unsafe { libc::lsetxattr(to.as_ptr(), name.as_ptr(), value.as_ptr().cast(), len, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if fs::symlink_metadata(src)?.is_dir() {
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_xattrs(&entry.path(), &dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// Write everything on the filesystem of `folder` to disk.
fn sync_filesystem(folder: &Path) -> std::io::Result<()> {
    let file = File::open(folder)?;
    if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Settings overlay (/etc shared across A/B roots)
// ---------------------------------------------------------------------------

struct SettingsCtx<'a> {
    cfg: &'a Config,
    settings_dir: PathBuf,
    boot_id: String,
    upper: PathBuf,
    work: PathBuf,
    note: String,
    word: String,
}

fn l_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn inside_upper(upper: &Path, rel: &str) -> bool {
    let mut rest = rel;
    while let Some((parent, _)) = rest.rsplit_once('/') {
        if is_symlink(&upper.join(parent)) {
            return false;
        }
        rest = parent;
    }
    true
}

fn settings_path_ok(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') || rel.contains("//") {
        return false;
    }
    !rel.split('/').any(|c| c == "." || c == "..")
}

fn aside_way_clear(base: &Path, rel: &str) -> bool {
    let mut rest = rel;
    while let Some((parent, _)) = rest.rsplit_once('/') {
        let p = base.join(parent);
        if is_symlink(&p) {
            return false;
        }
        if l_exists(&p) && !p.is_dir() {
            return false;
        }
        rest = parent;
    }
    true
}

fn aside_name(cfg: &Config, base: &Path, entry: &str) -> Option<String> {
    let mut name = entry.to_string();
    let list_prefix = format!("{}/", cfg.settings_moved_list);
    if let Some(rest) = entry.strip_prefix(&list_prefix) {
        name = format!("{}.1/{rest}", cfg.settings_moved_list);
    }
    for n in 0..=100u32 {
        let try_name = if n == 0 {
            name.clone()
        } else {
            format!("{name}.{n}")
        };
        if try_name != cfg.settings_moved_list
            && !l_exists(&base.join(&try_name))
            && aside_way_clear(base, &try_name)
        {
            return Some(try_name);
        }
    }
    None
}

fn list_moved(cfg: &Config, base: &Path, entry: &str) {
    let list_path = base.join(&cfg.settings_moved_list);
    match OpenOptions::new().create(true).append(true).open(&list_path) {
        Ok(mut f) => {
            if writeln!(f, "{entry}").is_err() {
                msg(&format!("WARNING: listing {entry} in {} failed", cfg.settings_moved_list));
            }
        }
        Err(_) => msg(&format!("WARNING: listing {entry} in {} failed", cfg.settings_moved_list)),
    }
}

fn unlist_moved(cfg: &Config, base: &Path) {
    let list_path = base.join(&cfg.settings_moved_list);
    let Ok(text) = fs::read_to_string(&list_path) else {
        msg(&format!(
            "WARNING: removing a line from {} failed; it names a path that was not moved",
            cfg.settings_moved_list
        ));
        return;
    };
    let mut lines: Vec<&str> = text.lines().collect();
    lines.pop();
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    if fs::write(&list_path, out).is_err() {
        msg(&format!(
            "WARNING: removing a line from {} failed; it names a path that was not moved",
            cfg.settings_moved_list
        ));
    }
}

fn strip_newroot(cfg: &Config, p: &Path) -> String {
    p.to_string_lossy()
        .strip_prefix(&cfg.newroot)
        .unwrap_or(&p.to_string_lossy())
        .to_string()
}

fn set_aside(ctx: &SettingsCtx<'_>, rel: &str) -> Result<(), String> {
    let from = ctx.upper.join(rel);
    if !l_exists(&from) {
        return Ok(());
    }
    if !inside_upper(&ctx.upper, rel) {
        msg(&format!(
            "WARNING: not touching /etc/{rel}: a folder on the way to it in the stored settings is a link"
        ));
        return Ok(());
    }
    let base = ctx.settings_dir.join(&ctx.cfg.settings_set_aside_dir).join(&ctx.boot_id);
    fs::create_dir_all(&base).map_err(|_| {
        format!(
            "there is no free place in {} to set /etc/{rel} aside",
            strip_newroot(ctx.cfg, &base)
        )
    })?;
    let Some(aside) = aside_name(ctx.cfg, &base, rel) else {
        return Err(format!(
            "there is no free place in {} to set /etc/{rel} aside",
            strip_newroot(ctx.cfg, &base)
        ));
    };
    let to = base.join(&aside);
    if aside != rel {
        msg(&format!(
            "WARNING: {}/{rel} is taken; /etc/{rel} is set aside as {aside}",
            strip_newroot(ctx.cfg, &base)
        ));
    }
    list_moved(ctx.cfg, &base, &aside);
    if let Some(parent) = to.parent() {
        if fs::create_dir_all(parent).is_err() {
            unlist_moved(ctx.cfg, &base);
            return Err(format!(
                "setting aside /etc/{rel} from the stored settings failed"
            ));
        }
    }
    if fs::rename(&from, &to).is_err() {
        unlist_moved(ctx.cfg, &base);
        return Err(format!(
            "setting aside /etc/{rel} from the stored settings failed"
        ));
    }
    msg(&format!(
        "Set aside /etc/{rel} from the stored settings; the root's own shows now. Moved to {}",
        strip_newroot(ctx.cfg, &to)
    ));
    Ok(())
}

fn remove_generated(ctx: &SettingsCtx<'_>, rel: &str) -> Result<(), String> {
    let target = ctx.upper.join(rel);
    if !l_exists(&target) {
        return Ok(());
    }
    if !inside_upper(&ctx.upper, rel) {
        msg(&format!(
            "WARNING: not touching /etc/{rel}: a folder on the way to it in the stored settings is a link"
        ));
        return Ok(());
    }
    let meta = fs::symlink_metadata(&target)
        .map_err(|_| format!("removing /etc/{rel} from the stored settings failed"))?;
    let res = if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(&target)
    } else {
        fs::remove_file(&target)
    };
    res.map_err(|_| format!("removing /etc/{rel} from the stored settings failed"))?;
    msg(&format!(
        "Removed /etc/{rel} from the stored settings; it is generated from the root."
    ));
    Ok(())
}

fn is_hash_link_name(name: &str) -> bool {
    let Some((hex, digits)) = name.split_once('.') else {
        return false;
    };
    hex.len() == 8
        && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Take the overlay's mark off a folder of the upper: a folder made again
/// after the root's was removed carries it and hides the root's own.
fn clear_opaque(dir: &Path) -> std::io::Result<()> {
    let path = CString::new(dir.as_os_str().as_bytes())?;
    if unsafe { libc::lremovexattr(path.as_ptr(), c"trusted.overlay.opaque".as_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENODATA) {
            return Err(err);
        }
    }
    Ok(())
}

fn remove_hash_links(ctx: &SettingsCtx<'_>, rel: &str) -> Result<(), String> {
    // AcornOS keeps the trust store in one folder with a person's own files.
    let ssl_certs = rel == recinit::installed::SSL_CERTS;
    let dir = ctx.upper.join(rel);
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return Ok(());
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        // A link or a whiteout here hides the root's whole folder.
        if ssl_certs {
            remove_generated(ctx, rel)?;
        }
        return Ok(());
    }
    if !inside_upper(&ctx.upper, &format!("{rel}/x")) {
        return Ok(());
    }
    if ssl_certs {
        clear_opaque(&dir).map_err(|_| format!("making the root's /etc/{rel} show failed"))?;
    }
    let mut count = 0u32;
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        let named_certificate = ssl_certs
            && name.ends_with(".pem")
            && (name.starts_with("ca-cert-") || name.starts_with("ca-local-"));
        if !is_hash_link_name(&name) && !named_certificate {
            continue;
        }
        let path = entry.path();
        if let Ok(m) = fs::symlink_metadata(&path) {
            let ft = m.file_type();
            if ft.is_symlink() || ft.is_char_device() {
                fs::remove_file(&path).map_err(|_| {
                    format!("removing /etc/{rel}/{name} from the stored settings failed")
                })?;
                count += 1;
            }
        }
    }
    if count > 0 {
        msg(&format!(
            "Removed {count} trust store links from /etc/{rel} in the stored settings; they come from the root."
        ));
    }
    Ok(())
}

/// `Ok(Some(reason))`: the restore failed and the settings from before it are
/// in place. `Err`: they are not, or the overlay cannot be used.
fn restore_saved(ctx: &SettingsCtx<'_>, name: &str) -> Result<Option<String>, String> {
    let number = name
        .strip_prefix(&ctx.cfg.settings_saved_prefix)
        .or_else(|| name.strip_prefix(&ctx.cfg.settings_save_point_prefix))
        .unwrap_or("");
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        msg(&format!(
            "WARNING: ignoring the settings request 'restore {name}': not {}<serial> or {}<UTC time>",
            ctx.cfg.settings_saved_prefix, ctx.cfg.settings_save_point_prefix
        ));
        return Ok(None);
    }
    let saved = ctx.settings_dir.join(name);
    if is_symlink(&saved) || !saved.is_dir() {
        msg(&format!(
            "WARNING: ignoring the settings request 'restore {name}': {} does not exist",
            strip_newroot(ctx.cfg, &saved)
        ));
        return Ok(None);
    }
    let base = ctx.settings_dir.join(&ctx.cfg.settings_set_aside_dir).join(&ctx.boot_id);
    if fs::create_dir_all(&base).is_err() {
        return Ok(Some(format!(
            "there is no free place in {} for the current settings, so {name} cannot be restored",
            strip_newroot(ctx.cfg, &base)
        )));
    }
    let Some(aside) = aside_name(ctx.cfg, &base, &ctx.cfg.settings_upper) else {
        return Ok(Some(format!(
            "there is no free place in {} for the current settings, so {name} cannot be restored",
            strip_newroot(ctx.cfg, &base)
        )));
    };
    let away = base.join(&aside);
    list_moved(ctx.cfg, &base, &aside);
    if fs::rename(&ctx.upper, &away).is_err() {
        unlist_moved(ctx.cfg, &base);
        return Ok(Some(format!(
            "moving the current settings aside to restore {name} failed"
        )));
    }
    let mk_res = fs::create_dir(&ctx.upper).and_then(|()| fs::set_permissions(&ctx.upper, fs::Permissions::from_mode(0o755)));
    let cp_res = mk_res
        .map_err(|e| e.to_string())
        .and_then(|()| copy_all(&saved.join("."), &ctx.upper))
        .and_then(|()| copy_xattrs(&saved, &ctx.upper).map_err(|e| e.to_string()));
    if cp_res.is_err() {
        let failed = format!("copying {name} into place failed");
        let _ = fs::remove_dir_all(&ctx.upper);
        if fs::rename(&away, &ctx.upper).is_ok() {
            unlist_moved(ctx.cfg, &base);
            return Ok(Some(failed));
        }
        msg(&format!(
            "WARNING: moving the current settings back from {} failed",
            strip_newroot(ctx.cfg, &away)
        ));
        return Err(failed);
    }
    let _ = fs::remove_dir_all(&ctx.work);
    if fs::create_dir(&ctx.work)
        .and_then(|()| fs::set_permissions(&ctx.work, fs::Permissions::from_mode(0o755)))
        .is_err()
    {
        return Err(format!(
            "making a fresh overlay work folder after restoring {name} failed"
        ));
    }
    msg(&format!(
        "Restored the settings saved as {name} (the saved copy stays for another restore). The settings before it are in {}",
        strip_newroot(ctx.cfg, &away)
    ));
    Ok(None)
}

/// The reason when a restore failed and was given up, the current settings
/// staying in use.
fn apply_requests(ctx: &SettingsCtx<'_>) -> Result<Option<String>, String> {
    let file = ctx.settings_dir.join(&ctx.cfg.settings_requests);
    if !l_exists(&file) {
        return Ok(None);
    }
    if is_symlink(&file) || !file.is_file() {
        msg(&format!(
            "WARNING: {} is not a regular file; ignoring and removing it",
            strip_newroot(ctx.cfg, &file)
        ));
        let _ = fs::remove_file(&file).or_else(|_| fs::remove_dir_all(&file));
        return Ok(None);
    }
    // Not read is not empty: the file is removed below.
    let text = fs::read(&file)
        .map_err(|e| format!("reading {} failed: {e}", strip_newroot(ctx.cfg, &file)))?;
    let text = String::from_utf8_lossy(&text);
    let mut restore = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("restore ") {
            if !restore.is_empty() {
                msg("WARNING: more than one restore request; only the last one is applied");
            }
            restore = rest.to_string();
        } else if !line.starts_with("reset ") && !line.is_empty() {
            msg(&format!("WARNING: ignoring the unknown settings request '{line}'"));
        }
    }
    let mut given_up = None;
    if !restore.is_empty() {
        given_up = restore_saved(ctx, &restore)
            .map_err(|e| format!("{e} (the requests stay for the next boot)"))?;
    }
    if let Some(reason) = &given_up {
        msg(&format!(
            "WARNING: {reason}; the current settings stay in use. Ask for the restore again when the cause is gone."
        ));
    }
    for line in text.lines() {
        if let Some(rel) = line.strip_prefix("reset ") {
            if settings_path_ok(rel) {
                set_aside(ctx, rel)
                    .map_err(|e| format!("{e} (the requests stay for the next boot)"))?;
            } else {
                msg(&format!(
                    "WARNING: ignoring the settings request '{line}': the path must be relative to /etc, without '..'"
                ));
            }
        }
    }
    // What the requests copied and moved is on disk before they are dropped.
    if let Err(e) = sync_filesystem(&ctx.settings_dir) {
        msg(&format!(
            "WARNING: writing /var to disk failed ({e}); the settings requests run again at the next boot"
        ));
        return Ok(given_up);
    }
    if fs::remove_file(&file).is_err() {
        msg(&format!(
            "WARNING: removing {} failed; its requests run again at the next boot",
            strip_newroot(ctx.cfg, &file)
        ));
    }
    Ok(given_up)
}

fn mount_settings_overlay(ctx: &SettingsCtx<'_>) -> Result<(), String> {
    let etc = format!("{}/etc", ctx.cfg.newroot);
    let opts = format!(
        "lowerdir={},upperdir={},workdir={},{}",
        etc,
        ctx.upper.display(),
        ctx.work.display(),
        ctx.cfg.settings_overlay_options
    );
    mount_fs("overlay", &etc, "overlay", 0, Some(&opts))
        .map_err(|_| "mounting the settings overlay on /etc failed".to_string())
}

fn write_settings_state(cfg: &Config, word: &str, note: &str) {
    let path = format!("{}{}", cfg.newroot, cfg.settings_file);
    if let Some(parent) = Path::new(&path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = if note.is_empty() {
        format!("{word}\n")
    } else {
        format!("{word}\n{note}\n")
    };
    if fs::write(&path, body).is_err() {
        msg(&format!("WARNING: writing {} failed", cfg.settings_file));
    }
}

fn settings_mount(cfg: &Config, cmd: &Cmdline) -> Result<(String, String), String> {
    let booted_bind = format!("{}{}", cfg.newroot, cfg.booted_bind);
    fs::create_dir_all(&booted_bind)
        .and_then(|()| mount_fs(&cfg.newroot, &booted_bind, "", libc::MS_BIND, None))
        .map_err(|_| format!("binding the booted root at {} failed", cfg.booted_bind))?;
    if mount_fs("", &booted_bind, "", libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY, None).is_err() {
        let c_bind = CString::new(booted_bind.as_str()).unwrap();
        if unsafe { libc::umount(c_bind.as_ptr()) } != 0 {
            msg(&format!("WARNING: unmounting {} failed", cfg.booted_bind));
        }
        return Err(format!("making {} read-only failed", cfg.booted_bind));
    }
    let filesystems = fs::read_to_string("/proc/filesystems").unwrap_or_default();
    if !filesystems.lines().any(|l| l.ends_with("\toverlay") || l.ends_with(" overlay")) {
        return Err("the kernel has no overlay filesystem".to_string());
    }
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_default()
        .trim()
        .to_string();
    if boot_id.is_empty()
        || !boot_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
    {
        return Err("the boot id cannot be read".to_string());
    }
    let settings_dir = PathBuf::from(&cfg.newroot).join(&cfg.settings_dir);
    let mut ctx = SettingsCtx {
        cfg,
        settings_dir: settings_dir.clone(),
        boot_id,
        upper: PathBuf::new(),
        work: PathBuf::new(),
        note: String::new(),
        word: String::new(),
    };
    if cmd.settings_temporary {
        let stored = settings_dir.join(&cfg.settings_upper);
        let temp_base = PathBuf::from(format!("{}{}", cfg.newroot, cfg.settings_temporary_dir));
        ctx.upper = temp_base.join(&cfg.settings_upper);
        ctx.work = temp_base.join(&cfg.settings_work);
        for d in [&ctx.upper, &ctx.work] {
            fs::create_dir_all(d)
                .and_then(|()| fs::set_permissions(d, fs::Permissions::from_mode(0o755)))
                .map_err(|_| format!("creating {} failed", cfg.settings_temporary_dir))?;
        }
        let mut left = Vec::new();
        for file in &cfg.settings_account_files {
            let src = stored.join(file);
            if !l_exists(&src) {
                continue;
            }
            let why = if is_symlink(&stored) || is_symlink(&src) || !src.is_file() {
                Some("not a regular file")
            } else if fs::metadata(&src).map(|m| m.len()).unwrap_or(0) == 0 {
                Some("empty")
            } else if cfg.settings_account_files_with_root.contains(file)
                && !fs::read(&src)
                    .unwrap_or_default()
                    .split(|b| *b == b'\n')
                    .any(|l| l.starts_with(b"root:"))
            {
                Some("no root: line")
            } else {
                None
            };
            let mut final_why = why;
            if final_why.is_none() {
                let dst = ctx.upper.join(file);
                let copy_res: std::io::Result<()> = (|| {
                    use std::os::fd::AsRawFd;
                    use std::os::unix::fs::MetadataExt;
                    let meta = fs::metadata(&src)?;
                    let bytes = fs::read(&src)?;
                    let mut out = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .mode(0o600)
                        .open(&dst)?;
                    out.write_all(&bytes)?;
                    let fd = out.as_raw_fd();
                    if unsafe { libc::fchown(fd, meta.uid(), meta.gid()) } != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if unsafe { libc::fchmod(fd, (meta.mode() & 0o7777) as libc::mode_t) } != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                })();
                if copy_res.is_err() {
                    let _ = fs::remove_file(&dst);
                    final_why = Some("copying it failed");
                }
            }
            if let Some(w) = final_why {
                msg(&format!(
                    "WARNING: the stored /etc/{file} is left out ({w}); this boot uses the root's own /etc/{file}"
                ));
                left.push(format!("{file} ({w})"));
            }
        }
        mount_settings_overlay(&ctx)?;
        if !left.is_empty() {
            ctx.note = format!(
                "stored account files left out, the root's own are used: {}",
                left.join(", ")
            );
        }
        ctx.word = cfg.settings_temporary.clone();
        msg(&format!(
            "This boot uses the settings the root ships ({}); changes to /etc are lost at restart. The stored settings stay in /{}/{}.",
            cfg.settings_temporary_option, cfg.settings_dir, cfg.settings_upper
        ));
    } else {
        ctx.upper = settings_dir.join(&cfg.settings_upper);
        ctx.work = settings_dir.join(&cfg.settings_work);
        for d in [&ctx.upper, &ctx.work] {
            if is_symlink(d) {
                return Err(format!("{} is a link, not a folder", strip_newroot(cfg, d)));
            }
            if !d.is_dir() {
                if let Some(parent) = d.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|_| format!("creating {} failed", strip_newroot(cfg, d)))?;
                }
                fs::create_dir(d)
                    .and_then(|()| fs::set_permissions(d, fs::Permissions::from_mode(0o755)))
                    .map_err(|_| format!("creating {} failed", strip_newroot(cfg, d)))?;
            }
        }
        if let Some(reason) = apply_requests(&ctx)? {
            ctx.note = format!("{reason}; the current settings are in use");
        }
        for rel in &cfg.settings_set_aside {
            set_aside(&ctx, rel)?;
        }
        for rel in &cfg.settings_remove {
            remove_generated(&ctx, rel)?;
        }
        if !cfg.settings_hash_links.is_empty() {
            remove_hash_links(&ctx, &cfg.settings_hash_links)?;
        }
        mount_settings_overlay(&ctx)?;
        ctx.word = cfg.settings_shared.clone();
        msg(&format!(
            "Settings in /etc are shared by both roots (stored in /{}/{}).",
            cfg.settings_dir, cfg.settings_upper
        ));
    }
    Ok((ctx.word, ctx.note))
}

// ---------------------------------------------------------------------------
// Handing over to the installed system
// ---------------------------------------------------------------------------

/// Whether `init` resolves inside the root, asked of the root's own shell: a
/// root whose C library is broken fails here, where the boot can still say so
/// and go back, and not after the initramfs is gone.
fn init_resolves(newroot: &str, init: &str) -> bool {
    Command::new("/bin/busybox")
        .args(["chroot", newroot, "/bin/sh", "-c", "test -x \"$1\"", "_", init])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn ensure_stdio_null() {
    let is_closed = |fd: libc::c_int| unsafe {
        libc::fcntl(fd, libc::F_GETFD) < 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
    };
    if !(0..=2).any(is_closed) {
        return;
    }
    let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
    if null_fd < 0 {
        return;
    }
    for fd in 0..=2 {
        if is_closed(fd) {
            unsafe { libc::dup2(null_fd, fd) };
        }
    }
    if null_fd > 2 {
        unsafe { libc::close(null_fd) };
    }
}

fn canonical_dev(path: &str) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| PathBuf::from(path))
        .to_string_lossy()
        .into_owned()
}

fn mount_early_vfs() {
    let proc = mount_fs("proc", "/proc", "proc", 0, None);
    let sys = mount_fs("sysfs", "/sys", "sysfs", 0, None);
    // CONFIG_DEVTMPFS_MOUNT is for a kernel without an initramfs.
    let dev = mount_fs("devtmpfs", "/dev", "devtmpfs", 0, None);
    ensure_stdio_null();
    if fs::metadata("/dev/console").is_ok_and(|m| m.file_type().is_char_device()) {
        if let Ok(con) = OpenOptions::new().read(true).write(true).open("/dev/console") {
            // One of the three itself when the kernel left them closed.
            let fd = con.into_raw_fd();
            unsafe {
                libc::dup2(fd, 0);
                libc::dup2(fd, 1);
                libc::dup2(fd, 2);
                if fd > 2 {
                    libc::close(fd);
                }
            }
        }
    }
    // Busy: the kernel or `/init` mounted it already.
    for (what, result) in [("/proc", proc), ("/sys", sys), ("/dev", dev)] {
        if let Some(err) = result.err().filter(|e| e.raw_os_error() != Some(libc::EBUSY)) {
            msg(&format!("ERROR: mounting {what} failed: {err}"));
        }
    }
}

fn delete_old_rootfs(dir: &Path, root_dev: u64) {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != root_dev {
            continue;
        }
        if meta.is_dir() && !meta.file_type().is_symlink() {
            delete_old_rootfs(&path, root_dev);
            let _ = fs::remove_dir(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Returns only when it failed.
fn native_switch_root(newroot: &str, init_path: &str) -> std::io::Result<std::convert::Infallible> {
    use std::os::unix::fs::MetadataExt;
    let root_dev = fs::metadata("/")?.dev();
    let newroot_dev = fs::metadata(newroot)?.dev();
    // Everything on / is deleted next: only ever an initramfs.
    const RAMFS_MAGIC: i64 = 0x8584_58f6;
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    let mut fs_of_root: libc::statfs = unsafe { std::mem::zeroed() };
    let in_memory = unsafe { libc::statfs(c"/".as_ptr(), &mut fs_of_root) } == 0
        && matches!(fs_of_root.f_type as i64, RAMFS_MAGIC | TMPFS_MAGIC);
    if newroot_dev == root_dev || !in_memory {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    delete_old_rootfs(Path::new("/"), root_dev);
    std::env::set_current_dir(newroot)?;
    mount_fs(".", "/", "", libc::MS_MOVE, None)?;
    let c_dot = c".";
    if unsafe { libc::chroot(c_dot.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    std::env::set_current_dir("/")?;
    let mut init = Command::new(init_path);
    // The system inherits what process 1 has; these were for this program.
    for (key, _) in std::env::vars_os().filter(|(key, _)| key.as_bytes().starts_with(b"RECINIT_")) {
        init.env_remove(key);
    }
    Err(init.exec())
}

/// # Safety
/// The C runtime calls it, with its own arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(argc: libc::c_int, argv: *const *const libc::c_char) -> libc::c_int {
    let asked = (argc > 1).then(|| unsafe { CStr::from_ptr(*argv.add(1)) });
    if asked == Some(c"--version") {
        println!("recinit-boot {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    if unsafe { libc::getpid() } != 1 {
        eprintln!("recinit-boot: starts an installed system as process 1 of its initramfs; it does nothing on a running one");
        return 2;
    }
    std::panic::set_hook(Box::new(|panic| {
        say(&format!("ERROR: recinit-boot failed: {panic}"));
        let option = env_str("RECINIT_FAIL_REBOOT_OPTION", "rd.emergency=reboot");
        let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        stop_here(cmdline.split_whitespace().any(|word| word == option))
    }));
    boot()
}

fn boot() -> ! {
    ensure_stdio_null();
    mount_early_vfs();
    let cfg = Config::from_env();
    msg(&cfg.boot_banner);
    let mut cmd = parse_cmdline(&cfg);

    if cmd.root.is_empty() {
        fail(&cfg, &cmd, "no root= on the kernel command line");
    }
    if cmd.immutable && format!(",{},", cmd.root_flags).contains(",rw,") {
        fail(&cfg, &cmd, "a locked A/B root cannot use rootflags=rw");
    }

    if uname_release() != cfg.kernel_release {
        fail(&cfg, &cmd, "Kernel and initramfs releases differ");
    }

    // Console keymap for passphrase prompt.
    let mut layout = "us".to_string();
    if let Some(km) = cmd.keymap.clone() {
        let bmap = format!("/usr/share/recinit/kmaps/{km}.bmap");
        if !Path::new(&bmap).is_file() {
            say(&format!(
                "WARNING: the console keymap {km} is not in the initramfs; using the US layout."
            ));
        } else if load_keymap(&km) {
            layout = km;
        } else {
            say(&format!(
                "WARNING: the console keymap {km} could not be loaded; using the US layout."
            ));
        }
    }

    // Enforce signed kernel modules and disable kexec, each unless the start
    // options say otherwise.
    if cmd.sig_enforce_off {
        msg("Module signature checks are off (module.sig_enforce=0 on the command line).");
    } else if fs::write("/sys/module/module/parameters/sig_enforce", "1\n").is_err() {
        say("WARNING: could not turn on module signature checks: unsigned kernel modules will load.");
    }
    if !cmd.kexec_left_on
        && Path::new("/proc/sys/kernel/kexec_load_disabled").exists()
        && fs::write("/proc/sys/kernel/kexec_load_disabled", "1\n").is_err()
    {
        say("WARNING: could not turn off kexec: root can start another kernel without a reboot.");
    }

    // Load storage & filesystem modules via direct finit_module(2).
    load_modules(&cfg, &cfg.boot_modules);

    // Find the root device natively (no blkid forks, 10->50ms backoff).
    let (mut dev, mut devs) = if cmd.root.starts_with("PARTUUID=")
        || cmd.root.starts_with("UUID=")
        || cmd.root.starts_with("LABEL=")
    {
        msg(&format!("Searching for the root device {}...", cmd.root));
        wait_for_tag(
            &cfg,
            &cmd,
            &cmd.root,
            &format!(
                "No device matches root={} after {}s",
                cmd.root, cfg.media_deadline_secs
            ),
        )
    } else if cmd.root.starts_with("/dev/") {
        let deadline = Instant::now() + Duration::from_secs(cfg.media_deadline_secs);
        let mut backoff_ms = 10u64;
        while !is_block_device(Path::new(&cmd.root)) {
            if Instant::now() >= deadline {
                fail(
                    &cfg,
                    &cmd,
                    &format!("{} does not appear after {}s", cmd.root, cfg.media_deadline_secs),
                );
            }
            std::thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = (backoff_ms * 2).min(50);
        }
        (cmd.root.clone(), scan_block_devices(false))
    } else {
        fail(
            &cfg,
            &cmd,
            &format!(
                "unsupported root={} (PARTUUID=, UUID=, LABEL= or /dev/...)",
                cmd.root
            ),
        );
    };
    msg(&format!("Root device: {dev}"));

    // Unlock encrypted root if LUKS2 (reuse scan_block_devices probe when available).
    let mut root_info = match devs.iter().find(|d| d.path == dev && d.fstype.is_some()) {
        Some(d) => (d.fstype.clone(), d.uuid.clone(), d.label.clone(), d.ext4_clean),
        None => probe_fs(&dev),
    };
    if root_info.0.as_deref() == Some("crypto_LUKS") {
        let partuuid = devs
            .iter()
            .find(|d| d.path == dev)
            .and_then(|d| d.partuuid.clone())
            .or_else(|| blkid_value(&dev, "PARTUUID"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let name = format!("luks-{partuuid}");
        if let Err(not_given) = open_luks_prompt(&cfg, &dev, &name, "The root partition", &layout) {
            if not_given {
                // No shell for someone who does not know the passphrase.
                say(&format!(
                    "ERROR: The root partition was not unlocked: restarting. From the live medium, 'cryptsetup open {dev} root' accepts the passphrase or the recovery key."
                ));
                stop_here(true);
            }
            fail(
                &cfg,
                &cmd,
                &format!(
                    "The root partition could not be unlocked. Reboot to try again; from the live medium, 'cryptsetup open {dev} root' accepts the passphrase or the recovery key."
                ),
            );
        }
        dev = format!("/dev/mapper/{name}");
        devs = scan_block_devices(false);
        root_info = probe_fs(&dev);
    }

    if cmd.root_fstype.is_empty() {
        cmd.root_fstype = root_info.0.clone().unwrap_or_default();
    }
    let root_clean = root_info.3;
    if cmd.immutable && set_blk_ro(&dev, false).is_err() {
        fail(&cfg, &cmd, "Enabling unmounted root filesystem checks failed");
    }
    let check_root = |clean: bool| {
        let rc = check_ext4(&dev, clean, None);
        if !(0..=3).contains(&rc) {
            fail(
                &cfg,
                &cmd,
                &format!(
                    "fsck of {dev} failed (e2fsck exit {rc}); the filesystem needs a manual repair"
                ),
            );
        }
    };
    match cmd.root_fstype.as_str() {
        fstype if is_ext(fstype) => check_root(root_clean),
        "" => fail(&cfg, &cmd, &format!("cannot tell the filesystem type of {dev}")),
        other => msg(&format!("No fsck for {other}; mounting {dev} unchecked.")),
    }

    let root_mounted = repair_modes(&cfg, &dev, &cmd.root_fstype, &cmd.root_flags);
    if cmd.immutable && set_blk_ro(&dev, true).is_err() {
        fail(&cfg, &cmd, "Locking the booted root device failed");
    }
    if !root_mounted {
        let opts = if cmd.root_flags.is_empty() {
            "ro".to_string()
        } else {
            format!("ro,{}", cmd.root_flags)
        };
        let (flags, data) = parse_mount_flags(&opts);
        let data_opt = (!data.is_empty()).then_some(data.as_str());
        let mount_root =
            || mount_fs(&dev, &cfg.newroot, &cmd.root_fstype, flags | libc::MS_RDONLY, data_opt).is_ok();
        let mut mounted = mount_root();
        if !mounted && root_clean && is_ext(&cmd.root_fstype) {
            // Its mark says clean, but the kernel refuses it: check it after all.
            if cmd.immutable && set_blk_ro(&dev, false).is_err() {
                fail(&cfg, &cmd, "Enabling unmounted root filesystem checks failed");
            }
            check_root(false);
            if cmd.immutable && set_blk_ro(&dev, true).is_err() {
                fail(&cfg, &cmd, "Locking the booted root device failed");
            }
            mounted = mount_root();
        }
        if !mounted {
            fail(
                &cfg,
                &cmd,
                &format!(
                    "Mounting {dev} ({}) at {} failed",
                    cmd.root_fstype, cfg.newroot
                ),
            );
        }
    }

    if cmd.immutable {
        let marker_path = format!("{}/{}", cfg.newroot, cfg.immutable_config);
        let marker = fs::read_to_string(&marker_path)
            .unwrap_or_else(|_| fail(&cfg, &cmd, "The A/B root has no slot marker"));
        let mut parts = marker.lines().next().unwrap_or("").split_whitespace();
        let slot = parts.next().unwrap_or("");
        let state = parts.next().unwrap_or("");
        let other = parts.next().unwrap_or("");
        let extra = parts.next();
        if slot != "A" && slot != "B" {
            fail(&cfg, &cmd, "Invalid slot in the slot marker");
        }
        let state_uuid = state.strip_prefix("PARTUUID=").unwrap_or("");
        if state_uuid.is_empty()
            || !state_uuid
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            fail(&cfg, &cmd, "Invalid /var partition");
        }
        if extra.is_some() {
            fail(&cfg, &cmd, "Invalid slot marker");
        }

        let (mut state_dev, state_devs) =
            if let Some(found) = find_device_native(&cfg, &cmd, state, &devs, true) {
                (found, devs.clone())
            } else {
                wait_for_tag(&cfg, &cmd, state, &format!("The /var partition {state} did not appear"))
            };
        devs = state_devs;

        if canonical_dev(&state_dev) == canonical_dev(&dev) {
            fail(
                &cfg,
                &cmd,
                "The locked root and the writable /var are the same partition",
            );
        }

        let disk_key = format!("{}/usr/lib/recab/disk.key", cfg.newroot);
        let mut state_info = probe_fs(&state_dev);
        if state_info.0.as_deref() == Some("crypto_LUKS") {
            let partuuid = devs
                .iter()
                .find(|d| d.path == state_dev)
                .and_then(|d| d.partuuid.clone())
                .or_else(|| blkid_value(&state_dev, "PARTUUID"))
                .unwrap_or_default()
                .to_ascii_lowercase();
            let sname = format!("luks-{partuuid}");
            if !open_luks_key(&state_dev, &sname, &disk_key) {
                say("The /var partition does not accept this root's disk key; type the passphrase.");
                if let Err(not_given) = open_luks_prompt(&cfg, &state_dev, &sname, "The /var partition", &layout) {
                    if not_given {
                        // No shell for someone who does not know the passphrase.
                        say(&format!(
                            "ERROR: The /var partition was not unlocked: restarting. From the live medium, 'cryptsetup open {state_dev} var' accepts the passphrase or the recovery key."
                        ));
                        stop_here(true);
                    }
                    fail(
                        &cfg,
                        &cmd,
                        &format!(
                            "The /var partition could not be unlocked. Reboot to try again; from the live medium, 'cryptsetup open {state_dev} var' accepts the passphrase or the recovery key."
                        ),
                    );
                }
            }
            state_dev = format!("/dev/mapper/{sname}");
            state_info = probe_fs(&state_dev);
        }

        if state_info.0.as_deref() != Some("ext4") {
            fail(&cfg, &cmd, "The /var partition is not ext4");
        }
        let s_rc = check_ext4(&state_dev, state_info.3, None);
        if !(0..=3).contains(&s_rc) {
            fail(&cfg, &cmd, "The /var partition needs a manual filesystem repair");
        }
        let var_dst = format!("{}/var", cfg.newroot);
        let mount_var = || mount_fs(&state_dev, &var_dst, "ext4", 0, None).is_ok();
        // A mount that fails although the superblock says clean gets the check.
        let mounted = mount_var()
            || (state_info.3 && (0..=3).contains(&e2fsck(&state_dev, None)) && mount_var());
        if !mounted {
            fail(&cfg, &cmd, "Mounting the writable /var failed");
        }

        let roothome = PathBuf::from(&var_dst).join("roothome");
        if !roothome.is_dir() {
            let staging = PathBuf::from(&var_dst).join(".recab-roothome");
            if l_exists(&staging) && fs::remove_dir_all(&staging).is_err() {
                fail(&cfg, &cmd, "Clearing an interrupted root-home copy failed");
            }
            if copy_all(&PathBuf::from(&cfg.newroot).join("root"), &staging).is_err() {
                fail(&cfg, &cmd, "Preserving root's home failed");
            }
            // On disk before the folder appears: it is never copied again.
            let _ = sync_filesystem(Path::new(&var_dst));
            if fs::rename(&staging, &roothome).is_err() {
                fail(&cfg, &cmd, "Publishing root's home failed");
            }
        }
        let var_home = format!("{var_dst}/home");
        if fs::create_dir_all(&var_home).is_err() {
            fail(&cfg, &cmd, "Preparing shared homes failed");
        }
        let new_home = format!("{}/home", cfg.newroot);
        if !is_symlink(Path::new(&new_home))
            && mount_fs(&var_home, &new_home, "", libc::MS_BIND, None).is_err()
        {
            fail(&cfg, &cmd, "Mounting shared homes failed");
        }
        let new_root_home = format!("{}/root", cfg.newroot);
        if mount_fs(&roothome.to_string_lossy(), &new_root_home, "", libc::MS_BIND, None).is_err() {
            fail(&cfg, &cmd, "Mounting root's home failed");
        }
        if mount_fs(
            "tmpfs",
            &format!("{}/run", cfg.newroot),
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        )
        .is_err()
        {
            fail(&cfg, &cmd, "Mounting /run failed");
        }
        if mount_fs(
            "tmpfs",
            &format!("{}/tmp", cfg.newroot),
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=1777"),
        )
        .is_err()
        {
            fail(&cfg, &cmd, "Mounting /tmp failed");
        }
        msg(&format!(
            "Root {slot} is locked (read-only); user data uses the writable /var."
        ));

        match settings_mount(&cfg, &cmd) {
            Ok((word, note)) => write_settings_state(&cfg, &word, &note),
            Err(reason) => {
                msg(&format!(
                    "WARNING: settings in /etc are locked: {reason}. /etc is the root's own, read-only; the stored settings in /{} are not used at this boot.",
                    cfg.settings_dir
                ));
                write_settings_state(&cfg, &cfg.settings_locked, &reason);
            }
        }

        // Other root: unlocked read-write at /run/recab/other. Never fatal.
        let other_uuid = other.strip_prefix("PARTUUID=").unwrap_or("");
        let mut other_dev = if other_uuid.is_empty()
            || !other_uuid
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            msg("WARNING: the slot marker names no valid other root");
            None
        } else {
            find_device_native(&cfg, &cmd, other, &devs, false).or_else(|| {
                // On another disk it may have appeared since.
                find_device_native(&cfg, &cmd, other, &scan_block_devices(false), false)
            })
        };
        if let Some(ref od) = other_dev {
            if canonical_dev(od) == canonical_dev(&dev) {
                msg("WARNING: the other root is the booted root; not mounting it");
                other_dev = None;
            }
        }
        let mut other_clean = false;
        if let Some(od) = other_dev.clone() {
            let info = probe_fs(&od);
            if info.0.as_deref() == Some("crypto_LUKS") {
                let pu = devs
                    .iter()
                    .find(|d| d.path == od)
                    .and_then(|d| d.partuuid.clone())
                    .or_else(|| blkid_value(&od, "PARTUUID"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let oname = format!("luks-{pu}");
                if open_luks_key(&od, &oname, &disk_key) {
                    let mapped = format!("/dev/mapper/{oname}");
                    other_clean = probe_fs(&mapped).3;
                    other_dev = Some(mapped);
                } else {
                    msg(&format!(
                        "WARNING: the other root {od} does not accept this root's disk key; not mounting it"
                    ));
                    other_dev = None;
                }
            } else {
                other_clean = info.3;
            }
        }
        if let Some(od) = other_dev {
            if set_blk_ro(&od, false).is_err() {
                msg(&format!("WARNING: making the other root {od} writable failed"));
            }
            let rc = check_ext4(&od, other_clean, Some(cfg.other_fsck_secs));
            if rc == 124 || rc == 137 {
                msg(&format!(
                    "WARNING: checking the other root {od} took over {}s; not mounting it",
                    cfg.other_fsck_secs
                ));
            } else if !(0..=3).contains(&rc) {
                msg(&format!(
                    "WARNING: the other root {od} needs a filesystem repair (e2fsck exit {rc}); not mounting it"
                ));
            } else {
                let other_mnt = format!("{}/run/recab/other", cfg.newroot);
                let flags = libc::MS_NOSUID | libc::MS_NODEV;
                let mount_other = || mount_fs(&od, &other_mnt, "ext4", flags, None).is_ok();
                if fs::create_dir_all(&other_mnt).is_ok()
                    && (mount_other()
                        || (other_clean
                            && (0..=3).contains(&e2fsck(&od, Some(cfg.other_fsck_secs)))
                            && mount_other()))
                {
                    msg(&format!("The other root {od} is unlocked at /run/recab/other."));
                } else {
                    msg(&format!("WARNING: mounting the other root {od} failed"));
                }
            }
        } else if !other.is_empty() {
            msg(&format!(
                "WARNING: the other root {other} was not found; not mounting it"
            ));
        }
    }

    if !init_resolves(&cfg.newroot, &cfg.switch_root_init) {
        fail(
            &cfg,
            &cmd,
            &format!(
                "{} in the root filesystem does not resolve to an executable",
                cfg.switch_root_init
            ),
        );
    }

    for sub in ["dev", "proc", "sys"] {
        let src = format!("/{sub}");
        let dst = format!("{}/{sub}", cfg.newroot);
        if mount_fs(&src, &dst, "", libc::MS_MOVE, None).is_err() {
            fail(&cfg, &cmd, &format!("Moving /{sub} into the root failed"));
        }
    }

    msg("Switching root...");
    let Err(err) = native_switch_root(&cfg.newroot, &cfg.switch_root_init);
    fail(&cfg, &cmd, &format!("switch_root failed: {err}"));
}
