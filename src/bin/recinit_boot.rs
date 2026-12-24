//! recinit-boot: native static-musl replacement for the busybox shell /init.
//!
//! Uses only `std` + `libc` so the static musl binary stays small and fast.
//! Preserves every contract, log line, warning, error message, and security
//! invariant of `tools/recinit/templates/init_installed.template`.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const BLKROSET: libc::c_ulong = 0x125d;
const EXT2_SUPER_MAGIC: u16 = 0xEF53;
const EXT2_VALID_FS: u16 = 0x0001;
const EXT2_ERROR_FS: u16 = 0x0002;
const EXT3_FEATURE_INCOMPAT_RECOVER: u32 = 0x0004;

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
        // Read `# recab-kernel-release=...` directly from /init if present so
        // tests that patch /init's header (e.g. ab-bad-boot-files) are honored.
        let init_release = fs::read_to_string("/init").ok().and_then(|text| {
            text.lines()
                .find_map(|l| l.strip_prefix("# recab-kernel-release="))
                .map(|s| s.trim().to_string())
        });
        Self {
            kernel_release: init_release
                .unwrap_or_else(|| env_str("RECINIT_KERNEL_RELEASE", "")),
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

fn msg(text: &str) {
    static KMSG: OnceLock<Mutex<Option<File>>> = OnceLock::new();
    let line = format!("initramfs: {text}\n");
    let cell = KMSG.get_or_init(|| {
        Mutex::new(OpenOptions::new().write(true).open("/dev/kmsg").ok())
    });
    if let Ok(mut guard) = cell.lock() {
        if let Some(f) = guard.as_mut() {
            if f.write_all(line.as_bytes()).is_ok() {
                return;
            }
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
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
        }
    }
    if cmd.immutable {
        say("If this root was just updated or picked once, switch the computer off and on: the boot default starts.");
        say("To start the other root, restart and pick it in the boot menu. To repair this root, start the other root and run 'recab copy'.");
    }
    say("Dropping to an emergency shell. Leaving it stops the machine.");
    let err = Command::new("/bin/busybox").arg("sh").exec();
    eprintln!("initramfs: exec shell failed: {err}");
    std::process::exit(1);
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

fn format_guid_le(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0],
        b[5], b[4],
        b[7], b[6],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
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

fn read_gpt_partuuids(disk_path: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(mut f) = File::open(disk_path) else {
        return map;
    };
    let mut lba1 = [0u8; 512];
    let mut sector_size = 0u64;
    for candidate in [512u64, 4096u64] {
        if f.seek(SeekFrom::Start(candidate)).is_err() || f.read_exact(&mut lba1).is_err() {
            continue;
        }
        if &lba1[0..8] == b"EFI PART" {
            sector_size = candidate;
            break;
        }
    }
    if sector_size == 0 {
        return map;
    }
    let part_entry_lba = u64::from_le_bytes(lba1[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(lba1[80..84].try_into().unwrap()).min(256);
    let entry_size = u32::from_le_bytes(lba1[84..88].try_into().unwrap()) as usize;
    if !(128..=4096).contains(&entry_size) {
        return map;
    }
    let total = (num_entries as usize) * entry_size;
    let mut buf = vec![0u8; total];
    if f.seek(SeekFrom::Start(part_entry_lba * sector_size)).is_err() || f.read_exact(&mut buf).is_err() {
        return map;
    }
    for i in 0..num_entries {
        let off = (i as usize) * entry_size;
        let type_guid = &buf[off..off + 16];
        if type_guid.iter().all(|&b| b == 0) {
            continue;
        }
        let unique_guid = &buf[off + 16..off + 32];
        map.insert(i + 1, format_guid_le(unique_guid));
    }
    map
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
        let clean = (state & EXT2_VALID_FS) != 0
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
        .args(["-c", "/dev/null", "-o", "export", dev_path])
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
        .args(["-c", "/dev/null", "-o", "value", "-s", tag, dev_path])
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
    let mut gpt_cache: HashMap<String, HashMap<u32, String>> = HashMap::new();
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
            format!("/dev/{name}")
        };
        if !is_block_device(Path::new(&dev_path)) {
            continue;
        }

        let part_num = fs::read_to_string(sys_dir.join("partition"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        // Skip whole disks that hold partitions: avoids probing them or spawning blkid.
        if part_num.is_none() && !sys_dir.join("dm/name").exists() && has_partitions(&sys_dir) {
            continue;
        }
        let partuuid = if let Some(pnum) = part_num {
            let parent = fs::canonicalize(&sys_dir)
                .ok()
                .and_then(|p| p.parent().and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned())));
            let from_gpt = if let Some(parent_name) = parent {
                let parent_dev = format!("/dev/{parent_name}");
                let table = gpt_cache
                    .entry(parent_dev.clone())
                    .or_insert_with(|| read_gpt_partuuids(&parent_dev));
                table.get(&pnum).cloned()
            } else {
                None
            };
            from_gpt.or_else(|| blkid_value(&dev_path, "PARTUUID").map(|s| s.to_ascii_lowercase()))
        } else {
            None
        };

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

/// Skip `e2fsck -p` when ext4 superblock is clean; otherwise run bounded
/// `e2fsck -p` with timeout `secs` and return exit code (124 on timeout).
fn check_ext4_with_state(dev_path: &str, already_clean: bool, secs: u64) -> i32 {
    if already_clean {
        return 0;
    }
    let mut child = match Command::new("/usr/sbin/e2fsck")
        .args(["-p", dev_path])
        .stdin(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return -1,
    };
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut backoff_ms = 5u64;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(-1),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return 124;
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
            Err(_) => return -1,
        }
    }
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
        .args(["open", "--key-slot", "2", "--key-file", keyfile, dev, name])
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Default)]
struct UnlockState {
    opened_by: Option<String>,
    refused: bool,
}

fn open_luks_prompt(cfg: &Config, dev: &str, name: &str, label: &str, initial_layout: &str) -> bool {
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
    let _ = fs::remove_dir_all("/run/unlock");
    let _ = fs::create_dir_all("/run/unlock");

    let notify = Arc::new((Mutex::new(UnlockState::default()), Condvar::new()));
    let mut handles = Vec::new();
    for con in consoles.clone() {
        let dev = dev.to_string();
        let name = name.to_string();
        let label = label.to_string();
        let main_c = main_con.clone();
        let init_layout = initial_layout.to_string();
        let notify = Arc::clone(&notify);
        handles.push(std::thread::spawn(move || {
            ask_passphrase(&con, &main_c, &dev, &name, &label, &init_layout, &notify);
        }));
    }

    let (lock, cvar) = &*notify;
    let opened_by = {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.opened_by.is_none() && !guard.refused {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.opened_by.clone()
    };

    // Kill any cryptsetup still waiting on the losing consoles.
    for con in &consoles {
        if let Ok(pid_txt) = fs::read_to_string(format!("/run/unlock/{con}")) {
            if let Ok(pid) = pid_txt.trim().parse::<libc::pid_t>() {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
    }
    if let Some(ref winner) = opened_by {
        for con in &consoles {
            if con != winner {
                if let Ok(mut f) = OpenOptions::new().write(true).open(format!("/dev/{con}")) {
                    let _ = writeln!(f, "{label} was unlocked on another console.");
                }
            }
        }
    }
    if !saved_printk.is_empty() {
        let _ = fs::write("/proc/sys/kernel/printk", saved_printk);
    }
    opened_by.is_some()
}

fn ask_passphrase(
    con: &str,
    main_con: &str,
    dev: &str,
    name: &str,
    label: &str,
    initial_layout: &str,
    notify: &Arc<(Mutex<UnlockState>, Condvar)>,
) {
    let is_done = || {
        notify
            .0
            .lock()
            .map(|g| g.opened_by.is_some() || g.refused)
            .unwrap_or(true)
    };
    let tty_path = format!("/dev/{con}");
    let Ok(mut tty_out) = OpenOptions::new().write(true).open(&tty_path) else {
        return;
    };
    let mut layout = initial_layout.to_string();
    let _ = writeln!(tty_out);
    let _ = writeln!(
        tty_out,
        "{label} is encrypted. Type its passphrase or the recovery key and press Enter."
    );
    let _ = writeln!(
        tty_out,
        "Nothing shows while you type; opening it takes a few seconds."
    );
    for try_no in 1..=6 {
        if is_done() {
            return;
        }
        if con != "tty0" {
            let _ = writeln!(tty_out, "Try {try_no} of 6.");
        } else if try_no == 1 || initial_layout == "us" {
            let _ = writeln!(tty_out, "Try {try_no} of 6. Keyboard layout: {layout}");
        } else {
            let _ = writeln!(
                tty_out,
                "Try {try_no} of 6. Keyboard layout now: {layout}. Type the same keys again: the passphrase may have been set with this layout."
            );
        }
        let Ok(tty_in) = OpenOptions::new().read(true).open(&tty_path) else {
            return;
        };
        let Ok(tty_e) = OpenOptions::new().write(true).open(&tty_path) else {
            return;
        };
        let Ok(tty_o) = OpenOptions::new().write(true).open(&tty_path) else {
            return;
        };
        let mut child: Child = match Command::new("/usr/sbin/cryptsetup")
            .env("DM_DISABLE_UDEV", "1")
            .args(["open", "--tries", "1", dev, name])
            .stdin(Stdio::from(tty_in))
            .stdout(Stdio::from(tty_o))
            .stderr(Stdio::from(tty_e))
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return,
        };
        let pid_file = format!("/run/unlock/{con}");
        let _ = fs::write(&pid_file, format!("{}\n", child.id()));
        let rc = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let _ = fs::remove_file(&pid_file);
        match rc {
            0 => {
                let _ = writeln!(tty_out, "{label} is unlocked; the system starts.");
                if let Ok(mut g) = notify.0.lock() {
                    g.opened_by = Some(con.to_string());
                    notify.1.notify_all();
                }
                return;
            }
            2 => {}
            1 => return,
            _ => {
                let _ = writeln!(tty_out, "cryptsetup could not open {dev} (exit {rc}).");
                break;
            }
        }
        if con == "tty0" && initial_layout != "us" {
            layout = if layout == "us" {
                initial_layout.to_string()
            } else {
                "us".to_string()
            };
            if !load_keymap(&layout) {
                let _ = writeln!(
                    tty_out,
                    "WARNING: the keyboard layout {layout} could not be loaded."
                );
            }
        }
    }
    let _ = writeln!(
        tty_out,
        "{label} was not unlocked. Switch the computer off and on to try again."
    );
    if con == "tty0" || con == main_con {
        if let Ok(mut g) = notify.0.lock() {
            g.refused = true;
            notify.1.notify_all();
        }
    }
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
            let opts = if root_flags.is_empty() {
                "remount,ro".to_string()
            } else {
                format!("{root_flags},remount,ro")
            };
            let (flags, data) = parse_mount_flags(&opts);
            if mount_fs(dev, &cfg.newroot, fstype, flags | libc::MS_REMOUNT | libc::MS_RDONLY, Some(&data)).is_err() {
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

fn remove_hash_links(ctx: &SettingsCtx<'_>, rel: &str) -> Result<(), String> {
    let dir = ctx.upper.join(rel);
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return Ok(());
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Ok(());
    }
    if !inside_upper(&ctx.upper, &format!("{rel}/x")) {
        return Ok(());
    }
    let mut count = 0u32;
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        if !is_hash_link_name(&name) {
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
            "Removed {count} trust store hash links from /etc/{rel} in the stored settings; they come from the root."
        ));
    }
    Ok(())
}

fn restore_saved(ctx: &SettingsCtx<'_>, name: &str) -> Result<(), String> {
    let number = name
        .strip_prefix(&ctx.cfg.settings_saved_prefix)
        .or_else(|| name.strip_prefix(&ctx.cfg.settings_save_point_prefix))
        .unwrap_or("");
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        msg(&format!(
            "WARNING: ignoring the settings request 'restore {name}': not {}<serial> or {}<UTC time>",
            ctx.cfg.settings_saved_prefix, ctx.cfg.settings_save_point_prefix
        ));
        return Ok(());
    }
    let saved = ctx.settings_dir.join(name);
    if is_symlink(&saved) || !saved.is_dir() {
        msg(&format!(
            "WARNING: ignoring the settings request 'restore {name}': {} does not exist",
            strip_newroot(ctx.cfg, &saved)
        ));
        return Ok(());
    }
    let base = ctx.settings_dir.join(&ctx.cfg.settings_set_aside_dir).join(&ctx.boot_id);
    if fs::create_dir_all(&base).is_err() {
        return Err(format!(
            "there is no free place in {} for the current settings, so {name} cannot be restored",
            strip_newroot(ctx.cfg, &base)
        ));
    }
    let Some(aside) = aside_name(ctx.cfg, &base, &ctx.cfg.settings_upper) else {
        return Err(format!(
            "there is no free place in {} for the current settings, so {name} cannot be restored",
            strip_newroot(ctx.cfg, &base)
        ));
    };
    let away = base.join(&aside);
    list_moved(ctx.cfg, &base, &aside);
    if fs::rename(&ctx.upper, &away).is_err() {
        unlist_moved(ctx.cfg, &base);
        return Err(format!(
            "moving the current settings aside to restore {name} failed"
        ));
    }
    let mk_res = fs::create_dir(&ctx.upper).and_then(|()| fs::set_permissions(&ctx.upper, fs::Permissions::from_mode(0o755)));
    let cp_res = mk_res
        .map_err(|e| e.to_string())
        .and_then(|()| copy_all(&saved.join("."), &ctx.upper));
    if cp_res.is_err() {
        let _ = fs::remove_dir_all(&ctx.upper);
        if fs::rename(&away, &ctx.upper).is_ok() {
            unlist_moved(ctx.cfg, &base);
        } else {
            msg(&format!(
                "WARNING: moving the current settings back from {} failed",
                strip_newroot(ctx.cfg, &away)
            ));
        }
        return Err(format!("copying {name} into place failed"));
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
    Ok(())
}

fn apply_requests(ctx: &SettingsCtx<'_>) -> Result<(), String> {
    let file = ctx.settings_dir.join(&ctx.cfg.settings_requests);
    if !l_exists(&file) {
        return Ok(());
    }
    if is_symlink(&file) || !file.is_file() {
        msg(&format!(
            "WARNING: {} is not a regular file; ignoring and removing it",
            strip_newroot(ctx.cfg, &file)
        ));
        let _ = fs::remove_file(&file).or_else(|_| fs::remove_dir_all(&file));
        return Ok(());
    }
    let text = fs::read_to_string(&file).unwrap_or_default();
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
    if !restore.is_empty() {
        restore_saved(ctx, &restore)
            .map_err(|e| format!("{e} (the requests stay for the next boot)"))?;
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
    if fs::remove_file(&file).is_err() {
        msg(&format!(
            "WARNING: removing {} failed; its requests run again at the next boot",
            strip_newroot(ctx.cfg, &file)
        ));
    }
    Ok(())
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
                && !fs::read_to_string(&src)
                    .unwrap_or_default()
                    .lines()
                    .any(|l| l.starts_with("root:"))
            {
                Some("no root: line")
            } else {
                None
            };
            let mut final_why = why;
            if final_why.is_none() {
                let dst = ctx.upper.join(file);
                if fs::copy(&src, &dst).is_err() {
                    let _ = fs::remove_file(&dst);
                    final_why = Some("copying it failed");
                } else if let Ok(meta) = fs::metadata(&src) {
                    let _ = fs::set_permissions(&dst, meta.permissions());
                    unsafe {
                        use std::os::unix::fs::MetadataExt;
                        let c_dst = CString::new(dst.as_os_str().as_bytes()).unwrap();
                        libc::chown(c_dst.as_ptr(), meta.uid(), meta.gid());
                    }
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
        apply_requests(&ctx)?;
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
// Init resolvability check inside NEWROOT (no symlink escape)
// ---------------------------------------------------------------------------

fn init_is_executable(newroot: &Path, init_path: &str) -> bool {
    let mut current = init_path.trim_start_matches('/').to_string();
    for _ in 0..16 {
        let mut norm = PathBuf::new();
        for c in Path::new(&current).components() {
            match c {
                Component::Normal(n) => norm.push(n),
                Component::ParentDir => {
                    norm.pop();
                }
                _ => {}
            }
        }
        let full = newroot.join(&norm);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            let Ok(target) = fs::read_link(&full) else {
                return false;
            };
            if target.is_absolute() {
                current = target.to_string_lossy().trim_start_matches('/').to_string();
            } else if let Some(parent) = norm.parent() {
                current = parent.join(target).to_string_lossy().into_owned();
            } else {
                current = target.to_string_lossy().into_owned();
            }
            continue;
        }
        return meta.is_file() && (meta.permissions().mode() & 0o111 != 0);
    }
    false
}

fn canonical_dev(path: &str) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| PathBuf::from(path))
        .to_string_lossy()
        .into_owned()
}

fn mount_early_vfs() {
    let _ = mount_fs("proc", "/proc", "proc", 0, None);
    let _ = mount_fs("sysfs", "/sys", "sysfs", 0, None);
    // Skip devtmpfs mount if CONFIG_DEVTMPFS_MOUNT=y already mounted it.
    if !Path::new("/dev/null").exists() {
        let _ = mount_fs("devtmpfs", "/dev", "devtmpfs", 0, None);
    }
    if fs::metadata("/dev/console").is_ok_and(|m| m.file_type().is_char_device()) {
        if let Ok(con) = OpenOptions::new().read(true).write(true).open("/dev/console") {
            let fd = con.as_raw_fd();
            unsafe {
                libc::dup2(fd, 0);
                libc::dup2(fd, 1);
                libc::dup2(fd, 2);
            }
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

fn native_switch_root(newroot: &str, init_path: &str) -> Result<(), std::io::Error> {
    use std::os::unix::fs::MetadataExt;
    let root_dev = fs::metadata("/")?.dev();
    let newroot_dev = fs::metadata(newroot)?.dev();
    if newroot_dev == root_dev {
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
    Err(Command::new(init_path).exec())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("recinit-boot {}", env!("CARGO_PKG_VERSION"));
        return;
    }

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

    // Enforce signed kernel modules and disable kexec unless explicitly off.
    if cmd.sig_enforce_off {
        msg("Module signature checks are off (module.sig_enforce=0 on the command line).");
    } else {
        if fs::write("/sys/module/module/parameters/sig_enforce", "1\n").is_err() {
            msg("WARNING: could not turn on module signature checks: unsigned kernel modules will load.");
        }
        if Path::new("/proc/sys/kernel/kexec_load_disabled").exists()
            && fs::write("/proc/sys/kernel/kexec_load_disabled", "1\n").is_err()
        {
            msg("WARNING: could not turn off kexec: root can start another kernel without a reboot.");
        }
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
        if !open_luks_prompt(&cfg, &dev, &name, "The root partition", &layout) {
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
    if cmd.immutable && !root_clean && set_blk_ro(&dev, false).is_err() {
        fail(&cfg, &cmd, "Enabling unmounted root filesystem checks failed");
    }
    match cmd.root_fstype.as_str() {
        "ext2" | "ext3" | "ext4" => {
            let rc = check_ext4_with_state(&dev, root_clean, 60);
            if !(0..=3).contains(&rc) {
                fail(
                    &cfg,
                    &cmd,
                    &format!(
                        "fsck of {dev} failed (e2fsck exit {rc}); the filesystem needs a manual repair"
                    ),
                );
            }
        }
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
        if mount_fs(&dev, &cfg.newroot, &cmd.root_fstype, flags | libc::MS_RDONLY, data_opt).is_err()
        {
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
        let mut parts = marker.split_whitespace();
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
                if !open_luks_prompt(&cfg, &state_dev, &sname, "The /var partition", &layout) {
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
        let s_rc = check_ext4_with_state(&state_dev, state_info.3, 60);
        if !(0..=3).contains(&s_rc) {
            fail(&cfg, &cmd, "The /var partition needs a manual filesystem repair");
        }
        let var_dst = format!("{}/var", cfg.newroot);
        if mount_fs(&state_dev, &var_dst, "ext4", 0, None).is_err() {
            fail(&cfg, &cmd, "Mounting the writable /var failed");
        }

        let roothome = PathBuf::from(&var_dst).join("roothome");
        if !roothome.is_dir() {
            let staging = PathBuf::from(&var_dst).join(".recab-roothome");
            let _ = fs::remove_dir_all(&staging);
            if copy_all(&PathBuf::from(&cfg.newroot).join("root"), &staging).is_err() {
                fail(&cfg, &cmd, "Preserving root's home failed");
            }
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
            find_device_native(&cfg, &cmd, other, &devs, false)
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
            if !other_clean && set_blk_ro(&od, false).is_err() {
                msg(&format!("WARNING: making the other root {od} writable failed"));
            }
            let rc = check_ext4_with_state(&od, other_clean, cfg.other_fsck_secs);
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
                if fs::create_dir_all(&other_mnt).is_ok()
                    && mount_fs(
                        &od,
                        &other_mnt,
                        "ext4",
                        libc::MS_NOSUID | libc::MS_NODEV,
                        None,
                    )
                    .is_ok()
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

    if !init_is_executable(Path::new(&cfg.newroot), &cfg.switch_root_init) {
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
    let err = native_switch_root(&cfg.newroot, &cfg.switch_root_init);
    msg(&format!("WARNING: native switch_root failed ({err:?}); falling back to busybox"));
    let err = Command::new("/bin/busybox")
        .args(["switch_root", &cfg.newroot, &cfg.switch_root_init])
        .exec();
    fail(&cfg, &cmd, &format!("switch_root failed: {err}"));
}
