//! systemd-boot on the ESP.
//!
//! Layout: the loader is `EFI/<ID>/systemd-boot<arch>.efi`, the one it
//! replaced `EFI/<ID>/systemd-boot<arch>.efi.previous`, and the firmware's
//! fallback `EFI/BOOT/BOOT<ARCH>.EFI` holds a copy only when it is absent or
//! ours. recab 1.0 wrote `EFI/systemd/systemd-boot<arch>.efi`; the first
//! refresh moves it (it becomes `.previous`) and removes it.
//!
//! Ownership: a loader file is ours when its bytes are the current or
//! `.previous` loader in `EFI/<ID>/`, or a loader this OS shipped (its
//! SHA-256 is in `shipped-loaders` for this OS's ID). No state file is
//! needed, so the rule works on a mutable system and on a 1.0 ESP.
//! Exception: recab 1.0's `EFI/systemd/systemd-boot<arch>.efi` counts as
//! ours by hash only when the ESP also holds our own boot entries
//! (`loader/entries/<id>-*.conf`). A byte-identical Fedora systemd-boot on
//! a shared ESP (the same build) is foreign: it is left alone. A firmware
//! entry naming that path is never ours.
//!
//! Install (`recab init`): the root's loader into `EFI/<ID>/` whatever is
//! there, the fallback only when absent or ours (`--take-fallback` moves a
//! foreign one aside to `BOOT<ARCH>.EFI.<ID>-saved`; it is never deleted).
//!
//! Refresh (after a proven boot): see [`Layout::refresh`].

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::refused;
use crate::esp::Partition;
use crate::firmware::{ensure_entries, EntryState, Wanted};
use crate::os::Os;
use crate::vars::Efi;

/// Where a root ships systemd-boot.
pub const SOURCE_DIR: &str = "usr/lib/systemd/boot/efi";
/// systemd-boot's architecture suffixes and the fallback name of each.
const ARCHES: &[(&str, &str)] = &[("x64", "BOOTX64.EFI"), ("aa64", "BOOTAA64.EFI")];
/// The loaders this OS family has shipped.
const SHIPPED: &str = include_str!("../shipped-loaders");

/// The SHA-256 sums `shipped-loaders` lists for the OS `id`.
pub fn shipped_sums(id: &str) -> Vec<String> {
    SHIPPED
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let sum = words.next()?;
            (words.next()? == id).then(|| sum.to_ascii_lowercase())
        })
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Who a loader file on the ESP belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Absent,
    Ours,
    Foreign,
}

impl Owner {
    pub fn word(self) -> &'static str {
        match self {
            Owner::Absent => "absent",
            Owner::Ours => "ours",
            Owner::Foreign => "foreign",
        }
    }
}

/// The loader layout of one OS on one ESP.
#[derive(Debug, Clone)]
pub struct Layout {
    pub esp: PathBuf,
    pub os: Os,
    /// `x64` or `aa64`.
    pub arch: String,
    /// `BOOTX64.EFI` or `BOOTAA64.EFI`.
    pub fallback_name: String,
}

/// What [`Layout::install`] did.
#[derive(Debug, Clone)]
pub struct Installed {
    /// Who the fallback belonged to before.
    pub fallback_before: Owner,
    /// The fallback holds our loader now.
    pub fallback_written: bool,
    pub notes: Vec<String>,
}

/// What [`Layout::refresh`] did with the loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderResult {
    /// The ESP's loader is as new as the root's.
    Current,
    /// A newer loader was written; the old one is `.previous`.
    Updated,
    /// The first refresh on this ESP moved the loader into `EFI/<ID>/`.
    Migrated,
}

impl LoaderResult {
    pub fn word(&self) -> &'static str {
        match self {
            LoaderResult::Current => "current",
            LoaderResult::Updated => "updated",
            LoaderResult::Migrated => "migrated",
        }
    }
}

/// What [`Layout::refresh`] did.
#[derive(Debug, Clone)]
pub struct Refreshed {
    pub loader: LoaderResult,
    pub firmware: EntryState,
    pub notes: Vec<String>,
}

impl Layout {
    /// The layout for the OS of `root` (its os-release and the one
    /// systemd-boot it ships) on the ESP mounted at `esp`.
    pub fn new(esp: &Path, root: &Path) -> Result<Self> {
        let os = Os::of(root)?;
        let dir = root.join(SOURCE_DIR);
        let found: Vec<_> = ARCHES
            .iter()
            .filter(|(arch, _)| dir.join(format!("systemd-boot{arch}.efi")).is_file())
            .collect();
        let [(arch, fallback)] = found.as_slice() else {
            return Err(refused(format!(
                "'{}' must hold systemd-boot for exactly one architecture",
                dir.display()
            )));
        };
        Ok(Self {
            esp: esp.to_path_buf(),
            os,
            arch: arch.to_string(),
            fallback_name: fallback.to_string(),
        })
    }

    fn loader_file(&self) -> String {
        format!("systemd-boot{}.efi", self.arch)
    }

    /// `EFI/<ID>/systemd-boot<arch>.efi`.
    pub fn loader_rel(&self) -> String {
        format!("EFI/{}/{}", self.os.id, self.loader_file())
    }

    /// Its `.previous`.
    pub fn previous_rel(&self) -> String {
        format!("{}.previous", self.loader_rel())
    }

    /// `EFI/BOOT/BOOT<ARCH>.EFI`.
    pub fn fallback_rel(&self) -> String {
        format!("EFI/BOOT/{}", self.fallback_name)
    }

    /// recab 1.0's copy: `EFI/systemd/systemd-boot<arch>.efi`.
    pub fn legacy_rel(&self) -> String {
        format!("EFI/systemd/{}", self.loader_file())
    }

    /// The loader `root` ships.
    pub fn source(&self, root: &Path) -> PathBuf {
        root.join(SOURCE_DIR).join(self.loader_file())
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.esp.join(rel)
    }

    fn read(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        Ok(target_root::read_optional_bytes(&self.path(rel))?)
    }

    /// The bytes are a loader of ours (see the module documentation).
    pub fn is_ours_bytes(&self, bytes: &[u8]) -> Result<bool> {
        if shipped_sums(&self.os.id).contains(&sha256(bytes)) {
            return Ok(true);
        }
        for rel in [self.loader_rel(), self.previous_rel()] {
            if self.read(&rel)?.as_deref() == Some(bytes) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Who the file at `rel` belongs to.
    pub fn owner(&self, rel: &str) -> Result<Owner> {
        Ok(match self.read(rel)? {
            None => Owner::Absent,
            Some(bytes) if self.is_ours_bytes(&bytes)? => Owner::Ours,
            Some(_) => Owner::Foreign,
        })
    }

    /// A firmware entry's file path (`\EFI\...`) is one of ours: our loader
    /// or its `.previous` in `\EFI\<ID>\` (any other file there is someone
    /// else's). recab 1.0 wrote no firmware entries, so an entry naming its
    /// `\EFI\systemd\` path belongs to another system.
    pub fn is_ours_entry_file(&self, file: &str) -> bool {
        let lower = crate::firmware::esp_relative(file).to_ascii_lowercase();
        // FAT ignores case, so the comparison does too.
        [self.loader_rel(), self.previous_rel()]
            .iter()
            .any(|rel| lower.eq_ignore_ascii_case(rel))
    }

    /// recab 1.0's copy (`EFI/systemd/systemd-boot<arch>.efi`) is ours when
    /// its bytes are ours and the ESP holds our own boot entries
    /// (`loader/entries/<id>-*.conf`): only then did recab 1.0 write it. On
    /// a shared ESP a byte-identical file without our entries belongs to
    /// another system.
    fn legacy_is_ours(&self) -> Result<bool> {
        if self.owner(&self.legacy_rel())? != Owner::Ours {
            return Ok(false);
        }
        let dir = self.esp.join("loader/entries");
        let Ok(read) = fs::read_dir(&dir) else {
            return Ok(false);
        };
        let want = format!("{}-", self.os.id.to_ascii_lowercase());
        for entry in read.filter_map(|entry| entry.ok()) {
            if entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&want)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a firmware entry names recab 1.0's copy
    /// (`EFI/systemd/systemd-boot<arch>.efi`) on the ESP `esp`: then another
    /// OS boots through it, and it is left alone even when its bytes match
    /// a loader this OS shipped. 1.0 wrote no firmware entries and this OS's
    /// own entries name `EFI/<ID>/`, so any entry naming the legacy file is
    /// not ours. Entries that do not decode name nothing we can check.
    pub fn legacy_claimed_by_other(&self, efi: &Efi, esp: &Partition) -> Result<bool> {
        let want = self.legacy_rel().replace('/', "\\").to_ascii_lowercase();
        let same_disk = esp.partuuid.as_deref().map(str::to_ascii_lowercase);
        for (_, option) in crate::firmware::entries(efi)? {
            let file = option.file.as_deref().unwrap_or_default().to_ascii_lowercase();
            let same_file = file.trim_start_matches('\\') == want;
            let same_esp = match (&option.partuuid, &same_disk) {
                (Some(a), Some(b)) => a.to_ascii_lowercase() == *b,
                _ => false,
            };
            if same_file && same_esp {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Write `bytes` to `rel` (temporary file and rename, then the folder
    /// synced) and read it back.
    fn write(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        let path = self.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating '{}'", parent.display()))?;
        }
        target_root::write_durable(&path, bytes, Some(0o644)).with_context(|| format!("writing '{}'", path.display()))?;
        if let Some(parent) = path.parent() {
            target_root::sync_dir(parent)?;
        }
        if fs::read(&path).with_context(|| format!("reading '{}' back", path.display()))? != bytes {
            bail!("'{}' reads back different from what was written; check the ESP", path.display());
        }
        Ok(())
    }

    /// The fallback: written when absent or ours, moved aside first when
    /// foreign and `take`, else left. Returns (before, written, note).
    fn fallback(&self, bytes: &[u8], take: bool) -> Result<(Owner, bool, Option<String>)> {
        let rel = self.fallback_rel();
        let before = self.owner(&rel)?;
        match before {
            Owner::Absent | Owner::Ours => {
                if self.read(&rel)?.as_deref() != Some(bytes) {
                    self.write(&rel, bytes)?;
                }
                Ok((before, true, None))
            }
            Owner::Foreign if take => {
                let saved = format!("{rel}.{}-saved", self.os.id);
                if target_root::exists(&self.path(&saved))? {
                    bail!(
                        "'{}' exists already, so the foreign '{}' cannot be moved there; move one of them away first",
                        self.path(&saved).display(),
                        self.path(&rel).display()
                    );
                }
                target_root::rename_durable(&self.path(&rel), &self.path(&saved))
                    .with_context(|| format!("moving '{}' aside", self.path(&rel).display()))?;
                self.write(&rel, bytes)?;
                Ok((
                    before,
                    true,
                    Some(format!(
                        "{rel} belonged to another system; it was moved to {saved} and {}'s loader put there",
                        self.os.name
                    )),
                ))
            }
            Owner::Foreign => Ok((
                before,
                false,
                Some(format!(
                    "{rel} belongs to another system and was left as it is; {} starts from its firmware entry",
                    self.os.name
                )),
            )),
        }
    }

    /// Install the root's loader on a fresh install (no version check). The
    /// legacy copy is removed only when it is ours and no firmware entry
    /// names it: another OS boots through a claimed copy, so it is left
    /// alone even when its bytes match a loader this OS shipped.
    pub fn install(
        &self,
        root: &Path,
        efi: &Efi,
        esp: &Partition,
        take_fallback: bool,
    ) -> Result<Installed> {
        let source = self.source(root);
        let bytes = fs::read(&source).with_context(|| format!("reading '{}'", source.display()))?;
        if !crate::pe::is_systemd_boot(&bytes) {
            return Err(refused(format!("'{}' is not a systemd-boot (no .sdmagic section)", source.display())));
        }
        let mut notes = Vec::new();
        // The legacy copy is judged before EFI/<ID>/ changes, so that a 1.0
        // loader counts by the shipped list together with 1.0's entries.
        // A copy another OS's firmware entry names is left alone, even
        // when its bytes match: deleting it would leave that entry dangling.
        let legacy_ours =
            !self.legacy_claimed_by_other(efi, esp)? && self.legacy_is_ours()?;
        self.write(&self.loader_rel(), &bytes)?;
        let (fallback_before, fallback_written, note) = self.fallback(&bytes, take_fallback)?;
        notes.extend(note);
        if legacy_ours {
            notes.extend(self.remove_legacy()?);
        } else if self.read(&self.legacy_rel())?.is_some() {
            notes.push(format!(
                "{} was left as it is: it is not this OS's copy, or another system's firmware entry boots through it",
                self.legacy_rel()
            ));
        }
        Ok(Installed {
            fallback_before,
            fallback_written,
            notes,
        })
    }

    /// Remove recab 1.0's copy and `EFI/systemd/` when then empty.
    fn remove_legacy(&self) -> Result<Option<String>> {
        let path = self.path(&self.legacy_rel());
        fs::remove_file(&path).with_context(|| format!("removing '{}'", path.display()))?;
        if let Some(dir) = path.parent() {
            if fs::read_dir(dir).map(|mut d| d.next().is_none()).unwrap_or(false) {
                let _ = fs::remove_dir(dir);
            }
            let _ = target_root::sync_dir(&self.esp.join("EFI"));
        }
        Ok(Some(format!("removed the old loader copy {}", self.legacy_rel())))
    }

    /// The version of the loader at `rel`.
    pub fn version(&self, rel: &str) -> Result<Option<String>> {
        Ok(self.read(rel)?.as_deref().and_then(crate::pe::loader_version))
    }

    /// Refresh the loader from `root` after a proven boot:
    /// 1. when a loader or the fallback will be written: room on the ESP for
    ///    twice what may be written, else refuse;
    /// 2. first run on this ESP (no `EFI/<ID>/` loader): recab 1.0's copy,
    ///    when ours and no other system's firmware entry names it, becomes
    ///    `.previous`, and the root's loader is installed
    ///    whatever its version;
    /// 3. else the root's loader replaces the ESP's only when strictly newer
    ///    (a rollback never downgrades), the old one becoming `.previous`; an
    ///    ESP loader that is no systemd-boot is replaced and `.previous` kept;
    /// 4. the fallback follows when it is ours;
    /// 5. the firmware entries (main, and previous while `.previous` is a
    ///    systemd-boot);
    /// 6. recab 1.0's copy is removed when ours, no firmware entry names
    ///    it, and no entry needs it.
    pub fn refresh(&self, root: &Path, efi: &Efi, esp: &Partition) -> Result<Refreshed> {
        let source = self.source(root);
        let new = fs::read(&source).with_context(|| format!("reading '{}'", source.display()))?;
        let new_version = crate::pe::loader_version(&new)
            .ok_or_else(|| refused(format!("'{}' is not a systemd-boot (no .sdmagic section)", source.display())))?;
        let current = self.read(&self.loader_rel())?;
        let old_version = current.as_deref().and_then(crate::pe::loader_version);
        let newer = old_version
            .as_deref()
            .is_none_or(|v| crate::pe::compare_versions(&new_version, v) == std::cmp::Ordering::Greater);
        let fallback = self.fallback_rel();
        // Judged before anything is written: a fallback with the bytes of a
        // damaged loader is ours only while that loader is there.
        let fallback_owner = self.owner(&fallback)?;
        // A newer loader is written, or else at most the fallback alone.
        if newer || (fallback_owner != Owner::Foreign && self.read(&fallback)? != current) {
            let free = crate::esp::free_bytes(&self.esp)?;
            let needed = 2 * 3 * new.len() as u64;
            if free < needed {
                return Err(refused(format!(
                    "the ESP at '{}' has {free} bytes free, and refreshing the loader needs {needed}; nothing was changed. Remove old files from the ESP",
                    self.esp.display()
                )));
            }
        }
        let mut notes = Vec::new();
        let legacy = self.read(&self.legacy_rel())?;
        // Another OS's firmware entry boots through a legacy copy that is
        // byte-identical to a loader we shipped: it is left alone (no
        // `.previous` from it, no removal), while `EFI/<ID>/` is still
        // installed below.
        let legacy_claimed = if legacy.is_some() {
            self.legacy_claimed_by_other(efi, esp)?
        } else {
            false
        };
        if legacy_claimed && legacy.is_some() {
            notes.push(format!(
                "{} was left as it is: another system's firmware entry boots through it",
                self.legacy_rel()
            ));
        }
        let legacy_ours = !legacy_claimed && self.legacy_is_ours()?;
        let loader = match &current {
            None => {
                if let (Some(bytes), true) = (&legacy, legacy_ours) {
                    self.write(&self.previous_rel(), bytes)?;
                }
                self.write(&self.loader_rel(), &new)?;
                notes.push(format!("installed systemd-boot {new_version} as {}", self.loader_rel()));
                LoaderResult::Migrated
            }
            Some(old) if newer => {
                // A damaged loader does not replace the spare copy.
                if let Some(old_version) = &old_version {
                    self.write(&self.previous_rel(), old)?;
                    self.write(&self.loader_rel(), &new)?;
                    notes.push(format!(
                        "updated systemd-boot {old_version} to {new_version}; the old one is {}",
                        self.previous_rel()
                    ));
                } else {
                    self.write(&self.loader_rel(), &new)?;
                    notes.push(format!(
                        "{} was damaged (not a systemd-boot); systemd-boot {new_version} was written there",
                        self.loader_rel()
                    ));
                }
                LoaderResult::Updated
            }
            Some(_) => LoaderResult::Current,
        };
        if loader != LoaderResult::Current || self.read(&fallback)?.as_deref() != Some(&new[..]) {
            match fallback_owner {
                Owner::Ours | Owner::Absent => {
                    let installed = self.read(&self.loader_rel())?.context("the loader vanished")?;
                    if self.read(&fallback)?.as_deref() != Some(&installed[..]) {
                        self.write(&fallback, &installed)?;
                        notes.push(format!("{fallback} now holds the same loader"));
                    }
                }
                Owner::Foreign => {}
            }
        }
        let previous = self.previous_rel();
        if self.read(&previous)?.is_some() && self.version(&previous)?.is_none() {
            notes.push(format!("{previous} is damaged (not a systemd-boot), so it gets no firmware entry"));
        }
        let firmware = self.firmware(efi, esp, true)?;
        if let EntryState::CannotWrite(why) = &firmware {
            notes.push(menu_text(&self.os.name, &fallback, why));
        }
        if legacy_ours && target_root::exists(&self.path(&self.legacy_rel()))? {
            notes.extend(self.remove_legacy()?);
        }
        Ok(Refreshed {
            loader,
            firmware,
            notes,
        })
    }

    /// The firmware entries for the loader (and its `.previous` while that
    /// is a systemd-boot). `first`: put them first in `BootOrder`.
    pub fn firmware(&self, efi: &Efi, esp: &Partition, first: bool) -> Result<EntryState> {
        let main = Wanted {
            file: self.loader_rel(),
            description: self.os.name.clone(),
        };
        let previous = self.version(&self.previous_rel())?.map(|_| Wanted {
            file: self.previous_rel(),
            description: format!("{} (previous boot loader)", self.os.name),
        });
        // A write the firmware or the kernel refuses (vars::Efi::write) is the
        // same fact as variables that cannot be written: a warning.
        match ensure_entries(efi, esp, &main, previous.as_ref(), first, |file| self.is_ours_entry_file(file)) {
            Err(err) if crate::is_unavailable(&err) => Ok(EntryState::CannotWrite(format!("{err:#}"))),
            other => other,
        }
    }
}

/// The warning when the firmware entry cannot be written.
pub fn menu_text(name: &str, fallback: &str, why: &str) -> String {
    format!(
        "the firmware entry could not be written: {why}. The system boots through {fallback} on this ESP; \
if the machine starts another system, choose '{name}' in the firmware's boot menu ({})",
        crate::FIRMWARE_MENU_KEYS
    )
}

/// On a mutable system only: `/etc/fstab`'s vfat line for `/boot`, `/efi`
/// or `/boot/efi`, when its options are exactly what recfstab 1.0 copied
/// (they hold `fmask=0022` and `dmask=0022`), gets `umask=0077` in their
/// place, so the ESP is readable by root only from the next boot on. Any
/// other line is left as the person wrote it. Returns the note.
pub fn private_esp_fstab(root: &Path) -> Result<Option<String>> {
    if root.join(recinit::installed::IMMUTABLE_CONFIG).exists() {
        return Ok(None);
    }
    let path = root.join("etc/fstab");
    let Some(text) = target_root::read_optional(&path)? else {
        return Ok(None);
    };
    let mut changed = None;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if line.trim_start().starts_with('#') || fields.len() < 4 {
                return line.to_string();
            }
            let (point, fstype, options) = (fields[1], fields[2], fields[3]);
            let opts: Vec<&str> = options.split(',').collect();
            if fstype == "vfat"
                && ["/boot", "/efi", "/boot/efi"].contains(&point)
                && opts.contains(&"fmask=0022")
                && opts.contains(&"dmask=0022")
            {
                let mut new: Vec<&str> = opts.into_iter().filter(|o| !o.starts_with("fmask=") && !o.starts_with("dmask=")).collect();
                new.push("umask=0077");
                let joined = new.join(",");
                changed = Some(point.to_string());
                let mut out: Vec<String> = fields.iter().map(|s| s.to_string()).collect();
                out[3] = joined;
                return out.join("\t");
            }
            line.to_string()
        })
        .collect();
    let Some(point) = changed else { return Ok(None) };
    let mut new_text = lines.join("\n");
    new_text.push('\n');
    target_root::write_durable(&path, new_text.as_bytes(), None).with_context(|| format!("writing '{}'", path.display()))?;
    Ok(Some(format!(
        "/etc/fstab now mounts the ESP at {point} with umask=0077 (readable by root only); this applies from the next boot"
    )))
}

/// What [`proven_boot`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    Proven,
    /// The boot default may still be set during this boot: the reason.
    NotYet(String),
    /// What started this boot does not change any more: the reason.
    Never(String),
}

/// The boot was proven: systemd-boot started an entry of this OS (`id`)
/// that is the boot default (`LoaderEntryDefault`, else loader.conf's
/// `default`). A shipped-settings entry is never the default, so a
/// recovery boot never counts.
pub fn proven_boot(efi: &Efi, esp: &Path, id: &str) -> Result<Proof> {
    use crate::vars::LoaderVar;
    let stem = |s: &str| {
        let s = s.trim().to_ascii_lowercase();
        s.strip_suffix(".conf").map(str::to_string).unwrap_or(s)
    };
    let Some(selected) = efi.loader_get(LoaderVar::Selected)? else {
        return Ok(Proof::Never("systemd-boot did not say which entry it started (LoaderEntrySelected is unset)".into()));
    };
    let conf = target_root::read_optional(&esp.join("loader/loader.conf"))?.and_then(|text| {
        text.lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                (w.next()? == "default").then(|| w.next().map(str::to_string)).flatten()
            })
            .next_back()
    });
    let default = efi.loader_get(LoaderVar::Default)?.or(conf);
    let s = stem(&selected);
    let ours = s == id || s.starts_with(&format!("{id}-"));
    if !ours {
        return Ok(Proof::Never(format!("this boot started '{selected}', which is not {id}'s")));
    }
    match default {
        Some(d) if stem(&d) == s => Ok(Proof::Proven),
        Some(d) => Ok(Proof::NotYet(format!("this boot started '{selected}', but the boot default is '{d}'"))),
        None => Ok(Proof::NotYet("no boot default is set".into())),
    }
}
