//! Hardened `boot.tar.zst` unpacker shared by `recab` and `recupdate`.
//!
//! Creates a randomized `0700` staging directory under `/run/...`, enforces a
//! 512 MiB decompressed cap (preventing `/run` tmpfs exhaustion), allows only the
//! two regular files `vmlinuz` and `initramfs.img` (opened with
//! `O_NOFOLLOW | O_EXCL`), and verifies the compressed stream's SHA-256 in
//! flight before returning. Any failure drops [`BootFiles`] and deletes the
//! staging directory.

use anyhow::{anyhow, bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, BufReader, ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::entry::{INITRD_FILE, KERNEL_FILE};
use crate::error::refused;

/// Maximum decompressed bytes for `boot.tar.zst` (512 MiB).
pub const MAX_BOOT_DECOMPRESSED: u64 = 512 * 1024 * 1024;

/// Unpacked kernel and initramfs; its staging directory is removed on drop.
pub struct BootFiles {
    dir: PathBuf,
}

impl BootFiles {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn kernel(&self) -> PathBuf {
        self.dir.join(KERNEL_FILE)
    }

    pub fn initrd(&self) -> PathBuf {
        self.dir.join(INITRD_FILE)
    }

    /// Total bytes of `vmlinuz` and `initramfs.img`.
    pub fn size(&self) -> Result<u64> {
        let mut size = 0u64;
        for name in [KERNEL_FILE, INITRD_FILE] {
            let path = self.dir.join(name);
            size = size.saturating_add(
                fs::metadata(&path)
                    .with_context(|| format!("reading {}", path.display()))?
                    .len(),
            );
        }
        Ok(size)
    }
}

impl Drop for BootFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct TeeSha256<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> TeeSha256<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn drain_and_finish(mut self) -> io::Result<String> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                break;
            }
        }
        Ok(format!("{:x}", self.hasher.finalize()))
    }
}

impl<R: Read> Read for TeeSha256<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

struct BoundedReader<R> {
    inner: R,
    read: u64,
    limit: u64,
    label: String,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64, label: &str) -> Self {
        Self {
            inner,
            read: 0,
            limit,
            label: label.to_owned(),
        }
    }

    fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.read = self.read.saturating_add(n as u64);
            if self.read > self.limit {
                return Err(io::Error::other(format!(
                    "decompressed stream {} exceeds {} bytes",
                    self.label, self.limit
                )));
            }
        }
        Ok(n)
    }
}

fn random_hex8() -> Result<String> {
    let mut bytes = [0u8; 4];
    fs::File::open("/dev/urandom")
        .context("opening /dev/urandom")?
        .read_exact(&mut bytes)
        .context("reading /dev/urandom")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn create_staging_dir(run_prefix: &str) -> Result<PathBuf> {
    let base = Path::new(run_prefix);
    if let Some(parent) = base.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let pid = std::process::id();
    for _ in 0..8 {
        let suffix = random_hex8()?;
        let dir = PathBuf::from(format!("{run_prefix}-{pid}-{suffix}"));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(anyhow!(e).context(format!("creating {}", dir.display()))),
        }
    }
    bail!("creating temporary boot directory under {}", base.display())
}

/// Check `archive` (`boot.tar.zst`) against `expected_sha256` and unpack its
/// `vmlinuz` and `initramfs.img` into a fresh `0700` directory prefixed by
/// `run_prefix` (e.g. `"/run/recupdate/boot-files"`).
pub fn unpack(archive: &Path, expected_sha256: &str, run_prefix: &str) -> Result<BootFiles> {
    let want = expected_sha256.to_ascii_lowercase();
    ensure!(
        want.len() == 64 && want.bytes().all(|b| b.is_ascii_hexdigit()),
        refused(format!(
            "release.json has an invalid boot SHA-256 for '{}'",
            archive.display()
        ))
    );

    let files = BootFiles {
        dir: create_staging_dir(run_prefix)?,
    };
    let label = archive.display().to_string();
    let file = fs::File::open(archive).with_context(|| format!("opening '{label}'"))?;
    let tee = TeeSha256::new(file);
    let decoder = zstd::stream::read::Decoder::with_buffer(BufReader::with_capacity(
        256 * 1024,
        tee,
    ))
    .with_context(|| format!("reading '{label}'"))?;
    let bounded = BoundedReader::new(decoder, MAX_BOOT_DECOMPRESSED, &label);
    let mut tar = tar::Archive::new(bounded);
    let mut found: Vec<String> = Vec::new();

    for entry in tar
        .entries()
        .with_context(|| format!("reading '{label}'"))?
    {
        let mut entry = entry.with_context(|| format!("reading '{label}'"))?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let mut name = path.as_str();
        while let Some(rest) = name.strip_prefix("./") {
            name = rest;
        }
        let name = name.trim_end_matches('/');
        let kind = entry.header().entry_type();
        if (name.is_empty() || name == ".") && kind.is_dir() {
            continue;
        }
        if !(kind.is_file() && [KERNEL_FILE, INITRD_FILE].contains(&name))
            || found.iter().any(|f| f == name)
        {
            return Err(refused(format!(
                "'{label}' holds '{path}'; it must hold exactly the two files {KERNEL_FILE} and {INITRD_FILE}"
            )));
        }
        let dest = files.dir.join(name);
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&dest)
            .with_context(|| format!("creating '{}'", dest.display()))?;
        io::copy(&mut entry, &mut out)
            .with_context(|| format!("unpacking '{name}' from '{label}'"))?;
        found.push(name.to_string());
    }

    let got = tar
        .into_inner()
        .into_inner()
        .finish()
        .into_inner()
        .drain_and_finish()
        .with_context(|| format!("hashing '{label}'"))?;
    if got != want {
        return Err(refused(format!(
            "'{label}' has SHA-256 {got}, but release.json says {want}"
        )));
    }
    for name in [KERNEL_FILE, INITRD_FILE] {
        if !found.iter().any(|f| f == name) {
            return Err(refused(format!(
                "'{label}' has no {name}; it must hold exactly the two files {KERNEL_FILE} and {INITRD_FILE}"
            )));
        }
    }
    Ok(files)
}
