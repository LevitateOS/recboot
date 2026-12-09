//! The machine's Secure Boot state, for `recboot status` (design 12, phase 2).
//!
//! Three facts, each read-only:
//!
//! - whether the firmware started this boot with Secure Boot on, off, in
//!   setup mode (no keys enrolled yet), or unknown (no UEFI variables);
//! - whether this OS's Secure Boot CA (its certificate staged on the ESP as
//!   `EFI/<ID>/enroll-<ID>-key.cer`) is in the firmware's `MokListRT`: only
//!   then would shim's MokManager path trust our signed loader;
//! - the kernel's lockdown level (`/sys/kernel/security/lockdown`), which the
//!   in-kernel Secure Boot patch raises to `integrity` when Secure Boot is on.
//!
//! No `mokutil`: the MOK list is read through efivarfs under shim's vendor
//! GUID, the same way the firmware's own variables are.

use std::path::Path;

use crate::os::Os;
use crate::vars::{Efi, GLOBAL_GUID};

/// MokManager's vendor GUID, which owns `MokListRT`.
pub const SHIM_GUID: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";

/// The firmware's Secure Boot state, as `recboot status` prints it.
pub fn mode(efi: &Efi) -> &'static str {
    match efi.read("SecureBoot", GLOBAL_GUID) {
        Ok(Some(data)) if data.first() == Some(&1) => "on",
        Ok(Some(_)) => {
            if matches!(efi.read("SetupMode", GLOBAL_GUID), Ok(Some(data)) if data.first() == Some(&1))
            {
                "setup-mode"
            } else {
                "off"
            }
        }
        _ => "unknown",
    }
}

/// This OS's Secure Boot CA certificate staged on the ESP, if any.
pub fn enroll_cert(esp: &Path, os: &Os) -> Option<Vec<u8>> {
    let name = format!("enroll-{}-key.cer", os.id);
    target_root::read_optional_bytes(&esp.join("EFI").join(&os.id).join(name)).ok()?
}

/// Whether this OS's CA is in the firmware's enrolled MOK list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mok {
    /// The staged certificate's bytes are in `MokListRT`.
    Enrolled,
    /// A certificate is staged, but `MokListRT` does not hold it.
    NotEnrolled,
    /// No certificate is staged on the ESP, so there is nothing to look for.
    NoKey,
    /// `MokListRT` cannot be read (no UEFI, no shim list, or unparsable).
    Unknown,
}

impl Mok {
    pub fn word(self) -> &'static str {
        match self {
            Mok::Enrolled => "enrolled",
            Mok::NotEnrolled => "not-enrolled",
            Mok::NoKey => "no-key",
            Mok::Unknown => "unknown",
        }
    }

    /// The variant `word` names, for reading a `status --json` back.
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "enrolled" => Some(Mok::Enrolled),
            "not-enrolled" => Some(Mok::NotEnrolled),
            "no-key" => Some(Mok::NoKey),
            "unknown" => Some(Mok::Unknown),
            _ => None,
        }
    }

    /// Human text for `recboot status`.
    pub fn text(self) -> &'static str {
        match self {
            Mok::Enrolled => "enrolled: the firmware trusts this OS's Secure Boot key",
            Mok::NotEnrolled => "not enrolled: enroll it through MokManager before turning Secure Boot on",
            Mok::NoKey => "no key: no enroll-<ID>-key.cer is staged on the ESP",
            Mok::Unknown => "unknown: the firmware's MOK list cannot be read here",
        }
    }
}

/// Check the ESP's staged certificate against the firmware's `MokListRT`.
pub fn mok(efi: &Efi, esp: &Path, os: &Os) -> Mok {
    let Some(cert) = enroll_cert(esp, os) else {
        return Mok::NoKey;
    };
    if cert.is_empty() {
        return Mok::NoKey;
    }
    let list = match efi.read("MokListRT", SHIM_GUID) {
        Ok(Some(list)) => list,
        _ => return Mok::Unknown,
    };
    if mok_contains(&list, &cert) {
        Mok::Enrolled
    } else {
        Mok::NotEnrolled
    }
}

/// Whether an `EFI_SIGNATURE_LIST` blob holds `cert` as one entry's data.
/// Lists are walked by their stated sizes; anything short or inconsistent
/// reads as "not there" rather than an error.
fn mok_contains(mut list: &[u8], cert: &[u8]) -> bool {
    while list.len() >= 28 {
        let u32_at = |at: usize| u32::from_le_bytes(list[at..at + 4].try_into().unwrap_or([0; 4])) as usize;
        let total = u32_at(16);
        let header = u32_at(20);
        let entry = u32_at(24);
        if total < 28 + header || entry < 16 || total > list.len() {
            return false;
        }
        let mut entries = &list[28 + header..total];
        while entries.len() >= entry {
            // Each entry is a 16-byte owner GUID plus the signature data.
            if entries.get(16..entry).is_some_and(|data| data == cert) {
                return true;
            }
            entries = &entries[entry..];
        }
        list = &list[total..];
    }
    false
}

/// The kernel's active lockdown level: the bracketed word of
/// `/sys/kernel/security/lockdown` (`none`, `integrity`, `confidentiality`),
/// or `None` when it cannot be read (no lockdown, or no sysfs here).
pub fn lockdown() -> Option<String> {
    let text = std::fs::read_to_string("/sys/kernel/security/lockdown").ok()?;
    for word in text.split(&[' ', '\n', '\t'][..]) {
        if word.starts_with('[') && word.ends_with(']') && word.len() > 2 {
            return Some(word[1..word.len() - 1].to_string());
        }
    }
    None
}
