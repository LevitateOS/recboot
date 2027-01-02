//! Shared systemd-boot entry and `loader.conf` grammar used by `recab` (A/B) and
//! `recupdate` (mutable). One parser and renderer for both install modes: a
//! line's key is its first word; blank lines and `#` comments are kept and never
//! read.

/// systemd-boot's loader configuration and entries, relative to the ESP.
pub const LOADER_CONF: &str = "loader/loader.conf";
pub const ENTRIES_DIR: &str = "loader/entries";
/// The kernel and initramfs file names in an entry's directory on the ESP.
pub const KERNEL_FILE: &str = "vmlinuz";
pub const INITRD_FILE: &str = "initramfs.img";

/// Quiet options left off safe-graphics entries so one entry shows the whole boot.
pub const QUIET_OPTIONS: &[&str] = &["quiet", "loglevel=3"];

/// The keys whose value is a file the entry loads from the ESP.
pub const BOOT_FILE_KEYS: &[&str] = &["linux", "efi", "initrd", "devicetree"];

/// Kernel option that selects shipped settings on A/B recovery boots.
pub const SETTINGS_TEMPORARY_OPTION: &str = "recab.settings=temporary";

/// A line's key and value, or `None` for a blank line or a comment.
pub fn key_value(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    Some(
        line.split_once(char::is_whitespace)
            .map_or((line, ""), |(key, value)| (key, value.trim())),
    )
}

/// The raw `root=` of a command line (the kernel uses the last one).
pub fn cmdline_root_text(cmdline: &str) -> Option<&str> {
    cmdline
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("root="))
        .next_back()
}

/// loader.conf's default entry: systemd-boot uses the last `default` line.
pub fn loader_default(text: &str) -> Option<String> {
    text.lines()
        .filter_map(key_value)
        .filter(|(key, value)| *key == "default" && !value.is_empty())
        .map(|(_, value)| value.split_whitespace().next().unwrap_or(value).to_string())
        .next_back()
}

/// loader.conf with `entry` as its only `default`. A file created from scratch
/// (`text` is `None`) also gets a menu timeout; an existing one keeps the
/// operator's other settings. One without an `editor` line gets `editor 0`.
pub fn loader_with_default(text: Option<&str>, entry: &str) -> String {
    let mut lines = vec![format!("default {entry}")];
    match text {
        Some(text) => lines.extend(
            text.lines()
                .filter(|line| !key_value(line).is_some_and(|(key, _)| key == "default"))
                .map(str::to_string),
        ),
        None => lines.push("timeout 1".to_string()),
    }
    if !lines
        .iter()
        .any(|line| key_value(line).is_some_and(|(key, _)| key == "editor"))
    {
        lines.push("editor 0".to_string());
    }
    lines.join("\n") + "\n"
}

/// Strip `.conf` from a boot entry file name (case-insensitive).
pub fn entry_stem(name: &str) -> &str {
    if name.len() >= 5 && name[name.len() - 5..].eq_ignore_ascii_case(".conf") {
        &name[..name.len() - 5]
    } else {
        name
    }
}

/// One boot entry, stored as lines so unrecognized lines stay as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    lines: Vec<String>,
}

impl Entry {
    pub fn parse(text: &str) -> Self {
        Self {
            lines: text.lines().map(str::to_string).collect(),
        }
    }

    pub fn from_lines(lines: Vec<String>) -> Self {
        Self { lines }
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn render(&self) -> String {
        self.lines.join("\n") + "\n"
    }

    pub fn values<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.lines
            .iter()
            .filter_map(move |line| key_value(line).filter(|(k, _)| *k == key).map(|(_, v)| v))
    }

    pub fn title(&self) -> Option<String> {
        self.values("title").next().map(str::to_string)
    }

    /// The kernel options, all `options` lines joined (as systemd-boot does).
    pub fn options(&self) -> String {
        self.values("options").collect::<Vec<_>>().join(" ")
    }

    /// The files the entry loads from the ESP, relative to it.
    pub fn boot_files(&self) -> Vec<String> {
        BOOT_FILE_KEYS
            .iter()
            .flat_map(|key| self.values(key))
            .filter_map(|v| v.split_whitespace().next())
            .map(|v| v.trim_start_matches('/').to_string())
            .collect()
    }

    /// The top-level ESP directories the entry loads files from, lower-cased (FAT).
    pub fn dirs(&self) -> Vec<String> {
        self.boot_files()
            .iter()
            .filter_map(|f| f.split_once('/').map(|(d, _)| d.to_ascii_lowercase()))
            .collect()
    }

    /// The kernel and initramfs the entry loads, relative to the ESP.
    pub fn kernel_and_initrd(&self) -> (Option<String>, Option<String>) {
        let first = |key| {
            self.values(key)
                .next()
                .and_then(|v| v.split_whitespace().next())
                .map(|v| v.trim_start_matches('/').to_string())
        };
        (first("linux"), first("initrd"))
    }

    /// This entry as its safe-graphics entry: `title`, `sort-key`, and the
    /// kernel options with `nomodeset` (deduplicated) and without
    /// [`SETTINGS_TEMPORARY_OPTION`] or [`QUIET_OPTIONS`].
    pub fn as_safe(&self, title: &str, sort_key: &str) -> Self {
        let mut options = self
            .options()
            .split_whitespace()
            .filter(|o| {
                *o != SETTINGS_TEMPORARY_OPTION && *o != "nomodeset" && !QUIET_OPTIONS.contains(o)
            })
            .map(str::to_string)
            .collect::<Vec<_>>();
        options.push("nomodeset".to_string());
        let mut lines = vec![
            format!("title {title}"),
            format!("sort-key {sort_key}"),
        ];
        lines.extend(
            self.lines
                .iter()
                .filter(|line| {
                    !key_value(line)
                        .is_some_and(|(key, _)| matches!(key, "title" | "sort-key" | "options"))
                })
                .cloned(),
        );
        lines.push(format!("options {}", options.join(" ")));
        Self { lines }
    }
}
