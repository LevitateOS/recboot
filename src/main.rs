use anyhow::Result;
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::os::fd::RawFd;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use recboot::esp::{self, Level};
use recboot::loader::{self, Layout, Proof};
use recboot::vars::Efi;

/// Exponential backoff bounds for `refresh --after-boot` (starts at 200 ms,
/// caps at 2 s) and total wait (recab's own startup timeout).
const POLL_MIN: Duration = Duration::from_millis(200);
const POLL_MAX: Duration = Duration::from_secs(2);
const WAIT: Duration = Duration::from_secs(1800);

static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_shutdown_signal(_sig: libc::c_int) {
    let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = [1u8];
        unsafe {
            libc::write(fd, b.as_ptr().cast(), 1);
        }
    }
}

/// Self-pipe woken immediately on SIGTERM/SIGINT (and optionally an inotify fd
/// watching `/run/recab` for `started.json`) so `recboot refresh --after-boot`
/// exits or resumes in <5 ms instead of sleeping.
struct SignalWake {
    read_fd: RawFd,
    write_fd: RawFd,
    inotify_fd: Option<RawFd>,
    watching_parent: std::cell::Cell<bool>,
}

impl SignalWake {
    fn new() -> Option<Self> {
        let mut fds = [0 as RawFd; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return None;
        }
        SIGNAL_PIPE_WR.store(fds[1], Ordering::Relaxed);
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_shutdown_signal as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        }
        let (inotify_fd, watching_parent) = unsafe {
            let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            if fd >= 0 {
                let wd = libc::inotify_add_watch(
                    fd,
                    c"/run/recab".as_ptr(),
                    libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE,
                );
                if wd >= 0 {
                    (Some(fd), false)
                } else {
                    let pwd = libc::inotify_add_watch(
                        fd,
                        c"/run".as_ptr(),
                        libc::IN_CREATE | libc::IN_MOVED_TO,
                    );
                    if pwd >= 0 {
                        (Some(fd), true)
                    } else {
                        libc::close(fd);
                        (None, false)
                    }
                }
            } else {
                (None, false)
            }
        };
        Some(Self {
            read_fd: fds[0],
            write_fd: fds[1],
            inotify_fd,
            watching_parent: std::cell::Cell::new(watching_parent),
        })
    }

    /// Sleep up to `dur`, returning `true` immediately if a shutdown signal arrived.
    /// Returns `false` on timeout or when `/run/recab` changed (caller re-checks immediately).
    fn wait(&self, dur: Duration) -> bool {
        let mut pfds = [
            libc::pollfd {
                fd: self.read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.inotify_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if self.inotify_fd.is_some() { 2 } else { 1 };
        let ms = dur.as_millis().min(i32::MAX as u128) as libc::c_int;
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, ms) };
        if rc > 0 && (pfds[0].revents & libc::POLLIN != 0) {
            return true;
        }
        if rc > 0 && nfds == 2 && (pfds[1].revents & libc::POLLIN != 0) {
            let mut drain = [0u8; 512];
            while unsafe { libc::read(pfds[1].fd, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            if self.watching_parent.get() && Path::new("/run/recab").is_dir() {
                let wd = unsafe {
                    libc::inotify_add_watch(
                        pfds[1].fd,
                        c"/run/recab".as_ptr(),
                        libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE,
                    )
                };
                if wd >= 0 {
                    self.watching_parent.set(false);
                }
            }
        }
        false
    }
}

impl Drop for SignalWake {
    fn drop(&mut self) {
        SIGNAL_PIPE_WR.store(-1, Ordering::Relaxed);
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
            if let Some(fd) = self.inotify_fd {
                libc::close(fd);
            }
        }
    }
}

#[derive(Parser)]
#[command(name = "recboot", version)]
#[command(about = "The boot loader on the EFI system partition, its fallback copy and the firmware boot entry")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show the loader on the ESP, the root's loader, the fallback and the firmware entries.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Put the root's systemd-boot on the ESP when it is newer (the first run
    /// moves the loader into EFI/<ID>/), and write the firmware entries.
    Refresh {
        /// Wait (up to 30 minutes) until this boot's entry is the boot
        /// default, and change nothing if it never is: the proven-boot gate.
        #[arg(long)]
        after_boot: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct Status {
    schema_version: u32,
    esp: String,
    esp_warnings: Vec<String>,
    loader: String,
    loader_version: Option<String>,
    previous_version: Option<String>,
    root_version: Option<String>,
    fallback: String,
    firmware_writable: Option<String>,
    firmware_entries: Vec<FirmwareEntry>,
    /// `on`, `off`, `setup-mode` (no keys enrolled yet) or `unknown`.
    secure_boot: String,
    /// Whether this OS's Secure Boot CA is in the firmware's MOK list:
    /// `enrolled`, `not-enrolled`, `no-key` (nothing staged on the ESP) or
    /// `unknown`.
    mok: String,
    /// The kernel's active lockdown level, or null when it cannot be read.
    lockdown: Option<String>,
}

#[derive(Serialize)]
struct FirmwareEntry {
    number: String,
    description: String,
    file: String,
    file_exists: bool,
}

#[derive(Serialize)]
struct Refresh {
    schema_version: u32,
    /// `current`, `updated`, `migrated`, `waited` (the boot was never
    /// proven; nothing changed) or `failed: <text>`.
    loader: String,
    /// `ok`, `cannot-write: <text>`, or null when not reached.
    firmware_entry: Option<String>,
    notes: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = matches!(cli.cmd, Cmd::Status { json: true } | Cmd::Refresh { json: true, .. });
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            let denied = err
                .chain()
                .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                .any(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied);
            let exit = if recboot::is_refused(&err) {
                21
            } else if denied {
                13
            } else {
                1
            };
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({ "error": format!("{err:#}"), "code": exit })
                );
            } else {
                eprintln!("recboot: {err:#}");
            }
            ExitCode::from(exit)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let root = Path::new("/");
    let mount = Path::new(recpart::policy::ESP_MOUNT);
    match cli.cmd {
        Cmd::Status { json } => {
            let efi = Efi::system();
            let checked = esp::check(mount, Level::Running, false)?;
            let layout = Layout::new(mount, root)?;
            let entries = recboot::firmware::ours(&efi, &checked.partition, |f| layout.is_ours_entry_file(f))?
                .into_iter()
                .map(|(n, description, file)| {
                    let rel = recboot::firmware::esp_relative(&file);
                    FirmwareEntry {
                        number: format!("Boot{n:04X}"),
                        description,
                        file_exists: recboot::firmware::exists_on(mount, &rel),
                        file,
                    }
                })
                .collect();
            let status = Status {
                schema_version: 2,
                esp: checked.partition.device.display().to_string(),
                esp_warnings: checked.warnings,
                loader: layout.loader_rel(),
                loader_version: layout.version(&layout.loader_rel())?,
                previous_version: layout.version(&layout.previous_rel())?,
                root_version: std::fs::read(layout.source(root)).ok().as_deref().and_then(recboot::pe::loader_version),
                fallback: layout.owner(&layout.fallback_rel())?.word().to_string(),
                firmware_writable: efi.can_write().err(),
                firmware_entries: entries,
                secure_boot: recboot::secure_boot::mode(&efi).to_string(),
                mok: recboot::secure_boot::mok(&efi, mount, &layout.os).word().to_string(),
                lockdown: recboot::secure_boot::lockdown(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print_status(&status, &layout);
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Refresh { after_boot, json } => {
            let efi = Efi::system();
            let report = |r: &Refresh| {
                if json {
                    println!("{}", serde_json::to_string(r).expect("plain data"));
                } else {
                    for note in &r.notes {
                        println!("recboot: {note}");
                    }
                    println!("recboot: loader {}{}", r.loader, r.firmware_entry.as_ref().map(|f| format!("; firmware entry {f}")).unwrap_or_default());
                }
            };
            let os = recboot::os::Os::of(root)?;
            if after_boot {
                let wake = SignalWake::new();
                let started = Instant::now();
                let mut delay = POLL_MIN;
                loop {
                    match loader::proven_boot(&efi, mount, &os.id)? {
                        Proof::Proven => break,
                        Proof::NotYet(_) if started.elapsed() < WAIT => {
                            let signalled = match &wake {
                                Some(w) => w.wait(delay),
                                None => {
                                    std::thread::sleep(delay);
                                    false
                                }
                            };
                            if signalled {
                                report(&Refresh {
                                    schema_version: 1,
                                    loader: "waited".into(),
                                    firmware_entry: None,
                                    notes: vec!["stopped for shutdown before the boot was proven".into()],
                                });
                                return Ok(ExitCode::SUCCESS);
                            }
                            delay = (delay * 2).min(POLL_MAX);
                        }
                        Proof::NotYet(why) | Proof::Never(why) => {
                            report(&Refresh {
                                schema_version: 1,
                                loader: "waited".into(),
                                firmware_entry: None,
                                notes: vec![format!("this boot is not proven ({why}), so the boot loader was not changed")],
                            });
                            return Ok(ExitCode::SUCCESS);
                        }
                    }
                }
            }
            let result = (|| -> Result<Refresh> {
                let checked = esp::check(mount, Level::Running, false)?;
                let layout = Layout::new(mount, root)?;
                let refreshed = layout.refresh(root, &efi, &checked.partition)?;
                let mut notes = checked.warnings;
                notes.extend(refreshed.notes);
                if let Some(note) = loader::private_esp_fstab(root)? {
                    notes.push(note);
                }
                Ok(Refresh {
                    schema_version: 1,
                    loader: refreshed.loader.word().into(),
                    firmware_entry: Some(refreshed.firmware.words()),
                    notes,
                })
            })();
            match result {
                Ok(r) => {
                    report(&r);
                    Ok(ExitCode::SUCCESS)
                }
                Err(err) => {
                    if !json {
                        report(&Refresh {
                            schema_version: 1,
                            loader: format!("failed: {err:#}"),
                            firmware_entry: None,
                            notes: Vec::new(),
                        });
                    }
                    Err(err)
                }
            }
        }
    }
}

fn print_status(s: &Status, layout: &Layout) {
    println!("ESP: {}", s.esp);
    for w in &s.esp_warnings {
        println!("  warning: {w}");
    }
    println!(
        "Loader: {} ({})",
        s.loader,
        s.loader_version.as_deref().unwrap_or("missing")
    );
    if let Some(v) = &s.previous_version {
        println!("Previous loader: {} ({v})", layout.previous_rel());
    }
    println!("This root's loader: {}", s.root_version.as_deref().unwrap_or("missing"));
    let fallback = match s.fallback.as_str() {
        "ours" => "holds this OS's loader",
        "absent" => "missing",
        _ => "belongs to another system (left as it is)",
    };
    println!("Fallback {}: {fallback}", layout.fallback_rel());
    match &s.firmware_writable {
        None => println!("Firmware variables: writable"),
        Some(why) => println!("Firmware variables: cannot be written ({why})"),
    }
    if s.firmware_entries.is_empty() {
        println!("Firmware entries: none of this OS");
    }
    for e in &s.firmware_entries {
        println!(
            "Firmware entry {}: {} -> {}{}",
            e.number,
            e.description,
            e.file,
            if e.file_exists { "" } else { " (the file is missing)" }
        );
    }
    match s.secure_boot.as_str() {
        "on" => println!("Secure Boot: on"),
        "off" => println!("Secure Boot: off"),
        "setup-mode" => println!("Secure Boot: setup mode (no keys enrolled yet)"),
        _ => println!("Secure Boot: unknown"),
    }
    let mok = recboot::secure_boot::Mok::from_word(&s.mok);
    println!("Secure Boot key: {}", mok.map(|m| m.text()).unwrap_or("unknown"));
    match &s.lockdown {
        Some(level) => println!("Kernel lockdown: {level}"),
        None => println!("Kernel lockdown: unknown"),
    }
}
