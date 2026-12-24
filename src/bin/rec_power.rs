//! rec-power: fast shutdown/reboot/halt helper for OpenRC (AcornOS).
//!
//! Replaces BusyBox's `poweroff`/`reboot`/`halt` symlinks so shutdown bypasses
//! BusyBox `init`'s hardcoded 2 s dead sleep (`sleep(1)` + `sleep(1)`). Runs
//! the exact `/sbin/openrc shutdown` teardown (stopping services, `killprocs`,
//! `unmount-settings`, `mount-ro`), calls `sync()`, and invokes `reboot(2)`.

use std::process::Command;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    PowerOff,
    Reboot,
    Halt,
}

impl Action {
    fn reboot_cmd(self) -> libc::c_int {
        match self {
            Action::PowerOff => libc::LINUX_REBOOT_CMD_POWER_OFF,
            Action::Reboot => libc::LINUX_REBOOT_CMD_RESTART,
            Action::Halt => libc::LINUX_REBOOT_CMD_HALT,
        }
    }
}

fn action_from_name(name: &str) -> Option<Action> {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base {
        "poweroff" => Some(Action::PowerOff),
        "reboot" => Some(Action::Reboot),
        "halt" => Some(Action::Halt),
        _ => None,
    }
}

fn main() {
    let mut args = std::env::args().peekable();
    let prog = args.next().unwrap_or_default();
    let mut action = action_from_name(&prog);
    let mut force = false;
    let mut no_sync = false;
    let mut delay_secs: u64 = 0;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("rec-power {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--poweroff" => action = Some(Action::PowerOff),
            "--reboot" => action = Some(Action::Reboot),
            "--halt" => action = Some(Action::Halt),
            "-f" | "--force" => force = true,
            "-n" | "--no-sync" => no_sync = true,
            "-w" | "-i" => {}
            "-d" => {
                if let Some(v) = args.next() {
                    delay_secs = v.parse().unwrap_or(0);
                }
            }
            other if other.starts_with("-d") => {
                delay_secs = other[2..].parse().unwrap_or(0);
            }
            other if other.starts_with('-') && other.len() > 1 && !other.starts_with("--") => {
                for ch in other[1..].chars() {
                    match ch {
                        'f' => force = true,
                        'n' => no_sync = true,
                        'w' | 'i' => {}
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let Some(action) = action else {
        eprintln!("rec-power: invoke as poweroff/reboot/halt or pass --poweroff/--reboot/--halt");
        std::process::exit(2);
    };

    if unsafe { libc::geteuid() } != 0 {
        eprintln!("rec-power: must be run as root");
        std::process::exit(1);
    }

    if delay_secs > 0 {
        std::thread::sleep(std::time::Duration::from_secs(delay_secs));
    }

    if force {
        if !no_sync {
            unsafe { libc::sync() };
        }
        unsafe { libc::reboot(action.reboot_cmd()) };
        eprintln!(
            "rec-power: reboot syscall failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }

    // Detach into a new session so closing the calling shell or SSH session
    // never interrupts `/sbin/openrc shutdown`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!(
            "rec-power: fork failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }
    if pid > 0 {
        return;
    }

    unsafe {
        libc::setsid();
        for sig in [libc::SIGHUP, libc::SIGTERM, libc::SIGINT, libc::SIGPIPE] {
            libc::signal(sig, libc::SIG_IGN);
        }
    }

    let pid_fd = unsafe {
        libc::open(
            c"/run/rec-power.pid".as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC,
            0o644 as libc::mode_t,
        )
    };
    if pid_fd >= 0 {
        if unsafe { libc::flock(pid_fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK) {
                // Another shutdown is already in progress.
                unsafe { libc::close(pid_fd) };
                return;
            }
        } else {
            let _ = unsafe { libc::ftruncate(pid_fd, 0) };
            let _ = unsafe { libc::lseek(pid_fd, 0, libc::SEEK_SET) };
            let line = format!("{}\n", std::process::id());
            let _ = unsafe { libc::write(pid_fd, line.as_ptr().cast(), line.len()) };
        }
        // Keep pid_fd open so the flock holds for the entire shutdown.
    }
    let _ = std::env::set_current_dir("/");
    let _ = Command::new("/sbin/openrc").arg("shutdown").status();

    if !no_sync {
        unsafe { libc::sync() };
    }
    unsafe { libc::reboot(action.reboot_cmd()) };
    eprintln!(
        "rec-power: reboot syscall failed: {}",
        std::io::Error::last_os_error()
    );
    std::process::exit(1);
}
