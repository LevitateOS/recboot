//! rec-power: fast shutdown/reboot/halt helper for OpenRC (AcornOS).
//!
//! Replaces BusyBox's `poweroff`/`reboot`/`halt` symlinks so shutdown bypasses
//! BusyBox `init`'s hardcoded 2 s dead sleep (`sleep(1)` + `sleep(1)`). Runs
//! the exact `/sbin/openrc shutdown` teardown (stopping services, `killprocs`,
//! `unmount-settings`, `mount-ro`), calls `sync()`, and invokes `reboot(2)`.
//! As `shutdown` it takes that command's options and time instead
//! ([`shutdown_args`]).

use std::os::unix::process::CommandExt;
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

/// What `shutdown [-h|-P|-r] [now|+MINUTES] [message]` asks for: the action
/// and the seconds until it. Anything else is refused, never ignored: a
/// `shutdown -c` or a time of day must not stop the computer now.
fn shutdown_args(args: impl Iterator<Item = String>) -> Result<(Action, u64), String> {
    let mut action = Action::PowerOff;
    let mut delay_secs = None;
    for arg in args {
        match arg.as_str() {
            "-r" | "--reboot" => action = Action::Reboot,
            "-h" | "-P" | "--poweroff" => action = Action::PowerOff,
            _ if arg.starts_with('-') => {
                return Err(format!(
                    "{arg} is not supported; use -h or -P (power off) or -r (restart)"
                ));
            }
            // After the time comes the message, which nobody is sent.
            _ if delay_secs.is_some() => {}
            "now" => delay_secs = Some(0),
            time => {
                delay_secs = time
                    .strip_prefix('+')
                    .and_then(|minutes| minutes.parse::<u32>().ok())
                    .map(|minutes| u64::from(minutes) * 60);
                if delay_secs.is_none() {
                    return Err(format!(
                        "the time {time} is not supported; use now or +MINUTES"
                    ));
                }
            }
        }
    }
    Ok((action, delay_secs.unwrap_or(0)))
}

fn help(name: &str) {
    if name == "shutdown" {
        println!("usage: shutdown [-h|-P|-r] [now|+MINUTES] [message]");
        println!("  -h, -P  power off (the default)");
        println!("  -r      restart");
    } else {
        println!("usage: {name} [options]");
        println!("  -f, --force    restart or stop at once, without stopping the services");
        println!("  -n, --no-sync  do not write the disks first");
        println!("  -d SECONDS     wait this long first");
        println!("  -p             power off");
        println!("  --poweroff, --reboot, --halt  do this instead of what the name says");
    }
}

/// An argument that is not understood stops nothing.
fn refuse(name: &str, message: &str) -> ! {
    eprintln!("{name}: {message}; see {name} --help");
    std::process::exit(2);
}

fn delay(name: &str, value: &str) -> u64 {
    value
        .parse()
        .unwrap_or_else(|_| refuse(name, &format!("-d takes a number of seconds, not '{value}'")))
}

fn main() {
    let mut args = std::env::args().peekable();
    let prog = args.next().unwrap_or_default();
    let mut action = action_from_name(&prog);
    let mut force = false;
    let mut no_sync = false;
    let mut delay_secs: u64 = 0;
    let name = prog.rsplit('/').next().unwrap_or_default();

    if name == "shutdown"
        && args
            .peek()
            .is_none_or(|arg| arg != "--version" && arg != "--help")
    {
        match shutdown_args(args.by_ref()) {
            Ok((asked, delay)) => {
                action = Some(asked);
                delay_secs = delay;
            }
            Err(message) => {
                eprintln!("shutdown: {message}");
                std::process::exit(2);
            }
        }
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("rec-power {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => return help(name),
            "--poweroff" | "-p" => action = Some(Action::PowerOff),
            "--reboot" => action = Some(Action::Reboot),
            "--halt" => action = Some(Action::Halt),
            "-f" | "--force" => force = true,
            "-n" | "--no-sync" => no_sync = true,
            // Scripts pass these; nothing here depends on them.
            "-i" | "--no-wall" | "--no-wtmp" | "now" => {}
            "-d" => delay_secs = delay(name, &args.next().unwrap_or_default()),
            other if other.starts_with("-d") => delay_secs = delay(name, &other[2..]),
            other if other.starts_with('-') && other.len() > 1 && !other.starts_with("--") => {
                for ch in other[1..].chars() {
                    match ch {
                        'f' => force = true,
                        'n' => no_sync = true,
                        'p' => action = Some(Action::PowerOff),
                        'i' => {}
                        'h' => return help(name),
                        _ => refuse(name, &format!("-{ch} is not supported")),
                    }
                }
            }
            other => refuse(name, &format!("{other} is not supported")),
        }
    }

    let Some(action) = action else {
        eprintln!(
            "rec-power: invoke as poweroff/reboot/halt/shutdown or pass --poweroff/--reboot/--halt"
        );
        std::process::exit(2);
    };

    if unsafe { libc::geteuid() } != 0 {
        eprintln!("rec-power: must be run as root");
        std::process::exit(1);
    }

    if force {
        if delay_secs > 0 {
            std::thread::sleep(std::time::Duration::from_secs(delay_secs));
        }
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
    // never interrupts the delay or `/sbin/openrc shutdown`.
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

    if delay_secs > 0 {
        std::thread::sleep(std::time::Duration::from_secs(delay_secs));
    }

    let pid_fd = unsafe {
        libc::open(
            c"/run/rec-power.pid".as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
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
    let mut cmd = Command::new("/sbin/openrc");
    cmd.arg("shutdown");
    // SAFETY: pre_exec runs only async-signal-safe `libc::signal` to restore
    // default dispositions ignored by this detached shutdown helper.
    unsafe {
        cmd.pre_exec(|| {
            for sig in [libc::SIGHUP, libc::SIGTERM, libc::SIGINT] {
                libc::signal(sig, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    let _ = cmd.status();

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
