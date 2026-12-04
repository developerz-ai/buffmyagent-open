//! Signals to one process of a run, never to a recycled pid.

/// A process of a run: its pid and start time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Member {
    pub pid: i32,
    pub start: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum Sig {
    Interrupt,
    Terminate,
    Stop,
    Kill,
}

impl Sig {
    pub(crate) fn raw(self) -> rustix::process::Signal {
        use rustix::process::Signal;
        match self {
            Sig::Interrupt => Signal::INT,
            Sig::Terminate => Signal::TERM,
            Sig::Stop => Signal::STOP,
            Sig::Kill => Signal::KILL,
        }
    }
}

/// Signals `member` if the pid still names the process that started at `member.start`. Each
/// signal goes through a pidfd opened before the start time is compared.
#[cfg(target_os = "linux")]
pub(crate) fn send(member: Member, sig: Sig) -> bool {
    use rustix::process::{Pid, PidfdFlags, kill_process, pidfd_open, pidfd_send_signal};
    let Some(pid) = Pid::from_raw(member.pid) else {
        return false;
    };
    let same = || crate::procfs::stat(member.pid).is_some_and(|stat| stat.start == member.start);
    match pidfd_open(pid, PidfdFlags::empty()) {
        // The pidfd names one process for good: compare its start once it is held.
        Ok(fd) => same() && pidfd_send_signal(&fd, sig.raw()).is_ok(),
        Err(rustix::io::Errno::NOSYS) => same() && kill_process(pid, sig.raw()).is_ok(),
        Err(_) => false,
    }
}

/// Without `/proc`: the whole group.
#[cfg(not(target_os = "linux"))]
pub(crate) fn send(member: Member, sig: Sig) -> bool {
    rustix::process::Pid::from_raw(member.pid)
        .is_some_and(|pid| rustix::process::kill_process_group(pid, sig.raw()).is_ok())
}
