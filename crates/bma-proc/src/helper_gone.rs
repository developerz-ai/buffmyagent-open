//! A run does not outlive the helper that started it (Linux). The kill switch, the gates and the
//! person's `stop-all` all reach a run through the helper: once it is gone, killed or crashed, nobody
//! could stop a program that takes no notice of its closed pipes.
//!
//! The trampoline watches the helper on a thread of its own, and when that ends it kills every other
//! process of its run. It exits by itself then, as it does after any run. The kernel's own signal for
//! a dead parent is no way to do it: it is sent when the thread ends that started the child, and the
//! helper starts runs from threads that come and go.
//!
//! What it rests on is that the trampoline runs. A program under rules sends it no signal from Linux
//! 6.12 on ([`crate::held`]). Before that, and under no rules, one can stop or end it, and is then left
//! when the helper is killed. The person is told of every such Linux before a server starts there
//! ([`bma_sandbox::Open::Signals`]).

use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, getpid, getppid, pidfd_open};

use crate::group::{Member, Tracker};

/// How long after one kill the next look starts.
const LOOK_AGAIN: Duration = Duration::from_millis(5);
/// How often this process looks who its parent is, where the kernel does not tell it.
const LOOK_UP: Duration = Duration::from_millis(100);

/// Ends this run once the process `helper` is gone; `None` when that cannot be watched, or it is gone
/// already.
pub(crate) fn end_with(helper: i32) -> Option<()> {
    let helper = Pid::from_raw(helper)?;
    // Before Linux 5.3 there is no such thing.
    let watched = pidfd_open(helper, PidfdFlags::empty()).ok();
    // Asked once it is open: a number that was free again could be another process by then.
    if getppid() != Some(helper) {
        return None;
    }
    let me = getpid().as_raw_nonzero().get();
    let start = crate::procfs::stat(me)?.start;
    let watch = move || {
        if let Some(watched) = watched {
            while let Err(Errno::INTR) = poll(&mut [PollFd::new(&watched, PollFlags::IN)], None) {}
        }
        // The orphans of a process that ended have another parent by the time it is told.
        while getppid() == Some(helper) {
            std::thread::sleep(LOOK_UP);
        }
        let leader = Member { pid: me, start };
        let mut run = Tracker::new(me, start, Some(leader), &[]);
        // Until this process ends, with its last child: it may be about to start the program.
        loop {
            run.kill_now();
            std::thread::sleep(LOOK_AGAIN);
        }
    };
    let watching = std::thread::Builder::new().name("bma-helper-gone".into());
    watching.spawn(watch).ok().map(drop)
}
