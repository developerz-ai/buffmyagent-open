//! A run does not outlive the helper that started it (Linux). The kill switch, the gates and the
//! person's `stop-all` all reach a run through the helper: once it is gone, killed or crashed, nobody
//! could stop a program that takes no notice of its closed pipes.
//!
//! The trampoline watches the helper on a thread of its own, and when that ends it kills every other
//! process of its run. It exits by itself then, as it does after any run. The kernel's own signal for
//! a dead parent is no way to do it: it is sent when the thread ends that started the child, and the
//! helper starts runs from threads that come and go.

use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, getpid, getppid, pidfd_open};

use crate::group::{Member, Tracker};

/// How long after one kill the next look starts.
const LOOK_AGAIN: Duration = Duration::from_millis(5);

/// Ends this run once the process `helper` is gone; `None` when that cannot be watched, or it is gone
/// already.
pub(crate) fn end_with(helper: i32) -> Option<()> {
    let helper = Pid::from_raw(helper)?;
    let watched = pidfd_open(helper, PidfdFlags::empty()).ok()?;
    // Asked once it is open: a number that was free again could be another process by then.
    if getppid() != Some(helper) {
        return None;
    }
    let me = getpid().as_raw_nonzero().get();
    let start = crate::procfs::stat(me)?.start;
    let watch = move || {
        while let Err(Errno::INTR) = poll(&mut [PollFd::new(&watched, PollFlags::IN)], None) {}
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
