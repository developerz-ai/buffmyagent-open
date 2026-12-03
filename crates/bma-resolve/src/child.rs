//! The child of one [`crate::subprocess::Cli::run`]: its pipes read on their own threads within
//! their caps, its exit awaited until the deadline, and, past it, its whole process group
//! killed and the child reaped.

use std::io::Read;
use std::process::Child;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use bma_types::Code;
use zeroize::{Zeroize, Zeroizing};

use crate::subprocess::{Call, Finished, STDERR_CAP};

const POLL: Duration = Duration::from_millis(5);

type Captured = (Zeroizing<Vec<u8>>, bool);

/// Reads up to `cap` bytes on its own thread; `true` when the stream ran past the cap (the pipe
/// is then dropped, so the child cannot block on it).
fn reader(mut from: impl Read + Send + 'static, cap: usize) -> Result<Receiver<Captured>, Code> {
    let (to, received) = mpsc::channel();
    thread::Builder::new()
        .name("bma-cli-reader".into())
        .spawn(move || {
            // Sized once so the buffer never moves and leaves a copy behind.
            let mut buffer = Zeroizing::new(Vec::with_capacity(cap.saturating_add(1)));
            let mut chunk = [0_u8; 8192];
            let mut over = false;
            while let Ok(n @ 1..) = from.read(&mut chunk) {
                let take = n.min(cap.saturating_add(1) - buffer.len());
                buffer.extend_from_slice(chunk.get(..take).unwrap_or_default());
                if buffer.len() > cap {
                    over = true;
                    break;
                }
            }
            chunk.zeroize();
            let _ = to.send((buffer, over));
        })
        .map_err(|_| Code::SecretSourceUnavailable)?;
    Ok(received)
}

/// A reader's bytes, by the deadline and within its cap.
fn received(from: &Receiver<Captured>, deadline: Instant) -> Result<Zeroizing<Vec<u8>>, Code> {
    let left = deadline.saturating_duration_since(Instant::now());
    match from.recv_timeout(left.max(POLL)) {
        Ok((bytes, false)) => Ok(bytes),
        _ => Err(Code::SecretSourceUnavailable),
    }
}

pub(crate) fn collect(child: &mut Child, call: &Call<'_>) -> Result<Finished, Code> {
    let readers = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => reader(out, call.stdout_cap)
            .and_then(|out| Ok((out, reader(err, STDERR_CAP)?)))
            .and_then(|readers| Ok((readers, wait_until(child, call.deadline)?))),
        _ => Err(Code::SecretSourceUnavailable),
    };
    let Ok(((out, err), status)) = readers else {
        kill_group(child);
        let _ = child.kill();
        let _ = child.wait();
        // The readers end when the pipes close; their buffers are zeroed when they drop.
        return Err(Code::SecretSourceUnavailable);
    };
    // A clean exit too: anything the CLI left behind (holding stdout open, say) is not ours to
    // keep, and the pipes close only when it is gone.
    kill_group(child);
    let finished = Finished {
        success: status.success(),
        stdout: received(&out, call.deadline)?,
        stderr: received(&err, call.deadline)?,
    };
    // A signal (no exit code) is never a clean answer.
    status
        .code()
        .map(|_| finished)
        .ok_or(Code::SecretSourceUnavailable)
}

fn wait_until(child: &mut Child, deadline: Instant) -> Result<std::process::ExitStatus, Code> {
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| Code::SecretSourceUnavailable)?
        {
            return Ok(status);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Code::SecretSourceUnavailable);
        }
        thread::sleep(left.min(POLL));
    }
}

/// Kills the child's process group: the CLI and anything it started. On the refusal path the
/// child is not reaped yet, so the id is still its own. After a clean exit the child is reaped,
/// but Linux and the BSDs never hand out a pid that is still some group's id: while anything of
/// the group lives the id is ours, and once nothing does there is nothing to signal (a new
/// process given the number is not a group leader unless it makes itself one in that instant).
fn kill_group(child: &Child) {
    #[cfg(unix)]
    {
        // `process_group(0)`: the child's pid is its group's id.
        let group = rustix::process::Pid::from_child(child);
        // The group may be gone already; nothing to do then.
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    #[cfg(not(unix))]
    let _ = child;
}
