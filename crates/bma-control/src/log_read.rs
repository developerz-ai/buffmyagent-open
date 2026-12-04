//! Reading the log back for `buffmyagent logs`: the last lines of the newest file, then, with
//! `--follow`, each new line as it is written.
//!
//! | Platform | `--follow` |
//! |---|---|
//! | Linux | blocks on inotify for the logs directory: no polling; a rotation reopens the new file |
//! | others | not built: [`follow`] answers `Unsupported` and the command prints the tail only |
//!
//! Files are opened without following a link ([`crate::log_file::open_read`]).

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use crate::log_file::open_read;

/// The most bytes read from the end of the file for a tail.
pub const TAIL_BYTES: u64 = 1024 * 1024;

/// The last `max` complete lines of `path`, read from at most its last [`TAIL_BYTES`], and the
/// offset reading stopped at (where a follow starts).
///
/// # Errors
///
/// The file is missing, a link, or unreadable.
pub fn tail(path: &Path, max: usize) -> io::Result<(Vec<String>, u64)> {
    let mut file = open_read(path)?;
    let end = file.metadata()?.len();
    let start = end.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(end - start).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.split_terminator('\n').collect();
    // A tail that starts mid-file drops its first, partial line.
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let from = lines.len().saturating_sub(max);
    let kept = lines[from..]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
    Ok((kept, end))
}

/// Reads the whole lines of `file` past `offset`; returns the new offset (after the last `\n`).
#[cfg(target_os = "linux")]
fn read_new(
    file: &mut std::fs::File,
    offset: u64,
    out: &mut dyn FnMut(&str) -> bool,
) -> io::Result<(u64, bool)> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let Some(last) = bytes.iter().rposition(|b| *b == b'\n') else {
        return Ok((offset, true));
    };
    let text = String::from_utf8_lossy(&bytes[..last]);
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        if !out(line) {
            return Ok((offset + last as u64 + 1, false));
        }
    }
    Ok((offset + last as u64 + 1, true))
}

/// A follow of the newest file in a logs directory (`helper.log`), watching from the moment it
/// is made: lines written after [`Follower::new`] are never missed, even across one rotation.
/// Blocks on inotify between writes, so it never polls.
#[cfg(target_os = "linux")]
pub struct Follower {
    watch: std::os::fd::OwnedFd,
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
    offset: u64,
}

#[cfg(target_os = "linux")]
fn inode(file: &std::fs::File) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|meta| meta.ino())
}

#[cfg(target_os = "linux")]
impl Follower {
    /// Watches `dir` and opens its newest file at `offset` (where a tail stopped).
    ///
    /// # Errors
    ///
    /// The directory cannot be watched.
    pub fn new(dir: &Path, offset: u64) -> io::Result<Self> {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
        let watch = inotify::init(CreateFlags::CLOEXEC)?;
        let flags =
            WatchFlags::MODIFY | WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::MOVED_FROM;
        inotify::add_watch(&watch, dir, flags)?;
        let path = dir.join(crate::log_file::FILE);
        let file = open_read(&path).ok();
        let size = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map_or(0, |m| m.len());
        Ok(Self {
            watch,
            path,
            file,
            offset: if offset <= size { offset } else { 0 },
        })
    }

    /// Hands every new whole line to `out` until it answers `false`. A rotation (the file renamed
    /// away, a new one created) finishes the old file, then continues at the start of the new.
    ///
    /// # Errors
    ///
    /// The watch or a file cannot be read.
    pub fn run(mut self, out: &mut dyn FnMut(&str) -> bool) -> io::Result<()> {
        use std::mem::MaybeUninit;

        use rustix::fs::inotify::{ReadFlags, Reader};

        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut events = Reader::new(&self.watch, &mut buffer);
        loop {
            if let Some(open) = self.file.as_mut() {
                let (next, more) = read_new(open, self.offset, out)?;
                self.offset = next;
                if !more {
                    return Ok(());
                }
            }
            let event = events.next()?;
            let name = crate::log_file::FILE.as_bytes();
            if event
                .file_name()
                .is_none_or(|found| found.to_bytes() != name)
            {
                continue;
            }
            if event.events().intersects(ReadFlags::MOVED_FROM) {
                // Rotated away: the open file is the old one; read what it still holds, then let go.
                if let Some(mut old) = self.file.take()
                    && !read_new(&mut old, self.offset, out)?.1
                {
                    return Ok(());
                }
                continue;
            }
            // A new file in its place (or none open yet): open it unless it is the one held. Any
            // event can find the path already rotated (a `MODIFY` read late), so the held file is
            // finished first: nothing written to it before the rename is skipped.
            let held = self.file.as_ref().and_then(inode);
            if let Ok(fresh) = open_read(&self.path)
                && inode(&fresh) != held
            {
                if let Some(mut old) = self.file.take()
                    && !read_new(&mut old, self.offset, out)?.1
                {
                    return Ok(());
                }
                self.file = Some(fresh);
                self.offset = 0;
            }
        }
    }
}

/// Hands every new line of `dir`'s newest file to `out`, from `offset`, until `out` answers
/// `false` ([`Follower`]).
///
/// # Errors
///
/// As [`Follower::new`] and [`Follower::run`]; `Unsupported` off Linux.
#[cfg(target_os = "linux")]
pub fn follow(dir: &Path, offset: u64, out: &mut dyn FnMut(&str) -> bool) -> io::Result<()> {
    Follower::new(dir, offset)?.run(out)
}

/// Not built off Linux: the command prints the tail and says so.
///
/// # Errors
///
/// Always `Unsupported`.
#[cfg(not(target_os = "linux"))]
pub fn follow(_dir: &Path, _offset: u64, _out: &mut dyn FnMut(&str) -> bool) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}
