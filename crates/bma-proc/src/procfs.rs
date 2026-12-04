//! The Linux process table, read from `/proc`: what the crate counts and stops is what the
//! kernel says exists, never what the crate believes it started.

use std::time::Duration;

/// One process, from `/proc/<pid>/stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stat {
    pub pid: i32,
    pub ppid: i32,
    pub group: i32,
    pub session: i32,
    /// Exited and not yet reaped (`Z`) or gone (`X`), with no thread left: not running, not
    /// counted. A process whose main thread exited while another runs shows `Z` with more than
    /// one thread: it is alive.
    pub dead: bool,
    /// Clock ticks after boot. With the pid, names one process for good: a reused pid has a
    /// later start.
    pub start: u64,
    /// Its own and its reaped children's CPU, in clock ticks.
    pub cpu_ticks: u64,
}

/// Parses one `stat` line. `comm` may hold spaces and parentheses, so fields are read after the
/// last `)`.
pub(crate) fn parse(text: &str) -> Option<Stat> {
    let (head, tail) = text.rsplit_once(')')?;
    let pid = head.split_once(' ')?.0.trim().parse().ok()?;
    let fields: Vec<&str> = tail.split_whitespace().collect();
    let number = |index: usize| -> Option<u64> { fields.get(index)?.parse().ok() };
    let signed = |index: usize| -> Option<i32> { fields.get(index)?.parse().ok() };
    let state = *fields.first()?;
    let threads = number(17)?;
    Some(Stat {
        pid,
        ppid: signed(1)?,
        group: signed(2)?,
        session: signed(3)?,
        dead: (state == "Z" || state == "X") && threads <= 1,
        start: number(19)?,
        cpu_ticks: [11, 12, 13, 14]
            .iter()
            .filter_map(|index| number(*index))
            .sum(),
    })
}

/// The process `pid`, when it exists.
pub(crate) fn stat(pid: i32) -> Option<Stat> {
    parse(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// The process's name (`comm`), as its own threads set it: another process cannot change it.
pub(crate) fn comm(pid: i32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    text.get(open + 1..close).map(str::to_owned)
}

/// Every process the kernel shows, of every user: a run's process that turned setuid, or that
/// is not dumpable, is still the run's (its `stat` stays readable). Under a `hidepid` mount the
/// processes of other users are not shown at all (stated residual).
pub(crate) fn table() -> Vec<Stat> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_str().is_some_and(is_pid))
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            stat(pid)
        })
        .collect()
}

fn is_pid(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

/// Clock ticks as time.
pub(crate) fn ticks(ticks: u64) -> Duration {
    let per_second = rustix::param::clock_ticks_per_second().max(1);
    Duration::from_millis(ticks.saturating_mul(1000) / per_second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_with_spaces_and_parentheses_parses() {
        let line =
            "4242 (a b) (c)) S 1 4242 4242 0 -1 4194560 100 0 0 0 7 3 2 1 20 0 1 0 98765 0 0";
        let stat = parse(line).unwrap();
        assert_eq!(
            (stat.pid, stat.ppid, stat.group, stat.session),
            (4242, 1, 4242, 4242)
        );
        assert_eq!((stat.start, stat.cpu_ticks, stat.dead), (98765, 13, false));
        assert!(
            parse("4242 (x) Z 1 2 3 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 5")
                .unwrap()
                .dead
        );
        // A zombie main thread with another thread running is alive.
        assert!(
            !parse("4242 (x) Z 1 2 3 0 0 0 0 0 0 0 0 0 0 0 0 0 2 0 5")
                .unwrap()
                .dead
        );
        assert!(parse("garbage").is_none());
    }

    #[test]
    fn this_process_is_in_the_table() {
        let me = std::process::id() as i32;
        assert!(table().iter().any(|stat| stat.pid == me));
        // Not only ours: pid 1 belongs to root.
        assert!(table().iter().any(|stat| stat.pid == 1));
        assert!(stat(me).is_some_and(|stat| stat.start > 0));
    }
}
