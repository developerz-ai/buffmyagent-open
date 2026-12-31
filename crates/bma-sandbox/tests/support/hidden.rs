//! A kernel that cannot hold the rules, for one thread and all it starts: a filter answers the calls
//! they are made with as an older kernel does. So the shipped crates are tried as they are, and none
//! of them has a switch that turns the rules off.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

/// What the kernel lacks.
#[derive(Clone, Copy, Debug)]
pub enum Lacks {
    /// Landlock: before Linux 5.13, or switched off when it was built.
    Landlock,
    /// Filters for system calls.
    Filters,
}

impl Lacks {
    /// Why nothing holds on such a kernel, as a refusal says it.
    pub fn cause(self) -> &'static str {
        match self {
            Lacks::Landlock => "kernel",
            Lacks::Filters => "filter",
        }
    }
}

/// What a machine that has the rules has no room for right now.
#[derive(Clone, Copy, Debug)]
pub enum Full {
    /// Another thread.
    Threads,
    /// Another open file.
    Files,
    /// Memory for the rules.
    Rules,
    /// Memory for the filter.
    Filters,
}

impl Full {
    pub const ALL: [Full; 4] = [Full::Threads, Full::Files, Full::Rules, Full::Filters];
}

/// Runs `test` on a thread for which the kernel has none of `lacks`.
pub fn on_a_kernel_without(lacks: Lacks, test: impl FnOnce() + Send + 'static) {
    let (call, errno) = match lacks {
        Lacks::Landlock => (libc::SYS_landlock_create_ruleset, libc::ENOSYS),
        Lacks::Filters => (libc::SYS_seccomp, libc::EINVAL),
    };
    answered(vec![(call, Vec::new())], errno, test);
}

/// Runs `test` on a thread for which the machine is `full`.
pub fn on_a_full_machine(full: Full, test: impl FnOnce() + Send + 'static) {
    let whole = |call| (call, Vec::new());
    let (calls, errno) = match full {
        Full::Threads => (
            vec![whole(libc::SYS_clone), whole(libc::SYS_clone3)],
            libc::EAGAIN,
        ),
        // Without flags it makes a ruleset. With one it says which Landlock there is, and opens
        // nothing.
        Full::Files => {
            let makes = SeccompCondition::new(2, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, 0);
            let makes = SeccompRule::new(vec![makes.unwrap()]).unwrap();
            let calls = vec![(libc::SYS_landlock_create_ruleset, vec![makes])];
            (calls, libc::EMFILE)
        }
        Full::Rules => (vec![whole(libc::SYS_landlock_restrict_self)], libc::ENOMEM),
        Full::Filters => (vec![whole(libc::SYS_seccomp)], libc::ENOMEM),
    };
    answered(calls, errno, test);
}

/// Runs `test` on a thread for which the kernel answers `calls` with `errno`.
pub fn answered(
    calls: Vec<(libc::c_long, Vec<SeccompRule>)>,
    errno: libc::c_int,
    test: impl FnOnce() + Send + 'static,
) {
    let thread = std::thread::spawn(move || {
        let filter = SeccompFilter::new(
            calls.into_iter().collect(),
            SeccompAction::Allow,
            SeccompAction::Errno(errno.try_into().unwrap()),
            std::env::consts::ARCH.try_into().unwrap(),
        );
        let filter: BpfProgram = filter.unwrap().try_into().unwrap();
        seccompiler::apply_filter(&filter).unwrap();
        test();
    });
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}
