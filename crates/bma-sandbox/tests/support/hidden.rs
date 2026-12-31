//! A kernel that cannot hold the rules, for one thread and all it starts: a filter answers the calls
//! they are made with as an older kernel does. So the shipped crates are tried as they are, and none
//! of them has a switch that turns the rules off.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};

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

/// Runs `test` on a thread for which the kernel has none of `lacks`.
pub fn on_a_kernel_without(lacks: Lacks, test: impl FnOnce() + Send + 'static) {
    let (call, errno) = match lacks {
        Lacks::Landlock => (libc::SYS_landlock_create_ruleset, libc::ENOSYS),
        Lacks::Filters => (libc::SYS_seccomp, libc::EINVAL),
    };
    let thread = std::thread::spawn(move || {
        let filter = SeccompFilter::new(
            [(call, Vec::new())].into(),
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
