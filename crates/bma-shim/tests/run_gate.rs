//! The daemon's run-handle table on its own: one run, one session; a handle admitted only from
//! inside its run's session, by the daemon's user, after the tree is attached and until the run
//! ends.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bma_shim::run_gate::{RunTree, Seen};
use bma_shim::{Peer, Processes, RunHandles};
use bma_types::Code;

/// A process table a test writes: each process's tree, and its parent (none: the first process).
#[derive(Default)]
struct Table(Mutex<HashMap<i32, RunTree>>, Mutex<HashMap<i32, i32>>);

/// A parent this table cannot read.
const UNREADABLE: i32 = -1;

impl Processes for Table {
    fn tree_of(&self, pid: i32) -> Option<RunTree> {
        self.0.lock().unwrap().get(&pid).copied()
    }

    fn above(&self, pid: i32) -> Option<Vec<i32>> {
        let parents = self.1.lock().unwrap();
        let above: Vec<i32> = std::iter::successors(parents.get(&pid), |at| parents.get(at))
            .copied()
            .collect();
        (!above.contains(&UNREADABLE)).then_some(above)
    }
}

const ME: u32 = 1000;
const A: RunTree = RunTree {
    session: 100,
    group: 100,
};

#[test]
fn a_handle_is_admitted_only_from_its_own_runs_tree_by_the_owner_while_it_runs() {
    let table = Arc::new(Table::default());
    table.0.lock().unwrap().extend([
        (101, A),
        // A process of run A that something inside the run moved into a group of its own.
        (
            102,
            RunTree {
                session: 100,
                group: 150,
            },
        ),
        (
            201,
            RunTree {
                session: 200,
                group: 200,
            },
        ),
        // Run B's process that moved into A's group number from its own session.
        (
            202,
            RunTree {
                session: 200,
                group: 100,
            },
        ),
        (
            301,
            RunTree {
                session: 1,
                group: 300,
            },
        ),
    ]);
    let handles = RunHandles::new(ME, Some(1), table.clone());
    let a = handles.issue("run-a").unwrap();
    let seen = |pid, uid| {
        handles.observe(Peer {
            pid: Some(pid),
            uid,
        })
    };
    assert_eq!(
        handles.admit(a.reveal(), seen(101, ME)).unwrap_err(),
        Code::HelperRunHandleRefused,
        "before the run's tree is attached"
    );
    for (tree, case) in [
        (
            RunTree {
                session: 1,
                group: 1,
            },
            "the daemon's own session",
        ),
        (
            RunTree {
                session: 100,
                group: 101,
            },
            "a run that does not lead its session",
        ),
    ] {
        let refused = handles.attach("run-a", tree).unwrap_err();
        assert_eq!(refused, Code::HelperRunHandleRefused, "{case}");
    }
    handles.attach("run-a", A).unwrap();
    let again = handles.attach("run-a", A).unwrap_err();
    assert_eq!(again, Code::HelperRunHandleRefused);
    // Run B started in A's session (a launcher that called setsid once) is refused, so no
    // process of B can ever stand inside A's session.
    let _b = handles.issue("run-b").unwrap();
    let shared = handles.attach("run-b", A).unwrap_err();
    assert_eq!(
        shared,
        Code::HelperRunHandleRefused,
        "two runs in one session"
    );
    assert_eq!(
        handles.admit(a.reveal(), seen(101, ME)).unwrap().run,
        "run-a"
    );
    // A process of run A that something inside the run moved into a group of its own.
    assert_eq!(
        handles.admit(a.reveal(), seen(102, ME)).unwrap().run,
        "run-a"
    );
    for (seen, case) in [
        (seen(201, ME), "a process started for run B"),
        (
            seen(202, ME),
            "run B's process in A's group number, from another session",
        ),
        (seen(301, ME), "an unrelated process of the same user"),
        (seen(101, ME + 1), "another user"),
        (
            handles.observe(Peer { pid: None, uid: ME }),
            "no peer process id",
        ),
        (seen(999, ME), "a process that is gone"),
    ] {
        let refused = handles.admit(a.reveal(), seen).unwrap_err();
        assert_eq!(refused, Code::HelperRunHandleRefused, "{case}");
    }
    let from_a = Seen {
        uid: ME,
        tree: Some(A),
        below_a_run: true,
    };
    for garbage in ["", "not base64 !", "AAAA", &"A".repeat(43)] {
        assert_eq!(
            handles.admit(garbage, from_a).unwrap_err(),
            Code::HelperRunHandleRefused
        );
    }
    let mut admitted = handles.admit(a.reveal(), from_a).unwrap();
    handles.end("run-a");
    assert!(
        *admitted.ended.borrow_and_update(),
        "an admitted socket hears the end"
    );
    assert_eq!(
        handles.admit(a.reveal(), from_a).unwrap_err(),
        Code::HelperRunHandleRefused
    );
    assert_eq!(format!("{a:?}"), "RunHandle(<redacted>)");
}

#[test]
fn a_peer_in_a_runs_session_is_inside_a_run_and_one_the_daemon_cannot_read_counts_as_inside() {
    let table = Arc::new(Table::default());
    let other = RunTree {
        session: 900,
        group: 900,
    };
    table.0.lock().unwrap().extend([(101, A), (901, other)]);
    let handles = RunHandles::new(ME, None, table.clone());
    let seen = |pid| {
        handles.observe(Peer {
            pid: Some(pid),
            uid: ME,
        })
    };
    // No run yet: a terminal is not inside one.
    assert!(!handles.inside_a_run(seen(101)));
    let _handle = handles.issue("run-a").unwrap();
    handles.attach("run-a", A).unwrap();
    assert!(handles.inside_a_run(seen(101)));
    assert!(!handles.inside_a_run(seen(901)));
    // Gone, or no pid: nothing proves it is outside.
    assert!(handles.inside_a_run(seen(555)));
    assert!(handles.inside_a_run(handles.observe(Peer { pid: None, uid: ME })));
    handles.end("run-a");
    assert!(!handles.inside_a_run(seen(101)));
}

/// A run's process that called `setsid()` is out of the run's session and still below its leader:
/// it widens nothing, and its handle is refused as before.
#[test]
fn a_process_that_left_its_runs_session_is_still_inside_the_run() {
    let alone = |pid| RunTree {
        session: pid,
        group: pid,
    };
    let table = Arc::new(Table::default());
    table.0.lock().unwrap().extend([
        (102, alone(102)),
        (103, alone(103)),
        (901, alone(901)),
        (902, alone(902)),
    ]);
    // 100 leads run A; 102 left its session, 103 is its child; 901 is a terminal's shell and 902
    // a process whose parents cannot be read.
    let parents = [
        (100, 50),
        (101, 100),
        (102, 101),
        (103, 102),
        (901, 40),
        (902, UNREADABLE),
    ];
    table.1.lock().unwrap().extend(parents);
    let handles = RunHandles::new(ME, None, table.clone());
    let peer = |pid| Peer {
        pid: Some(pid),
        uid: ME,
    };
    let inside = |pid| handles.inside_a_run(handles.observe(peer(pid)));
    let handle = handles.issue("run-a").unwrap();
    assert!(!inside(102), "no run started yet");
    handles.attach("run-a", A).unwrap();
    assert!(inside(102) && inside(103));
    assert!(!inside(901));
    assert!(inside(902), "nothing proves it is outside");
    assert_eq!(
        handles
            .admit(handle.reveal(), handles.observe(peer(102)))
            .unwrap_err(),
        Code::HelperRunHandleRefused
    );
    handles.end("run-a");
    assert!(!inside(102));

    // The daemon's own children, whatever run they came from and whether it is known or not.
    let daemon = i32::try_from(std::process::id()).unwrap();
    table.1.lock().unwrap().insert(40, daemon);
    assert!(!inside(901), "this table's caller is no daemon");
    let handles = RunHandles::new(ME, Some(daemon), table);
    assert!(handles.inside_a_run(handles.observe(peer(901))));
}
