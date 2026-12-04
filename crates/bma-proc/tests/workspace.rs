//! Workspaces: what may be bound, what a lookup checks again, and that no frame can reach a
//! binding (this crate registers no message type, and the path types cannot be built outside it:
//! see the `compile_fail` examples on `WorkDir` and `Program`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod support;

use std::path::{Path, PathBuf};

use bma_proc::{Forbidden, Workspaces};
use bma_types::{Code, ProjectRef};
use support::scratch;

struct World {
    _dir: tempfile::TempDir,
    // Read by the Unix-only symlink cases below.
    #[cfg(unix)]
    root: PathBuf,
    home: PathBuf,
    config: PathBuf,
    state: PathBuf,
    workspaces: Workspaces,
}

fn world() -> World {
    let dir = scratch();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let home = root.join("home");
    let config = home.join(".config/buffmyagent");
    let state = home.join(".local/state/buffmyagent");
    let enrolment = config.join("enrolments/acme");
    for path in [&enrolment, &state, &home.join("code/app")] {
        std::fs::create_dir_all(path).unwrap();
    }
    let workspaces = Workspaces::open(&enrolment, Forbidden::new(Some(&home), &config, &state));
    World {
        _dir: dir,
        #[cfg(unix)]
        root,
        home,
        config,
        state,
        workspaces,
    }
}

fn project(text: &str) -> ProjectRef {
    text.parse().unwrap()
}

#[test]
fn root_home_and_the_helpers_own_directories_are_refused() {
    let w = world();
    let p = project("acme/app");
    let refused = [
        PathBuf::from("/"),
        w.home.clone(),
        w.config.clone(),
        w.state.clone(),
        w.state.join("."),
        w.config.join("enrolments/acme"),
        w.home.join(".config"),
        w.home.join("code/app/../../.local/state/buffmyagent"),
        PathBuf::from("relative/path"),
        w.home.join("missing"),
    ];
    for path in refused {
        assert_eq!(
            w.workspaces.add(&p, &path, None).err(),
            Some(Code::HelperPathRefused),
            "{}",
            path.display()
        );
    }
    assert!(w.workspaces.list().unwrap().is_empty(), "nothing was bound");
    let bound = w
        .workspaces
        .add(&p, &w.home.join("code/app"), None)
        .unwrap();
    assert_eq!(bound.label, "app");
    assert!(!bound.git);
}

#[cfg(unix)]
#[test]
fn a_symlink_to_root_or_into_the_state_directory_is_refused() {
    let w = world();
    let p = project("acme/app");
    let to_root = w.root.join("to-root");
    let to_state = w.root.join("to-state");
    let into_state = w.root.join("into-state");
    std::os::unix::fs::symlink("/", &to_root).unwrap();
    std::os::unix::fs::symlink(&w.state, &to_state).unwrap();
    std::fs::create_dir_all(w.state.join("runs")).unwrap();
    std::os::unix::fs::symlink(w.state.join("runs"), &into_state).unwrap();
    for path in [to_root, to_state, into_state] {
        assert_eq!(
            w.workspaces.add(&p, &path, None).err(),
            Some(Code::HelperPathRefused),
            "{}",
            path.display()
        );
    }
}

#[test]
fn a_binding_is_stored_canonical_and_looked_up_by_project() {
    let w = world();
    let app = w.home.join("code/app");
    std::fs::create_dir_all(app.join(".git")).unwrap();
    let p = project("acme/app");
    let bound = w
        .workspaces
        .add(&p, &w.home.join("code/./app/../app"), Some("main checkout"))
        .unwrap();
    assert_eq!(bound.path, app);
    assert!(bound.git);
    assert_eq!(w.workspaces.lookup(&p).unwrap().path(), app);
    assert_eq!(
        w.workspaces.lookup(&project("acme/other")).err(),
        Some(Code::HelperPathRefused)
    );
    let stored = std::fs::read_to_string(w.config.join("enrolments/acme/workspaces.json")).unwrap();
    assert!(stored.contains("\"main checkout\""));
    assert!(w.workspaces.remove(&p).unwrap());
    assert!(!w.workspaces.remove(&p).unwrap());
    assert!(w.workspaces.lookup(&p).is_err());
    for label in ["", "a\nb", "x".repeat(65).as_str()] {
        assert_eq!(
            w.workspaces.add(&p, &app, Some(label)).err(),
            Some(Code::HelperPathRefused)
        );
    }
}

#[test]
fn a_file_edited_on_disk_is_held_to_the_same_rules() {
    let w = world();
    let file = w.config.join("enrolments/acme/workspaces.json");
    for bad in [
        "/".to_owned(),
        w.state.display().to_string(),
        "relative".to_owned(),
    ] {
        let text = format!(
            r#"{{"version":1,"workspaces":[{{"project":"acme/app","path":{},"label":"x","git":false}}]}}"#,
            serde_json::to_string(&bad).unwrap()
        );
        std::fs::write(&file, text).unwrap();
        assert_eq!(
            w.workspaces.lookup(&project("acme/app")).err(),
            Some(Code::HelperPathRefused),
            "{bad}"
        );
    }
    std::fs::write(&file, "not json").unwrap();
    assert_eq!(
        w.workspaces.lookup(&project("acme/app")).err(),
        Some(Code::HelperEnrolmentInvalid)
    );
}

#[cfg(unix)]
#[test]
fn a_bound_directory_swapped_for_a_link_after_binding_is_refused_at_lookup() {
    let w = world();
    let app = w.home.join("code/app");
    let p = project("acme/app");
    w.workspaces.add(&p, &app, None).unwrap();
    std::fs::rename(&app, w.home.join("code/moved")).unwrap();
    std::os::unix::fs::symlink("/", &app).unwrap();
    assert_eq!(w.workspaces.lookup(&p).err(), Some(Code::HelperPathRefused));
}

#[test]
fn no_frame_can_add_or_change_a_binding() {
    let registration = bma_capability::registered()
        .into_iter()
        .find(|registration| registration.name == bma_proc_name())
        .expect("bma-proc is registered");
    assert!(
        registration.types.is_empty(),
        "bma-proc answers no message type: {:?}",
        registration.types
    );
    // The source holds no Deserialize on what starts a process: a frame cannot become one.
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["spawn.rs", "probe.rs", "env.rs", "trampoline.rs"] {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        let derives = text
            .lines()
            .any(|line| line.trim_start().starts_with("#[derive") && line.contains("Deserialize"));
        assert!(
            !derives && !text.contains("impl<'de>"),
            "{file} is deserializable"
        );
    }
}

fn bma_proc_name() -> &'static str {
    bma_proc::CAPABILITY
}
