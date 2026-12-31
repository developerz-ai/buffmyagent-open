use bma_sandbox::Why;

use super::*;
use crate::cmd::stdio_stands::standing;

const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";

#[test]
fn it_says_partly_and_what_is_missing_and_asks_only_until_the_person_agreed() {
    let partly = Ok(vec![Open::Signals]);
    let asks = standing(&partly, &[], false);
    assert!(
        asks.contains("partly") && asks.contains("reach agree"),
        "{asks}"
    );
    assert!(asks.contains(&Open::Signals.to_string()), "{asks}");
    let agreed = standing(&partly, &[Open::Signals], false);
    assert!(
        agreed.contains("partly") && !agreed.contains("reach agree"),
        "{agreed}"
    );
    let held = standing(&Ok(Vec::new()), &[], false);
    assert!(
        !held.contains("partly") && !held.contains("agree"),
        "{held}"
    );
}

/// Whatever this machine is by the time it is written: it is not looked at again.
#[test]
fn what_is_kept_is_what_the_person_was_asked() {
    let asked = |here| agreement("acme", &here).map(|lines| lines.join("\n"));
    assert_eq!(asked(Ok(Vec::new())), None);
    let open = asked(Ok(vec![Open::Signals])).unwrap();
    assert!(open.contains(&Open::Signals.to_string()) && !open.contains("unprotected"));
    assert!(asked(Err(Why::Kernel)).unwrap().contains("unprotected"));
    let dir = tempfile::tempdir().unwrap();
    let key = bma_approval::sealed::MacKey::new([5; 32]);
    bma_approval::file_keys::install(dir.path(), std::sync::Arc::new(key));
    for (here, agreed, unprotected) in [
        (Ok(vec![Open::Signals]), vec![Open::Signals], false),
        (Err(Why::Kernel), Vec::new(), true),
        (Ok(Vec::new()), Vec::new(), false),
    ] {
        assert!(agree(dir.path(), &here).unwrap());
        let kept = Local::load(dir.path()).unwrap();
        assert_eq!(
            (kept.agreed(), kept.unprotected()),
            (&agreed[..], unprotected)
        );
    }
}

#[test]
fn where_nothing_holds_it_says_so_every_time() {
    for (unprotected, says) in [(false, "reach agree"), (true, "NOT PROTECTED")] {
        let line = standing(&Err(Why::Kernel), &[], unprotected);
        assert!(line.contains(says) && line.contains("your keys"), "{line}");
    }
    // Of a machine that could hold the rules, that was never agreed to.
    let second = Why::SecondName("/home/ana/.ssh/id".into());
    let line = standing(&Err(second), &[], true);
    assert!(line.contains("none starts"), "{line}");
}

/// A path the person allowed and somebody turned: it opens nothing, and `stdio reach` says so.
#[cfg(unix)]
#[test]
fn an_exception_that_leads_elsewhere_by_now_says_so_and_how_to_ask_again() {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().canonicalize().unwrap();
    for folder in ["tool", "keys"] {
        std::fs::create_dir(at.join(folder)).unwrap();
    }
    let link = at.join("cfg");
    std::os::unix::fs::symlink("tool", &link).unwrap();
    let allowed = Allowed::new(CONNECTION.parse().unwrap(), Exception::Write(link.clone()));
    assert_eq!(turned(&allowed), None);
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("keys", &link).unwrap();
    let line = turned(&allowed).unwrap();
    for says in ["OPENS NOTHING", "/tool when you were asked", "/keys now"] {
        assert!(line.contains(says), "{line}");
    }
    let again = format!("stdio reach allow {CONNECTION} {} --write", link.display());
    assert!(line.ends_with(&again), "{line}");
}

fn env(at: &Path) -> Env {
    Env {
        origin: "https://app.example.com".into(),
        config_dir: at.join("config"),
        state_dir: at.join("state"),
        daemon_socket: at.join("no-daemon.sock"),
        home: Some(at.join("home")),
        in_run: false,
    }
}

#[test]
fn a_place_is_called_closed_only_where_the_rules_hold() {
    let dir = tempfile::tempdir().unwrap();
    let told = lines(&Local::default(), &[], &env(dir.path())).join("\n");
    let holds = bma_sandbox::here().is_ok();
    assert_eq!(told.contains("closed to every server"), holds, "{told}");
}

/// Someone who keeps `~/.ssh/work -> /mnt/company`, or a key with a second name, is told so where
/// the helper's log sends them, and not to agree to something.
#[cfg(target_os = "linux")]
#[test]
fn what_stands_in_the_way_in_the_home_is_named_here() {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().canonicalize().unwrap();
    let env = env(&at);
    for folder in ["config", "state", "home/.ssh"] {
        std::fs::create_dir_all(at.join(folder)).unwrap();
    }
    let key = at.join("home/.ssh/id");
    std::fs::write(&key, "x").unwrap();
    let says = || Here::look(&env).stands(&Local::default());
    assert!(says().contains("kept from what is yours"), "{}", says());
    std::fs::hard_link(&key, at.join("home/copy")).unwrap();
    let line = says();
    assert!(
        line.contains("none starts") && line.contains(key.to_str().unwrap()),
        "{line}"
    );
    assert!(!line.contains("agree"), "{line}");
    // A place behind a link holds up all but the server it is opened to.
    let linked = Why::Unread {
        folder: "/mnt/company".into(),
        link: Some("/home/ana/.ssh/work".into()),
        full: true,
    };
    let line = standing(&Err(linked), &[], false);
    assert!(line.contains("only one that may read"), "{line}");
    assert!(
        line.ends_with("stdio reach allow <connection> /mnt/company"),
        "{line}"
    );
}

#[test]
fn the_question_says_what_an_exception_costs() {
    let connection = CONNECTION.parse().unwrap();
    let ask = |what| question("acme", &Allowed::new(connection, what), &[]).join("\n");
    assert!(ask(Exception::Read("/home/ana/.ssh".into())).contains("your keys"));
    assert!(ask(Exception::Write("/dev/pts".into())).contains("every terminal of yours"));
    let socket = ask(Exception::Socket("/run/db.sock".into()));
    let own = ask(Exception::OwnSockets);
    assert!(own.contains("may make sockets of its own"), "{own}");
    for asked in [socket, own] {
        assert_eq!(
            asked.contains(&Open::Sockets.to_string()),
            !bma_sandbox::sockets_one_by_one()
        );
    }
    // Not in `/home`, which is a link on macOS: the question would say where it leads.
    assert_eq!(
        ask(Exception::Read("/Users/ana/code".into()))
            .lines()
            .count(),
        1
    );
    // A hidden place nobody named.
    assert!(ask(Exception::Read("/home/ana/.new-tool/x".into())).contains("saved sign-ins"));
}

#[cfg(unix)]
#[test]
fn the_question_tells_of_the_place_a_link_leads_to_as_well() {
    let dir = tempfile::Builder::new().prefix("home").tempdir().unwrap();
    let connection = CONNECTION.parse().unwrap();
    for (folder, says) in [(".new-tool", "a hidden place"), (".ssh", "your keys")] {
        std::fs::create_dir(dir.path().join(folder)).unwrap();
        let link = dir.path().join(&folder[1..]);
        std::os::unix::fs::symlink(folder, &link).unwrap();
        let typed = places::holds(&link);
        let led = std::fs::canonicalize(&link).unwrap();
        let allowed = Allowed::new(connection, Exception::Read(link));
        let asked = question("acme", &allowed, &[]).join("\n");
        let leads = format!("it leads to {}", led.display());
        assert!(asked.contains(&leads), "{asked}");
        assert!(asked.contains(says), "{asked}");
        assert!(typed.is_none_or(|typed| asked.contains(typed)), "{asked}");
    }
}

/// Full Chrome makes a socket for its profile. The person reads that before they approve the server
/// and in `stdio reach`, with the way that needs no exception first.
#[test]
fn a_server_that_starts_a_browser_says_which_one_starts_here() {
    let connection: ConnectionId = CONNECTION.parse().unwrap();
    let pin = |package: &str| Approval::new(connection, Runner::Npx, package, "1", "x");
    for package in BROWSERS {
        assert!(browser(&pin(package), true).is_some(), "{package}");
        assert_eq!(browser(&pin(package), false), None, "{package}");
    }
    assert_eq!(browser(&pin("example-server"), true), None);
    let line = starts_a_browser(connection);
    let shell = line.find("chrome-headless-shell").unwrap();
    let command = format!("stdio reach allow {CONNECTION} --own-sockets");
    assert!(shell < line.find(&command).unwrap(), "{line}");
    // The browser's own guard goes with that, whoever starts it: the person reads what it means.
    for says in [
        "--no-sandbox, with this helper or without",
        "do what this server can",
    ] {
        assert!(line.contains(says), "{line}");
    }
    assert!(line.ends_with(&Open::Sockets.to_string()), "{line}");
}

#[test]
fn a_server_that_can_start_containers_is_said_to_read_everything() {
    let connection = CONNECTION.parse().unwrap();
    let pin = |runner, package: &str| Approval::new(connection, runner, package, "1", "x");
    let ask = |socket: &str, pin: Approval| {
        let what = Exception::Socket(socket.into());
        question("acme", &Allowed::new(connection, what), &[pin]).join("\n")
    };
    for engine in ENGINES {
        let pin = pin(Runner::Binary, &format!("/usr/bin/{engine}"));
        assert!(is_engine(&pin), "{engine}");
        assert!(ask("/run/any.sock", pin).contains(CONTAINERS), "{engine}");
    }
    for socket in ENGINE_SOCKETS {
        let other = pin(Runner::Binary, "/opt/server");
        assert!(ask(&format!("/run/{socket}"), other).contains(CONTAINERS));
    }
    let other = pin(Runner::Binary, "/opt/server");
    assert!(!ask("/run/db.sock", other).contains(CONTAINERS));
    // Nor for one of another connection.
    let theirs = "0192f0c0-3333-7000-8000-000000000004".parse().unwrap();
    let theirs = Approval::new(theirs, Runner::Binary, "/usr/bin/docker", "1", "x");
    assert!(!ask("/run/db.sock", theirs).contains(CONTAINERS));
}

#[test]
fn a_server_in_a_container_is_told_with_what_holds_it_and_what_does_not() {
    let line = in_container(CONNECTION.parse().unwrap());
    for says in ["Docker keeps it", "no folder", "It reaches the network"] {
        assert!(line.contains(says), "{line}");
    }
}
