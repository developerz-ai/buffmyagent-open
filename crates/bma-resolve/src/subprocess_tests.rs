//! What a program started by [`Cli::run`] can do in the environment it gets there: this test
//! binary, started again as if it were a vendor's CLI.
//!
//! Not on Windows, where nothing is started yet: with no `SystemRoot` in its environment a program
//! reaches no network there.

use std::net::{TcpListener, TcpStream, ToSocketAddrs};

use super::*;

const CHILD: &str = "subprocess::tests::child_opens_a_connection_and_looks_up_a_name";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bma-resolve-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_program_started_here_opens_a_connection_and_looks_up_a_name() {
    let scratch = Scratch::new("net");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cli = Cli {
        path: std::env::current_exe().unwrap(),
        major: 1,
        scratch: scratch.0.clone(),
    };
    let args = [CHILD, "--exact", "--ignored", "--nocapture"];
    let mut call = Call::new(
        args.map(OsString::from).to_vec(),
        STDOUT_CAP,
        Instant::now() + DEFAULT_TIMEOUT,
    );
    let port = listener.local_addr().unwrap().port();
    call.home_files.push(("port", port.to_string()));
    let ended = cli.run(&call).unwrap();
    let said =
        String::from_utf8_lossy(&[&ended.stdout[..], &ended.stderr[..]].concat()).into_owned();
    assert!(ended.success, "{said}");
    // A renamed child would run nothing and end well.
    assert!(said.contains("1 passed"), "{said}");
}

#[test]
#[ignore = "started by the test above, in the environment it is about"]
fn child_opens_a_connection_and_looks_up_a_name() {
    let port = std::fs::read_to_string("port").expect("started by the test above");
    let port: u16 = port.parse().unwrap();
    TcpStream::connect(("127.0.0.1", port)).unwrap();
    let found = ("localhost", port).to_socket_addrs().unwrap().next();
    assert!(found.is_some());
}
