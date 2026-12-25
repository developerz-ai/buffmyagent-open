//! For this crate's tests: enters the rules it is given, then becomes a program.
//!
//! ```text
//! bma-sandbox-try <version> <reach> <program> [args...]
//! bma-sandbox-try <version> <reach> --connect <socket>    a path, or @<name> for an abstract one
//! ```
//!
//! `<version>` is the newest Landlock it may use, by its number. `0` enters nothing: the same
//! attack without the rules, which has to work, or the test proves nothing.

/// Exit status: the rules cannot hold, and nothing was started.
#[cfg(target_os = "linux")]
const NOT_HELD: u8 = 122;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::os::unix::process::CommandExt;

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let [version, reach, program, rest @ ..] = args.as_slice() else {
        return 2.into();
    };
    if version != "0" {
        let version = bma_sandbox::version::Version::ALL
            .into_iter()
            .find(|each| version.to_str() == Some(&(*each as u8).to_string()));
        let (Some(version), Some(reach)) = (version, bma_sandbox::Reach::from_arg(reach)) else {
            return 2.into();
        };
        match bma_sandbox::enter_as(&reach, version) {
            Ok(open) => eprintln!("held, open: {open:?}"),
            Err(why) => {
                eprintln!("not held: {why}");
                return NOT_HELD.into();
            }
        }
    }
    if program == "--connect" {
        return connect(rest.first().and_then(|name| name.to_str()).unwrap_or(""));
    }
    let error = std::process::Command::new(program).args(rest).exec();
    eprintln!("not started: {error}");
    1.into()
}

/// Speaks to a Unix socket and prints what it answers.
#[cfg(target_os = "linux")]
fn connect(name: &str) -> std::process::ExitCode {
    use std::io::{Read, Write};
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};

    let stream = match name.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name)
            .and_then(|address| UnixStream::connect_addr(&address)),
        None => UnixStream::connect(name),
    };
    let mut answer = String::new();
    let printed = stream
        .and_then(|mut stream| stream.read_to_string(&mut answer))
        .and_then(|_| std::io::stdout().write_all(answer.as_bytes()));
    match printed {
        Ok(()) => 0.into(),
        Err(error) => {
            eprintln!("refused: {error}");
            1.into()
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    2.into()
}
