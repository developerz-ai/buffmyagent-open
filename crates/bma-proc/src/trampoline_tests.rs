use super::*;

// Absolute paths on this system: a Unix one has no drive on Windows.
#[cfg(unix)]
const W: &str = "/w";
#[cfg(unix)]
const SH: &str = "/bin/sh";
#[cfg(windows)]
const W: &str = r"C:\w";
#[cfg(windows)]
const SH: &str = r"C:\bin\sh.exe";

fn os(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn only_the_exact_shape_parses() {
    let line = |change: fn(&mut Vec<&str>)| {
        let mut words = vec![
            COMMAND,
            "--helper",
            "1",
            "--cwd",
            W,
            "--sandbox",
            "off",
            "--",
            SH,
            "-c",
        ];
        change(&mut words);
        os(&words)
    };
    assert!(parse(&line(|_| ())).is_some());
    for bad in [
        line(|words| words[0] = "other"),
        line(|words| words[2] = "me"),
        line(|words| {
            words.drain(1..3);
        }),
        line(|words| words[4] = "w"),
        line(|words| words[6] = "strict"),
        line(|words| {
            words.remove(7);
        }),
        line(|words| words[8] = "sh"),
        line(|words| words.truncate(1)),
    ] {
        assert!(parse(&bad).is_none(), "{bad:?}");
        assert_eq!(run(&bad), REFUSED);
    }
}

/// A run of `SH` in `W` that this process starts.
fn told(sandbox: Sandbox, rest: &[OsString]) -> Run<'_> {
    Run {
        helper: std::process::id().try_into().unwrap(),
        cwd: Path::new(W),
        sandbox,
        program: Path::new(SH),
        rest,
    }
}

#[test]
fn args_round_trip() {
    let built = args(
        Path::new(W),
        &Sandbox::Off,
        Path::new(SH),
        &os(&["-c", "true"]),
    )
    .unwrap();
    let rest = os(&["-c", "true"]);
    assert_eq!(parse(&built), Some(told(Sandbox::Off, &rest)));
}

#[test]
fn a_reach_arrives_whole() {
    let reach = Reach {
        mode: bma_sandbox::Mode::Fs,
        home: W.into(),
        runtime: Some(W.into()),
        own: vec![W.into()],
        program: vec![SH.into()],
        closed: vec![W.into()],
        keys: vec![W.into()],
        path: vec![W.into()],
        exceptions: vec![bma_sandbox::Exception::Read(SH.into())],
    };
    let keys = Sandbox::Keys(Box::new(reach));
    let built = args(Path::new(W), &keys, Path::new(SH), &[]).unwrap();
    assert_eq!(parse(&built), Some(told(keys, &[])));
}
