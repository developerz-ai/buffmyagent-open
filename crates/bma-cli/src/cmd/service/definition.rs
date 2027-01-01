//! The service's definition for each system: the files under `install/`, with what is this
//! machine's written in. Each format has its own way to write a character that means something in it.

use std::path::{Path, PathBuf};

use super::FOLDERS;

/// What a service on this machine is made with.
#[derive(Clone, Debug, Default)]
pub struct Place {
    /// The installed program, links followed.
    pub exe: PathBuf,
    /// The folder the install script puts the program in.
    pub installs: PathBuf,
    /// Where this system keeps a person's services ([`super::folder`]).
    pub folder: PathBuf,
    /// What the service has to know and does not get at sign-in, name and value: `PATH`, where the
    /// runners of local servers are found, and the variables that say where the helper's files are.
    pub vars: Vec<(String, String)>,
    /// The config and the state folder of the helper that a service that is there runs.
    pub runs_in: (PathBuf, PathBuf),
    /// Windows: `DOMAIN\name`.
    pub user: String,
}

impl Place {
    fn exe(&self) -> String {
        self.exe.display().to_string()
    }

    /// Why no definition can be written of this, if so.
    pub(super) fn refusal(&self) -> Option<String> {
        self.refusal_on(cfg!(windows))
    }

    fn refusal_on(&self, windows: bool) -> Option<String> {
        let exe = self.exe();
        // Each system reads a definition line by line, and the Task Scheduler puts a variable's value
        // in place of `%NAME%` with no way to say otherwise.
        if self.exe.to_str().is_none()
            || exe.contains(char::is_control)
            || (windows && exe.contains('%'))
        {
            return Some(format!(
                "a service cannot be told where {exe:?} is: move the program to a folder with a plain name"
            ));
        }
        for (name, value) in &self.vars {
            let named = FOLDERS.contains(&name.as_str());
            if named && windows {
                return Some(format!(
                    "{name} is set, and a service on Windows runs with the helper's own folders alone: \
                     run this in a window without it"
                ));
            }
            if value.contains(char::is_control) || (named && !Path::new(value).is_absolute()) {
                return Some(format!(
                    "{name} has to be a whole path on one line for a service to use it: {value:?}"
                ));
            }
        }
        None
    }
}

/// The systemd user unit.
pub(super) fn unit(place: &Place) -> String {
    // `$` starts a variable in a command line and nowhere else. The path is an argument there and not
    // the program: systemd takes no program with a quote, an apostrophe or a backslash in its path.
    let exe = quoted(&place.exe()).replace('$', "$$");
    let vars = place
        .vars
        .iter()
        .map(|(name, value)| format!("Environment={}", quoted(&format!("{name}={value}"))));
    include_str!("../../../../../install/linux/buffmyagent.service")
        .replace("{{exe}}", &exe)
        .replace("{{vars}}", &vars.collect::<Vec<_>>().join("\n"))
}

/// One word of a unit file.
fn quoted(text: &str) -> String {
    let text = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{text}\"")
}

/// The LaunchAgent.
pub(super) fn agent(place: &Place) -> String {
    let vars = place.vars.iter().map(|(name, value)| {
        format!(
            "    <key>{}</key>\n    <string>{}</string>",
            xml(name),
            xml(value)
        )
    });
    include_str!("../../../../../install/macos/com.buffmyagent.helper.plist")
        .replace("{{exe}}", &xml(&place.exe()))
        .replace("{{vars}}", &vars.collect::<Vec<_>>().join("\n"))
}

/// The scheduled task, as the Task Scheduler reads one: UTF-16 with its byte order mark.
pub(super) fn task(place: &Place) -> Vec<u8> {
    let text = include_str!("../../../../../install/windows/task.xml")
        .replace("{{exe}}", &xml(&place.exe()))
        .replace("{{user}}", &xml(&place.user));
    let text = format!("\u{feff}{text}");
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place() -> Place {
        Place {
            exe: PathBuf::from("/home/a b/50%$x/\"q\"&<y>/buffmyagent"),
            vars: vec![
                ("PATH".to_owned(), "/opt/a&b:/usr/bin".to_owned()),
                ("BMA_STATE_DIR".to_owned(), "/s/100%".to_owned()),
            ],
            user: "PC\\a&b".to_owned(),
            ..Place::default()
        }
    }

    #[test]
    fn a_unit_keeps_a_path_one_word_with_nothing_in_it_read() {
        let unit = unit(&place());
        assert!(
            unit.contains("' \"/home/a b/50%%$$x/\\\"q\\\"&<y>/buffmyagent\"\n"),
            "{unit}"
        );
        assert!(unit.contains("\nEnvironment=\"PATH=/opt/a&b:/usr/bin\"\n"));
        assert!(unit.contains("\nEnvironment=\"BMA_STATE_DIR=/s/100%%\"\n"));
        assert!(!unit.contains("{{"), "{unit}");
    }

    #[test]
    fn an_agent_and_a_task_are_xml_whatever_the_path() {
        let agent = agent(&place());
        let exe = "/home/a b/50%$x/&quot;q&quot;&amp;&lt;y&gt;/buffmyagent";
        assert!(
            agent.contains(&format!("<string>{exe}</string>")),
            "{agent}"
        );
        assert!(agent.contains("<string>/opt/a&amp;b:/usr/bin</string>"));
        assert!(!agent.contains("{{"), "{agent}");

        let bytes = task(&place());
        assert_eq!(bytes[..2], [0xff, 0xfe]);
        let units: Vec<u16> = bytes
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let task = String::from_utf16(&units).unwrap();
        assert!(task.contains(&format!("\"{exe}\" service host")), "{task}");
        assert_eq!(task.matches("<UserId>PC\\a&amp;b</UserId>").count(), 2);
        assert!(!task.contains("{{"), "{task}");
    }

    #[test]
    fn a_path_with_a_line_break_is_in_no_definition() {
        let mut lines = place();
        lines.exe = PathBuf::from("/home/a\nExecStartPre=b/buffmyagent");
        for windows in [false, true] {
            assert!(lines.refusal_on(windows).unwrap().contains("plain name"));
        }
    }

    #[test]
    fn a_task_holds_neither_a_percent_sign_nor_a_folder() {
        let mut task = place();
        assert!(task.refusal_on(true).unwrap().contains("plain name"));
        task.exe = PathBuf::from(r"C:\Users\a b\$x&y'\buffmyagent.exe");
        let why = task.refusal_on(true).unwrap();
        assert!(why.contains("BMA_STATE_DIR is set"), "{why}");
        task.vars.retain(|(name, _)| name == "PATH");
        assert_eq!(task.refusal_on(true), None);
    }

    /// What a whole path is, each system says for itself: these begin with no drive.
    #[cfg(unix)]
    #[test]
    fn a_unit_and_an_agent_hold_every_path_that_is_whole_and_on_one_line() {
        assert_eq!(place().refusal(), None);
        for value in ["state", "./state", "/s\nExecStartPre=b"] {
            let mut named = place();
            named.vars = vec![("BMA_STATE_DIR".to_owned(), value.to_owned())];
            let why = named.refusal().unwrap();
            assert!(
                why.contains("BMA_STATE_DIR has to be a whole path"),
                "{why}"
            );
        }
    }

    /// What `run --service` ends with has a meaning only if each service goes by it.
    #[test]
    fn each_service_starts_again_after_a_failure_and_not_after_an_end() {
        assert!(unit(&place()).contains("\nRestart=on-failure\n"));
        let agent = agent(&place());
        let kept = agent.split("<key>KeepAlive</key>").nth(1).unwrap();
        let kept: String = kept
            .split("</dict>")
            .next()
            .unwrap()
            .split_whitespace()
            .collect();
        assert_eq!(kept, "<dict><key>SuccessfulExit</key><false/>");
    }
}
