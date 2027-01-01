//! What the service on this machine was set up with, read back from its definition: the commands that
//! act on the installed helper have to look where it looks, whatever the shell they run in says.
//!
//! Only what `definition.rs` writes is read. A definition that somebody changed may name a folder in a
//! way this does not understand, so then there is no answer, and never a guess.

use std::collections::BTreeMap;
use std::path::Path;

use super::manager::{file_name, has_task};

/// The variables a definition can name a folder with.
pub const FOLDERS: [&str; 5] = [
    "BMA_CONFIG_DIR",
    "BMA_STATE_DIR",
    "BMA_DAEMON_SOCKET",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
];

/// Names and values.
pub type Vars = BTreeMap<String, String>;

/// The variables of the service defined in `folder`. `None`: there is no service. On Windows it has
/// none: `service host` starts the helper without them.
///
/// # Errors
///
/// A sentence, when the definition does not read.
pub fn defined(folder: &Path) -> Result<Option<Vars>, String> {
    if cfg!(windows) {
        return Ok(has_task().then(Vars::new));
    }
    let file = folder.join(file_name());
    if !file.exists() {
        return Ok(None);
    }
    let refused = |file: &Path| {
        format!(
            "{} sets variables in a way this command does not read, and BMA_CONFIG_DIR or \
             BMA_STATE_DIR may be among them. Take them out there, set the two in this shell to the \
             folders of the helper, and run `buffmyagent service install`: it writes them down",
            file.display()
        )
    };
    let text = std::fs::read_to_string(&file).map_err(|_| refused(&file))?;
    let vars = if cfg!(target_os = "macos") {
        agent(&text)
    } else {
        unit(&text)
    };
    // What `systemctl --user edit` makes.
    let more = folder.join(format!("{}.d", file_name()));
    for added in std::fs::read_dir(more).into_iter().flatten().flatten() {
        let text = std::fs::read_to_string(added.path()).unwrap_or_default();
        if text.contains("Environment") {
            return Err(refused(&added.path()));
        }
    }
    vars.map(Some).ok_or_else(|| refused(&file))
}

/// The variables of a systemd unit.
fn unit(text: &str) -> Option<Vars> {
    let mut vars = Vars::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with(['#', ';']) || !line.contains("Environment") {
            continue;
        }
        let word = line.strip_prefix("Environment=\"")?.strip_suffix('"')?;
        let word = unquoted(word)?;
        let (name, value) = word.split_once('=')?;
        vars.insert(name.to_owned(), value.to_owned());
    }
    Some(vars)
}

/// The text of a quoted word of a unit.
fn unquoted(word: &str) -> Option<String> {
    let mut text = String::new();
    let mut rest = word.chars();
    while let Some(c) = rest.next() {
        text.push(match c {
            '\\' => rest.next().filter(|c| matches!(c, '\\' | '"'))?,
            '%' => rest.next().filter(|c| *c == '%')?,
            '"' => return None,
            c => c,
        });
    }
    Some(text)
}

/// The variables of a LaunchAgent.
fn agent(text: &str) -> Option<Vars> {
    let mut vars = Vars::new();
    let Some((_, after)) = text.split_once("<key>EnvironmentVariables</key>") else {
        return text.contains("<plist").then_some(vars);
    };
    let (block, _) = after.split_once("</dict>")?;
    let mut rest = block.trim().strip_prefix("<dict>")?.trim();
    while !rest.is_empty() {
        let (name, after) = rest.strip_prefix("<key>")?.split_once("</key>")?;
        let value = after.trim_start().strip_prefix("<string>")?;
        let (value, after) = value.split_once("</string>")?;
        vars.insert(from_xml(name)?, from_xml(value)?);
        rest = after.trim();
    }
    Some(vars)
}

fn from_xml(mut rest: &str) -> Option<String> {
    let mut text = String::new();
    while let Some((before, after)) = rest.split_once('&') {
        let (name, after) = after.split_once(';')?;
        text.push_str(before);
        text.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            _ => return None,
        });
        rest = after;
    }
    text.push_str(rest);
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::super::definition::{self, Place};
    use super::*;

    fn place() -> Place {
        let vars = [
            ("PATH", "/opt/a&b:/usr/bin"),
            ("BMA_STATE_DIR", "/s/a \"b\" 100% $HOME c\\d <e> &amp; é"),
        ];
        Place {
            vars: vars.map(|(n, v)| (n.to_owned(), v.to_owned())).to_vec(),
            ..Place::default()
        }
    }

    #[test]
    fn what_is_written_down_is_read_back_whatever_is_in_it() {
        let written: Vars = place().vars.into_iter().collect();
        assert_eq!(unit(&definition::unit(&place())), Some(written.clone()));
        assert_eq!(agent(&definition::agent(&place())), Some(written));
        let none = Place::default();
        assert_eq!(unit(&definition::unit(&none)), Some(Vars::new()));
        assert_eq!(agent(&definition::agent(&none)), Some(Vars::new()));
    }

    #[test]
    fn what_somebody_wrote_otherwise_is_not_guessed_at() {
        for line in [
            "Environment=BMA_STATE_DIR=/a",
            "Environment=\"A=1\" \"BMA_STATE_DIR=/a\"",
            "Environment=\"BMA_STATE_DIR=%h/a\"",
            "Environment=\"BMA_STATE_DIR=/a\\x20b\"",
            "EnvironmentFile=/etc/helper",
            "PassEnvironment=BMA_STATE_DIR",
        ] {
            assert_eq!(unit(&format!("[Service]\n{line}\n")), None, "{line}");
        }
        for block in [
            "<dict><key>A</key><integer>1</integer></dict>",
            "<dict><key>A</key><string>&#47;a</string></dict>",
            "<string>A</string></dict>",
        ] {
            let text = format!("<plist><dict><key>EnvironmentVariables</key>{block}</dict>");
            assert_eq!(agent(&text), None, "{block}");
        }
        assert_eq!(agent("bplist00"), None);
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    #[test]
    fn a_change_beside_the_unit_counts_too() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(defined(dir.path()), Ok(None));
        let file = dir.path().join(file_name());
        std::fs::write(&file, definition::unit(&place())).unwrap();
        assert!(defined(dir.path()).unwrap().unwrap().contains_key("PATH"));
        let more = dir.path().join(format!("{}.d", file_name()));
        std::fs::create_dir(&more).unwrap();
        std::fs::write(more.join("override.conf"), "[Service]\nNice=5\n").unwrap();
        assert!(defined(dir.path()).is_ok());
        let text = "[Service]\nEnvironment=BMA_STATE_DIR=/a\n";
        std::fs::write(more.join("override.conf"), text).unwrap();
        let why = defined(dir.path()).unwrap_err();
        assert!(why.contains("override.conf") && why.contains("BMA_STATE_DIR"));
    }
}
