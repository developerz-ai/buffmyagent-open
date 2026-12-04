//! The classes of contained roots and the rules a relative path must pass, all pure.
//!
//! | Class | Root under `base` | Allowed relative paths |
//! |---|---|---|
//! | `Skills` | `.claude/skills/` | `<name>/<file>` and deeper, `<name>` matching `^[a-z0-9][a-z0-9-]{0,63}$` |
//! | `Agents` | `.claude/agents/` | `<name>.md` only |
//! | `RunContext` | `.claude/` of a directory the helper created | `skills/<as Skills>`, `agents/<as Agents>` |
//!
//! At most [`MAX_FILES`] files in one skill directory (or one agents directory), each at most
//! [`MAX_FILE_BYTES`], and [`MAX_TOTAL_FILES`] under one class root. Every component, at every depth, passes [`check_component`]: ASCII
//! `[A-Za-z0-9._-]` only, so no look-alike or differently normalised spelling of a refused name
//! exists, and refused names compare without case, for case-insensitive filesystems.

use std::ffi::OsStr;

/// Files in one skill directory, or in one agents directory; directories in one are capped at
/// the same number.
pub const MAX_FILES: usize = 200;
/// Files under one class root, all skills together (and as many directories). `ASSUMPTION`,
/// published: ten full skills.
pub const MAX_TOTAL_FILES: usize = 10 * MAX_FILES;
/// Bytes in one file.
pub const MAX_FILE_BYTES: usize = 256 * 1024;
/// Bytes in one relative path.
pub(crate) const MAX_PATH_BYTES: usize = 512;
/// Bytes in one component.
pub(crate) const MAX_COMPONENT_BYTES: usize = 100;
/// Components in one relative path.
pub(crate) const MAX_DEPTH: usize = 8;

/// The files that are standing instructions or configuration, never written, in any directory.
const REFUSED_FILES: &[&str] = &[
    "settings.json",
    "settings.local.json",
    ".mcp.json",
    "claude.md",
    "claude.local.md",
    "agents.md",
];
/// The directories of executable configuration, never entered.
const REFUSED_DIRS: &[&str] = &["commands", "hooks", "rules"];
/// Windows device names, refused with any extension and in any case.
const DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
    "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// Where a contained root writes, and the shapes allowed under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathClass {
    /// `<base>/.claude/skills/`: one directory per skill.
    Skills,
    /// `<base>/.claude/agents/`: one `<name>.md` per agent.
    Agents,
    /// `<base>/.claude/` of a directory the helper created for a run (`107/15`'s `--add-dir`).
    RunContext,
}

impl PathClass {
    /// The directories under `base` that make the class root, in order.
    #[cfg(unix)]
    pub(crate) fn root(self) -> &'static [&'static str] {
        match self {
            Self::Skills => &[".claude", "skills"],
            Self::Agents => &[".claude", "agents"],
            Self::RunContext => &[".claude"],
        }
    }
}

/// A refusal rule, named in `meta.rule`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rule {
    /// An empty path or an empty component (`a//b`, a trailing `/`).
    Empty,
    /// A NUL byte.
    Nul,
    /// A path starting at a root: `/`, `\`.
    Absolute,
    /// A drive letter: `C:`.
    DriveLetter,
    /// A `\`: the only separator is `/`.
    Backslash,
    /// A `..` component.
    DotDot,
    /// A `.` component.
    Dot,
    /// A Windows device name (`CON`, `NUL.txt`, `com1`).
    DeviceName,
    /// A component ending in a dot or a space.
    TrailingDotOrSpace,
    /// `settings.json`, `settings.local.json`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`.
    RefusedFile,
    /// `commands`, `hooks`, `rules`.
    RefusedDir,
    /// A character outside `[A-Za-z0-9._-]`, or a name that is not UTF-8.
    Charset,
    /// A component starting with a dot.
    Hidden,
    /// A component or a path over its length.
    TooLong,
    /// More components than allowed.
    TooDeep,
    /// Not a shape the class allows.
    Shape,
    /// The skill (or agents) directory already holds [`MAX_FILES`] files or directories, or
    /// the class root [`MAX_TOTAL_FILES`].
    FileCount,
    /// Over [`MAX_FILE_BYTES`].
    FileSize,
    /// A symlink where a directory or a file was to be opened.
    Symlink,
    /// Something that is not a directory where a directory was to be opened.
    NotDirectory,
    /// A FIFO, device, socket or directory where a regular file was expected.
    NotRegularFile,
    /// The filesystem refused the call.
    Io,
}

impl Rule {
    /// The name in `meta.rule`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Nul => "nul",
            Self::Absolute => "absolute",
            Self::DriveLetter => "drive_letter",
            Self::Backslash => "backslash",
            Self::DotDot => "dot_dot",
            Self::Dot => "dot",
            Self::DeviceName => "device_name",
            Self::TrailingDotOrSpace => "trailing_dot_or_space",
            Self::RefusedFile => "refused_file",
            Self::RefusedDir => "refused_dir",
            Self::Charset => "charset",
            Self::Hidden => "hidden",
            Self::TooLong => "too_long",
            Self::TooDeep => "too_deep",
            Self::Shape => "shape",
            Self::FileCount => "file_count",
            Self::FileSize => "file_size",
            Self::Symlink => "symlink",
            Self::NotDirectory => "not_directory",
            Self::NotRegularFile => "not_regular_file",
            Self::Io => "io",
        }
    }
}

/// What a relative path must name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// A file to write: inside a skill directory, or an agent file.
    File,
    /// A file or a directory to remove: a skill directory may be named alone.
    Entry,
}

/// A relative path that passed every rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rel {
    /// The components below the class root.
    pub parts: Vec<String>,
    /// How many leading components make the directory whose files [`MAX_FILES`] counts.
    pub unit: usize,
}

/// Checks a relative path for `class`. The rules run in a fixed order, so a path breaking two
/// names the first.
pub(crate) fn parse(class: PathClass, rel: &OsStr, target: Target) -> Result<Rel, Rule> {
    let text = utf8(rel)?;
    if text.is_empty() {
        return Err(Rule::Empty);
    }
    if text.len() > MAX_PATH_BYTES {
        return Err(Rule::TooLong);
    }
    if text.starts_with(['/', '\\']) {
        return Err(Rule::Absolute);
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Rule::DriveLetter);
    }
    if text.contains('\\') {
        return Err(Rule::Backslash);
    }
    let parts: Vec<&str> = text.split('/').collect();
    if parts.len() > MAX_DEPTH {
        return Err(Rule::TooDeep);
    }
    for part in &parts {
        check_component(part)?;
    }
    let unit = shape(class, &parts, target)?;
    Ok(Rel {
        parts: parts.into_iter().map(str::to_owned).collect(),
        unit,
    })
}

/// The text of a path: NUL first, then UTF-8.
fn utf8(rel: &OsStr) -> Result<&str, Rule> {
    #[cfg(unix)]
    if std::os::unix::ffi::OsStrExt::as_bytes(rel).contains(&0) {
        return Err(Rule::Nul);
    }
    let text = rel.to_str().ok_or(Rule::Charset)?;
    if text.contains('\0') {
        return Err(Rule::Nul);
    }
    Ok(text)
}

/// The rules every component passes, at every depth, in every class.
pub(crate) fn check_component(part: &str) -> Result<(), Rule> {
    let lower = part.to_ascii_lowercase();
    match part {
        "" => Err(Rule::Empty),
        ".." => Err(Rule::DotDot),
        "." => Err(Rule::Dot),
        _ if part.len() > MAX_COMPONENT_BYTES => Err(Rule::TooLong),
        _ if is_device(part) => Err(Rule::DeviceName),
        _ if part.ends_with(['.', ' ']) => Err(Rule::TrailingDotOrSpace),
        _ if REFUSED_FILES.contains(&lower.as_str()) => Err(Rule::RefusedFile),
        _ if REFUSED_DIRS.contains(&lower.as_str()) => Err(Rule::RefusedDir),
        _ if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
        {
            Err(Rule::Charset)
        }
        _ if part.starts_with('.') => Err(Rule::Hidden),
        _ => Ok(()),
    }
}

/// True for a Windows device name, with or without an extension, in any case.
fn is_device(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let upper = stem.to_uppercase();
    DEVICES.contains(&upper.as_str())
}

/// True for a skill or agent name: `^[a-z0-9][a-z0-9-]{0,63}$`.
pub(crate) fn is_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Checks the class's shape; answers how many components make the counted directory.
fn shape(class: PathClass, parts: &[&str], target: Target) -> Result<usize, Rule> {
    match class {
        PathClass::Skills => skill_shape(parts, target),
        PathClass::Agents => agent_shape(parts).map(|()| 0),
        PathClass::RunContext => match parts.split_first() {
            Some((&"skills", rest)) => skill_shape(rest, target).map(|unit| unit + 1),
            Some((&"agents", rest)) => agent_shape(rest).map(|()| 1),
            _ => Err(Rule::Shape),
        },
    }
}

/// `<name>/<file>…` to write; `<name>[/…]` to remove.
fn skill_shape(parts: &[&str], target: Target) -> Result<usize, Rule> {
    let least = if target == Target::File { 2 } else { 1 };
    match parts.first() {
        Some(name) if parts.len() >= least && is_name(name) => Ok(1),
        _ => Err(Rule::Shape),
    }
}

/// `<name>.md`, alone.
fn agent_shape(parts: &[&str]) -> Result<(), Rule> {
    match parts {
        [file] if file.strip_suffix(".md").is_some_and(is_name) => Ok(()),
        _ => Err(Rule::Shape),
    }
}
