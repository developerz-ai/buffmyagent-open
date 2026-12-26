//! The places under a person's home, by name. One file, so that a reader can check it.
//!
//! Every hidden place of the home is closed, whether or not it is named here: a list of names is
//! always one tool behind. [`PROGRAMS`] are the exceptions, the folders with programs in them. The
//! names in [`KEYS`], [`SESSIONS`] and [`TOKENS`] stay closed wherever they lie, inside an opened
//! folder too, and behind a link in a visible one.

use std::path::Path;

/// What lies at `path`, for the question before an exception opens it; `None` for a visible place
/// nobody named.
#[must_use]
pub fn holds(path: &Path) -> Option<&'static str> {
    let within = |list: &[&str]| {
        path.ancestors()
            .any(|at| list.iter().any(|name| at.ends_with(name)))
    };
    let below = |list: &[&str]| list.iter().any(|place| path.starts_with(place));
    if within(KEYS) {
        Some("your keys lie there")
    } else if within(SESSIONS) || within(TOKENS) {
        Some("saved sign-ins, tokens or passwords of yours lie there")
    } else if below(&["/dev/pts"]) {
        Some("that is every terminal of yours: it can read what you type there, a password too")
    } else if path
        .iter()
        .any(|name| name.as_encoded_bytes().starts_with(b"."))
    {
        Some("that is a hidden place: programs keep saved sign-ins, tokens or passwords there")
    } else if below(TEMPORARY) {
        Some("every program of yours keeps temporary files there; sockets among them stay closed")
    } else {
        None
    }
}

/// Folders with keys, looked through for a second name before a server starts.
pub const KEYS: &[&str] = &[".gnupg", ".password-store", ".pki", ".ssh"];

/// Signed-in sessions, tokens and saved passwords. Closed to reading and to writing. Browser
/// profiles hold a hundred thousand files, so these are not looked through.
pub const SESSIONS: &[&str] = &[
    // Every program's, for a home that lies on a drive of Windows.
    "AppData",
    // Browsers and mail.
    ".cache/mozilla",
    ".config/BraveSoftware",
    ".config/chromium",
    ".config/google-chrome",
    ".config/google-chrome-beta",
    ".config/google-chrome-unstable",
    ".config/microsoft-edge",
    ".config/mozilla",
    ".config/opera",
    ".config/vivaldi",
    ".librewolf",
    ".mozilla",
    ".thunderbird",
    ".var/app",
    ".waterfox",
    ".zen",
    "snap",
    // Password managers and keyrings.
    ".config/1Password",
    ".config/Bitwarden",
    ".config/Bitwarden CLI",
    ".config/keepassxc",
    ".config/op",
    ".local/share/keyrings",
    ".local/share/kwalletd",
    // Clouds and clusters.
    ".aws",
    ".azure",
    ".boto",
    ".config/doctl",
    ".config/gcloud",
    ".config/hcloud",
    ".config/heroku",
    ".config/netlify",
    ".config/stripe",
    ".config/.wrangler",
    ".fly",
    ".kube",
    ".local/share/com.vercel.cli",
    ".oci",
    ".railway",
    ".s3cfg",
    ".supabase",
    ".terraform.d",
    ".vault-token",
    // Code hosts, registries and databases.
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".config/composer",
    ".config/configstore",
    ".config/gh",
    ".config/git/credentials",
    ".config/glab-cli",
    ".config/hub",
    ".config/pypoetry",
    ".config/rclone",
    ".docker",
    ".gem/credentials",
    ".git-credentials",
    ".gradle/gradle.properties",
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".my.cnf",
    ".netrc",
    ".npmrc",
    ".pgpass",
    ".pypirc",
    ".sentryclirc",
    ".yarnrc.yml",
    // Agents and models.
    ".cache/huggingface/token",
    ".cache/huggingface/stored_tokens",
    // Claude Code's folder is not named: `bma-paths` alone may name it (`tests/workspace_policy.rs`).
    // It is closed like every other hidden place.
    ".codex",
    ".config/github-copilot",
    ".cursor",
    ".gemini",
    ".local/share/opencode",
    // Wallets.
    ".bitcoin",
    ".config/solana",
    ".electrum",
    ".ethereum",
    ".monero",
    // Chat.
    ".config/Element",
    ".config/Signal",
    ".config/Slack",
    ".config/discord",
    ".local/share/TelegramDesktop",
    // What was typed.
    ".bash_history",
    ".local/share/fish",
    ".mysql_history",
    ".node_repl_history",
    ".psql_history",
    ".python_history",
    ".zsh_history",
];

/// Hidden folders that hold programs, and what those load. Always the folder with the programs and
/// never the one above it: beside `.cargo/bin` lies a token.
pub const PROGRAMS: &[&str] = &[
    ".asdf/installs",
    ".bun/bin",
    ".cache/puppeteer/chrome",
    ".cache/puppeteer/chrome-headless-shell",
    ".cargo/bin",
    ".deno/bin",
    ".fnm/node-versions",
    ".local/bin",
    ".local/lib",
    ".local/pipx/venvs",
    ".local/share/fnm/node-versions",
    ".local/share/mise/installs",
    ".local/share/pipx/venvs",
    ".local/share/uv/python",
    ".local/share/uv/tools",
    ".nvm/versions",
    ".pyenv/versions",
    ".rbenv/versions",
    ".rustup/toolchains",
    ".sdkman/candidates",
    ".volta/bin",
    ".volta/tools/image",
];

/// Where Playwright puts the browsers it downloads, and their names: a revision follows, as in
/// `chromium_headless_shell-1260`. Only those are opened. A server may have kept a profile beside
/// them, with its signed-in sessions.
pub const BROWSERS: (&str, &[&str]) = (
    ".cache/ms-playwright",
    &[
        "chromium",
        "chromium_headless_shell",
        "chromium_tip_of_tree",
        "chromium_tip_of_tree_headless_shell",
        "ffmpeg",
        "firefox",
        "firefox_beta",
        "webkit",
    ],
);

/// Files that hold a token or a key wherever they lie: closed inside every opened folder.
pub const TOKENS: &[&str] = &[
    ".credentials.json",
    ".env",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "auth.json",
    "credentials",
    "credentials.json",
    "credentials.toml",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "npmrc",
    "pip.conf",
    "token",
];

/// Hidden folders that may hold links to files the session starts, or to a tool's settings: where
/// such a link leads is closed like the folder it lies in.
pub const LINKED_FROM: &[&str] = &[
    ".bashrc.d",
    ".config",
    ".config/autostart",
    ".config/environment.d",
    ".config/fish",
    ".config/fish/conf.d",
    ".config/fish/functions",
    ".config/git",
    ".config/plasma-workspace/env",
    ".config/systemd/user",
    ".config/systemd/user/default.target.wants",
    ".config/zsh",
    ".local/share/applications",
    ".local/share/systemd/user",
    ".oh-my-zsh/custom",
    ".zsh",
];

/// Folders with the person's own programs, besides those on `PATH`: read and never written, and as
/// little what a link in there leads to.
pub const COMMANDS: &[&str] = &[".local/bin", "bin"];

/// Where a server may write outside the home, besides its own folders. The rest of the system it
/// may read, as far as the person may.
pub const WRITABLE: &[&str] = &["/media", "/mnt", "/proc", "/run/media", "/srv"];

/// Where every program of the person leaves its temporary files, most of them for itself alone:
/// closed. A server has a folder of its own for them.
pub const TEMPORARY: &[&str] = &["/tmp", "/var/tmp"];

/// The person's local mail, where a machine keeps some: closed.
pub const MAIL: &[&str] = &["/var/mail", "/var/spool/mail"];

/// The devices a server may use. No disk, no keyboard, no camera, no security key.
///
/// And no terminal: `/dev/pts` holds every terminal of the person, and a grant on it would let a
/// server read what is typed there. Landlock cannot tell a program's own from the others, so one
/// that opens a terminal for itself (python's `pty`) needs an exception, which opens them all.
/// `/dev/ptmx` alone opens none of them.
///
/// `/dev/shm` is open: without it python's `multiprocessing` makes no lock, queue or pool (tried on
/// Linux 7.0; Chrome does without). So a server can read what another program leaves there under a
/// name.
pub const DEVICES: &[&str] = &[
    "/dev/dri",
    "/dev/full",
    "/dev/kfd",
    "/dev/null",
    "/dev/nvidia-uvm",
    "/dev/nvidia0",
    "/dev/nvidiactl",
    "/dev/ptmx",
    "/dev/random",
    "/dev/shm",
    "/dev/urandom",
    "/dev/zero",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_question_says_what_lies_at_a_place() {
        for (path, says) in [
            ("/home/ana/.ssh", "keys"),
            ("/home/ana/.ssh/work/id", "keys"),
            ("/home/ana/.aws/config", "sign-ins"),
            ("/home/ana/.config/gh", "sign-ins"),
            ("/home/ana/.tool/credentials.toml", "sign-ins"),
            ("/dev/pts", "every terminal of yours"),
            ("/tmp/out.json", "temporary files"),
            ("/home/ana/.config", "a hidden place"),
            ("/home/ana/.new-tool/session", "a hidden place"),
        ] {
            assert!(holds(Path::new(path)).unwrap().contains(says), "{path}");
        }
        for path in ["/home/ana/code", "/home/ana/x.ssh"] {
            assert_eq!(holds(Path::new(path)), None, "{path}");
        }
    }
}
