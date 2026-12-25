//! The places under a person's home that every local server finds closed. One list, so that a
//! reader can check it: what is not here, a server may read.

/// Folders with keys, looked through for a second name before a server starts.
pub const KEYS: &[&str] = &[".gnupg", ".password-store", ".pki", ".ssh"];

/// Signed-in sessions, tokens and saved passwords. Closed to reading and to writing. Browser
/// profiles hold a hundred thousand files, so these are not looked through.
pub const SESSIONS: &[&str] = &[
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
    // It closes with every other hidden place, before any of this is switched on.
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

/// Folders under the home that may hold links to files the session starts: such a file is as
/// little writable as the link to it.
pub const STARTED_FROM: &[&str] = &[
    "",
    ".config",
    ".config/autostart",
    ".config/environment.d",
    ".config/fish",
    ".config/fish/conf.d",
    ".config/systemd/user",
    ".config/systemd/user/default.target.wants",
    ".local/bin",
    ".local/share/applications",
    ".local/share/systemd/user",
    "bin",
];

/// Where a server may write outside the home, besides its own folders. The rest of the system it
/// may read, as far as the person may.
pub const WRITABLE: &[&str] = &["/media", "/mnt", "/proc", "/run/media", "/srv"];

/// Where every program of the person leaves its temporary files, most of them for itself alone:
/// closed. A server has a folder of its own for them.
pub const TEMPORARY: &[&str] = &["/tmp", "/var/tmp"];

/// The devices a server may use. No disk, no keyboard, no camera, no security key.
///
/// And no terminal: `/dev/pts` holds every terminal of the person, and a grant on it would let a
/// server read what is typed there. Landlock cannot tell a program's own from the others, so one
/// that opens a terminal for itself (python's `pty`) needs an exception, which opens them all.
/// `/dev/ptmx` alone opens none of them.
///
/// `/dev/shm` is open: browsers and python's `multiprocessing` keep shared memory there. So a server
/// can read what another program leaves there under a name.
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
