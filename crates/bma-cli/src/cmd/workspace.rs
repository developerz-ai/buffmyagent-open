//! `buffmyagent workspace`: bind a directory of this machine to a project (105/11). Only here,
//! at the machine: no frame can add or change a binding.
//!
//! | Form | Does |
//! |---|---|
//! | `workspace add <org/project> <path> [--label <label>]` | binds an absolute directory |
//! | `workspace list` | prints every binding of every enrolment |
//! | `workspace remove <org/project>` | removes the project's binding |
//!
//! The file is `<config_dir>/enrolments/<org-slug>/workspaces.json`, the org slug taken from the
//! project. The helper's config and state directories, anything above them, the home directory
//! (`Env::home`, even when config and state are elsewhere) and `/` are refused, after links are
//! resolved.

use std::io::Write as _;
use std::path::Path;

use bma_proc::{Forbidden, Workspaces};
use bma_types::{Code, ProjectRef};

use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "workspace",
        usage: &[
            "buffmyagent workspace add <org/project> <path> [--label <label>]  bind a directory to a project",
            "buffmyagent workspace list                                        list the bound directories",
            "buffmyagent workspace remove <org/project>                        remove a project's binding",
        ],
        run: |args, env| Box::pin(async move { run(args, env) }),
    }
}

/// Runs `workspace` with `args`, the words after it.
pub fn run(args: &[&str], env: &Env) -> i32 {
    match args {
        ["add", project, path] => add(env, project, path, None),
        ["add", project, path, "--label", label] => add(env, project, path, Some(label)),
        ["list"] => list(env),
        ["remove", project] => remove(env, project),
        _ => {
            eprintln!("{}", usage());
            exit::USAGE
        }
    }
}

fn workspaces(env: &Env, project: &ProjectRef) -> Workspaces {
    let enrolment = env.config_dir.join("enrolments").join(project.org());
    Workspaces::open(
        &enrolment,
        Forbidden::new(env.home.as_deref(), &env.config_dir, &env.state_dir),
    )
}

fn parse(project: &str) -> Option<ProjectRef> {
    let parsed = project.parse().ok();
    if parsed.is_none() {
        eprintln!("buffmyagent: a project is written <org>/<project>");
    }
    parsed
}

fn add(env: &Env, project: &str, path: &str, label: Option<&str>) -> i32 {
    let Some(project) = parse(project) else {
        return exit::USAGE;
    };
    match workspaces(env, &project).add(&project, Path::new(path), label) {
        Ok(binding) => {
            eprintln!(
                "Bound {} to {} (label \"{}\"{}).",
                binding.path.display(),
                binding.project,
                binding.label,
                if binding.git { ", a git checkout" } else { "" }
            );
            exit::OK
        }
        Err(code) => refused(code),
    }
}

fn list(env: &Env) -> i32 {
    let enrolments = env.config_dir.join("enrolments");
    let Ok(entries) = std::fs::read_dir(&enrolments) else {
        eprintln!("No workspace is bound.");
        return exit::OK;
    };
    let mut rows = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let open = Workspaces::open(
            &entry.path(),
            Forbidden::new(env.home.as_deref(), &env.config_dir, &env.state_dir),
        );
        match open.list() {
            Ok(found) => rows.extend(found),
            Err(code) => return refused(code),
        }
    }
    if rows.is_empty() {
        eprintln!("No workspace is bound.");
    }
    rows.sort_by(|a, b| a.project.cmp(&b.project));
    let mut out = std::io::stdout().lock();
    for row in rows {
        let written = writeln!(
            out,
            "{}\t{}\t{}{}",
            row.project,
            row.label,
            row.path.display(),
            if row.git { "\tgit" } else { "" }
        );
        if written.is_err() {
            return exit::REFUSED;
        }
    }
    exit::OK
}

fn remove(env: &Env, project: &str) -> i32 {
    let Some(project) = parse(project) else {
        return exit::USAGE;
    };
    match workspaces(env, &project).remove(&project) {
        Ok(true) => {
            eprintln!("Removed the binding of {project}.");
            exit::OK
        }
        Ok(false) => {
            eprintln!("{project} has no binding.");
            exit::OK
        }
        Err(code) => refused(code),
    }
}

fn refused(code: Code) -> i32 {
    let text = match code {
        Code::HelperPathRefused => {
            "that directory cannot be bound: give an existing absolute directory that is not `/`, your home directory, or under the helper's own config or state directories"
        }
        _ => "the workspaces file could not be read or written",
    };
    eprintln!("buffmyagent: {text} ({code})");
    exit::REFUSED
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(root: &Path) -> Env {
        Env {
            origin: "https://hub.example.com".to_owned(),
            config_dir: root.join("config"),
            state_dir: root.join("state"),
            daemon_socket: root.join("none.sock"),
            home: None,
            in_run: false,
        }
    }

    fn root(name: &str) -> std::path::PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/bma-cli-test/workspace")
            .join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::fs::create_dir_all(root.join("code")).unwrap();
        std::fs::canonicalize(root).unwrap()
    }

    #[test]
    fn add_list_remove_round_trip() {
        let root = root("round-trip");
        let env = env(&root);
        let code = root.join("code");
        let code = code.to_str().unwrap();
        assert_eq!(run(&["add", "acme/app", code], &env), exit::OK);
        let file = root.join("config/enrolments/acme/workspaces.json");
        assert!(std::fs::read_to_string(&file).unwrap().contains("acme/app"));
        assert_eq!(run(&["list"], &env), exit::OK);
        assert_eq!(
            run(&["add", "acme/app", code, "--label", "main"], &env),
            exit::OK
        );
        assert_eq!(run(&["remove", "acme/app"], &env), exit::OK);
        assert!(!std::fs::read_to_string(&file).unwrap().contains("acme/app"));
    }

    #[test]
    fn refused_paths_and_bad_forms() {
        let root = root("refused");
        let env = env(&root);
        let state = root.join("state");
        assert_eq!(run(&["add", "acme/app", "/"], &env), exit::REFUSED);
        assert_eq!(
            run(&["add", "acme/app", state.to_str().unwrap()], &env),
            exit::REFUSED
        );
        assert_eq!(run(&["add", "acme/app", "relative"], &env), exit::REFUSED);
        assert_eq!(run(&["add", "not-a-project", "/tmp"], &env), exit::USAGE);
        assert_eq!(run(&["frobnicate"], &env), exit::USAGE);
        assert_eq!(run(&["list"], &env), exit::OK);
    }

    #[test]
    fn the_home_directory_is_refused_when_config_and_state_are_elsewhere() {
        let root = root("home");
        // Config and state live outside the home: only `Env::home` names it.
        let home = root.join("code");
        let env = Env {
            home: Some(home.clone()),
            in_run: false,
            ..env(&root)
        };
        assert_eq!(
            run(&["add", "acme/app", home.to_str().unwrap()], &env),
            exit::REFUSED
        );
    }
}
