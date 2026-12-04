//! `buffmyagent report`: a redacted archive for a support ticket, built here, never uploaded
//! (`105/14`). It holds this command's doctor lines and the enrolments' and the daemon's log
//! lines, each read back through the redaction rules; never keys, never handle files. It prints
//! where the archive is and what is in it, for the person to attach themselves.

use crate::cmd::common::{layout, out, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "report",
        usage: &["buffmyagent report               build a redacted archive for a support ticket (nothing is sent)"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `report`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    if !args.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let doctor = crate::cmd::doctor::lines(env).await;
    let slugs = layout(env).enrolled().unwrap_or_default();
    let state = env.state_dir.clone();
    let stamp = bma_daemon::hello::now_ms();
    let built = tokio::task::spawn_blocking(move || {
        bma_control::report::build(&state, &slugs, &doctor, stamp)
    })
    .await;
    let Ok(Ok(report)) = built else {
        return refused(
            "the archive could not be written",
            bma_types::Code::HelperBusy,
        );
    };
    out(&format!("wrote {}", report.path.display()));
    for (name, lines) in &report.entries {
        out(&format!("  {name}  {lines} lines"));
    }
    for (name, why) in &report.skipped {
        out(&format!("  skipped {name}: {why}"));
    }
    if report.lines_left_out > 0 {
        out(&format!(
            "  {} lines left out: not the helper's own log lines",
            report.lines_left_out
        ));
    }
    out("nothing was uploaded: attach the archive to a support ticket yourself");
    exit::OK
}
