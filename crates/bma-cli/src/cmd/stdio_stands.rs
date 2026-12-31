//! How this machine stands ([`stands`]): whether what a local server may reach is held here, in the
//! one line that `buffmyagent stdio reach` and `status` begin with.

use bma_mcphost::local::Local;
use bma_sandbox::{Open, Reach, Why, leads};

use crate::Env;

/// Whether the rules hold here for a server with no exception: this system, then this person's own
/// folders, where a link or a second name of a key can stand in the way.
fn holds(env: &Env) -> Result<Vec<Open>, Why> {
    bma_sandbox::here()?;
    let helper = [&env.config_dir, &env.state_dir].map(|folder| leads(folder));
    bma_sandbox::check(&Reach {
        home: env.home.clone().ok_or(Why::Place)?,
        keys: vec![helper[0].clone()],
        closed: helper.to_vec(),
        ..Reach::default()
    })
}

/// How this machine stands: one line, for `status` too.
#[must_use]
pub fn stands(settings: &Local, env: &Env) -> String {
    standing(&holds(env), settings.agreed(), settings.unprotected())
}

pub(crate) fn standing(
    here: &Result<Vec<Open>, Why>,
    agreed: &[Open],
    unprotected: bool,
) -> String {
    const AGREE: &str = "no server starts until you agree: buffmyagent stdio reach agree";
    match here {
        Ok(open) if open.is_empty() => "servers: kept from what is yours".to_owned(),
        Ok(open) => {
            let says: Vec<String> = open.iter().map(ToString::to_string).collect();
            let agreed = open.iter().all(|each| agreed.contains(each));
            let rest = if agreed { "you agreed to that" } else { AGREE };
            format!(
                "servers: partly kept from what is yours, {}. {rest}",
                says.join(", ")
            )
        }
        // What stands in the way here is a place, whatever was agreed to for the machine.
        Err(why @ Why::Unread { link: Some(_), .. }) => {
            format!("servers: only one that may read the place named here starts. {why}")
        }
        Err(why) if !why.holds_nothing() => format!("servers: none starts. {why}"),
        Err(why) if unprotected => {
            format!("servers: NOT PROTECTED, each can read your keys: {why}. You agreed to that")
        }
        Err(why) => format!("servers: nothing keeps them from your keys: {why}. {AGREE}"),
    }
}
