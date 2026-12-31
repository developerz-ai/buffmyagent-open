//! How this machine stands ([`Here`]): whether what a local server may reach is held here, in the
//! one line that `buffmyagent stdio reach` and `status` begin with.

use bma_mcphost::local::Local;
use bma_sandbox::{Open, Reach, Why, leads};

use crate::Env;

/// What the person does so that a server starts.
pub(crate) const AGREE: &str = "no server starts until you agree: buffmyagent stdio reach agree";

/// This machine, looked at once for all that one command says of it: the rules are tried each time.
pub struct Here {
    /// This system holds the rules, whatever lies in the home.
    pub(crate) system: bool,
    /// Whether they hold for a server with no exception, and what they leave open: this system, then
    /// this person's own folders, where a link or a second name of a key can stand in the way.
    pub(crate) holds: Result<Vec<Open>, Why>,
    /// One socket can be opened and the others left closed.
    pub(crate) one_by_one: bool,
}

impl Here {
    /// Looks at it.
    #[must_use]
    pub fn look(env: &Env) -> Self {
        let system = bma_sandbox::here();
        Self {
            system: system.is_ok(),
            holds: system.and_then(|_| holds(env)),
            one_by_one: bma_sandbox::sockets_one_by_one(),
        }
    }

    /// How it stands: one line, for `status` too.
    #[must_use]
    pub fn stands(&self, settings: &Local) -> String {
        standing(&self.holds, settings.agreed(), settings.unprotected())
    }
}

fn holds(env: &Env) -> Result<Vec<Open>, Why> {
    let helper = [&env.config_dir, &env.state_dir].map(|folder| leads(folder));
    bma_sandbox::check(&Reach {
        home: env.home.clone().ok_or(Why::Place)?,
        keys: vec![helper[0].clone()],
        closed: helper.to_vec(),
        ..Reach::default()
    })
}

pub(crate) fn standing(
    here: &Result<Vec<Open>, Why>,
    agreed: &[Open],
    unprotected: bool,
) -> String {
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
