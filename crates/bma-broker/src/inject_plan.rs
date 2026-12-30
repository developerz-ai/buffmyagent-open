//! [`InjectPlan`]: the inject rules of a sealed item, applied at call time (plan 104, slice 27).
//!
//! An item sealed through a credential form carries several fields and the rules that say where
//! each one goes ([`InjectRule`]). The rules are part of the item's authenticated data, so the
//! cloud cannot redirect a value. At call time the executor:
//!
//! 1. admits the URL against the item's sealed binding (a [`BoundUrl`](crate::BoundUrl));
//! 2. runs [`crate::placeholder::check_placeholders`] and
//!    [`crate::placeholder::fill_agent_placeholders`] over what the agent sent;
//! 3. builds the plan ([`InjectPlan::build`]): every rule checked, every variable known, no two
//!    rules on one position, TOTP codes computed for `now_unix`;
//! 4. applies it ([`InjectPlan::apply`]) to the [`RequestParts`], signs SigV4 if the plan has it
//!    ([`InjectPlan::sigv4`]), and scrubs the response with [`InjectPlan::needles`].
//!
//! Rules run after the binding check, never before. [`RequestParts`] has no scheme, host or
//! port, so no rule can change where the request goes.

mod fields;
mod hop;
mod json_splice;
mod login;
mod parts;
mod place;
mod position;
mod reads;
mod render;
mod rule;
mod template;

use bma_types::Code;
use zeroize::Zeroizing;

pub use fields::{FieldValue, Fields, MAX_NAME, is_name};
pub use login::{Sigv4Login, SqlLogin};
pub use parts::{QueryPair, RequestBody, RequestParts};
pub use position::Position;
pub use render::MIN_LINE_NEEDLE;
pub use rule::{InjectRule, SIGV4_HEADERS, reserved_headers};
pub use template::{MAX_TEMPLATE, Piece, Template};

pub(crate) use parts::{essence, form_pairs, percent_decode};
pub(crate) use render::with_sigv4_keys;

use crate::error::Refusal;
use crate::redact::Needles;
use crate::secret::SecretBytes;
use crate::warning::Warning;
use login::{any, sealed};
use render::Vars;

/// The rules of one item, resolved against its fields for one call.
pub struct InjectPlan<'f> {
    fields: &'f Fields,
    writes: Vec<(Position, Zeroizing<Vec<u8>>)>,
    extra: Vec<Zeroizing<Vec<u8>>>,
    sql: Option<SqlLogin<'f>>,
    sigv4: Option<Sigv4Login<'f>>,
    /// The bytes the rules may still render.
    room: usize,
}

/// Rule count and positions only.
impl std::fmt::Debug for InjectPlan<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let positions: Vec<String> = self.writes.iter().map(|(p, _)| p.to_string()).collect();
        f.debug_struct("InjectPlan")
            .field("writes", &positions)
            .field("sql_login", &self.sql.is_some())
            .field("sigv4", &self.sigv4.is_some())
            .finish()
    }
}

fn refuse(code: Code, rule: usize) -> Refusal {
    Refusal::from(code).with_meta("rule", rule.to_string())
}

impl<'f> InjectPlan<'f> {
    /// Resolves `rules` against `fields` at Unix time `now_unix` (for TOTP).
    ///
    /// Refused with [`Code::SecretFormatUnsupported`] and `meta.rule` (the rule's index):
    /// a malformed rule or template, a name no field or TOTP variable has, a sealed-only slot
    /// (`password`, `secret_access_key`, `seed`) naming an `agent` field, a TOTP variable that
    /// shadows a field or that no template reads, two rules on one position (`meta.position`),
    /// a `:` in a `basic` user name, and rules that render more than the limits of `render.rs`.
    /// A bad TOTP seed is [`Code::SecretValueInvalid`], and so are sealed fields that are too
    /// large to scrub together.
    pub fn build(rules: &[InjectRule], fields: &'f Fields, now_unix: u64) -> Result<Self, Refusal> {
        let mut totp: Vec<(String, Zeroizing<String>)> = Vec::new();
        let mut extra = Vec::new();
        let mut taken: Vec<Position> = Vec::new();
        for (at, rule) in rules.iter().enumerate() {
            rule.check().map_err(|code| refuse(code, at))?;
            for position in rule.positions() {
                if taken.iter().any(|t| t.overlaps(&position)) {
                    return Err(refuse(Code::SecretFormatUnsupported, at)
                        .with_meta("position", position.to_string()));
                }
                taken.push(position);
            }
            if let (InjectRule::Totp { seed, into, .. }, Some(params)) = (rule, rule.totp_params())
            {
                let reads = |r: &InjectRule| r.reads().is_ok_and(|names| names.contains(into));
                let unread = !rules.iter().any(reads);
                let clash = fields.get(into).is_some() || totp.iter().any(|(n, _)| n == into);
                if unread || clash {
                    return Err(refuse(Code::SecretFormatUnsupported, at));
                }
                let seed = sealed(fields, seed, at)?;
                let [prev, now, next] =
                    render::totp_codes(seed, now_unix, params).map_err(|c| refuse(c, at))?;
                for code in [&prev, &now, &next] {
                    extra.push(Zeroizing::new(code.as_bytes().to_vec()));
                }
                totp.push((into.clone(), now));
            }
        }
        let vars = Vars {
            fields,
            totp: &totp,
        };
        let mut plan = Self {
            fields,
            writes: Vec::new(),
            extra,
            sql: None,
            sigv4: None,
            room: render::MAX_PLAN_BYTES,
        };
        for (at, rule) in rules.iter().enumerate() {
            plan.resolve(rule, &vars, at)?;
        }
        if render::scrub_bytes(fields, &plan.extra) > render::MAX_SCRUB_BYTES {
            return Err(Code::SecretValueInvalid.into());
        }
        Ok(plan)
    }

    fn resolve(&mut self, rule: &InjectRule, vars: &Vars<'_>, at: usize) -> Result<(), Refusal> {
        let fields = self.fields;
        if let Some(text) = rule.template() {
            let template = Template::parse(text).map_err(|c| refuse(c, at))?;
            if !template.vars().all(|name| vars.knows(name)) {
                return Err(refuse(Code::SecretFormatUnsupported, at));
            }
            let room = self.room.min(render::MAX_RULE_BYTES);
            let rendered = render::render(&template, vars, room).map_err(|c| refuse(c, at))?;
            self.room -= rendered.bytes.len();
            if rendered.secret {
                self.extra.push(rendered.bytes.clone());
            }
            for position in rule.positions() {
                self.writes.push((position, rendered.bytes.clone()));
            }
            return Ok(());
        }
        match rule {
            InjectRule::Basic { username, password } => {
                let user = any(fields, username, at)?;
                let (pair, header) = render::basic(&user, sealed(fields, password, at)?)
                    .map_err(|c| refuse(c, at))?;
                let header = Zeroizing::new(header.as_bytes().to_vec());
                self.extra.extend([pair, header.clone()]);
                self.writes
                    .push((Position::Header("authorization".into()), header));
            }
            InjectRule::SqlLogin {
                username,
                password,
                database,
            } => {
                self.sql = Some(SqlLogin {
                    username: any(fields, username, at)?,
                    password: sealed(fields, password, at)?,
                    database: any(fields, database, at)?,
                });
            }
            InjectRule::Sigv4 {
                access_key_id,
                secret_access_key,
                session_token,
                region,
                service,
            } => {
                self.sigv4 = Some(Sigv4Login {
                    access_key_id: any(fields, access_key_id, at)?,
                    secret_access_key: sealed(fields, secret_access_key, at)?,
                    session_token: session_token
                        .as_deref()
                        .map(|n| any(fields, n, at))
                        .transpose()?,
                    region: region.clone(),
                    service: service.clone(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Writes every rule's value into `parts`, in rule order. A value that cannot go at its
    /// position, a missing path segment, or a body that is not the JSON or form the rule needs
    /// refuses with `meta.position`. On a refusal `parts` is half-written: drop it, the call
    /// does not run.
    pub fn apply(&self, parts: &mut RequestParts) -> Result<(), Refusal> {
        place::place(parts, &self.writes)
    }

    /// The needles for scrubbing this call's response: every sealed field of the item (whole,
    /// and by line for lines of [`MIN_LINE_NEEDLE`] bytes or more), every rendered value that
    /// holds a sealed field or a code, the `basic` pair, and the previous, current and next TOTP
    /// codes. A sealed value under [`crate::MIN_SECRET`] bytes is [`Code::SecretValueInvalid`].
    pub fn needles(&self) -> Result<(Needles, Vec<Warning>), Refusal> {
        render::needles(self.fields, &self.extra).map_err(Refusal::from)
    }

    /// What [`Self::needles`] is built from: the sealed fields, and every other form to scrub.
    /// For a caller that builds the matcher itself, beside another secret's forms (`scrub.rs`).
    pub(crate) fn scrub_forms(&self) -> (Vec<&'f SecretBytes>, Vec<Zeroizing<Vec<u8>>>) {
        render::forms(self.fields, &self.extra)
    }

    /// True when a rule writes into the path or the body. Such a request is made for the URL the
    /// scope judged: sent again to the target of a redirect, the rule would write the value into
    /// another path or another body.
    #[must_use]
    pub fn is_pinned(&self) -> bool {
        let mut positions = self.writes.iter().map(|(position, _)| position);
        positions.any(|at| at.in_body() || matches!(at, Position::Path(_)))
    }

    /// True when a rule writes into the body.
    #[must_use]
    pub fn writes_body(&self) -> bool {
        self.writes.iter().any(|(position, _)| position.in_body())
    }

    /// Whether `test` holds for a value the plan writes into a JSON body: it is given the names on
    /// the way to the value, and the value itself.
    pub fn any_json(&self, test: impl Fn(&[String], &[u8]) -> bool) -> bool {
        self.writes.iter().any(|(position, value)| match position {
            Position::Json(pointer) => test(&json_splice::names_of(pointer), value),
            _ => false,
        })
    }

    /// The headers the plan writes, lowercase (SigV4's included): the caller's copies are
    /// dropped by the header rules.
    #[must_use]
    pub fn reserved_headers(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .writes
            .iter()
            .filter_map(|(p, _)| match p {
                Position::Header(name) => Some(name.as_str()),
                _ => None,
            })
            .collect();
        if self.sigv4.is_some() {
            names.extend(SIGV4_HEADERS);
        }
        names.sort_unstable();
        names.dedup();
        names
    }

    /// The SQL login, when a `sql_login` rule is present.
    #[must_use]
    pub fn sql_login(&self) -> Option<&SqlLogin<'f>> {
        self.sql.as_ref()
    }

    /// The SigV4 credential, when a `sigv4` rule is present.
    #[must_use]
    pub fn sigv4(&self) -> Option<&Sigv4Login<'f>> {
        self.sigv4.as_ref()
    }
}
