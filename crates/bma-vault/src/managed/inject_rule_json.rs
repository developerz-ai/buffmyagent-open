//! The JSON of one inject rule: written in its one spelling, read strictly (exactly the members
//! of its kind, each within its length). The shapes are in `inject_rules`'s module comment.

use bma_canon::Json;

use super::inject_rules::{InjectRule, MAX_RULE_TEXT, MAX_TEMPLATE, TotpAlgorithm};
use super::json::{integer, members, number, object, string, text};

fn short(json: &Json, max: usize) -> Option<String> {
    string(json).filter(|value| value.len() <= max)
}

fn word(json: &Json) -> Option<String> {
    short(json, MAX_RULE_TEXT)
}

fn template(json: &Json) -> Option<String> {
    short(json, MAX_TEMPLATE)
}

impl InjectRule {
    /// The JSON object of the rule, in its one spelling.
    #[must_use]
    pub fn to_json(&self) -> Json {
        let mut all = vec![("kind", text(self.kind()))];
        match self {
            Self::Header { name, template }
            | Self::Query { name, template }
            | Self::FormBody { name, template } => {
                all.extend([("name", text(name)), ("template", text(template))]);
            }
            Self::Basic { username, password } => {
                all.extend([("password", text(password)), ("username", text(username))]);
            }
            Self::Path { segment, template } => all.extend([
                ("segment", integer(u64::from(*segment))),
                ("template", text(template)),
            ]),
            Self::JsonBody { pointer, template } => {
                all.extend([("pointer", text(pointer)), ("template", text(template))]);
            }
            Self::SqlLogin {
                username,
                password,
                database,
            } => all.extend([
                ("database", text(database)),
                ("password", text(password)),
                ("username", text(username)),
            ]),
            Self::Sigv4 {
                access_key_id,
                secret_access_key,
                session_token,
                region,
                service,
            } => {
                all.extend([
                    ("access_key_id", text(access_key_id)),
                    ("region", text(region)),
                    ("secret_access_key", text(secret_access_key)),
                    ("service", text(service)),
                ]);
                if let Some(token) = session_token {
                    all.push(("session_token", text(token)));
                }
            }
            Self::Totp {
                seed,
                into,
                digits,
                period,
                algorithm,
            } => all.extend([
                ("algorithm", text(algorithm.as_str())),
                ("digits", integer(u64::from(*digits))),
                ("into", text(into)),
                ("period", integer(u64::from(*period))),
                ("seed", text(seed)),
            ]),
        }
        object(all)
    }

    /// Reads one rule, strictly: exactly the members of its kind.
    pub(crate) fn from_json(json: &Json) -> Option<Self> {
        let Json::Object(found) = json else {
            return None;
        };
        let kind = found.iter().find(|(name, _)| name == "kind")?;
        let take = |names: &[&str]| {
            let all: Vec<&str> = std::iter::once("kind")
                .chain(names.iter().copied())
                .collect();
            members(json, &all).map(|m| m[1..].to_vec())
        };
        Some(match string(&kind.1)?.as_str() {
            "header" => {
                let m = take(&["name", "template"])?;
                Self::Header {
                    name: word(m[0])?,
                    template: template(m[1])?,
                }
            }
            "query" => {
                let m = take(&["name", "template"])?;
                Self::Query {
                    name: word(m[0])?,
                    template: template(m[1])?,
                }
            }
            "form_body" => {
                let m = take(&["name", "template"])?;
                Self::FormBody {
                    name: word(m[0])?,
                    template: template(m[1])?,
                }
            }
            "basic" => {
                let m = take(&["username", "password"])?;
                Self::Basic {
                    username: word(m[0])?,
                    password: word(m[1])?,
                }
            }
            "path" => {
                let m = take(&["segment", "template"])?;
                let segment = u16::try_from(number(m[0], u64::from(u16::MAX))?).ok()?;
                Self::Path {
                    segment,
                    template: template(m[1])?,
                }
            }
            "json_body" => {
                let m = take(&["pointer", "template"])?;
                Self::JsonBody {
                    pointer: word(m[0])?,
                    template: template(m[1])?,
                }
            }
            "sql_login" => {
                let m = take(&["username", "password", "database"])?;
                Self::SqlLogin {
                    username: word(m[0])?,
                    password: word(m[1])?,
                    database: word(m[2])?,
                }
            }
            "sigv4" => {
                let base = ["access_key_id", "secret_access_key", "region", "service"];
                let with_token = [&base[..], &["session_token"]].concat();
                let m = take(&with_token).or_else(|| take(&base))?;
                Self::Sigv4 {
                    access_key_id: word(m[0])?,
                    secret_access_key: word(m[1])?,
                    region: word(m[2])?,
                    service: word(m[3])?,
                    session_token: match m.get(4) {
                        Some(token) => Some(word(token)?),
                        None => None,
                    },
                }
            }
            "totp" => {
                let m = take(&["seed", "into", "digits", "period", "algorithm"])?;
                Self::Totp {
                    seed: word(m[0])?,
                    into: word(m[1])?,
                    digits: u8::try_from(number(m[2], u64::from(u8::MAX))?).ok()?,
                    period: u32::try_from(number(m[3], u64::from(u32::MAX))?).ok()?,
                    algorithm: TotpAlgorithm::parse(&string(m[4])?)?,
                }
            }
            _ => return None,
        })
    }
}
