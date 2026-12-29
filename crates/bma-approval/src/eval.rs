//! Evaluation of a [`Match`] against [`Facts`]: every key ANDed, array members ORed.

use bma_types::name_as_read;

use crate::facts::{Extracted, Facts};
use crate::glob::{has_word, host_matches, normal_host, path_matches, spellings};
use crate::matcher::{Match, TimeMatch, minutes};

fn any(list: Option<&Vec<String>>, test: impl Fn(&str) -> bool) -> bool {
    list.is_none_or(|values| values.iter().any(|value| test(value)))
}

fn has(list: Option<&Vec<String>>, value: Option<&str>) -> bool {
    list.is_none() || value.is_some_and(|value| any(list, |want| want == value))
}

fn has_ci(list: Option<&Vec<String>>, value: Option<&str>) -> bool {
    list.is_none() || value.is_some_and(|value| any(list, |want| want.eq_ignore_ascii_case(value)))
}

/// A call whose body is an MCP `tools/call` (`mcp_tool` set) is of kind `mcp` too, whatever kind
/// was relayed for its connection: a relayed kind may only add a match, never remove one.
fn kind_holds(list: Option<&Vec<String>>, kind: &str, facts: &Facts) -> bool {
    has(list, Some(kind)) || (facts.mcp_tool.is_some() && has(list, Some("mcp")))
}

/// Whether the tool of a call decides `rule`: it names tools, or the kind `mcp`, which a call
/// relayed as another kind takes on with its tool ([`kind_holds`]).
pub(crate) fn reads_tool(rule: &Match) -> bool {
    let types = rule.connection.as_ref().and_then(|c| c.types.as_ref());
    let mut kinds = rule.kind.iter().chain(types).flatten();
    rule.mcp.is_some() || kinds.any(|kind| kind == "mcp")
}

pub(crate) fn holds(rule: &Match, facts: &Facts) -> bool {
    kind_holds(rule.kind.as_ref(), &facts.kind, facts)
        && has(rule.effect.as_ref(), Some(&facts.effect))
        && has(rule.token_kind.as_ref(), facts.token_kind.as_deref())
        && has(rule.projects.as_ref(), facts.project.as_deref())
        && has(
            rule.agent_definitions.as_ref(),
            facts.agent_definition.as_deref(),
        )
        && any(rule.secret_tags_any.as_ref(), |tag| {
            facts.secret_tags.iter().any(|have| have == tag)
        })
        && rule.tainted.is_none_or(|tainted| tainted == facts.tainted)
        && connection(rule, facts)
        && http(rule, facts)
        && sql(rule, facts)
        && mcp(rule, facts)
        && extracted(rule, &facts.extracted)
        && rule
            .time
            .as_ref()
            .is_none_or(|window| inside(window, facts.at))
}

fn connection(rule: &Match, facts: &Facts) -> bool {
    let Some(want) = &rule.connection else {
        return true;
    };
    let Some(have) = &facts.connection else {
        return false;
    };
    let tagged = |tag: &str| have.tags.iter().any(|have| have == tag);
    has(want.ids.as_ref(), Some(&have.id))
        && kind_holds(want.types.as_ref(), &have.kind, facts)
        && any(want.tags_any.as_ref(), tagged)
        && want
            .tags_none
            .as_ref()
            .is_none_or(|tags| !tags.iter().any(|tag| tagged(tag)))
        && has(want.environment.as_ref(), Some(&have.environment))
}

fn http(rule: &Match, facts: &Facts) -> bool {
    let Some(want) = &rule.http else {
        return true;
    };
    let Some(have) = &facts.http else {
        return false;
    };
    // Paths are compared in every spelling a server might route (`spellings`): a rule matches when
    // any of them matches, so an ambiguous spelling can add a match and never remove one.
    let host = normal_host(&have.host);
    let paths = spellings(&have.path);
    has_ci(want.methods.as_ref(), Some(&have.method))
        && any(want.hosts.as_ref(), |glob| host_matches(glob, &host))
        && any(want.paths.as_ref(), |template| {
            paths.iter().any(|path| path_matches(template, path))
        })
        && any(want.segment_any.as_ref(), |word| {
            paths.iter().any(|path| {
                path.split('/')
                    .any(|segment| !segment.is_empty() && segment.eq_ignore_ascii_case(word))
            })
        })
        && any(want.header_name_any.as_ref(), |name| {
            let name = name_as_read(name);
            have.header_names
                .iter()
                .any(|have| name_as_read(have) == name)
        })
}

fn sql(rule: &Match, facts: &Facts) -> bool {
    let Some(want) = &rule.sql else {
        return true;
    };
    let Some(have) = &facts.sql else {
        return false;
    };
    has(want.classes.as_ref(), Some(&have.class))
        && has_ci(want.statements.as_ref(), Some(&have.statement))
        && any(want.objects.as_ref(), |object| {
            have.objects
                .iter()
                .any(|have| have.eq_ignore_ascii_case(object))
        })
        && want
            .unbounded
            .is_none_or(|unbounded| unbounded == have.unbounded)
}

fn mcp(rule: &Match, facts: &Facts) -> bool {
    let Some(want) = &rule.mcp else {
        return true;
    };
    let Some(tool) = facts.mcp_tool.as_deref() else {
        return false;
    };
    has(want.tools.as_ref(), Some(tool))
        && any(want.tool_word_any.as_ref(), |word| has_word(tool, word))
}

fn extracted(rule: &Match, have: &Extracted) -> bool {
    let Some(want) = &rule.extracted else {
        return true;
    };
    want.amount_gte_minor
        .is_none_or(|floor| have.amount_minor.is_some_and(|amount| amount >= floor))
        && has_ci(want.currency.as_ref(), have.currency.as_deref())
        && has(want.target_env_in.as_ref(), have.target_env.as_deref())
        && want
            .target_env_absent
            .is_none_or(|absent| absent == have.target_env.is_none())
        && has(
            want.graphql_operation_any.as_ref(),
            have.graphql_operation.as_deref(),
        )
}

/// Inside a weekly window, evaluated in UTC. Another zone counts as inside (see [`TimeMatch`]).
fn inside(window: &TimeMatch, at: u64) -> bool {
    if window.tz != "UTC" {
        return true;
    }
    let days = at / 86_400;
    // 1970-01-01 was a Thursday, ISO day 4.
    let weekday = u8::try_from((days + 3) % 7 + 1).unwrap_or(0);
    let minute = u32::try_from(at % 86_400 / 60).unwrap_or(0);
    let (Some(from), Some(to)) = (minutes(&window.from), minutes(&window.to)) else {
        return true;
    };
    let in_hours = if from <= to {
        (from..to).contains(&minute)
    } else {
        minute >= from || minute < to
    };
    window.days.contains(&weekday) && in_hours
}
