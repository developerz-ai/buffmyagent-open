//! The lexical half of the classifier: the statement count, the statement keyword, and the
//! statements that are `admin` whatever the parser makes of them. It reads `sqlparser`'s tokens,
//! so a keyword inside a string, a quoted identifier, a comment or a dollar-quoted body is never
//! a keyword here. MySQL's executable comments (`/*!50000 DROP TABLE t */`) are expanded by the
//! tokenizer of the MySQL dialect: what the server runs, this reads. MariaDB's own form
//! (`/*M!100100 DELETE FROM t */`), or any other comment that still opens with `!` after the
//! tokenizer, is code this cannot read: it makes the statement `unknown`.

use sqlparser::dialect::{Dialect as SqlDialect, MySqlDialect};
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

use super::apart::Apart;

/// What the tokens say.
pub(crate) struct Lexed {
    /// Statements with at least one token, split on top-level `;`.
    pub statements: usize,
    /// The statement keyword, upper case: `SELECT`, `DROP TABLE`.
    pub keyword: String,
    /// The tokens alone make it `admin`.
    pub admin: bool,
    /// `CREATE OR REPLACE` or `OR ALTER`: what was there under the name is lost. Read here and
    /// not off the tree, where the parser drops the words for some objects.
    pub replaces: bool,
    /// A MySQL-dialect comment the server may run (`/*M!...*/`): the statement is `unknown`.
    pub executable: bool,
    /// In the MySQL dialect, the words apart from their `(`. Postgres does not mind the space.
    pub(super) apart: Apart,
}

/// First words that are `admin` on their own.
const ADMIN_FIRST: &[&str] = &[
    "GRANT",
    "REVOKE",
    "DO",
    "CALL",
    "LISTEN",
    "UNLISTEN",
    "NOTIFY",
    "VACUUM",
    "LOAD",
    "INSTALL",
    "UNINSTALL",
    "KILL",
    "SHUTDOWN",
    "CHECKPOINT",
    "FLUSH",
    "PURGE",
    "IMPORT",
    "HANDLER",
    "SECURITY",
];
/// Second words after `CREATE`, `ALTER` or `DROP` that make it `admin`.
const ADMIN_OBJECTS: &[&str] = &[
    "ROLE",
    "USER",
    "GROUP",
    "SERVER",
    "EXTENSION",
    "SYSTEM",
    "FOREIGN",
    "SUBSCRIPTION",
    "PUBLICATION",
    "LANGUAGE",
    "TABLESPACE",
    "EVENT",
    "DEFINER",
    "POLICY",
];
/// Words after `SET` that make it `admin`.
const ADMIN_SET: &[&str] = &["ROLE", "AUTHORIZATION", "GLOBAL", "PERSIST", "PERSIST_ONLY"];
/// Words skipped when naming `CREATE OR REPLACE TEMPORARY VIEW` as `CREATE VIEW`.
const MODIFIERS: &[&str] = &[
    "OR",
    "REPLACE",
    "TEMP",
    "TEMPORARY",
    "UNIQUE",
    "GLOBAL",
    "LOCAL",
    "UNLOGGED",
    "MATERIALIZED",
    "RECURSIVE",
    "IF",
    "NOT",
    "EXISTS",
];

/// Lexes `sql`, or `None` when the tokenizer refuses it (an unterminated string or comment).
pub(crate) fn lex(dialect: &dyn SqlDialect, sql: &str) -> Option<Lexed> {
    let tokens = Tokenizer::new(dialect, sql).tokenize_with_location().ok()?;
    let mut statements = 0;
    let mut open = false;
    let mut first: Vec<String> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut executable = false;
    let mysql = dialect.is::<MySqlDialect>();
    for token in &tokens {
        match &token.token {
            Token::SemiColon => open = false,
            Token::Whitespace(Whitespace::MultiLineComment(text)) if mysql => {
                let head = text.trim_start().to_ascii_uppercase();
                executable |= head.starts_with("M!") || head.starts_with('!');
            }
            Token::Whitespace(_) | Token::EOF => {}
            other => {
                if !open {
                    statements += 1;
                    open = true;
                }
                if let Token::Word(word) = other
                    && word.quote_style.is_none()
                {
                    let upper = word.value.to_ascii_uppercase();
                    if statements == 1 && first.len() < 8 {
                        first.push(upper.clone());
                    }
                    words.push(upper);
                }
            }
        }
    }
    Some(Lexed {
        statements,
        keyword: keyword(&first),
        admin: is_admin(&first, &words),
        replaces: replaces(&words),
        executable,
        apart: if mysql {
            Apart::of(&tokens)
        } else {
            Apart::default()
        },
    })
}

fn keyword(first: &[String]) -> String {
    let Some(head) = first.first() else {
        return String::new();
    };
    if !matches!(head.as_str(), "CREATE" | "ALTER" | "DROP") {
        return head.clone();
    }
    match first[1..]
        .iter()
        .find(|word| !MODIFIERS.contains(&word.as_str()))
    {
        Some(object) => format!("{head} {object}"),
        None => head.clone(),
    }
}

fn replaces(words: &[String]) -> bool {
    words.windows(3).any(|three| {
        three[0] == "CREATE" && three[1] == "OR" && matches!(three[2].as_str(), "REPLACE" | "ALTER")
    })
}

/// Row security turned off, or no longer forced on the table's owner: rows are seen that were not.
fn opens_rows(words: &[String]) -> bool {
    words
        .windows(4)
        .any(|four| four == ["DISABLE", "ROW", "LEVEL", "SECURITY"])
        || words
            .windows(5)
            .any(|five| five == ["NO", "FORCE", "ROW", "LEVEL", "SECURITY"])
}

fn is_admin(first: &[String], words: &[String]) -> bool {
    let Some(head) = first.first().map(String::as_str) else {
        return false;
    };
    let rest = |set: &[&str]| first[1..].iter().take(4).any(|w| set.contains(&w.as_str()));
    let object = || {
        first[1..]
            .iter()
            .find(|word| !MODIFIERS.contains(&word.as_str()))
            .is_some_and(|word| ADMIN_OBJECTS.contains(&word.as_str()))
    };
    let into_file = words
        .windows(2)
        .any(|pair| pair[0] == "INTO" && matches!(pair[1].as_str(), "OUTFILE" | "DUMPFILE"));
    let copy_program = head == "COPY" && words.iter().any(|w| w == "PROGRAM");
    ADMIN_FIRST.contains(&head)
        || (head == "SET" && rest(ADMIN_SET))
        || (matches!(head, "CREATE" | "ALTER" | "DROP") && object())
        || (head == "ALTER" && opens_rows(words))
        || into_file
        || copy_program
}
