//! How a body is written, by the headers sent with it, and the body decoded for the gate's reader
//! ([`crate::mcp_body`]): a server that decodes a body acts on what it decoded. Decoding is for
//! reading only. What is sent, and what the request hash covers, are the caller's own bytes.
//!
//! | The headers about to be sent | How the gate reads the body |
//! |---|---|
//! | no `content-encoding`, an empty one, `identity` | as it is |
//! | one encoding the broker decodes in answers (`bma_broker::Decoder`), in any letter case, with spaces around it | as it is, for the many servers that never look at the header, and decoded |
//! | another encoding, a list of them, the header twice, one the secret writes | not at all |
//! | a `charset` in the `content-type` under which the bytes of ASCII are not always ASCII | not at all |
//! | a transfer encoding, under the name the header rules let through | not at all |
//!
//! `_` in a name counts as `-`, as CGI, WSGI and PHP servers take it. Not at all means refused
//! (`body_encoding`), and only by a gate that asks which tool a call runs: nothing else needs the
//! body read. The same goes for a body that is not what its header says, that goes on after its
//! encoding ends, or that decodes to more than [`MAX_BODY`] (`body_size`).

use bma_broker::{Decoder, Refusal, decode_whole};
use bma_types::Code;

use crate::mcp_body::{MAX_BODY, refused};

/// See the module's table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BodyEncoding {
    /// Read as it is.
    #[default]
    Plain,
    /// Read as it is, and decoded from this `content-encoding`.
    Coded(String),
    /// Not read: servers differ in what they make of it, or this build does not know it.
    Unread,
}

fn unread() -> Refusal {
    refused("body_encoding")
}

/// Whether a byte of ASCII is that character in a body under `content_type`, to a server that
/// goes by its `charset`. The names are those of the character sets where it always is, and
/// UTF-16 and UTF-32, which the reader knows.
fn keeps_ascii(content_type: &str) -> bool {
    let text = content_type.to_ascii_lowercase();
    let Some((_, rest)) = text.split_once("charset") else {
        return true;
    };
    let Some(value) = rest.trim_start().strip_prefix('=') else {
        return false;
    };
    let value = value.trim_start_matches([' ', '\t', '"', '\'']);
    let ends = |c: char| matches!(c, ';' | ',' | ' ' | '\t' | '"' | '\'');
    let name = value.split(ends).next().unwrap_or_default();
    let family = ["iso-8859-", "windows-125", "utf-16", "utf-32"];
    let known = matches!(
        name,
        "" | "utf-8" | "utf8" | "us-ascii" | "ascii" | "latin1"
    );
    !rest.contains("charset") && (known || family.iter().any(|start| name.starts_with(start)))
}

/// Whether a server that reads `deflate` without its zlib frame, as some do, gets anything out of
/// `body`. To it the frame's head opens a stored block, whose length follows twice, the second
/// time inverted.
fn reads_unframed(body: &[u8]) -> bool {
    matches!(body, [_, a, b, c, d, ..] if *c == !a && *d == !b)
}

/// The tool of a body read as it is (`plain`) and decoded. A server takes it either way, so a
/// tool named in one reading counts, and two readings with a tool each must agree.
pub(crate) fn one_of(
    plain: Option<String>,
    decoded: Option<String>,
) -> Result<Option<String>, Refusal> {
    match (plain, decoded) {
        (Some(plain), Some(decoded)) if plain != decoded => Err(unread()),
        (plain, decoded) => Ok(plain.or(decoded)),
    }
}

impl BodyEncoding {
    /// The encoding `headers` name, the caller's, beside those the secret writes (`reserved`,
    /// lower case).
    #[must_use]
    pub fn of(headers: &[(String, String)], reserved: &[String]) -> Self {
        if reserved.iter().any(|name| name == "content-encoding") {
            return Self::Unread;
        }
        let mut coding = None;
        for (name, value) in headers {
            match name.to_ascii_lowercase().replace('_', "-").as_str() {
                "content-encoding" if coding.is_none() => coding = Some(value),
                "content-encoding" => return Self::Unread,
                // Under its own name the header rules drop it.
                "transfer-encoding" if name.contains('_') => return Self::Unread,
                "content-type" if !keeps_ascii(value) => return Self::Unread,
                _ => {}
            }
        }
        let coding = coding.map_or("", |value| value.trim_matches([' ', '\t']));
        let coding = coding.to_ascii_lowercase();
        match Decoder::for_encoding(Some(&coding)) {
            Ok(Decoder::Identity) => Self::Plain,
            // The decoder's own trim takes more for a space than a header does.
            Ok(_) if coding.is_ascii() => Self::Coded(coding),
            _ => Self::Unread,
        }
    }

    /// `body` decoded; `None` when it is read as it is.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID`, cause `body_encoding` or `body_size`.
    pub fn decode(&self, body: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
        let decoder = match self {
            Self::Plain => return Ok(None),
            Self::Coded(coding) if coding == "deflate" && reads_unframed(body) => {
                return Err(unread());
            }
            Self::Coded(coding) => Decoder::for_encoding(Some(coding)).map_err(|_| unread())?,
            Self::Unread => return Err(unread()),
        };
        let decoded = decode_whole(decoder, body, MAX_BODY).map_err(|code| match code {
            Code::HostResponseTooLarge => refused("body_size"),
            _ => unread(),
        })?;
        Ok(Some(decoded))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    type Headers<'a> = &'a [(&'a str, &'a str)];
    const GZIP: (&str, &str) = ("content-encoding", "gzip");

    fn of(headers: Headers<'_>, reserved: &[&str]) -> BodyEncoding {
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        let reserved: Vec<String> = reserved.iter().map(|name| (*name).to_owned()).collect();
        BodyEncoding::of(&headers, &reserved)
    }

    #[test]
    fn a_body_with_one_reading_is_read_as_it_is() {
        let plain: [Headers<'_>; 8] = [
            &[],
            &[("content-encoding", "")],
            &[("Content-Encoding", " Identity ")],
            // The header rules drop it: the broker frames the body itself.
            &[("Transfer-Encoding", "chunked")],
            &[("content-type", "application/json")],
            &[("content-type", "application/json; charset=\"UTF-8\"")],
            &[("content-type", "text/csv;charset=windows-1252;header=x")],
            &[("content-type", "application/json; charset=utf-16le")],
        ];
        for headers in plain {
            assert_eq!(of(headers, &[]), BodyEncoding::Plain, "{headers:?}");
        }
    }

    #[test]
    fn one_encoding_is_read_under_every_spelling_of_it() {
        for name in ["content-encoding", "content_encoding", "CONTENT_Encoding"] {
            for value in ["gzip", "GZip", "\tgzip "] {
                let read = of(&[(name, value)], &["authorization"]);
                assert_eq!(read, BodyEncoding::Coded("gzip".to_owned()), "{name}");
            }
        }
    }

    #[test]
    fn what_servers_read_in_two_ways_is_not_read() {
        let unread: [Headers<'_>; 12] = [
            &[GZIP, GZIP],
            &[("content-encoding", "identity"), ("content_encoding", "")],
            &[("content-encoding", "gzip, gzip")],
            &[("content-encoding", "gzip,")],
            &[("content-encoding", "\u{a0}gzip")],
            &[("content-encoding", "zstd")],
            &[("transfer_encoding", "chunked")],
            &[("content-type", "application/json; charset=utf-7")],
            &[("content-type", "application/json; Charset = 'IBM037'")],
            &[("content-type", "a/b; charset=utf-8; charset=utf-7")],
            &[("content-type", "a/b; charset*=utf-8''utf-7")],
            &[("content-type", "a/b; charset=gbk"), GZIP],
        ];
        for headers in unread {
            assert_eq!(of(headers, &[]), BodyEncoding::Unread, "{headers:?}");
        }
        // What the secret writes in the caller's place is not known here.
        assert_eq!(of(&[GZIP], &["content-encoding"]), BodyEncoding::Unread);
    }

    #[test]
    fn two_readings_agree_or_the_call_is_refused() {
        let tool = |name: &str| Some(name.to_owned());
        assert_eq!(one_of(None, None).unwrap(), None);
        assert_eq!(one_of(tool("a"), None).unwrap(), tool("a"));
        assert_eq!(one_of(None, tool("a")).unwrap(), tool("a"));
        assert_eq!(one_of(tool("a"), tool("a")).unwrap(), tool("a"));
        let refused = one_of(tool("a"), tool("b")).unwrap_err();
        assert_eq!(refused.cause.as_deref(), Some("body_encoding"));
    }
}
