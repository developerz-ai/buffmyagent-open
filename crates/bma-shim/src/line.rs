//! Newline-delimited input with a cap: the stdio transport's framing (slice step 1).
//!
//! A line is UTF-8 JSON ending in `\n` (a trailing `\r` is dropped too). A line longer than
//! [`MAX_LINE`] is never held in memory: its bytes are skipped up to the next newline and the
//! reader yields [`Line::TooLong`] once, so the caller can answer it and go on.

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// The longest line the shim reads or forwards: 4 MiB.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

/// One unit of input.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A line, without its newline.
    Text(Vec<u8>),
    /// A line past the cap, already skipped.
    TooLong,
}

/// Reads capped lines from `inner`.
pub struct LineReader<R> {
    inner: R,
    max: usize,
}

impl<R: AsyncBufRead + Unpin> LineReader<R> {
    /// A reader with the [`MAX_LINE`] cap.
    pub fn new(inner: R) -> Self {
        Self::with_max(inner, MAX_LINE)
    }

    /// A reader with another cap, for tests and the run-mode handshake.
    pub fn with_max(inner: R, max: usize) -> Self {
        Self { inner, max }
    }

    /// The next line, or `None` at end of input. A last line with no newline still counts.
    pub async fn next(&mut self) -> std::io::Result<Option<Line>> {
        let mut line = Vec::new();
        let mut over = false;
        loop {
            let available = self.inner.fill_buf().await?;
            if available.is_empty() {
                return Ok(match (over, line.is_empty()) {
                    (true, _) => Some(Line::TooLong),
                    (false, true) => None,
                    (false, false) => Some(Line::Text(trim_cr(line))),
                });
            }
            let (chunk, done) = match available.iter().position(|&b| b == b'\n') {
                Some(at) => (&available[..at], at + 1),
                None => (available, available.len()),
            };
            let ended = done > chunk.len();
            if !over && line.len() + chunk.len() > self.max {
                over = true;
                line = Vec::new();
            }
            if !over {
                line.extend_from_slice(chunk);
            }
            self.inner.consume(done);
            if ended {
                return Ok(Some(if over {
                    Line::TooLong
                } else {
                    Line::Text(trim_cr(line))
                }));
            }
        }
    }
}

fn trim_cr(mut line: Vec<u8>) -> Vec<u8> {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn lines(input: &[u8], max: usize) -> Vec<Line> {
        let mut reader = LineReader::with_max(input, max);
        let mut out = Vec::new();
        while let Some(line) = reader.next().await.unwrap() {
            out.push(line);
        }
        out
    }

    #[tokio::test]
    async fn splits_on_newline_and_keeps_a_last_unterminated_line() {
        let got = lines(b"a\r\nbb\n\nccc", 10).await;
        assert_eq!(
            got,
            [
                Line::Text(b"a".to_vec()),
                Line::Text(b"bb".to_vec()),
                Line::Text(Vec::new()),
                Line::Text(b"ccc".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn a_line_over_the_cap_is_skipped_once_and_reading_goes_on() {
        let got = lines(b"12345\n123456\nok\n1234567", 5).await;
        assert_eq!(
            got,
            [
                Line::Text(b"12345".to_vec()),
                Line::TooLong,
                Line::Text(b"ok".to_vec()),
                Line::TooLong,
            ]
        );
    }

    #[tokio::test]
    async fn a_long_line_across_many_reads_is_never_held() {
        let input = [vec![b'x'; 64 * 1024], b"\nnext\n".to_vec()].concat();
        let reader = tokio::io::BufReader::with_capacity(16, input.as_slice());
        let mut reader = LineReader::with_max(reader, 1024);
        assert_eq!(reader.next().await.unwrap(), Some(Line::TooLong));
        assert_eq!(
            reader.next().await.unwrap(),
            Some(Line::Text(b"next".to_vec()))
        );
        assert_eq!(reader.next().await.unwrap(), None);
    }
}
