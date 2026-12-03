//! A yes or no from the person at the terminal, on stderr and stdin. Anything but `y` or `yes`,
//! end of input, or 10 minutes of silence is no.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};

/// How long a question waits.
pub const WAIT: Duration = Duration::from_secs(600);

/// Asks `question`; true only for `y` or `yes`.
pub async fn yes(question: &str) -> bool {
    eprint!("{question}");
    let mut line = String::new();
    let read = async {
        BufReader::new(tokio::io::stdin())
            .read_line(&mut line)
            .await
    };
    match tokio::time::timeout(WAIT, read).await {
        Ok(Ok(_)) => matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        _ => false,
    }
}
