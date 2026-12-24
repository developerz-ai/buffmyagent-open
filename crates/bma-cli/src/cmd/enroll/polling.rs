//! The wait for the person's approval: a poll at the server's interval, slower once the app says
//! too often, until it is answered or the enrolment ends.

use std::future::Future;
use std::time::Duration;

use bma_pairing::enrol::{Approved, Polled, Started};
use bma_types::Code;
use tokio::time::{Instant, sleep};

/// The longest wait between two polls.
const SLOWEST_POLL: Duration = Duration::from_secs(30);
/// What a poll the app rate limited adds to the wait, as RFC 8628's `slow_down` does.
const SLOW_DOWN: Duration = Duration::from_secs(5);

/// Calls `poll` until it answers an approval or a refusal, `X_RATE_LIMITED` aside.
pub(super) async fn until_approved<F>(
    started: &Started,
    poll: impl Fn() -> F,
) -> Result<Approved, Code>
where
    F: Future<Output = Result<Polled, Code>>,
{
    let mut interval = Duration::from_secs(started.interval.max(1)).min(SLOWEST_POLL);
    let deadline = Instant::now() + Duration::from_secs(started.expires_in.min(3600));
    loop {
        match poll().await {
            Ok(Polled::Approved(approved)) => return Ok(*approved),
            Ok(Polled::Pending) => {}
            Err(Code::RateLimited) => interval = (interval + SLOW_DOWN).min(SLOWEST_POLL),
            Err(code) => return Err(code),
        }
        if Instant::now() + interval > deadline {
            return Err(Code::HelperEnrolmentExpired);
        }
        sleep(interval).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Polls an app that answers `answer(n)` to the `n`th poll of an enrolment of `expires_in`
    /// seconds, on a paused clock: the seconds at which each poll was sent, and how it ended.
    async fn polled(
        expires_in: u64,
        answer: impl Fn(usize) -> Result<Polled, Code>,
    ) -> (Vec<u64>, Code) {
        let started = Started {
            enrolment_id: String::new(),
            user_code: String::new(),
            verification_uri: String::new(),
            expires_in,
            interval: 1,
        };
        let begun = Instant::now();
        let sent = RefCell::new(Vec::new());
        let ended = until_approved(&started, || {
            let mut sent = sent.borrow_mut();
            sent.push(begun.elapsed().as_secs());
            std::future::ready(answer(sent.len()))
        })
        .await;
        (sent.into_inner(), ended.unwrap_err())
    }

    #[tokio::test(start_paused = true)]
    async fn each_rate_limited_poll_adds_to_the_wait_up_to_the_longest() {
        let (sent, ended) = polled(3600, |n| match n {
            1 | 2 => Ok(Polled::Pending),
            10 => Err(Code::HelperRevoked),
            _ => Err(Code::RateLimited),
        })
        .await;
        let waits: Vec<u64> = sent.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert_eq!(waits, [1, 1, 6, 11, 16, 21, 26, 30, 30]);
        assert_eq!(ended, Code::HelperRevoked, "a refusal ends it at once");
    }

    #[tokio::test(start_paused = true)]
    async fn an_app_that_always_rate_limits_ends_in_an_expired_enrolment() {
        let (sent, ended) = polled(60, |_| Err(Code::RateLimited)).await;
        assert_eq!(ended, Code::HelperEnrolmentExpired);
        assert_eq!(sent, [0, 6, 17, 33, 54], "no poll after the deadline");
    }
}
