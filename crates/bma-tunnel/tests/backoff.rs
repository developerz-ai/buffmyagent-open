//! Every row of the reconnect table, on a fixed jitter.

use std::time::Duration;

use bma_tunnel::backoff::{
    AUTH_CAP, CAP, Ended, Jitter, Next, REPLACED_WAIT, Schedule, SeededJitter,
};

/// Always the same share of the ceiling.
struct Fixed(f64);
impl Jitter for Fixed {
    fn unit(&mut self) -> f64 {
        self.0
    }
}

fn closed(code: u16, reason: &str) -> Ended {
    Ended::Closed {
        code,
        reason: reason.into(),
    }
}

fn after(next: Next) -> Duration {
    next.after
}

#[test]
fn a_network_error_backs_off_by_full_jitter_doubling_to_sixty_seconds() {
    let mut schedule = Schedule::new(Fixed(0.999_999));
    let delays: Vec<u64> = (0..9)
        .map(|_| after(schedule.next(&Ended::Network)).as_secs())
        .collect();
    assert_eq!(delays, [0, 1, 3, 7, 15, 31, 59, 59, 59]);
    let mut low = Schedule::new(Fixed(0.0));
    assert_eq!(after(low.next(&closed(1001, "drain"))), Duration::ZERO);
}

#[test]
fn sixty_seconds_up_resets_the_backoff_and_less_does_not() {
    let mut schedule = Schedule::new(Fixed(0.5));
    for _ in 0..5 {
        schedule.next(&Ended::Network);
    }
    schedule.connected_for(Duration::from_secs(59));
    assert_eq!(
        after(schedule.next(&Ended::Network)),
        Duration::from_secs(16)
    );
    schedule.connected_for(Duration::from_secs(60));
    assert_eq!(
        after(schedule.next(&Ended::Network)),
        Duration::from_millis(500)
    );
}

#[test]
fn a_reconnect_frame_waits_its_delay_plus_at_most_ten_percent() {
    let mut top = Schedule::new(Fixed(0.999_999));
    let wait = after(top.next(&Ended::Reconnect { after_ms: 2_000 }));
    assert!(
        wait >= Duration::from_millis(2_000) && wait < Duration::from_millis(2_200),
        "{wait:?}"
    );
    let mut none = Schedule::new(Fixed(0.0));
    assert_eq!(
        after(none.next(&Ended::Reconnect { after_ms: 2_000 })),
        Duration::from_secs(2)
    );
}

#[test]
fn replaced_waits_five_minutes_and_does_not_fight() {
    let mut schedule = Schedule::new(Fixed(0.5));
    assert_eq!(
        after(schedule.next(&closed(1008, "replaced"))),
        REPLACED_WAIT
    );
    assert_eq!(REPLACED_WAIT, Duration::from_secs(300));
    // Any other policy close is the plain backoff.
    assert_eq!(
        after(schedule.next(&closed(1008, "grant expired"))),
        Duration::from_millis(500)
    );
}

#[test]
fn idle_close_is_the_plain_backoff() {
    let mut schedule = Schedule::new(Fixed(0.5));
    assert_eq!(
        after(schedule.next(&closed(4001, "no beat"))),
        Duration::from_millis(500)
    );
}

#[test]
fn one_401_asks_a_fresh_token_at_once_and_a_second_is_auth_failed() {
    let refused = Ended::Refused {
        status: 401,
        retry_after: None,
    };
    let mut schedule = Schedule::new(Fixed(0.999_999));
    let first = schedule.next(&refused);
    assert_eq!(
        first,
        Next {
            after: Duration::ZERO,
            fresh_token: true,
            auth_failed: false
        }
    );
    let second = schedule.next(&refused);
    assert!(second.auth_failed && second.fresh_token);
    // Still failing, the delay grows to fifteen minutes, past the usual cap.
    let mut last = second;
    for _ in 0..20 {
        last = schedule.next(&refused);
    }
    assert!(last.auth_failed);
    assert!(
        last.after > CAP && last.after <= AUTH_CAP,
        "{:?}",
        last.after
    );
    // A 401 after something else is a first 401 again.
    schedule.next(&Ended::Network);
    assert!(!schedule.next(&refused).auth_failed);
    schedule.next(&refused);
    schedule.connected_for(Duration::from_secs(1));
    assert!(!schedule.next(&refused).auth_failed);
}

#[test]
fn shed_upgrades_honour_retry_after_or_back_off() {
    let mut schedule = Schedule::new(Fixed(0.5));
    for status in [429, 503] {
        let told = Ended::Refused {
            status,
            retry_after: Some(Duration::from_secs(7)),
        };
        assert_eq!(after(schedule.next(&told)), Duration::from_secs(7));
    }
    let huge = Ended::Refused {
        status: 503,
        retry_after: Some(Duration::from_secs(86_400)),
    };
    assert_eq!(after(schedule.next(&huge)), AUTH_CAP);
    let silent = Ended::Refused {
        status: 503,
        retry_after: None,
    };
    assert_eq!(after(schedule.next(&silent)), Duration::from_millis(500));
}

#[test]
fn a_newer_wire_is_the_plain_backoff() {
    let mut schedule = Schedule::new(Fixed(0.5));
    assert_eq!(
        after(schedule.next(&Ended::WireVersion)),
        Duration::from_millis(500)
    );
}

#[test]
fn the_seeded_jitter_stays_in_range_and_spreads() {
    let mut jitter = SeededJitter::default();
    let draws: Vec<f64> = (0..1000).map(|_| jitter.unit()).collect();
    assert!(draws.iter().all(|d| (0.0..1.0).contains(d)));
    let mean = draws.iter().sum::<f64>() / 1000.0;
    assert!((0.4..0.6).contains(&mean), "{mean}");
}
