//! Pacing: a burst of 20, then 10 frames a second; a queue of 256 that drops its oldest.

use std::time::{Duration, Instant};

use bma_tunnel::pace::{BURST, Bucket, FRAMES_PER_SECOND, Pacer, QUEUE_MAX};

fn drain(pacer: &mut Pacer, at: Instant) -> Vec<String> {
    std::iter::from_fn(|| pacer.next(at)).collect()
}

#[test]
fn a_thousand_frames_leave_twenty_at_once_then_ten_a_second() {
    let start = Instant::now();
    let mut pacer = Pacer::new(start);
    for n in 0..1000 {
        pacer.push(n.to_string());
    }
    // The queue keeps the newest 256; the 744 oldest are dropped and counted.
    assert_eq!(pacer.len(), QUEUE_MAX);
    assert_eq!(pacer.dropped(), 744);
    let first = drain(&mut pacer, start);
    assert_eq!(first.len(), BURST as usize);
    assert_eq!(first[0], "744");
    // Nothing more until a token refills: the node's queue of 32 is never reached.
    assert_eq!(pacer.wait(start), Some(Duration::from_millis(100)));
    let second = drain(&mut pacer, start + Duration::from_secs(1));
    assert_eq!(second.len(), FRAMES_PER_SECOND as usize);
    assert_eq!(second[0], "764");
}

#[test]
fn none_is_lost_below_the_queue_cap() {
    let start = Instant::now();
    let mut pacer = Pacer::new(start);
    for n in 0..QUEUE_MAX {
        pacer.push(n.to_string());
    }
    let mut sent = Vec::new();
    let mut at = start;
    while !pacer.is_empty() {
        sent.extend(drain(&mut pacer, at));
        at += pacer.wait(at).unwrap_or_default();
    }
    assert_eq!(pacer.dropped(), 0);
    assert_eq!(
        sent,
        (0..QUEUE_MAX).map(|n| n.to_string()).collect::<Vec<_>>()
    );
    // 20 at once, then 236 at 10 a second.
    assert!(
        at - start >= Duration::from_millis(23_500),
        "{:?}",
        at - start
    );
}

#[test]
fn a_closed_socket_drops_what_waited_and_counts_it() {
    let mut pacer = Pacer::new(Instant::now());
    pacer.push("a".into());
    pacer.push("b".into());
    pacer.clear();
    assert!(pacer.is_empty());
    assert_eq!(pacer.dropped(), 2);
    assert_eq!(pacer.wait(Instant::now()), None);
}

#[test]
fn the_bucket_refills_no_further_than_its_burst() {
    let start = Instant::now();
    let mut bucket = Bucket::new(10, 20, start);
    let later = start + Duration::from_secs(3600);
    assert_eq!((0..100).filter(|_| bucket.take(later)).count(), 20);
    // A clock that steps back never mints tokens.
    assert!(!bucket.take(start));
}
