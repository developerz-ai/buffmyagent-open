use super::*;

fn dropped(cancels: &Cancels, outcome: Option<bool>) {
    let cancel = async move {
        match outcome {
            Some(gone) => gone,
            None => std::future::pending().await,
        }
    };
    drop(CancelGuard::new(cancel, cancels));
}

#[tokio::test]
async fn a_kill_counts_every_cancel_not_confirmed_as_a_survivor() {
    let cancels = Cancels::default();
    dropped(&cancels, Some(true));
    dropped(&cancels, Some(false));
    dropped(&cancels, None);
    let mut disarmed = CancelGuard::new(async { false }, &cancels);
    disarmed.disarm();
    drop(disarmed);
    assert_eq!(cancels.settle(Duration::from_millis(200)).await, 2);
    // Neither statement is known gone: a second kill still counts both.
    assert_eq!(cancels.settle(Duration::from_millis(200)).await, 2);
}

#[tokio::test(start_paused = true)]
async fn a_cancel_running_at_the_bound_is_counted_until_it_ends() {
    let cancels = Cancels::default();
    let (tell, told) = tokio::sync::oneshot::channel::<bool>();
    drop(CancelGuard::new(
        async move { told.await.unwrap_or(false) },
        &cancels,
    ));
    assert_eq!(cancels.settle(Duration::from_millis(10)).await, 1);
    assert_eq!(cancels.settle(Duration::from_millis(10)).await, 1);
    // It confirms later: no survivor any more.
    tell.send(true).unwrap();
    assert_eq!(cancels.settle(Duration::from_millis(10)).await, 0);
}

#[tokio::test]
async fn a_failed_cancel_is_kept_for_the_next_settle() {
    let cancels = Cancels::default();
    dropped(&cancels, Some(false));
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    // A later drop prunes only the confirmed ones.
    dropped(&cancels, Some(true));
    assert_eq!(cancels.settle(Duration::from_secs(5)).await, 1);
}

#[tokio::test]
async fn a_fire_dropped_while_it_cancels_is_still_waited_for() {
    let cancels = Cancels::default();
    // The cancel never confirms; the call that fired it goes away mid-cancel (the kill).
    let guard = CancelGuard::new(std::future::pending(), &cancels);
    let firing = tokio::spawn(guard.fire());
    tokio::time::sleep(Duration::from_millis(20)).await;
    firing.abort();
    let _ = firing.await;
    assert_eq!(cancels.handed(), 1);
    assert_eq!(cancels.settle(Duration::from_millis(50)).await, 1);
}

#[tokio::test(start_paused = true)]
async fn an_old_failure_is_not_a_survivor_of_a_later_kill() {
    let cancels = Cancels::default();
    dropped(&cancels, Some(false));
    tokio::time::sleep(Duration::from_millis(20)).await;
    dropped(&cancels, Some(true));
    // Past the longest call, the server's own timeout ended that statement.
    tokio::time::sleep(FAILED_KEPT + Duration::from_secs(1)).await;
    assert_eq!(cancels.settle(Duration::from_secs(1)).await, 0);
}

#[tokio::test]
async fn two_settles_at_once_both_count_the_survivor() {
    let cancels = Cancels::default();
    dropped(&cancels, None);
    let (a, b) = tokio::join!(
        cancels.settle(Duration::from_millis(50)),
        cancels.settle(Duration::from_millis(50))
    );
    assert_eq!((a, b), (1, 1));
}

#[tokio::test]
async fn a_settle_dropped_midway_loses_nothing() {
    let cancels = Cancels::default();
    dropped(&cancels, None);
    let settling = cancels.settle(Duration::from_secs(1));
    let _ = tokio::time::timeout(Duration::from_millis(20), settling).await;
    assert_eq!(cancels.settle(Duration::from_millis(20)).await, 1);
}

fn tag(project: &str, run: Option<&str>) -> Tag {
    Tag {
        project: Some(project.to_owned()),
        run: run.map(str::to_owned),
    }
}

#[tokio::test]
async fn a_scoped_settle_counts_its_own_cancels_and_untagged_ones() {
    let cancels = Cancels::default();
    dropped(&cancels.tagged(tag("p1", Some("r1"))), Some(false));
    dropped(&cancels.tagged(tag("p2", None)), Some(false));
    dropped(&cancels, Some(false));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let project = |want: &'static str| {
        move |t: &Tag| t.project.is_none() || t.project.as_deref() == Some(want)
    };
    assert_eq!(
        cancels
            .settle_where(Duration::from_millis(20), &project("p1"))
            .await,
        2
    );
    assert_eq!(
        cancels
            .settle_where(Duration::from_millis(20), &project("p3"))
            .await,
        1
    );
    let run = |t: &Tag| t.project.is_none() || t.run.as_deref() == Some("r1");
    assert_eq!(
        cancels.settle_where(Duration::from_millis(20), &run).await,
        2
    );
    assert_eq!(cancels.settle(Duration::from_millis(20)).await, 3);
}

#[tokio::test(start_paused = true)]
async fn a_failure_with_a_recheck_is_checked_again_not_forgotten() {
    let cancels = Cancels::default();
    let still = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let probe = Arc::clone(&still);
    let recheck: Recheck = Arc::new(move || {
        let running = probe.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { !running })
    });
    drop(CancelGuard::new(async { false }, &cancels).with_recheck(recheck));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(cancels.settle(Duration::from_millis(10)).await, 1);
    // Past FAILED_KEPT the write still runs: checked again, still a survivor.
    tokio::time::sleep(FAILED_KEPT + Duration::from_secs(1)).await;
    assert_eq!(cancels.settle(Duration::from_millis(10)).await, 1);
    // It ended: the next recheck confirms it and it is forgotten.
    still.store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(FAILED_KEPT + Duration::from_secs(1)).await;
    assert_eq!(cancels.settle(Duration::from_millis(10)).await, 0);
}
