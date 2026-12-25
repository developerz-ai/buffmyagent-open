//! The client against a real Ultimate node: `tests/conformance/app`, a `deviceSocket` on the
//! pinned `@ultimat3/realtime`, run with Bun. Each test starts its own app on a free port.

mod support;

use std::time::{Duration, SystemTime};

use bma_tunnel::State;
use bma_types::Code;
use serde_json::json;
use support::bundle::{self, app_dir};
use support::front::Front;
use support::{App, connect, envelope_of, online, until};

const UP: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread")]
async fn connects_answers_a_request_and_round_trips_a_frame() {
    let app = App::start(15_000).await;
    let mut device = connect(app.link(), "device-a");
    until(&device.handle, UP, online).await;

    let answer = app.request("a", json!({ "cmd": "status" })).await;
    assert_eq!(answer, json!({ "frame": { "echo": { "cmd": "status" } } }));

    device.handle.send_frame(json!({ "temp": 21 })).unwrap();
    let pushed = tokio::time::timeout(UP, device.frames.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pushed, json!({ "pong": { "temp": 21 } }));
    assert_eq!(device.handle.stats().connects, 1);
    device.handle.stop();
    until(&device.handle, UP, |s| *s == State::Stopped).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn too_large_is_refused_before_it_is_sent_on_both_sides() {
    let app = App::start(15_000).await;
    let device = connect(app.link(), "device-b");
    until(&device.handle, UP, online).await;

    // The node refuses to send a 300 KiB request; the client refuses to send a 300 KiB frame.
    let sized = app
        .call(
            "POST",
            "/control/sized",
            &json!({ "deviceId": "b", "bytes": 300 * 1024 }),
        )
        .await;
    assert_eq!(sized, json!({ "error": "X_DEVICE_FRAME_TOO_LARGE" }));
    let big = json!({ "pad": "a".repeat(300 * 1024) });
    assert_eq!(
        device.handle.send_frame(big),
        Err(Code::HelperFrameTooLarge)
    );
    // An answer too large for a frame goes back as a refusal, under the same id.
    let answer = app.request("b", json!({ "big": 300 * 1024 })).await;
    assert_eq!(
        answer,
        json!({ "frame": { "ok": false, "code": "X_HELPER_FRAME_TOO_LARGE" } })
    );
    // The socket stayed open through all three.
    assert_eq!(
        app.request("b", json!(1)).await,
        json!({ "frame": { "echo": 1 } })
    );
    assert_eq!(device.handle.stats().connects, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panicking_handler_still_answers_and_request_65_is_busy() {
    let app = App::start(15_000).await;
    let device = connect(app.link(), "device-c");
    until(&device.handle, UP, online).await;

    let panicked = app.request("c", json!({ "panic": true })).await;
    assert_eq!(
        panicked,
        json!({ "frame": { "ok": false, "code": "failed" } })
    );

    // 64 held requests fill the helper; the 65th is answered at once, busy.
    let held: Vec<_> = (0..64)
        .map(|_| {
            let control = *app;
            tokio::spawn(async move { control.request("c", json!({ "hold": true })).await })
        })
        .collect();
    let deadline = tokio::time::Instant::now() + UP;
    while device.echo.held.lock().unwrap().len() < 64 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "64 requests never arrived"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let busy = app.request("c", json!({ "cmd": "one more" })).await;
    assert_eq!(
        busy,
        json!({ "frame": { "ok": false, "code": "X_HELPER_BUSY" } })
    );

    // The socket drops: every held handler is cancelled, and the node answered its callers.
    app.call(
        "POST",
        "/control/drain",
        &json!({ "graceMs": 0, "spreadMs": 60_000 }),
    )
    .await;
    for request in held {
        let answer = request.await.unwrap();
        assert_eq!(answer, json!({ "error": "X_DEVICE_OFFLINE" }));
    }
    assert!(
        device
            .echo
            .held
            .lock()
            .unwrap()
            .iter()
            .all(|cancel| cancel.is_cancelled())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_client_is_closed_idle_and_redials() {
    let app = App::start(1_000).await;
    let device = connect(app.link(), "device-d");
    until(&device.handle, UP, online).await;

    device.handle.mute_beats(true);
    until(&device.handle, UP, |s| !online(s)).await;
    let stats = app.stats().await;
    assert_eq!(stats["closes"], json!(["no beat"]));
    device.handle.mute_beats(false);
    until(&device.handle, UP, online).await;
    assert_eq!(device.handle.stats().connects, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_on_the_same_enrolment_wins_and_the_first_waits_five_minutes() {
    let app = App::start(15_000).await;
    let first = connect(app.link(), "device-e");
    until(&first.handle, UP, online).await;
    let second = connect(app.link(), "device-e");
    until(&second.handle, UP, online).await;

    let State::Backoff { until: wait } =
        until(&first.handle, UP, |s| matches!(s, State::Backoff { .. })).await
    else {
        unreachable!()
    };
    let left = wait.duration_since(SystemTime::now()).unwrap();
    assert!(left > Duration::from_secs(290), "{left:?}");
    // The newer one keeps the socket: requests reach it.
    assert_eq!(
        app.request("e", json!(2)).await,
        json!({ "frame": { "echo": 2 } })
    );
    assert_eq!(first.handle.stats().connects, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_an_app_restart_the_client_is_back_within_its_slot() {
    let app = App::start(15_000).await;
    let front = Front::of(&app).await;
    let device = connect(front.link(), "device-f");
    until(&device.handle, UP, online).await;

    let spread = 2_000;
    app.call(
        "POST",
        "/control/drain",
        &json!({ "graceMs": 200, "spreadMs": spread }),
    )
    .await;
    front.close();
    app.kill().await;
    let restarted = App::start(15_000).await;
    front.open(&restarted);
    // The slot is at most `spread`, plus 10 percent jitter, plus one retry if it beat the restart.
    let started = tokio::time::Instant::now();
    until(
        &device.handle,
        Duration::from_millis(spread * 11 / 10 + 3_000),
        online,
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(
        restarted.request("f", json!(3)).await,
        json!({ "frame": { "echo": 3 } })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_is_asked_fresh_once_then_auth_failed() {
    let app = App::start(15_000).await;
    let device = connect(app.link(), "not-a-device-token");
    until(&device.handle, UP, |s| {
        matches!(s, State::AuthFailed { .. })
    })
    .await;
    assert!(
        device
            .tokens
            .fresh_asks
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    assert_eq!(device.handle.send_frame(json!(1)), Err(Code::HelperOffline));
}

#[test]
fn the_fixture_copy_equals_the_pinned_package_file() {
    let pinned = app_dir().join("node_modules/@ultimat3/realtime/wire/device-v1.json");
    bundle::file();
    let ours = include_str!("fixtures/device-v1.json");
    assert_eq!(std::fs::read_to_string(pinned).unwrap(), ours);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_199_kib_envelope_rides_the_real_node_and_201_kib_is_refused_inline() {
    let app = App::start(15_000).await;
    let device = connect(app.link(), "device-g");
    until(&device.handle, UP, online).await;

    let fits = envelope_of(199 * 1024);
    assert!(bma_proto::size::inline_text(&fits).is_ok());
    let echoed = app.request("g", fits.clone()).await;
    assert_eq!(echoed["frame"]["echo"], fits.clone());
    device.handle.send_frame(fits).unwrap();

    // Past 200 KiB the sender refuses to inline it: it goes as chunks, never as one frame.
    let over = envelope_of(201 * 1024);
    assert_eq!(
        bma_proto::size::inline_text(&over),
        Err(Code::HelperFrameTooLarge)
    );
    assert_eq!(device.handle.stats().connects, 1);
}
