//! Idle transfers are freed by the sweep the status tick runs, not only by the next piece.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_daemon::transfer::Transfers;
use bma_proto::messages::ChunkBody;
use bma_proto::size::TRANSFER_IDLE_MS;

#[test]
fn a_sweep_frees_an_idle_transfer() {
    let transfers = Transfers::default();
    let piece = ChunkBody {
        xfer: "x1".into(),
        seq: 0,
        last: false,
        data_b64: "AAAA".into(),
    };
    transfers.accept(&piece).unwrap();
    assert_eq!(transfers.held(), (1, 3));
    transfers.sweep();
    assert_eq!(transfers.held(), (1, 3), "not idle yet");
    transfers.sweep_at(TRANSFER_IDLE_MS + 60_000);
    assert_eq!(transfers.held(), (0, 0));
}
