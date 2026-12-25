//! In a build of the sidecar, a JSON object stays an object whatever its keys are called.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../tests/support/json_objects.rs"]
mod json_objects;

#[test]
fn an_object_stays_an_object_whatever_its_keys_are_called() {
    json_objects::stay_objects();
}
