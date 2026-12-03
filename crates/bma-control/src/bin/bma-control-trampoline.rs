//! The run trampoline as a binary of its own, for this crate's tests: they start real children
//! through `bma_proc::Spawner`, which needs one. The helper binary routes the same function.

fn main() -> std::process::ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let status = bma_proc::trampoline::run(&args);
    std::process::ExitCode::from(u8::try_from(status).unwrap_or(1))
}
