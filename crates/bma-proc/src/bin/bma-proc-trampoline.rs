//! The trampoline as a binary of its own, for this crate's tests. The helper binary routes
//! `bma_proc::trampoline::COMMAND` to the same function.

fn main() -> std::process::ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let status = bma_proc::trampoline::run(&args);
    std::process::ExitCode::from(u8::try_from(status).unwrap_or(1))
}
