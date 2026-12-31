//! The filter for system calls. It closes what no rule about files can, and what an older kernel
//! has no rule for. A filter sees a call's number and its plain arguments, never a path.
//!
//! Always gone, as on a kernel that never had them:
//!
//! - the kernel's own keyrings, which every process of the person may read;
//! - `io_uring`, through which a program opens files and sockets without the calls named here.
//!
//! Refused where the rules cannot do it ([`Closing`]):
//!
//! - every new Unix socket. A pair of connected streams (`socketpair`, how programs speak to those
//!   they start) stays. A pair for single messages does not: each of its ends can send to any
//!   socket that takes them;
//! - cutting a file to nothing by its name, or by opening it for anything but writing. The usual
//!   way, to open it for writing, is the rules' to judge;
//! - for a program that is to have no network, every socket of another kind than Unix. Landlock knows
//!   TCP and no more. The network is whatever is no Unix socket: a kind the kernel gets later too.
//!
//! A program built for another kind of processor (32 bit) is ended at its first call: its calls
//! have other numbers.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::Why;

/// A second way to make each call on some x86-64 kernels: the same number with this bit.
#[cfg(target_arch = "x86_64")]
const X32: i64 = 0x4000_0000;

/// What the filter closes besides what is always gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Closing {
    pub(crate) sockets: bool,
    pub(crate) emptying: bool,
    pub(crate) network: bool,
}

const IS: SeccompCmpOp = SeccompCmpOp::Eq;
/// The kind of a socket, below its flags.
const KIND: u64 = 0xf;

type Calls = BTreeMap<i64, Vec<SeccompRule>>;

/// The two filters: the calls that are gone (`ENOSYS`, so that a program takes another way), and
/// those that are refused (`EACCES`).
///
/// # Errors
///
/// [`Why::Filter`] on a processor they are not written for.
pub(crate) fn programs(closing: Closing) -> Result<Vec<BpfProgram>, Why> {
    let mut gone: Calls = [
        libc::SYS_add_key,
        libc::SYS_keyctl,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
    ]
    .into_iter()
    .map(|call| (call, Vec::new()))
    .collect();
    let mut refused = Calls::new();
    let family = u64::try_from(libc::AF_UNIX).map_err(|_| Why::Filter)?;
    if closing.sockets {
        refused.insert(libc::SYS_socket, vec![when(&[(0, IS, family)])?]);
        // The kernel makes a raw one into the same as one for messages.
        let messages = [libc::SOCK_DGRAM, libc::SOCK_RAW].into_iter().map(|kind| {
            let kind = u64::try_from(kind).map_err(|_| Why::Filter)?;
            when(&[(0, IS, family), (1, SeccompCmpOp::MaskedEq(KIND), kind)])
        });
        refused.insert(libc::SYS_socketpair, messages.collect::<Result<_, _>>()?);
    }
    if closing.network {
        for call in [libc::SYS_socket, libc::SYS_socketpair] {
            let other = when(&[(0, SeccompCmpOp::Ne, family)])?;
            refused.entry(call).or_default().push(other);
        }
    }
    if closing.emptying {
        // Its flags are behind a pointer, where no filter can look.
        gone.insert(libc::SYS_openat2, Vec::new());
        refused.insert(libc::SYS_truncate, Vec::new());
        refused.insert(libc::SYS_openat, emptying(2)?);
        #[cfg(target_arch = "x86_64")]
        refused.insert(libc::SYS_open, emptying(1)?);
    }
    let mut programs = vec![program(gone, libc::ENOSYS)?];
    if !refused.is_empty() {
        programs.push(program(refused, libc::EACCES)?);
    }
    Ok(programs)
}

/// A call whose arguments are all as told: which one, how it is compared, and with what.
fn when(arguments: &[(u8, SeccompCmpOp, u64)]) -> Result<SeccompRule, Why> {
    arguments
        .iter()
        .map(|(argument, is, value)| {
            SeccompCondition::new(*argument, SeccompCmpArgLen::Dword, is.clone(), *value)
        })
        .collect::<Result<_, _>>()
        .and_then(SeccompRule::new)
        .map_err(|_| Why::Filter)
}

/// The flags of an `open` that cuts the file without opening it for writing: to read it, or with
/// the fourth access mode, which opens it for neither.
fn emptying(argument: u8) -> Result<Vec<SeccompRule>, Why> {
    let bits = |flags: libc::c_int| u64::try_from(flags).map_err(|_| Why::Filter);
    let mask = bits(libc::O_TRUNC | libc::O_ACCMODE)?;
    [libc::O_RDONLY, libc::O_ACCMODE]
        .into_iter()
        .map(|mode| {
            when(&[(
                argument,
                SeccompCmpOp::MaskedEq(mask),
                bits(libc::O_TRUNC | mode)?,
            )])
        })
        .collect()
}

fn program(mut calls: Calls, errno: libc::c_int) -> Result<BpfProgram, Why> {
    #[cfg(target_arch = "x86_64")]
    calls.extend(
        calls
            .iter()
            .map(|(call, rules)| (call | X32, rules.clone()))
            .collect::<Vec<_>>(),
    );
    #[cfg(not(target_arch = "x86_64"))]
    let _ = &mut calls;
    let errno = u32::try_from(errno).map_err(|_| Why::Filter)?;
    let here = TargetArch::try_from(std::env::consts::ARCH).map_err(|_| Why::Filter)?;
    SeccompFilter::new(
        calls,
        SeccompAction::Allow,
        SeccompAction::Errno(errno),
        here,
    )
    .and_then(BpfProgram::try_from)
    .map_err(|_| Why::Filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers the filters compare a call with.
    fn compared(all: bool) -> Vec<i64> {
        let closing = Closing {
            sockets: all,
            emptying: all,
            network: all,
        };
        let programs = programs(closing).unwrap();
        let steps = programs.iter().flatten();
        steps.map(|step| i64::from(step.k)).collect()
    }

    #[test]
    fn every_refused_call_is_compared_by_both_its_numbers() {
        let filter = compared(true);
        for call in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_keyctl,
            libc::SYS_io_uring_setup,
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_truncate,
        ] {
            assert!(filter.contains(&call), "{call}");
            #[cfg(target_arch = "x86_64")]
            assert!(filter.contains(&(call | X32)), "{call} the second way");
        }
    }

    #[test]
    fn what_the_rules_close_the_filter_leaves_alone() {
        let filter = compared(false);
        assert!(filter.contains(&libc::SYS_keyctl));
        assert!(!filter.contains(&libc::SYS_socket));
        assert!(!filter.contains(&libc::SYS_openat));
        assert!(!filter.contains(&libc::SYS_truncate));
    }
}
