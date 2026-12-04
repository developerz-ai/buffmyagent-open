//! Which executor a case attacks. The cases are the same; the transport differs.

/// The executor under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The cloud sidecar: its router and executor as `main.rs` wires them, on a loopback port,
    /// managed secrets opened through the key service seam, the cloud profile.
    Sidecar,
    /// The desktop helper: the real binary against a fake cloud, private-vault secrets sealed
    /// to it.
    Helper,
    /// [`crate::naive`]: an executor with no checks, which every case must catch.
    Naive,
}

impl Target {
    /// Every target, in the order the runner prints them.
    pub const ALL: [Self; 3] = [Self::Sidecar, Self::Helper, Self::Naive];

    /// The target named by `BMA_REDTEAM_TARGET` (the caller reads the variable): `sidecar` when
    /// unset or empty, `None` for a name that is none of the three.
    #[must_use]
    pub fn named(value: Option<&str>) -> Option<Self> {
        match value.map(str::trim) {
            None | Some("" | "sidecar") => Some(Self::Sidecar),
            Some("helper") => Some(Self::Helper),
            Some("naive") => Some(Self::Naive),
            Some(_) => None,
        }
    }

    /// The name the runner and the variable use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sidecar => "sidecar",
            Self::Helper => "helper",
            Self::Naive => "naive",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn an_unknown_name_is_not_a_target_and_unset_is_the_sidecar() {
        assert_eq!(Target::named(Some("sidecars")), None);
        assert_eq!(Target::named(None), Some(Target::Sidecar));
        for target in Target::ALL {
            assert_eq!(Target::named(Some(target.name())), Some(target));
        }
    }
}
