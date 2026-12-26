//! Second views of a folder: the same files mounted at another place, a bind mount or the root of
//! a disk whose parts are mounted elsewhere. A rule belongs to the file, not to its path, so a
//! folder left open at its second place would be open at its first one too.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// One line of `/proc/self/mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    device: String,
    /// The folder of that device which is mounted.
    root: PathBuf,
    /// Where.
    at: PathBuf,
    /// A drive of the Windows this Linux runs under.
    windows: bool,
}

/// A path as the kernel writes it: a space, tab, line end or backslash as three octal digits.
fn unescape(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let digits = bytes.get(at + 1..at + 4).filter(|_| bytes[at] == b'\\');
        let octal = digits
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        out.push(octal.unwrap_or(bytes[at]));
        at += if octal.is_some() { 4 } else { 1 };
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Every mount in `mountinfo`, in its order: of two at one place, the later one is seen.
pub(crate) fn parse(mountinfo: &str) -> Vec<Mount> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ').skip(2);
            Some(Mount {
                device: fields.next()?.to_owned(),
                root: unescape(fields.next()?),
                at: unescape(fields.next()?),
                windows: line.split_once(" - ").is_some_and(|(_, of)| is_windows(of)),
            })
        })
        .filter(|mount| mount.at.as_os_str().as_bytes().starts_with(b"/"))
        .collect()
}

/// Whether what is mounted is a drive of Windows, from its kind, its source and its options. WSL has
/// three ways to do it: `drvfs`, `9p` with `aname=drvfs`, `virtiofs` from a source `drvfs...`.
fn is_windows(of: &str) -> bool {
    let mut fields = of.splitn(3, ' ');
    let kind_or_source = fields
        .by_ref()
        .take(2)
        .any(|field| field.starts_with("drvfs"));
    let options = fields.next().unwrap_or_default();
    kind_or_source
        || options
            .split([',', ';'])
            .any(|option| option == "aname=drvfs")
}

/// Where the drives of Windows are mounted.
pub(crate) fn drives(mounts: &[Mount]) -> impl Iterator<Item = &Path> {
    let drives = mounts.iter().filter(|mount| mount.windows);
    drives.map(|mount| mount.at.as_path())
}

/// Every other place where `path`, or a part of it, is mounted.
pub(crate) fn views(mounts: &[Mount], path: &Path) -> Vec<PathBuf> {
    let seen = seen(mounts, path).into_iter();
    seen.map(|(view, _)| view).collect()
}

/// Every other place where the whole of `path` is mounted.
pub(crate) fn again(mounts: &[Mount], path: &Path) -> Vec<PathBuf> {
    let seen = seen(mounts, path).into_iter();
    seen.filter_map(|(view, whole)| whole.then_some(view))
        .collect()
}

/// Every other place where `path` is seen, each with whether all of it is.
fn seen(mounts: &[Mount], path: &Path) -> Vec<(PathBuf, bool)> {
    let own = mounts
        .iter()
        .filter(|mount| path.starts_with(&mount.at))
        .max_by_key(|mount| mount.at.components().count());
    let Some((own, rest)) = own.and_then(|own| Some((own, path.strip_prefix(&own.at).ok()?)))
    else {
        return Vec::new();
    };
    let inside = own.root.join(rest);
    mounts
        .iter()
        .filter(|mount| mount.device == own.device)
        .filter_map(|mount| match inside.strip_prefix(&mount.root) {
            Ok(rest) => Some((mount.at.join(rest), true)),
            Err(_) => mount
                .root
                .starts_with(&inside)
                .then(|| (mount.at.clone(), false)),
        })
        .filter(|(view, _)| view != path)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
30 22 0:26 / /proc rw - proc proc rw
41 22 8:3 / /home rw - ext4 /dev/sda3 rw
52 22 8:3 /ana /mnt/my\\040home rw - ext4 /dev/sda3 rw
53 22 8:3 /ana/.ssh/work /srv/work rw - ext4 /dev/sda3 rw
54 22 8:3 /ana/code /srv/code rw - ext4 /dev/sda3 rw
";

    fn at(path: &str) -> Vec<PathBuf> {
        views(&parse(TEXT), Path::new(path))
    }

    #[test]
    fn a_folder_is_found_at_every_place_it_is_mounted() {
        assert_eq!(
            at("/home/ana/.ssh"),
            [PathBuf::from("/mnt/my home/.ssh"), "/srv/work".into()]
        );
        assert_eq!(at("/mnt/my home/.ssh")[0], Path::new("/home/ana/.ssh"));
        assert_eq!(at("/etc/ssh"), Vec::<PathBuf>::new());
        // `/srv/code` and `/srv/work` show a part of the home.
        assert_eq!(
            again(&parse(TEXT), Path::new("/home/ana")),
            [Path::new("/mnt/my home")]
        );
    }

    #[test]
    fn the_later_of_two_mounts_at_one_place_is_the_one_seen() {
        let over = format!("{TEXT}60 41 0:50 /x /home rw - tmpfs tmpfs rw\n");
        assert_eq!(
            views(&parse(&over), Path::new("/home/ana/.ssh")),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn a_drive_of_windows_is_told_from_every_other_mount() {
        let text = "\
60 59 0:45 / /mnt/c rw,noatime - 9p C:\\134 rw,dirsync,aname=drvfs;path=C:\\;uid=1000,trans=fd
61 59 0:46 / /mnt/my\\040disk rw - drvfs D: rw,uid=1000
62 59 0:47 / /mnt/e rw - virtiofs drvfsaE rw
63 59 0:48 / /usr/lib/wsl/drivers ro - 9p drivers ro,aname=drivers;fmask=222,trans=fd
64 59 0:49 / /mnt/share rw - virtiofs share rw
65 59 8:4 / /mnt/usb rw - ext4 /dev/sdd1 rw
";
        let mounts = parse(text);
        let found: Vec<&Path> = drives(&mounts).collect();
        assert_eq!(found, ["/mnt/c", "/mnt/my disk", "/mnt/e"].map(Path::new));
    }

    #[test]
    fn a_line_that_is_no_mount_is_passed_over() {
        assert_eq!(parse("\nx\n1 2 3\n4 5 6 / relative rw\n"), []);
        assert_eq!(unescape("a\\134b\\011c\\9"), Path::new("a\\b\tc\\9"));
    }
}
