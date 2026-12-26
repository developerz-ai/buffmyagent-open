use std::fs::{Permissions, set_permissions};
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

fn home() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    std::fs::create_dir_all(home.join("dots/ssh")).unwrap();
    (dir, home)
}

#[test]
fn every_link_on_the_way_is_named_and_where_it_ends() {
    let (_dir, home) = home();
    std::fs::create_dir_all(home.join("real")).unwrap();
    for (link, to) in [
        (".ssh", "dots/ssh"),
        // Two links in a row, and one that is a folder on the way.
        (".bashrc", "dots/bashrc"),
        ("dots/bashrc", "../real/bashrc"),
        (".inputrc", "dots/bash/inputrc"),
        ("dots/bash", "../real"),
        // Round in a circle.
        ("one", "two"),
        ("two", "one"),
    ] {
        symlink(to, home.join(link)).unwrap();
    }
    // Nothing is there yet: a disk that is not plugged in.
    symlink(home.join("usb/keys"), home.join(".gnupg")).unwrap();
    for (path, links, end) in [
        (".ssh/id", vec![".ssh"], "dots/ssh/id"),
        (".bashrc", vec![".bashrc", "dots/bashrc"], "real/bashrc"),
        (".inputrc", vec![".inputrc", "dots/bash"], "real/inputrc"),
        (".gnupg", vec![".gnupg"], "usb/keys"),
        (".aws/x", vec![], ".aws/x"),
        ("dots/../.aws", vec![], ".aws"),
    ] {
        let links = links.into_iter().map(|link| home.join(link)).collect();
        let end = home.join(end);
        assert_eq!(way(&home.join(path)), Way { links, end }, "{path}");
    }
    assert_eq!(way(&home.join("one")).links.len(), 2);
    assert_eq!(leads(&home.join(".ssh/id")), home.join("dots/ssh/id"));
}

#[test]
fn a_link_between_a_key_and_its_name_is_told_too() {
    let (_dir, home) = home();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    symlink("../dots/config", home.join(".ssh/config")).unwrap();
    symlink("ssh/config", home.join("dots/config")).unwrap();
    let places = ["dots/config", "dots/ssh/config"].map(|place| home.join(place));
    assert_eq!(inside(&home.join(".ssh"), &[]), Ok(places.to_vec()));
}

#[test]
fn a_hard_link_is_told_and_a_link_inside_is_followed() {
    let (_dir, home) = home();
    let ssh = home.join(".ssh");
    std::fs::create_dir_all(ssh.join("work")).unwrap();
    std::fs::write(home.join("dots/id"), "x").unwrap();
    symlink("../../dots/id", ssh.join("work/id")).unwrap();
    assert_eq!(inside(&ssh, &[]), Ok(vec![home.join("dots/id")]));
    std::fs::write(ssh.join("work/key"), "x").unwrap();
    std::fs::hard_link(ssh.join("work/key"), home.join("copy")).unwrap();
    assert_eq!(
        inside(&ssh, &[]),
        Err(Why::SecondName(ssh.join("work/key")))
    );
    assert_eq!(inside(&home.join("none"), &[]), Ok(Vec::new()));
}

#[test]
fn a_folder_that_is_a_link_is_looked_through_like_any_other() {
    let (_dir, home) = home();
    let disk = home.join("usb/keys");
    std::fs::create_dir_all(disk.join("work")).unwrap();
    std::fs::create_dir_all(home.join("dots/more")).unwrap();
    for file in ["dots/id", "dots/more/id", "usb/keys/work/key"] {
        std::fs::write(home.join(file), "x").unwrap();
    }
    // The folder is a link, in it a link to a file, one to a folder, and one back to itself.
    symlink("usb/keys", home.join(".keys")).unwrap();
    symlink("../../dots/id", disk.join("id")).unwrap();
    symlink("../../../dots/more", disk.join("work/more")).unwrap();
    symlink("..", disk.join("work/up")).unwrap();
    let places = ["dots/id", "dots/more", "usb/keys"].map(|place| home.join(place));
    assert_eq!(inside(&home.join(".keys"), &[]), Ok(places.to_vec()));
    // A second name is told in the folder behind the link, and in one behind a link in there.
    for file in ["dots/more/id", "usb/keys/work/key"] {
        let copy = home.join("copy");
        std::fs::hard_link(home.join(file), &copy).unwrap();
        let told = inside(&home.join(".keys"), &[]);
        assert_eq!(told, Err(Why::SecondName(home.join(file))), "{file}");
        std::fs::remove_file(copy).unwrap();
    }
}

#[test]
fn a_folder_too_large_is_named_with_the_link_to_it() {
    let (_dir, home) = home();
    let company = home.join("mnt/company");
    std::fs::create_dir_all(company.join("deep")).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    for file in ["a", "b", "deep/c", "deep/d"] {
        std::fs::write(company.join(file), "x").unwrap();
    }
    let link = home.join(".ssh/work");
    symlink("../mnt/company", &link).unwrap();
    let ssh = home.join(".ssh");
    let full = |folder: &Path, link| {
        let folder = folder.to_owned();
        Err(Why::Unread {
            folder,
            link,
            full: true,
        })
    };
    assert_eq!(look(&ssh, &[], 3), full(&company, Some(link)));
    assert_eq!(look(&company, &[], 3), full(&company, None));
    assert_eq!(look(&ssh, &[], 6), Ok(vec![company.clone()]));
    // Opened to this server, it is named and holds nothing up.
    let opened = [home.join("mnt")];
    assert_eq!(look(&ssh, &opened, 3), Ok(vec![company.clone()]));
    // What the person opened is no reason to pass over the folder with the keys itself.
    assert_eq!(
        look(&company, std::slice::from_ref(&company), 3),
        full(&company, None)
    );
}

/// The folder named is the one an exception helps with: where the link leads, not what lies in it.
#[test]
fn what_cannot_be_read_is_told_by_the_place_the_link_leads_to() {
    // A closed folder in the place, and one on the way there.
    for (place, closed) in [("company", "company/inner"), ("outer/company", "outer")] {
        let (_dir, home) = home();
        let (ssh, link) = (home.join(".ssh"), home.join(".ssh/work"));
        let (place, closed) = (home.join(place), home.join(closed));
        for folder in [&ssh, &place, &closed] {
            std::fs::create_dir_all(folder).unwrap();
        }
        symlink(&place, &link).unwrap();
        set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();
        let told = inside(&ssh, &[]);
        let opened = inside(&ssh, std::slice::from_ref(&place));
        set_permissions(&closed, Permissions::from_mode(0o700)).unwrap();
        let why = Why::Unread {
            folder: place.clone(),
            link: Some(link),
            full: false,
        };
        assert_eq!(told, Err(why), "{}", closed.display());
        assert_eq!(opened, Ok(vec![place]), "{}", closed.display());
    }
}
