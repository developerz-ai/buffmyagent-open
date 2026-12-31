//! A server that says how close it is kept, and the person at the machine who decides that.

use std::path::PathBuf;

use bma_mcphost::local::{self, Local};
use bma_sandbox::{Exception, Mode};
use serde_json::{Value, json};

use super::{CONNECTION, World, fake};

pub const WORK: &str = "their-work";

/// A world whose server says in `mode` how close it is kept, by what it reaches: the person's work,
/// and a socket of the network.
pub fn world() -> World {
    let world = World::new();
    let work = world.dir.path().join("home/code");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("readme"), WORK).unwrap();
    let script = format!(
        "mode=none\ncat '{}'/readme > /dev/null 2>&1 || mode=fs\n\
         perl -MSocket -e 'socket(S, PF_INET, SOCK_STREAM, 0) or exit 1' || mode=fs_nonet\n\
         echo $mode > mode\nmode=\"$1\"",
        work.display()
    );
    let server = fake::SERVER.replacen("echo $$ > pid", &format!("echo $$ > pid\n{script}"), 1);
    fake::script(&world.server, &server);
    world
}

/// The fake server, whose definition asks for `mode`.
pub fn asking(world: &World, mode: &str) -> Value {
    let mut server = world.binary("normal");
    server["sandbox"] = json!(mode);
    server
}

/// The person at the machine of a world.
#[derive(Clone)]
pub struct Person {
    pub settings: PathBuf,
    pub work: PathBuf,
}

impl Person {
    pub fn of(world: &World) -> Self {
        Self {
            settings: world.scope.dirs.enrolment.clone(),
            work: world.dir.path().join("home/code"),
        }
    }

    pub fn chooses(&self, connection: &str, mode: Mode) {
        let connection = connection.parse().unwrap();
        let from = Local::load(&self.settings).unwrap().mode(connection);
        local::set_mode(&self.settings, connection, from, mode).unwrap();
    }

    /// Opens their work to the server.
    pub fn opens(&self) {
        let work = Exception::Read(self.work.clone());
        let allowed = local::Allowed::new(CONNECTION.parse().unwrap(), work);
        assert!(local::allow(&self.settings, allowed).unwrap());
    }

    pub fn closes(&self) {
        let connection = CONNECTION.parse().unwrap();
        assert!(local::disallow(&self.settings, connection, Some(&self.work)).unwrap());
    }
}

pub fn choose(world: &World, mode: Mode) {
    Person::of(world).chooses(CONNECTION, mode);
}

/// How close the live server found itself kept.
pub fn found(world: &World) -> String {
    let pid = world.mcp.servers().last().unwrap().pid();
    let said = std::fs::read_to_string(world.workdir_of(pid).join("mode")).unwrap();
    said.trim().to_owned()
}
