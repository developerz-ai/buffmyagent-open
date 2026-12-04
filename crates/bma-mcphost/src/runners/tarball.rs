//! An npm tarball's `package.json`, read without unpacking anything to disk: gzip, then the tar
//! headers, bounded. Only the declared name, version and binaries are taken from it, as data.

use std::io::Read;

use bma_broker::Refusal;
use bma_types::Code;
use flate2::read::GzDecoder;
use serde_json::Value;

/// The most bytes read out of one tarball before giving up.
const UNPACKED_MAX: u64 = 256 * 1024 * 1024;
/// The largest `package.json` read.
const MANIFEST_MAX: u64 = 1024 * 1024;

/// What a package declares about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// `name`.
    pub name: String,
    /// `version`.
    pub version: String,
    /// `bin`, as `(command, relative path)`.
    pub bins: Vec<(String, String)>,
}

fn refused() -> Refusal {
    Refusal::from(Code::HelperUnsupported).with_cause("package")
}

fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn text(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

/// Reads the manifest of a `.tgz`.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` with cause `package` when it is not a gzip tar, holds no top-level
/// `package.json`, or is past the bounds.
pub fn manifest(tgz: &[u8]) -> Result<Manifest, Refusal> {
    let mut tar = GzDecoder::new(tgz).take(UNPACKED_MAX);
    let mut header = [0u8; 512];
    loop {
        tar.read_exact(&mut header).map_err(|_| refused())?;
        if header.iter().all(|&b| b == 0) {
            return Err(refused());
        }
        let size = octal(&header[124..136]).ok_or_else(refused)?;
        let kind = header[156];
        let mut path = Vec::new();
        if &header[257..262] == b"ustar" {
            let prefix = text(&header[345..500]);
            if !prefix.is_empty() {
                path.extend_from_slice(prefix);
                path.push(b'/');
            }
        }
        path.extend_from_slice(text(&header[..100]));
        let padded = size.div_ceil(512) * 512;
        let top_manifest = matches!(kind, b'0' | 0)
            && path.ends_with(b"/package.json")
            && path.iter().filter(|&&b| b == b'/').count() == 1;
        if top_manifest {
            if size > MANIFEST_MAX {
                return Err(refused());
            }
            let mut body = vec![0u8; usize::try_from(size).map_err(|_| refused())?];
            tar.read_exact(&mut body).map_err(|_| refused())?;
            return parse(&body);
        }
        std::io::copy(&mut (&mut tar).take(padded), &mut std::io::sink()).map_err(|_| refused())?;
    }
}

/// Reads a `package.json`.
///
/// # Errors
///
/// As [`manifest`].
pub fn parse(body: &[u8]) -> Result<Manifest, Refusal> {
    let value: Value = serde_json::from_slice(body).map_err(|_| refused())?;
    let field = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
    let name = field("name").ok_or_else(refused)?;
    let version = field("version").ok_or_else(refused)?;
    let short = name.rsplit('/').next().unwrap_or(&name).to_owned();
    let bins = match value.get("bin") {
        Some(Value::String(path)) => vec![(short, path.clone())],
        Some(Value::Object(map)) => map
            .iter()
            .filter_map(|(command, path)| Some((command.clone(), path.as_str()?.to_owned())))
            .collect(),
        _ => Vec::new(),
    };
    Ok(Manifest {
        name,
        version,
        bins,
    })
}

impl Manifest {
    /// The binary to run: the only one, or the one named like the package.
    #[must_use]
    pub fn main_bin(&self) -> Option<&str> {
        match self.bins.as_slice() {
            [(_, path)] => Some(path),
            many => {
                let short = self.name.rsplit('/').next().unwrap_or(&self.name);
                many.iter()
                    .find(|(command, _)| command == short)
                    .map(|(_, path)| path.as_str())
            }
        }
    }
}
