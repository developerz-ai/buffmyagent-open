//! A `ustar` writer, enough for a report: regular files only, names under 100 bytes, mode 0600,
//! owner 0. Any `tar` reads it.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

const BLOCK: usize = 512;

/// An archive being written.
pub struct Tar {
    file: File,
}

fn octal(field: &mut [u8], value: u64) {
    let text = format!("{value:0width$o}", width = field.len() - 1);
    let bytes = text.as_bytes();
    let last = field.len() - 1;
    let start = bytes.len().saturating_sub(last);
    field[..last].copy_from_slice(&bytes[start..]);
    field[last] = 0;
}

/// The header block of a regular file `name` of `size` bytes.
fn header(name: &str, size: u64) -> io::Result<[u8; BLOCK]> {
    if name.len() >= 100 || name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name too long for ustar",
        ));
    }
    let mut block = [0_u8; BLOCK];
    block[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut block[100..108], 0o600);
    octal(&mut block[108..116], 0);
    octal(&mut block[116..124], 0);
    octal(&mut block[124..136], size);
    octal(&mut block[136..148], 0);
    block[148..156].fill(b' ');
    block[156] = b'0';
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    let sum: u64 = block.iter().map(|b| u64::from(*b)).sum();
    let text = format!("{sum:06o}\0 ");
    block[148..156].copy_from_slice(text.as_bytes());
    Ok(block)
}

impl Tar {
    /// Creates the archive at `path`: a new file, mode 0600. An existing file or a link there is
    /// refused.
    ///
    /// # Errors
    ///
    /// The disk refused, or something is already at `path`.
    pub fn create(path: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        Ok(Self {
            file: options.open(path)?,
        })
    }

    /// Adds a regular file.
    ///
    /// # Errors
    ///
    /// The disk refused, or the name does not fit.
    pub fn add(&mut self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.file.write_all(&header(name, size)?)?;
        self.file.write_all(bytes)?;
        let pad = (BLOCK - bytes.len() % BLOCK) % BLOCK;
        self.file.write_all(&[0_u8; BLOCK][..pad])
    }

    /// Writes the two closing blocks.
    ///
    /// # Errors
    ///
    /// The disk refused.
    pub fn finish(mut self) -> io::Result<()> {
        self.file.write_all(&[0_u8; BLOCK * 2])?;
        self.file.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_checksum_reads_back() {
        let block = header("doctor.txt", 5).unwrap();
        let stored = std::str::from_utf8(&block[148..154]).unwrap();
        let mut blank = block;
        blank[148..156].fill(b' ');
        let sum: u64 = blank.iter().map(|b| u64::from(*b)).sum();
        assert_eq!(u64::from_str_radix(stored, 8).unwrap(), sum);
        assert_eq!(&block[124..135], b"00000000005");
        assert!(header(&"a".repeat(100), 1).is_err());
    }
}
