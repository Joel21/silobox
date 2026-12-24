//! The output of a container in the background.
//!
//! Each piece is a line `o` or `e` (output or errors), the time in milliseconds since 1970 and
//! the length, and then the bytes and a line break.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// When the log is this long, it is put aside and a new one started. Only one old one is kept.
const LIMIT: u64 = 16 << 20;

/// A log being written.
pub struct Log {
    path: PathBuf,
    file: Mutex<File>,
}

impl Log {
    /// Goes on with the log in `path`, or starts it.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.into(),
            file: Mutex::new(append(path)?),
        })
    }

    /// Adds a piece.
    pub fn write(&self, errors: bool, bytes: &[u8]) -> io::Result<()> {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let mark = if errors { 'e' } else { 'o' };
        let mut piece = format!("{mark} {time} {}\n", bytes.len()).into_bytes();
        piece.extend_from_slice(bytes);
        piece.push(b'\n');
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if file.metadata()?.len() > LIMIT {
            // Fails if somebody is reading the old one; then this one just grows a bit more.
            if fs::rename(&self.path, old(&self.path)).is_ok() {
                *file = append(&self.path)?;
            }
        }
        file.write_all(&piece)
    }
}

fn append(path: &Path) -> io::Result<File> {
    File::options().append(true).create(true).open(path)
}

/// Where the previous log is.
pub fn old(path: &Path) -> PathBuf {
    path.with_extension("log.old")
}

/// Copies the log in `path` to `out` and `err`. While `follow` says so, waits for more.
pub fn print(
    path: &Path,
    timestamps: bool,
    out: &mut impl Write,
    err: &mut impl Write,
    follow: impl Fn() -> bool,
) -> io::Result<()> {
    let mut piece = |mark: u8, time: u64, bytes: &[u8]| -> io::Result<()> {
        let to: &mut dyn Write = if mark == b'e' { err } else { out };
        if timestamps {
            for line in bytes.split_inclusive(|&b| b == b'\n') {
                write!(to, "{} ", utc(time))?;
                to.write_all(line)?;
            }
        } else {
            to.write_all(bytes)?;
        }
        to.flush()
    };
    if let Ok(file) = File::open(old(path)) {
        copy(&mut BufReader::new(file), &mut piece)?;
    }
    let mut reader = match File::open(path) {
        Ok(file) => BufReader::new(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    loop {
        // Asked first, so that what came before the end is not missed.
        let more = follow();
        copy(&mut reader, &mut piece)?;
        if !more {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
        if fs::metadata(path)?.len() < reader.stream_position()? {
            // Put aside: the rest of this one, and then the new one.
            copy(&mut reader, &mut piece)?;
            reader = BufReader::new(File::open(path)?);
        }
    }
}

/// Copies whole pieces. One that is still being written is left for the next time.
fn copy(
    reader: &mut BufReader<File>,
    piece: &mut impl FnMut(u8, u64, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    loop {
        let start = reader.stream_position()?;
        let mut head = String::new();
        reader.read_line(&mut head)?;
        let mut words = head.split_whitespace();
        let parsed = (|| {
            let mark = *words.next()?.as_bytes().first()?;
            Some((
                mark,
                words.next()?.parse().ok()?,
                words.next()?.parse().ok()?,
            ))
        })();
        let Some((mark, time, length)) = parsed.filter(|_| head.ends_with('\n')) else {
            if !head.is_empty() {
                reader.seek(io::SeekFrom::Start(start))?;
            }
            return Ok(());
        };
        let length: u64 = length;
        let mut bytes = Vec::new();
        reader.take(length + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != length + 1 {
            reader.seek(io::SeekFrom::Start(start))?;
            return Ok(());
        }
        piece(mark, time, &bytes[..length as usize])?;
    }
}

/// Milliseconds since 1970 as people write a date, in universal time.
pub fn utc(milliseconds: u64) -> String {
    let (days, rest) = (milliseconds / 86_400_000, milliseconds % 86_400_000);
    // Civil date from days, with years that start in March so that the leap day is the last.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        assert_eq!(utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
    }

    #[test]
    fn output_and_errors_come_back_apart() {
        let path = std::env::temp_dir().join(format!("silobox-{}.log", std::process::id()));
        let log = Log::open(&path).unwrap();
        log.write(false, b"one\n").unwrap();
        log.write(true, b"\xff\n").unwrap();
        log.write(false, b"two").unwrap();
        // Half a piece, as if it were being written.
        append(&path).unwrap().write_all(b"o 5 100\nhalf").unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        print(&path, false, &mut out, &mut err, || false).unwrap();
        assert_eq!(out, b"one\ntwo");
        assert_eq!(err, b"\xff\n");
        fs::remove_file(&path).unwrap();
    }
}
