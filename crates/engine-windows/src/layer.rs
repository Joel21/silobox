//! Unpacks the layers of a Windows image.
//!
//! A layer is a tar whose entries carry the Windows metadata in PAX records. Files are under
//! `Files/` and changes to the registry under `Hives/`; `UtilityVM/` is a small system for
//! Hyper-V isolation, which silobox does not use and leaves out.
//!
//! The base layer is restored as it is. The others are first written to a staging directory
//! in the format `ImportLayer` reads: every file holds its attributes and backup streams, and
//! those of the directory `x` are in a file `x.$wcidirs$` beside it.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tar::EntryType;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, CreateHardLinkW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ, FileBasicInfo, FileDispositionInfoEx, OPEN_EXISTING,
    SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};

use crate::backup::BackupWriter;
use crate::storage::{Parents, import_layer};
use crate::win::{Error, check, last_error, verbatim, wide};

const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
const WRITE_EVERYTHING: u32 =
    GENERIC_READ | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY;
/// Prefix of the entries that say that a file of a lower layer is gone.
const WHITEOUT: &str = ".wh.";

windows_link::link!("vmcompute.dll" "system" fn ProcessBaseImage(path: *const u16) -> i32);

/// Unpacks the uncompressed tar `source` into the new directory `target`, and has Windows
/// prepare it for containers. `parents` are the layers under it, nearest first; none for a
/// base layer. Needs [`crate::enable_layer_privileges`].
pub fn import(source: impl Read, target: &Path, parents: &[PathBuf]) -> Result<(), Error> {
    fs::create_dir(target)?;
    if parents.is_empty() {
        let rest = unpack(source, &verbatim(target), true)?;
        rest.restore_times(&verbatim(target))?;
        // SAFETY: the path is NUL-terminated.
        let code = unsafe { ProcessBaseImage(wide(target).as_ptr()) };
        return check("ProcessBaseImage", code);
    }

    let staging = target.with_extension("staging");
    match fs::remove_dir_all(&staging) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => fs::create_dir(&staging)?,
    }
    let rest = unpack(source, &verbatim(&staging), false)?;
    import_layer(target, &staging, &Parents::new(parents)?)?;
    let root = verbatim(target);
    for path in &rest.removed {
        remove(&root, path)?;
    }
    for (path, existing) in &rest.hard_links {
        // The file is in this layer, or else in the nearest one that has it.
        let own = rest.added.contains(&folded(existing));
        let from = std::iter::once(root.clone())
            .filter(|_| own)
            .chain(parents.iter().filter(|_| !own).map(|p| verbatim(p)))
            .find(|layer| fs::symlink_metadata(layer.join(existing)).is_ok())
            .ok_or_else(|| Error::Layer(format!("{}: a link to nothing", path.display())))?;
        no_links_on_the_way(&from, existing)?;
        remove(&root, path)?;
        hard_link(&from.join(existing), &root.join(path))?;
    }
    rest.restore_times(&root)?;
    fs::remove_dir_all(&staging)?;
    Ok(())
}

/// What is left to do once the files of a layer are in place. Paths are relative.
#[derive(Default)]
struct Rest {
    directories: Vec<(PathBuf, FILE_BASIC_INFO)>,
    removed: Vec<PathBuf>,
    /// The new name, and the existing one.
    hard_links: Vec<(PathBuf, PathBuf)>,
    /// Everything the layer brings, folded.
    added: HashSet<PathBuf>,
}

impl Rest {
    /// Creating files changed the times of the directories around them; children first.
    fn restore_times(&self, root: &Path) -> Result<(), Error> {
        for (path, info) in self.directories.iter().rev() {
            no_links_on_the_way(root, path)?;
            set_basic_info(
                &open(&root.join(path), WRITE_EVERYTHING, OPEN_EXISTING)?,
                info,
            )?;
        }
        Ok(())
    }
}

/// Writes the files of a layer under `root`: as they will be for the base layer, or in the
/// format for `ImportLayer`.
fn unpack(source: impl Read, root: &Path, base: bool) -> Result<Rest, Error> {
    let mut archive = tar::Archive::new(source);
    let mut rest = Rest::default();
    let mut links = Links::default();
    let mut linked_directories = Vec::new();
    // The file being written, kept open because its alternate streams are separate entries
    // that come right after it.
    let mut current: Option<(String, BackupWriter)> = None;
    let finish = |current: &mut Option<(String, BackupWriter)>| match current.take() {
        Some((name, writer)) => writer.finish().map_err(|e| failed(&name, e)),
        None => Ok(()),
    };

    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = text(&entry.path_bytes())?;
        let name = name.trim_end_matches('/').to_owned();
        let kind = entry.header().entry_type();
        if name == "UtilityVM" || name.starts_with("UtilityVM/") {
            finish(&mut current)?;
            continue;
        }
        let size = entry.size();
        if let Some((owner, writer)) = &mut current
            && let Some(stream) = name.strip_prefix(owner.as_str())
            && stream.starts_with(':')
        {
            writer
                .alternate(stream, size, &mut entry)
                .map_err(|e| failed(&name, e))?;
            continue;
        }
        // Before anything else, because the file may be about to be linked.
        finish(&mut current)?;

        if let Some(removed) = whiteout(&name) {
            if base || !name.starts_with("Files/") {
                return Err(Error::Layer(format!("{name}: nothing to remove")));
            }
            rest.removed.push(links.check(&removed)?);
            continue;
        }
        let relative = links.check(&name)?;
        rest.added.insert(folded(&relative));
        let path = root.join(&relative);
        if kind == EntryType::Link {
            let existing = links.check(&link_target(&entry, &name)?)?;
            if base {
                hard_link(&root.join(existing), &path)?;
            } else if relative.starts_with("Files") && existing.starts_with("Files") {
                rest.hard_links.push((relative, existing));
            } else {
                return Err(Error::Layer(format!("{name}: a link outside Files")));
            }
            continue;
        }

        let records = records(&mut entry)?;
        let info = basic_info(&records, entry.header().mtime()?, kind)?;
        let directory = info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if directory {
            if !base && kind == EntryType::Symlink {
                // Created at the end, so that nothing is ever written through it.
                linked_directories.push(path.clone());
            } else {
                fs::create_dir(&path).map_err(|e| failed(&name, e))?;
            }
            rest.directories.push((relative.clone(), info));
        }
        let mut writer = if base {
            let disposition = if directory { OPEN_EXISTING } else { CREATE_NEW };
            let file = open(&path, WRITE_EVERYTHING, disposition)?;
            set_basic_info(&file, &info)?;
            BackupWriter::restore(file, true)
        } else {
            let mut path = path.into_os_string();
            if directory {
                path.push(".$wcidirs$");
            }
            let file = open(Path::new(&path), GENERIC_READ | GENERIC_WRITE, CREATE_NEW)?;
            let times = FILE_BASIC_INFO {
                FileAttributes: 0,
                ..info
            };
            set_basic_info(&file, &times)?;
            if relative.starts_with("Hives") && !directory {
                BackupWriter::restore(file, false)
            } else {
                BackupWriter::raw(file, info.FileAttributes).map_err(|e| failed(&name, e))?
            }
        };

        if let Some(descriptor) = records.get("MSWINDOWS.rawsd") {
            writer
                .security(&decode(descriptor)?)
                .map_err(|e| failed(&name, e))?;
        }
        let attributes = records
            .iter()
            .filter_map(|(key, value)| Some((key.strip_prefix("MSWINDOWS.xattr.")?, value)))
            .map(|(key, value)| Ok((key, decode(value)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        writer
            .extended_attributes(&attributes)
            .map_err(|e| failed(&name, e))?;
        match kind {
            EntryType::Symlink => {
                let to = link_target(&entry, &name)?.replace('/', r"\");
                writer
                    .reparse_point(&to, records.contains_key("MSWINDOWS.mountpoint"))
                    .map_err(|e| failed(&name, e))?;
                links.add(&relative);
            }
            EntryType::Regular | EntryType::Continuous => {
                writer
                    .data(size, &mut entry)
                    .map_err(|e| failed(&name, e))?;
            }
            EntryType::Directory => {}
            other => return Err(Error::Layer(format!("{name}: entry of kind {other:?}"))),
        }
        current = Some((name, writer));
    }
    finish(&mut current)?;
    for path in linked_directories {
        fs::create_dir(path)?;
    }
    Ok(rest)
}

fn failed(name: &str, source: io::Error) -> Error {
    Error::Windows {
        call: format!("write {name}"),
        source,
    }
}

fn link_target(entry: &tar::Entry<'_, impl Read>, name: &str) -> Result<String, Error> {
    let target = entry
        .link_name_bytes()
        .ok_or_else(|| Error::Layer(format!("{name}: a link to nothing")))?;
    text(&target)
}

/// The name of the file that a whiteout entry removes. It is not checked yet.
fn whiteout(name: &str) -> Option<String> {
    let (directory, file) = name.rsplit_once('/').unwrap_or(("", name));
    let removed = file.strip_prefix(WHITEOUT)?;
    Some(format!("{directory}/{removed}"))
}

/// Fails if a directory between `root` and the file `path` is a link. Lower layers are not
/// known to [`Links`], and what they left behind could lead out of the layer.
fn no_links_on_the_way(root: &Path, path: &Path) -> Result<(), Error> {
    for directory in path.ancestors().skip(1) {
        match fs::symlink_metadata(root.join(directory)) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(Error::Layer(format!(
                    "{}: goes through a link",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Removes a file, link or empty directory, if it is there.
fn remove(root: &Path, path: &Path) -> Result<(), Error> {
    no_links_on_the_way(root, path)?;
    let path = root.join(path);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let file = open(&path, DELETE, OPEN_EXISTING)?;
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: the handle is open, and the pointer and size describe `info`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error(format!("remove {}", path.display())));
    }
    Ok(())
}

fn hard_link(existing: &Path, path: &Path) -> Result<(), Error> {
    // SAFETY: both paths are NUL-terminated.
    let ok = unsafe { CreateHardLinkW(wide(path).as_ptr(), wide(existing).as_ptr(), null()) };
    if ok == 0 {
        return Err(last_error(format!("link {}", path.display())));
    }
    Ok(())
}
/// Remembers the links a layer creates, so that a later entry cannot be written through one
/// to somewhere outside the layer.
#[derive(Default)]
struct Links(HashSet<PathBuf>);

impl Links {
    /// The entry's path, once known to stay inside the layer.
    fn check(&self, name: &str) -> Result<PathBuf, Error> {
        let refuse = || Error::Layer(format!("{name}: not a path inside the layer"));
        // In a Windows path a colon names a stream or a drive, and a backslash separates.
        if name.is_empty() || name.contains(['\\', ':', '\0']) {
            return Err(refuse());
        }
        let mut path = PathBuf::new();
        for component in Path::new(name).components() {
            match component {
                Component::Normal(part) => path.push(part),
                Component::CurDir => {}
                _ => return Err(refuse()),
            }
        }
        if path.as_os_str().is_empty()
            || path
                .ancestors()
                .skip(1)
                .any(|a| self.0.contains(&folded(a)))
        {
            return Err(refuse());
        }
        Ok(path)
    }

    fn add(&mut self, path: &Path) {
        self.0.insert(folded(path));
    }
}

fn folded(path: &Path) -> PathBuf {
    path.to_string_lossy().to_lowercase().into()
}

fn text(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.into()).map_err(|_| Error::Layer("a name that is not UTF-8".to_owned()))
}

fn decode(value: &str) -> Result<Vec<u8>, Error> {
    BASE64
        .decode(value)
        .map_err(|e| Error::Layer(format!("bad metadata: {e}")))
}

fn records(entry: &mut tar::Entry<'_, impl Read>) -> Result<HashMap<String, String>, Error> {
    let mut out = HashMap::new();
    if let Some(extensions) = entry.pax_extensions()? {
        for extension in extensions {
            let extension = extension?;
            out.insert(text(extension.key_bytes())?, text(extension.value_bytes())?);
        }
    }
    Ok(out)
}

/// 100 ns intervals from 1601 for a PAX time: seconds from 1970 with an optional fraction.
fn file_time(value: &str) -> Option<i64> {
    const EPOCH: i64 = 11_644_473_600;
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
    let negative = seconds.starts_with('-');
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ticks: i64 = format!("{fraction:0<7.7}").parse().ok()?;
    seconds
        .parse::<i64>()
        .ok()?
        .checked_add(EPOCH)?
        .checked_mul(10_000_000)?
        .checked_add(if negative { -ticks } else { ticks })
}

fn basic_info(
    records: &HashMap<String, String>,
    header_time: u64,
    kind: EntryType,
) -> Result<FILE_BASIC_INFO, Error> {
    let time = |key: &str| match records.get(key) {
        Some(value) => file_time(value)
            .map(Some)
            .ok_or_else(|| Error::Layer(format!("bad time: {value}"))),
        None => Ok(None),
    };
    let modified = match time("mtime")? {
        Some(t) => t,
        None => file_time(&header_time.to_string()).unwrap_or(0),
    };
    let attributes = match records.get("MSWINDOWS.fileattr") {
        Some(value) => value
            .parse()
            .map_err(|_| Error::Layer(format!("bad attributes: {value}")))?,
        None if kind == EntryType::Directory => FILE_ATTRIBUTE_DIRECTORY,
        None => 0,
    };
    Ok(FILE_BASIC_INFO {
        CreationTime: time("LIBARCHIVE.creationtime")?.unwrap_or(modified),
        LastAccessTime: time("atime")?.unwrap_or(modified),
        LastWriteTime: modified,
        ChangeTime: time("ctime")?.unwrap_or(modified),
        FileAttributes: attributes,
    })
}

fn open(path: &Path, access: u32, disposition: u32) -> Result<File, Error> {
    // SAFETY: the path is NUL-terminated; the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            access,
            FILE_SHARE_READ,
            null(),
            disposition,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error(format!("open {}", path.display())));
    }
    // SAFETY: the handle was just opened and has no other owner.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn set_basic_info(file: &File, info: &FILE_BASIC_INFO) -> Result<(), Error> {
    // SAFETY: the handle is open, and the pointer and size describe `info`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            std::ptr::from_ref(info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("set file times and attributes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_cannot_leave_the_layer() {
        let mut links = Links::default();
        assert_eq!(
            links.check("Files/Windows").unwrap(),
            Path::new("Files").join("Windows")
        );
        for bad in [
            "../x",
            "Files/../../x",
            "/x",
            "C:/x",
            r"a\..\..\x",
            "a:b",
            "",
        ] {
            assert!(links.check(bad).is_err(), "{bad:?}");
        }
        links.add(Path::new("Files/Link"));
        assert!(links.check("Files/Link").is_ok());
        assert!(links.check("files/LINK/x").is_err());
    }

    #[test]
    fn whiteouts_name_what_they_remove() {
        assert_eq!(whiteout("Files/a/.wh.b").unwrap(), "Files/a/b");
        assert_eq!(whiteout("Files/a/b.wh."), None);
        // The dots that follow the prefix must not turn into a way up.
        let up = whiteout("Files/.wh...").unwrap();
        assert!(Links::default().check(&up).is_err());
    }

    /// A layer with a directory, a file in it, a whiteout and a hard link.
    fn sample() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |name: &str, kind, data: &[u8], to: Option<&str>| {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            header.set_mtime(1);
            if let Some(to) = to {
                header.set_link_name(to).unwrap();
            }
            tar.append_data(&mut header, name, data).unwrap();
        };
        add("Files", EntryType::Directory, b"", None);
        add("Files/a", EntryType::Regular, b"hello", None);
        add("Files/.wh.gone", EntryType::Regular, b"", None);
        add("Files/b", EntryType::Link, b"", Some("Files/a"));
        add("UtilityVM/x", EntryType::Regular, b"", None);
        tar.into_inner().unwrap()
    }

    #[test]
    fn upper_layers_are_staged_as_backup_streams() {
        let root = std::env::temp_dir().join(format!("silobox-layer-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let rest = unpack(&sample()[..], &verbatim(&root), false).unwrap();
        let files = Path::new("Files");
        assert_eq!(rest.removed, [files.join("gone")]);
        assert_eq!(rest.hard_links, [(files.join("b"), files.join("a"))]);
        // Attributes, stream header, contents.
        let file = fs::read(root.join("Files/a")).unwrap();
        assert_eq!(file.len(), 4 + 20 + 5);
        assert!(file.ends_with(b"hello"));
        let directory = fs::read(root.join("Files.$wcidirs$")).unwrap();
        assert_eq!(directory, FILE_ATTRIBUTE_DIRECTORY.to_le_bytes());
        assert!(!root.join("UtilityVM").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn removing_does_not_follow_links() {
        let root = std::env::temp_dir().join(format!("silobox-remove-{}", std::process::id()));
        fs::create_dir_all(root.join("real")).unwrap();
        File::create(root.join("real/x")).unwrap();
        remove(&root, Path::new("missing/x")).unwrap();
        remove(&root, Path::new("real/x")).unwrap();
        assert!(!root.join("real/x").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn times_keep_their_fraction() {
        assert_eq!(file_time("0"), Some(116_444_736_000_000_000));
        assert_eq!(file_time("1.5"), Some(116_444_736_015_000_000));
        assert_eq!(file_time("1.123456789"), Some(116_444_736_011_234_567));
        assert_eq!(file_time("-1.5"), Some(116_444_735_985_000_000));
        assert_eq!(file_time("1.x"), None);
    }
}
