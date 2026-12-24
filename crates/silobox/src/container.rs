//! `silobox run` for Windows images.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use silobox_engine_windows::{
    Connection, Exit, Folder, Port, Process, ProcessSpec, Scratch, System, catch_interrupts,
    create_private_dir, destroy_layer, discard_abandoned, discard_connection,
    enable_layer_privileges, import, interrupted, keep_console_private, mark,
};
use silobox_host::Host;
use silobox_oci::{Digest, Image, Platform, Reference, Registry, RunConfig, Store};

use crate::Failure;

/// How to run a container.
#[derive(Debug, PartialEq)]
pub struct RunOptions {
    /// Pass input on.
    pub interactive: bool,
    /// Connect it to the network.
    pub network: bool,
    /// Ports to publish.
    pub ports: Vec<Port>,
    /// Folders of the host to share with it.
    pub folders: Vec<Folder>,
    /// Share the graphics cards with it.
    pub gpus: bool,
    /// User to run as, instead of the image's.
    pub user: Option<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            interactive: false,
            network: true,
            ports: Vec::new(),
            folders: Vec::new(),
            gpus: false,
            user: None,
        }
    }
}

/// Where silobox keeps everything.
pub struct Home(PathBuf);

impl Home {
    /// `%ProgramData%\silobox`, closed to other users.
    pub fn open() -> Result<Self, Failure> {
        let base = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
        let root = PathBuf::from(base).join("silobox");
        // Also the check for administrator rights, before anything is downloaded.
        enable_layer_privileges()?;
        create_private_dir(&root)?;
        for name in ["layers", "containers"] {
            fs::create_dir_all(root.join(name))?;
        }
        Ok(Self(root))
    }

    /// Downloads what is missing of an image.
    pub fn pull(&self, reference: &Reference) -> Result<Image, Failure> {
        let platform = Platform {
            os: "windows".into(),
            architecture: match std::env::consts::ARCH {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                other => other,
            }
            .into(),
            max_build: Some(Host::build_number()),
        };
        let store = Store::open(&self.0)?;
        Ok(Registry::new().pull(reference, &platform, &store, |layer| {
            eprintln!(
                "silobox: downloading {} ({} MB)",
                &layer.digest.hex()[..12],
                layer.size / 1_000_000
            );
        })?)
    }

    /// Held while layers are unpacked or leftovers deleted, by one silobox at a time.
    fn lock(&self) -> Result<File, Failure> {
        let file = File::create(self.0.join("lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// Directories of the image's layers, nearest first, unpacking what is missing.
    fn layers(&self, image: &Image) -> Result<Vec<PathBuf>, Failure> {
        let _lock = self.lock()?;
        let store = Store::open(&self.0)?;
        let mut nearest_first: Vec<PathBuf> = Vec::new();
        let mut parent: Option<Digest> = None;
        for layer in &image.manifest.layers {
            let id = match &parent {
                Some(parent) => layer.digest.on(parent),
                None => layer.digest.clone(),
            };
            let target = self.0.join("layers").join(id.hex());
            // A layer cannot be unpacked elsewhere and renamed: Windows writes the absolute
            // path of one of its virtual disks into another. So a mark beside it says it is
            // whole.
            let ready = target.with_extension("ready");
            if !ready.is_file() {
                if target.is_dir() {
                    destroy_layer(&target)?;
                }
                eprintln!("silobox: unpacking {}", &layer.digest.hex()[..12]);
                let blob = BufReader::new(File::open(store.path(&layer.digest))?);
                import(
                    open_layer(&layer.media_type, blob)?,
                    &target,
                    &nearest_first,
                )?;
                File::create(&ready)?;
            }
            nearest_first.insert(0, target);
            parent = Some(id);
        }
        if nearest_first.is_empty() {
            return Err("the image has no layers".into());
        }
        Ok(nearest_first)
    }

    /// Deletes a container once its silobox lets go of it.
    pub fn discard(&self, id: &str) -> Result<(), Failure> {
        if id.len() != 32 {
            return Err("not a container".into());
        }
        number(id)?;
        let path = self.0.join("containers").join(id);
        let limit = Instant::now() + Duration::from_secs(10);
        let _lock = loop {
            match lock_container(&path) {
                Err(_) if Instant::now() < limit => thread::sleep(Duration::from_millis(10)),
                lock => break lock?,
            }
        };
        // Another silobox may have been faster.
        if path.is_dir() {
            discard(&path)?;
        }
        Ok(())
    }

    /// Deletes the containers whose silobox was killed. A living one keeps its lock open.
    fn sweep(&self) -> Result<(), Failure> {
        let _lock = self.lock()?;
        for entry in fs::read_dir(self.0.join("containers"))? {
            let path = entry?.path();
            if !path.is_dir() {
                // A lock; this fails if it is in use.
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Ok(_lock) = lock_container(&path)
                && let Err(e) = discard(&path)
            {
                eprintln!("silobox: deleting an abandoned container: {e}");
            }
        }
        Ok(())
    }

    /// Runs a container to its end, with the terminal attached.
    pub fn run(
        &self,
        reference: &Reference,
        arguments: &[String],
        options: &RunOptions,
    ) -> Result<ExitCode, Failure> {
        mark("setup");
        let image = match Store::open(&self.0)?.image(reference)? {
            Some(image) => image,
            None => self.pull(reference)?,
        };
        mark("image");
        let parents = self.layers(&image)?;
        mark("layers");
        self.sweep()?;
        mark("sweep");
        let id = new_id();
        let mut spec = process_spec(&image.config.config, arguments, options.interactive)?;
        if let Some(user) = &options.user {
            spec.user.clone_from(user);
        }
        let path = self.0.join("containers").join(&id);
        catch_interrupts()?;

        // Declared in this order so that they are dropped in the opposite one.
        let _lock = lock_container(&path)?;
        let scratch = Scratch::create(&path, &parents)?;
        let connection = if options.network {
            // The network is shared, and created by the first that needs it.
            let _lock = self.lock()?;
            Some(Connection::new(number(&id)?, &options.ports)?)
        } else {
            None
        };
        let system = System::create(
            &id,
            &id[..12],
            &scratch,
            connection.as_ref(),
            &options.folders,
            options.gpus,
        )?;
        thread::scope(|scope| {
            let attached = connection.as_ref().map(|c| scope.spawn(|| c.attach()));
            system.start()?;
            match attached.map(|thread| thread.join()) {
                Some(Ok(result)) => result,
                Some(Err(panic)) => std::panic::resume_unwind(panic),
                None => Ok(()),
            }
        })?;
        mark("attached");
        let mut process = system.spawn(&spec)?;

        if let Some(mut stdin) = process.console.stdin.take() {
            // Not waited for: it may be reading a terminal nobody writes to any more.
            thread::spawn(move || forward(&mut io::stdin(), &mut stdin, &AtomicU64::new(0)));
        }
        let (stdout, stderr) = (process.console.stdout.take(), process.console.stderr.take());
        let steps = [AtomicU64::new(0), AtomicU64::new(0)];
        let exit = thread::scope(|scope| {
            let [out, err] = &steps;
            let readers = [
                stdout.map(|mut p| scope.spawn(move || forward(&mut p, &mut io::stdout(), out))),
                stderr.map(|mut p| scope.spawn(move || forward(&mut p, &mut io::stderr(), err))),
            ];
            let exit = wait(&process);
            mark("process");
            // The rest of the output is still on its way. If nothing comes for a while, it is
            // a process left behind that keeps the pipes open.
            let mut seen = [0, 0];
            let mut limit = Instant::now() + Duration::from_secs(2);
            while matches!(exit, Ok(Some(_)))
                && !interrupted()
                && Instant::now() < limit
                && readers.iter().flatten().any(|r| !r.is_finished())
            {
                let now = [0, 1].map(|i| steps[i].load(Ordering::Relaxed));
                if now != seen || now.iter().any(|n| n % 2 == 1) {
                    seen = now;
                    limit = Instant::now() + Duration::from_secs(2);
                }
                thread::sleep(Duration::from_millis(1));
            }
            mark("output");
            if !matches!(exit, Ok(Some(_))) || readers.iter().flatten().any(|r| !r.is_finished()) {
                // This closes the pipes, and with them the readers.
                system.terminate();
            }
            exit
        })?;
        let Some(exit) = exit else {
            // What a shell reports for Ctrl+C.
            return Ok(ExitCode::from(130));
        };
        // Windows takes over a second to take a network adapter away. Nobody needs to wait for
        // that, except for a published port to be free again.
        if options.ports.is_empty() && discard_later(&id).is_ok() {
            system.leave();
            if let Some(connection) = connection {
                connection.leave();
            }
            scratch.leave();
            mark("leave");
        }
        // A Windows exit code has 32 bits; what does not fit in 8 is still a failure.
        Ok(match u8::try_from(exit.code) {
            Ok(code) => code.into(),
            Err(_) => {
                eprintln!("silobox: exit code {:#x}", exit.code);
                ExitCode::from(255)
            }
        })
    }
}

/// Starts a silobox that deletes the container `id` as soon as this one ends. If something
/// stops it, the next `run` deletes what is left.
fn discard_later(id: &str) -> io::Result<()> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    keep_console_private();
    Command::new(std::env::current_exe()?)
        .args(["discard", id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

/// Deletes an abandoned container. It may still be stopping, and then it cannot be deleted yet.
fn discard(path: &Path) -> Result<(), Failure> {
    let id = path.file_name().and_then(|n| n.to_str()).map(number);
    let limit = Instant::now() + Duration::from_secs(10);
    loop {
        let result = match id {
            Some(Ok(id)) => discard_connection(id),
            _ => Ok(()),
        }
        .and_then(|()| discard_abandoned(path));
        match result {
            Err(_) if Instant::now() < limit => thread::sleep(Duration::from_millis(50)),
            result => return Ok(result?),
        }
    }
}

/// The number that the identifier of a container is.
fn number(id: &str) -> Result<u128, Failure> {
    Ok(u128::from_str_radix(id, 16)?)
}

/// Waits for the end of a process, or `None` if the user interrupts first.
fn wait(process: &Process) -> Result<Option<Exit>, Failure> {
    while !interrupted() {
        if let Some(exit) = process.wait(Duration::from_millis(100))? {
            return Ok(Some(exit));
        }
    }
    Ok(None)
}

/// Marks the container in `path` as in use. Windows lets go of the mark when silobox ends, in
/// whatever way.
fn lock_container(path: &Path) -> io::Result<File> {
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const DELETE_AND_WRITE: u32 = 0x0001_0000 | 0x4000_0000;
    File::options()
        .access_mode(DELETE_AND_WRITE)
        .write(true)
        .create(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path.with_extension("lock"))
}
fn open_layer(media_type: &str, blob: impl Read + 'static) -> Result<Box<dyn Read>, Failure> {
    if media_type.ends_with("gzip") {
        Ok(Box::new(GzDecoder::new(blob)))
    } else if media_type.ends_with("tar") {
        Ok(Box::new(blob))
    } else {
        Err(format!("layers of type {media_type} are not supported yet").into())
    }
}

/// Copies until either end closes. Each piece is flushed, so that prompts show up. `steps`
/// counts reads and writes, so it is odd while there is something to write.
fn forward(from: &mut impl Read, to: &mut impl Write, steps: &AtomicU64) {
    let mut buffer = [0; 8192];
    while let Ok(n @ 1..) = from.read(&mut buffer) {
        steps.fetch_add(1, Ordering::Relaxed);
        let written = to.write_all(&buffer[..n]).and_then(|()| to.flush());
        steps.fetch_add(1, Ordering::Relaxed);
        if written.is_err() {
            break;
        }
    }
}

/// 32 hexadecimal digits. Unique, not secret.
fn new_id() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    // The process number goes first because the start of the identifier is the host name.
    format!("{:08x}{:024x}", std::process::id(), now)
}

fn process_spec(
    config: &RunConfig,
    arguments: &[String],
    interactive: bool,
) -> Result<ProcessSpec, Failure> {
    let mut command = config.entrypoint.clone().unwrap_or_default();
    if arguments.is_empty() {
        command.extend(config.cmd.clone().unwrap_or_default());
    } else {
        command.extend_from_slice(arguments);
    }
    if command.is_empty() {
        return Err("the image has no default command; give one".into());
    }
    let environment: BTreeMap<String, String> = config
        .env
        .iter()
        .flatten()
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    Ok(ProcessSpec {
        command_line: command
            .iter()
            .map(|a| quote(a))
            .collect::<Vec<_>>()
            .join(" "),
        user: config.user.clone(),
        working_directory: config.working_dir.clone(),
        environment,
        create_std_in_pipe: interactive,
        create_std_out_pipe: true,
        create_std_err_pipe: true,
    })
}

/// Quotes an argument the way Windows programs split their command line.
fn quote(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) {
        return argument.into();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in argument.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        // Backslashes are only special before a quote.
        let count = if c == '"' {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        out.extend(std::iter::repeat_n('\\', count));
        out.push(c);
        backslashes = 0;
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_in_use_cannot_be_locked_again() {
        let path = std::env::temp_dir().join(format!("silobox-lock-{}", std::process::id()));
        let lock = lock_container(&path).unwrap();
        assert!(lock_container(&path).is_err());
        assert!(fs::remove_file(path.with_extension("lock")).is_err());
        drop(lock);
        assert!(!path.with_extension("lock").exists());
    }

    #[test]
    fn arguments_are_quoted_only_when_needed() {
        assert_eq!(quote("/c"), "/c");
        assert_eq!(quote(r"C:\x\"), r"C:\x\");
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("a b"), r#""a b""#);
        assert_eq!(quote(r"a b\"), r#""a b\\""#);
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
    }

    #[test]
    fn arguments_replace_the_command_but_not_the_entrypoint() {
        let config = RunConfig {
            entrypoint: Some(vec!["app".into()]),
            cmd: Some(vec!["default".into()]),
            env: Some(vec!["A=1=2".into()]),
            ..RunConfig::default()
        };
        let line = |arguments: &[String]| {
            process_spec(&config, arguments, false)
                .map(|s| s.command_line)
                .unwrap_or_default()
        };
        assert_eq!(line(&[]), "app default");
        assert_eq!(line(&["x y".into()]), r#"app "x y""#);
        let spec = process_spec(&config, &[], false).unwrap();
        assert_eq!(spec.environment["A"], "1=2");
        assert!(process_spec(&RunConfig::default(), &[], false).is_err());
    }
}
