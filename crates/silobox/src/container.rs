//! `silobox run` for Windows images.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use silobox_engine_windows::{
    ProcessSpec, Scratch, System, create_private_dir, destroy_layer, enable_layer_privileges,
    import_base_layer,
};
use silobox_host::Host;
use silobox_oci::{Image, Platform, Reference, Registry, RunConfig, Store};

use crate::Failure;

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

    /// Directories of the image's layers, nearest first, unpacking what is missing.
    fn layers(&self, image: &Image) -> Result<Vec<PathBuf>, Failure> {
        let [base] = &image.manifest.layers[..] else {
            return Err("only images with a single layer can run yet".into());
        };
        let target = self.0.join_layers(base.digest.hex());
        if !target.is_dir() {
            eprintln!("silobox: unpacking {}", &base.digest.hex()[..12]);
            // The final name only ever holds a whole layer.
            let partial = self
                .0
                .join_layers(&format!("{}.partial", base.digest.hex()));
            if partial.is_dir() {
                destroy_layer(&partial)?;
            }
            let blob = BufReader::new(File::open(Store::open(&self.0)?.path(&base.digest))?);
            import_base_layer(open_layer(&base.media_type, blob)?, &partial)?;
            fs::rename(&partial, &target)?;
        }
        Ok(vec![target])
    }

    /// Runs a container to its end, with the terminal attached.
    pub fn run(
        &self,
        reference: &Reference,
        arguments: &[String],
        interactive: bool,
    ) -> Result<ExitCode, Failure> {
        let image = self.pull(reference)?;
        let parents = self.layers(&image)?;
        let id = new_id();
        let spec = process_spec(&image.config.config, arguments, interactive)?;

        // Declared in this order so that they are dropped in the opposite one.
        let scratch = Scratch::create(&self.0.join("containers").join(&id), &parents)?;
        let system = System::start(&id, &id[..12], &scratch)?;
        let mut process = system.spawn(&spec)?;

        if let Some(mut stdin) = process.console.stdin.take() {
            // Not waited for: it may be reading a terminal nobody writes to any more.
            thread::spawn(move || forward(&mut io::stdin(), &mut stdin));
        }
        let (stdout, stderr) = (process.console.stdout.take(), process.console.stderr.take());
        let exit = thread::scope(|scope| {
            if let Some(mut pipe) = stdout {
                scope.spawn(move || forward(&mut pipe, &mut io::stdout()));
            }
            if let Some(mut pipe) = stderr {
                scope.spawn(move || forward(&mut pipe, &mut io::stderr()));
            }
            process.wait()
        })?;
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

trait JoinLayers {
    fn join_layers(&self, name: &str) -> PathBuf;
}

impl JoinLayers for Path {
    fn join_layers(&self, name: &str) -> PathBuf {
        self.join("layers").join(name)
    }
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

/// Copies until either end closes. Each piece is flushed, so that prompts show up.
fn forward(from: &mut impl Read, to: &mut impl Write) {
    let mut buffer = [0; 8192];
    while let Ok(n @ 1..) = from.read(&mut buffer) {
        if to
            .write_all(&buffer[..n])
            .and_then(|()| to.flush())
            .is_err()
        {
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
