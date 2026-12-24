//! `silobox build`: makes an image from a Dockerfile.
//!
//! Each step that changes files runs in a container of its own, over the layers made so far,
//! and what it changed becomes one more layer. Its key, made of everything it depends on, is
//! noted so that the next build does not repeat it.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use silobox_engine_windows::{
    Connection, Folder, ProcessSpec, Resources, Scratch, System, catch_interrupts, interrupted,
};
use silobox_oci::{Descriptor, Digest, Hashing, Image, Manifest, Reference, RunConfig};

use crate::Failure;
use crate::attach::{Output, attend};
use crate::container::{ADMINISTRATOR, new_id, shell_line};
use crate::context::{Ignored, Plan, absolute, plan};
use crate::dockerfile::{Instruction, Line, Step, escape_of, expand, parse};
use crate::home::{Home, Made, lock_container, number};
use crate::log::utc;
use crate::quote;
use crate::record::now;

/// Folder of the root where a step finds what silobox hands it. It is left out of the layer.
const HANDED: &str = "silobox-build";
/// Folder of the root where the context is seen. Left out too.
const CONTEXT: &str = "silobox-context";

/// What to build, as the user asks for it.
#[derive(Debug, Default, PartialEq)]
pub struct Build {
    /// Name of the image.
    pub name: String,
    /// Folder with the files.
    pub context: PathBuf,
    /// The Dockerfile, if it is not in the folder.
    pub file: Option<PathBuf>,
    /// Values for the variables declared with `ARG`.
    pub arguments: BTreeMap<String, String>,
    /// Stage to end at.
    pub target: Option<String>,
    /// Do again what was done before.
    pub no_cache: bool,
    /// No network for `RUN`.
    pub offline: bool,
}

/// From one `FROM` to the next.
struct Stage<'a> {
    name: Option<String>,
    base: String,
    steps: &'a [Step],
}

/// An image being made.
#[derive(Clone)]
struct Stand {
    /// The whole configuration, with whatever silobox does not know.
    document: Value,
    config: RunConfig,
    layers: Vec<Descriptor>,
    /// Everything the files depend on.
    key: Digest,
}

struct Builder<'a> {
    home: &'a Home,
    build: &'a Build,
    context: PathBuf,
    ignored: Ignored,
    escape: char,
    stages: Vec<Stage<'a>>,
    /// Variables declared before the first `FROM`.
    globals: BTreeMap<String, String>,
    done: HashMap<usize, Stand>,
}

impl Home {
    /// Builds an image and returns its full name.
    pub fn build_image(&self, build: &Build) -> Result<String, Failure> {
        let reference: Reference = build.name.parse()?;
        if reference.version.contains(':') {
            return Err("an image cannot be given a digest as its name".into());
        }
        let context = std::path::absolute(&build.context)?;
        if !context.is_dir() {
            return Err(format!("{}: not a folder", context.display()).into());
        }
        let file = build
            .file
            .clone()
            .unwrap_or_else(|| context.join("Dockerfile"));
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let ignored = match fs::read_to_string(context.join(".dockerignore")) {
            Ok(text) => Ignored::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ignored::default(),
            Err(e) => return Err(format!(".dockerignore: {e}").into()),
        };
        let steps = parse(&text)?;
        let escape = escape_of(&text);
        let mut builder = Builder {
            home: self,
            build,
            context,
            ignored,
            escape,
            stages: Vec::new(),
            globals: BTreeMap::new(),
            done: HashMap::new(),
        };
        builder.split(&steps)?;
        let last = match &build.target {
            None => builder.stages.len() - 1,
            Some(target) => builder
                .stage(target)
                .ok_or_else(|| format!("no such stage: {target}"))?,
        };
        catch_interrupts()?;
        let _using = self.using()?;
        self.sweep()?;
        let made = builder.make(last)?;
        let manifest = self.write_image(&made)?;
        self.store()?.remember(&reference, &manifest)?;
        // It will be wanted at once, and a layer that cannot be unpacked is better known now.
        self.layers(&made.layers)?;
        Ok(reference.to_string())
    }

    /// Stores the configuration of an image and returns its manifest.
    fn write_image(&self, made: &Stand) -> Result<String, Failure> {
        let mut document = made.document.clone();
        document["created"] = json!(utc(now() * 1000));
        merge(&mut document["config"], serde_json::to_value(&made.config)?);
        let text = serde_json::to_vec(&document)?;
        let digest = self.store()?.put(&text)?;
        let mut manifest = serde_json::to_value(Manifest {
            config: Descriptor {
                media_type: "application/vnd.oci.image.config.v1+json".into(),
                digest,
                size: text.len() as u64,
            },
            layers: made.layers.clone(),
        })?;
        manifest["schemaVersion"] = json!(2);
        manifest["mediaType"] = json!("application/vnd.oci.image.manifest.v1+json");
        Ok(manifest.to_string())
    }
}

/// Puts the fields of `new` in `old`, which keeps the others.
fn merge(old: &mut Value, new: Value) {
    if !old.is_object() {
        *old = json!({});
    }
    if let (Value::Object(old), Value::Object(new)) = (old, new) {
        for (key, value) in new {
            if value.is_null() {
                old.remove(&key);
            } else {
                old.insert(key, value);
            }
        }
    }
}

impl<'a> Builder<'a> {
    /// Splits the steps into stages.
    fn split(&mut self, steps: &'a [Step]) -> Result<(), Failure> {
        let starts: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.instruction, Instruction::From { .. }))
            .map(|(i, _)| i)
            .collect();
        let first = *starts.first().ok_or("the Dockerfile has no FROM")?;
        for step in &steps[..first] {
            let Instruction::Arg(list) = &step.instruction else {
                return Err(format!("line {}: only ARG can go before FROM", step.line).into());
            };
            for (name, default) in list {
                let value = self.argument(name, default.as_deref(), &BTreeMap::new())?;
                self.globals.extend(value.map(|v| (name.clone(), v)));
            }
        }
        for (i, &start) in starts.iter().enumerate() {
            if let Instruction::From { image, name } = &steps[start].instruction {
                let base = expand(image, self.escape, &|n| self.globals.get(n).cloned())?;
                let end = starts.get(i + 1).copied().unwrap_or(steps.len());
                self.stages.push(Stage {
                    name: name.clone(),
                    base,
                    steps: &steps[start + 1..end],
                });
            }
        }
        Ok(())
    }

    /// The value of a variable of the build: the one given, or the default, or the global one.
    fn argument(
        &self,
        name: &str,
        default: Option<&str>,
        known: &BTreeMap<String, String>,
    ) -> Result<Option<String>, Failure> {
        if let Some(value) = self.build.arguments.get(name) {
            return Ok(Some(value.clone()));
        }
        match default {
            Some(text) => expand(text, self.escape, &|n| known.get(n).cloned()).map(Some),
            None => Ok(self.globals.get(name).cloned()),
        }
    }

    fn stage(&self, name: &str) -> Option<usize> {
        self.stages
            .iter()
            .position(|s| s.name.as_deref() == Some(&name.to_lowercase()))
            .or_else(|| name.parse().ok().filter(|&n| n < self.stages.len()))
    }

    /// Where a stage or a `COPY --from` starts: an earlier stage, or an image.
    fn start(&mut self, name: &str, before: usize) -> Result<Stand, Failure> {
        match self.stage(name).filter(|&n| n < before) {
            Some(stage) => self.make(stage),
            None => {
                let reference: Reference = name.parse()?;
                self.image(&self.home.image(&reference)?)
            }
        }
    }

    fn image(&self, image: &Image) -> Result<Stand, Failure> {
        let digest = &image.manifest.config.digest;
        let document = serde_json::from_slice(&fs::read(self.home.store()?.path(digest))?)?;
        Ok(Stand {
            document,
            config: image.config.config.clone(),
            layers: image.manifest.layers.clone(),
            key: digest.clone(),
        })
    }

    /// Makes a stage, and first those it needs.
    fn make(&mut self, index: usize) -> Result<Stand, Failure> {
        if let Some(made) = self.done.get(&index) {
            return Ok(made.clone());
        }
        let base = self.stages[index].base.clone();
        let steps = self.stages[index].steps;
        let mut made = self.start(&base, index)?;
        let mut arguments = BTreeMap::new();
        for (i, step) in steps.iter().enumerate() {
            eprintln!(
                "[{}{}/{}] {}",
                self.stages[index]
                    .name
                    .as_ref()
                    .map_or(String::new(), |n| format!("{n} ")),
                i + 1,
                steps.len(),
                step.text
            );
            self.step(index, &mut made, &mut arguments, step)
                .map_err(|e| format!("line {}: {e}", step.line))?;
        }
        self.done.insert(index, made.clone());
        Ok(made)
    }

    fn step(
        &mut self,
        stage: usize,
        made: &mut Stand,
        arguments: &mut BTreeMap<String, String>,
        step: &Step,
    ) -> Result<(), Failure> {
        let known = known(&made.config, arguments);
        let escape = self.escape;
        let expand = |text: &str| expand(text, escape, &|n| find_variable(&known, n));
        let mut layer = None;
        match &step.instruction {
            Instruction::From { .. } | Instruction::Ignored => {}
            Instruction::Arg(list) => {
                for (name, default) in list {
                    let value = self.argument(name, default.as_deref(), &known)?;
                    arguments.extend(value.map(|v| (name.clone(), v)));
                }
            }
            Instruction::Env(list) => {
                for (name, value) in list {
                    let value = expand(value)?;
                    let list = made.config.env.get_or_insert_default();
                    list.retain(|pair| {
                        !pair
                            .split_once('=')
                            .is_some_and(|(old, _)| old.eq_ignore_ascii_case(name))
                    });
                    list.push(format!("{name}={value}"));
                }
            }
            Instruction::Label(list) => {
                for (name, value) in list {
                    let labels = made.config.labels.get_or_insert_default();
                    labels.insert(name.clone(), expand(value)?);
                }
            }
            Instruction::User(user) => made.config.user = expand(user)?,
            Instruction::Shell(words) => made.config.shell = Some(words.clone()),
            Instruction::Cmd(line) => made.config.cmd = Some(words(line, &made.config)),
            Instruction::Entrypoint(line) => {
                made.config.entrypoint = Some(words(line, &made.config));
                // That of the base image was meant for its own program.
                made.config.cmd = None;
            }
            Instruction::Health(check) => made.config.healthcheck = Some(check.clone()),
            Instruction::Expose(list) => {
                for port in list {
                    let mut port = expand(port)?;
                    if !port.contains('/') {
                        port.push_str("/tcp");
                    }
                    let ports = made.config.exposed_ports.get_or_insert_default();
                    ports.insert(port, json!({}));
                }
            }
            Instruction::Workdir(path) => {
                let path = absolute(&made.config.working_dir, &expand(path)?);
                let path = match path.trim_end_matches('\\') {
                    drive if drive.len() == 2 => format!("{drive}\\"),
                    path => path.to_owned(),
                };
                let plan = Plan {
                    folders: vec![path.clone().into()],
                    ..Plan::default()
                };
                made.config.working_dir = path.clone();
                layer = Some(self.layer(made, &["workdir", &path], |builder, layers| {
                    builder.place(layers, &plan, None)
                })?);
            }
            Instruction::Run(line) => {
                let command_line = match line {
                    Line::Shell(text) => shell_line(&made.config, text),
                    Line::Exec(words) => quote::join(words),
                };
                let spec = ProcessSpec {
                    command_line,
                    user: made.config.user.clone(),
                    working_directory: made.config.working_dir.clone(),
                    environment: known.clone(),
                    create_std_out_pipe: true,
                    create_std_err_pipe: true,
                    ..ProcessSpec::default()
                };
                let on = serde_json::to_string(&spec)?;
                let network = !self.build.offline;
                layer = Some(self.layer(made, &["run", &on], |builder, layers| {
                    builder.run(layers, &spec, network, Vec::new())
                })?);
            }
            Instruction::Copy {
                from,
                sources,
                target,
            } => {
                let sources = sources
                    .iter()
                    .map(|s| expand(s))
                    .collect::<Result<Vec<_>, _>>()?;
                let target = absolute(&made.config.working_dir, &expand(target)?);
                layer = Some(match from {
                    None => {
                        let mut plan = plan(&self.context, &sources, &target, &self.ignored)?;
                        plan.from = PathBuf::from(r"C:\").join(CONTEXT);
                        let files = self.fingerprint(&plan)?;
                        self.layer(made, &["copy", &files], |builder, layers| {
                            builder.place(layers, &plan, Some(&builder.context))
                        })?
                    }
                    Some(name) => {
                        let other = self.start(name, stage)?;
                        let on = [
                            "copy from",
                            other.key.hex(),
                            &serde_json::to_string(&(&sources, &target))?,
                        ];
                        self.layer(made, &on, |builder, layers| {
                            builder.place_from(&other, layers, &sources, &target)
                        })?
                    }
                });
            }
        }
        if let Some(new) = &layer {
            made.layers.push(new.layer.clone());
            let list = &mut made.document["rootfs"]["diff_ids"];
            match list.as_array_mut() {
                Some(list) => list.push(json!(new.diff_id)),
                None => *list = json!([new.diff_id]),
            }
        }
        let entry = json!({
            "created": utc(now() * 1000),
            "created_by": step.text,
            "empty_layer": layer.is_none(),
        });
        match made.document["history"].as_array_mut() {
            Some(list) => list.push(entry),
            None => made.document["history"] = json!([entry]),
        }
        Ok(())
    }

    /// The layer of a step that depends on the files so far and on what `on` says, made with
    /// `make` if there is none from before.
    fn layer(
        &self,
        made: &mut Stand,
        on: &[&str],
        make: impl FnOnce(&Self, &[PathBuf]) -> Result<Made, Failure>,
    ) -> Result<Made, Failure> {
        let mut key = made.key.to_string();
        for part in on {
            // The length keeps two parts from passing for others.
            key.push_str(&format!(" {} {part}", part.len()));
        }
        let key = Digest::of(key.as_bytes());
        let note = self.home.cached(&key);
        made.key = key;
        if !self.build.no_cache
            && let Some(step) = fs::read(&note)
                .ok()
                .and_then(|text| serde_json::from_slice::<Made>(&text).ok())
            && self.home.store()?.contains(&step.layer.digest)
        {
            eprintln!("  as before");
            return Ok(step);
        }
        let layers = self.home.layers(&made.layers)?;
        let step = make(self, &layers)?;
        fs::write(&note, serde_json::to_vec(&step)?)?;
        Ok(step)
    }

    /// What the files of a plan depend on: their names and contents.
    fn fingerprint(&self, plan: &Plan) -> Result<String, Failure> {
        let mut all = serde_json::to_string(plan)?;
        for file in &plan.files {
            let path = self.context.join(&file.from);
            let file = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mut hash = Hashing::new(std::io::sink());
            std::io::copy(&mut BufReader::with_capacity(1 << 20, file), &mut hash)?;
            let (_, digest, _) = hash.finish();
            all.push_str(digest.hex());
        }
        Ok(Digest::of(all.as_bytes()).to_string())
    }

    /// Does what `plan` says in a container over `layers`. `context` is the folder it copies
    /// from, if any.
    fn place(
        &self,
        layers: &[PathBuf],
        plan: &Plan,
        context: Option<&Path>,
    ) -> Result<Made, Failure> {
        let handed = Handed::new(self.home, plan)?;
        let mut folders = vec![shared(&handed.0, HANDED, true)?];
        if let Some(context) = context {
            folders.push(shared(context, CONTEXT, true)?);
        }
        self.run(layers, &placer(), false, folders)
    }

    /// Copies files of another image: first out of it, and then to where they go.
    fn place_from(
        &self,
        other: &Stand,
        layers: &[PathBuf],
        sources: &[String],
        target: &str,
    ) -> Result<Made, Failure> {
        let from = self.home.layers(&other.layers)?;
        let root = PathBuf::from(r"C:\");
        let handed = Handed::new(
            self.home,
            &Plan {
                from: root.clone(),
                gather: sources.to_vec(),
                to: root.join(HANDED).join("files"),
                ..Plan::default()
            },
        )?;
        let files = handed.0.join("files");
        fs::create_dir(&files)?;
        let container = Container::new(self.home, &from)?;
        container.run(&placer(), false, vec![shared(&handed.0, HANDED, false)?])?;
        drop(container);
        let mut plan = plan(&files, sources, target, &Ignored::default())?;
        plan.from = root.join(CONTEXT);
        self.place(layers, &plan, Some(&files))
    }

    /// Runs a program in a container over `layers`, and makes a layer of what it changes.
    fn run(
        &self,
        layers: &[PathBuf],
        spec: &ProcessSpec,
        network: bool,
        folders: Vec<Folder>,
    ) -> Result<Made, Failure> {
        let container = Container::new(self.home, layers)?;
        container.run(spec, network, folders)?;
        let store = self.home.store()?;
        let staging = self.home.build(&format!("{}-layer", container.id));
        let compressed = GzEncoder::new(store.create()?, Compression::fast());
        let mut tar = Hashing::new(compressed);
        container
            .scratch
            .export(&staging, &[HANDED, CONTEXT], &mut tar)?;
        let (compressed, diff_id, _) = tar.finish();
        let (digest, size) = compressed.finish()?.finish()?;
        Ok(Made {
            layer: Descriptor {
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                digest,
                size,
            },
            diff_id,
        })
    }
}

/// A folder of the host seen in the root of the container as `name`.
fn shared(path: &Path, name: &str, read_only: bool) -> Result<Folder, Failure> {
    Ok(Folder {
        host_path: path
            .to_str()
            .ok_or_else(|| format!("{}: not Unicode", path.display()))?
            .into(),
        container_path: format!(r"C:\{name}"),
        read_only,
    })
}

/// Runs silobox itself in the container, to carry a plan out.
fn placer() -> ProcessSpec {
    ProcessSpec {
        command_line: format!(r"C:\{HANDED}\silobox.exe place C:\{HANDED}\plan.json"),
        user: ADMINISTRATOR.into(),
        create_std_out_pipe: true,
        create_std_err_pipe: true,
        ..ProcessSpec::default()
    }
}

/// A folder with silobox and a plan, deleted at the end.
struct Handed(PathBuf);

impl Handed {
    fn new(home: &Home, plan: &Plan) -> Result<Self, Failure> {
        let handed = Self(home.build(&new_id()));
        fs::create_dir(&handed.0)?;
        fs::copy(std::env::current_exe()?, handed.0.join("silobox.exe"))?;
        fs::write(handed.0.join("plan.json"), serde_json::to_vec(plan)?)?;
        Ok(handed)
    }
}

impl Drop for Handed {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("silobox: cleaning up: {}: {e}", self.0.display());
        }
    }
}

/// A container for one step.
struct Container<'a> {
    home: &'a Home,
    id: String,
    scratch: Scratch,
    /// Last, so that nobody takes the rest for abandoned.
    _lock: File,
}

impl<'a> Container<'a> {
    fn new(home: &'a Home, layers: &[PathBuf]) -> Result<Self, Failure> {
        let id = new_id();
        let path = home.container(&id);
        let lock = lock_container(&path)?;
        Ok(Self {
            home,
            scratch: Scratch::create(&path, layers)?,
            id,
            _lock: lock,
        })
    }

    /// Runs a program to its end. Fails if it does.
    fn run(&self, spec: &ProcessSpec, network: bool, folders: Vec<Folder>) -> Result<(), Failure> {
        let connection = if network {
            let _lock = self.home.lock()?;
            Some(Connection::new(number(&self.id)?, &[])?)
        } else {
            None
        };
        let resources = Resources {
            folders,
            ..Resources::default()
        };
        let system = System::create(
            &self.id,
            &self.id[..12],
            &self.scratch,
            connection.as_ref(),
            &resources,
        )?;
        system.start()?;
        if let Some(connection) = &connection {
            connection.attach()?;
        }
        let mut process = system.spawn(spec)?;
        let (exit, _) = attend(&mut process, &Output::Here, None, interrupted, || {
            system.terminate();
        })?;
        if interrupted() {
            return Err("interrupted".into());
        }
        if exit.code != 0 {
            return Err(format!("the command failed with code {}", exit.code).into());
        }
        // Ended in order, so that what the registry still has in memory reaches the disk.
        system.shut_down(Duration::from_secs(120))?;
        Ok(())
    }
}

/// Variables that a step sees. Those of the image win over those of the build.
fn known(config: &RunConfig, arguments: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut all = arguments.clone();
    for (name, value) in config
        .env
        .iter()
        .flatten()
        .filter_map(|pair| pair.split_once('='))
    {
        all.retain(|old, _| !old.eq_ignore_ascii_case(name));
        all.insert(name.into(), value.into());
    }
    all
}

fn find_variable(all: &BTreeMap<String, String>, name: &str) -> Option<String> {
    all.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

/// The program and arguments that a line means.
fn words(line: &Line, config: &RunConfig) -> Vec<String> {
    match line {
        Line::Exec(words) => words.clone(),
        Line::Shell(text) => {
            let mut words = config
                .shell
                .clone()
                .unwrap_or_else(|| ["cmd", "/S", "/C"].map(String::from).to_vec());
            words.push(text.clone());
            words
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_keeps_what_silobox_does_not_know() {
        let mut old = json!({"Volumes": {"x": {}}, "User": "a", "Cmd": ["b"]});
        let config = RunConfig {
            user: "c".into(),
            ..RunConfig::default()
        };
        merge(&mut old, serde_json::to_value(config).unwrap());
        assert_eq!(old["Volumes"], json!({"x": {}}));
        assert_eq!(old["User"], "c");
        assert!(old.get("Cmd").is_none());
    }

    #[test]
    fn the_image_wins_over_the_build() {
        let config = RunConfig {
            env: Some(vec!["PATH=image".into()]),
            ..RunConfig::default()
        };
        let arguments = [("Path", "build"), ("V", "1")].map(|(a, b)| (a.into(), b.into()));
        let all = known(&config, &arguments.into());
        assert_eq!(find_variable(&all, "path").as_deref(), Some("image"));
        assert_eq!(find_variable(&all, "V").as_deref(), Some("1"));
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn shell_commands_go_to_the_shell_of_the_image() {
        let line = Line::Shell("echo a".into());
        let mut config = RunConfig::default();
        assert_eq!(words(&line, &config), ["cmd", "/S", "/C", "echo a"]);
        config.shell = Some(vec!["powershell".into()]);
        assert_eq!(words(&line, &config), ["powershell", "echo a"]);
    }
}
