use crate::Result;
use perekat_path_policy::PathId;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{Map, Value};
use std::{
    fs,
    io::{self, BufReader, Read, Write},
    num::NonZeroU64,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) const USAGE: &str =
    "perekatd status --config FILE\nperekatd health --config FILE [--max-age-ms N]";

pub(crate) fn read_snapshot<T: DeserializeOwned>(path: &Path) -> Result<(T, Duration)> {
    #[derive(Deserialize)]
    struct StatusConfig {
        stats_file: Option<PathBuf>,
        identity: Option<serde::de::IgnoredAny>,
    }
    let mut config = fs::File::open(path)?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    config.read_to_end(&mut bytes)?;
    let cfg: StatusConfig = serde_json::from_slice(&bytes)?;
    let mut file = cfg
        .stats_file
        .ok_or("configure stats_file to enable status")?;
    if file.is_relative() {
        if cfg.identity.is_none() {
            return Err("stats_file must be absolute for a legacy config".into());
        }
        file = path.canonicalize()?.with_file_name(file);
    }
    // The daemon replaces the file atomically. Read the data and mtime from the same inode.
    let f = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&file)
        .map_err(|e| format!("cannot open stats_file {file:?}: {e}"))?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err("stats_file must be a regular file".into());
    }
    let source = config.metadata()?;
    if (source.dev(), source.ino()) == (meta.dev(), meta.ino()) {
        return Err("stats_file aliases the configuration".into());
    }
    let snapshot = serde_json::from_reader(BufReader::new(f))?;
    let age = meta
        .modified()?
        .elapsed()
        .map_err(|_| "stats_file timestamp is in the future")?;
    Ok((snapshot, age))
}

pub(crate) fn show(path: &Path) -> Result<()> {
    let (mut value, age) = read_snapshot::<Map<String, Value>>(path)?;
    // A changed mount can expose a different node's config at this path.
    // Never echo credentials just because the file contains valid JSON.
    if value.contains_key("identity") || !value.get("running").is_some_and(Value::is_boolean) {
        return Err("expected a perekatd status snapshot".into());
    }
    let millis = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
    value.insert("snapshot_age_ms".into(), millis.into());
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &value)?;
    writeln!(stdout)?;
    Ok(())
}

// Require named fields in the snapshot and each path. Serde otherwise also
// accepts positional arrays for structs, which can hide a malformed snapshot.
#[derive(Deserialize)]
struct Health {
    running: bool,
    authenticated: bool,
    bulk_path: Option<PathId>,
    realtime_path: Option<PathId>,
    paths: Vec<PathStatus>,
    #[serde(flatten)]
    _other: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
struct PathStatus {
    id: PathId,
    name: String,
    transport_ready: bool,
    link_down: bool,
    #[serde(flatten)]
    _other: serde::de::IgnoredAny,
}

impl Health {
    fn selected(&self, class: &str, id: Option<PathId>) -> Result<&str> {
        let id = id.ok_or_else(|| format!("no {class} path selected"))?;
        let mut matches = self.paths.iter().filter(|path| path.id == id);
        let path = matches
            .next()
            .ok_or_else(|| format!("unknown {class} path ID {id}"))?;
        if matches.next().is_some() || path.name.is_empty() {
            return Err(format!("invalid {class} path ID {id} in stats_file").into());
        }
        if path.link_down || !path.transport_ready {
            return Err(format!("{class} path {:?} is unavailable", path.name).into());
        }
        Ok(&path.name)
    }
}

pub(crate) fn health(args: &[String]) -> Result<()> {
    let (path, max_age_ms) = match args {
        [flag, path] if flag == "--config" => (path, 3_000),
        [flag, path, limit, n] if flag == "--config" && limit == "--max-age-ms" => {
            let n = n
                .parse::<NonZeroU64>()
                .map_err(|_| "--max-age-ms must be a positive integer")?;
            (path, n.get())
        }
        _ => return Err(USAGE.into()),
    };
    let (state, age) = read_snapshot::<Health>(Path::new(path))?;
    if age > Duration::from_millis(max_age_ms) {
        return Err(format!(
            "stale snapshot ({} ms, limit {max_age_ms} ms)",
            age.as_millis()
        )
        .into());
    }
    if !state.running {
        return Err("daemon stopped".into());
    }
    if !state.authenticated {
        return Err("no authenticated session".into());
    }
    let bulk = state.selected("bulk", state.bulk_path)?;
    let realtime = state.selected("realtime", state.realtime_path)?;
    writeln!(
        io::stdout().lock(),
        "healthy age={}ms bulk={bulk:?} realtime={realtime:?}",
        age.as_millis()
    )?;
    Ok(())
}
