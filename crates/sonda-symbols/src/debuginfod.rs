//! A blocking debuginfod client with an on-disk cache shared with nothing else:
//! `$XDG_CACHE_HOME/sonda/debuginfod/<build-id>/debuginfo` (`~/.cache` when unset).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{Error, Result};

const FALLBACK_URL: &str = "https://debuginfod.elfutils.org/";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Debug files run to hundreds of MB; this bounds a stalled transfer, not a slow link.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// `$DEBUGINFOD_URLS` (space-separated) or the elfutils public server.
pub fn default_urls() -> Vec<String> {
    let urls = std::env::var("DEBUGINFOD_URLS").unwrap_or_default();
    let urls: Vec<String> = urls.split_whitespace().map(str::to_owned).collect();
    if urls.is_empty() { vec![FALLBACK_URL.to_owned()] } else { urls }
}

/// `$XDG_CACHE_HOME/sonda/debuginfod`, else `$HOME/.cache/sonda/debuginfod`.
pub fn cache_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("sonda").join("debuginfod")
}

pub struct Debuginfod {
    urls: Vec<String>,
    cache: PathBuf,
}

/// A debug file on disk and the server it came from.
#[derive(Clone, Debug)]
pub struct Fetched {
    pub path: PathBuf,
    pub url: String,
}

impl Debuginfod {
    pub fn new(urls: Vec<String>, cache: PathBuf) -> Self {
        Self { urls, cache }
    }

    pub fn from_env() -> Self {
        Self::new(default_urls(), cache_dir())
    }

    /// The cached debug file for a lowercase hex build-id, downloading it from the first server
    /// that has it. `Ok(None)` when no server does; an error when none could be reached at all.
    pub fn fetch(&self, build_id: &str) -> Result<Option<Fetched>> {
        // The id ends up in a path and a URL.
        if build_id.is_empty() || !build_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Debuginfod(format!("invalid build-id {build_id:?}")));
        }
        let dir = self.cache.join(build_id);
        let file = dir.join("debuginfo");
        let origin = dir.join("origin");
        if file.is_file() {
            let url = fs::read_to_string(&origin).unwrap_or_default().trim().to_owned();
            return Ok(Some(Fetched { path: file, url }));
        }

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(TOTAL_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into();
        let mut unreachable = Vec::new();
        for base in &self.urls {
            let url = format!("{}/buildid/{build_id}/debuginfo", base.trim_end_matches('/'));
            match agent.get(&url).call() {
                Ok(resp) if resp.status().is_success() => {
                    let mut body = resp.into_body();
                    let mut reader = body.with_config().limit(u64::MAX).reader();
                    store(&dir, &file, &mut reader)
                        .map_err(|source| Error::Io { path: file.display().to_string(), source })?;
                    // Informational only: losing it merely blanks the source label on a cache hit.
                    let _ = fs::write(&origin, base);
                    return Ok(Some(Fetched { path: file, url: base.clone() }));
                }
                Ok(resp) if resp.status().as_u16() == 404 => log::debug!("{url}: not found"),
                Ok(resp) => {
                    log::warn!("{url}: HTTP {}", resp.status());
                    unreachable.push(format!("{base}: HTTP {}", resp.status()));
                }
                Err(e) => {
                    log::warn!("{url}: {e}");
                    unreachable.push(format!("{base}: {e}"));
                }
            }
        }
        if !unreachable.is_empty() && unreachable.len() == self.urls.len() {
            return Err(Error::Debuginfod(unreachable.join("; ")));
        }
        Ok(None)
    }
}

/// Writes the stream beside `file` and renames it into place, so a cut transfer never leaves a
/// truncated cache entry.
fn store(dir: &Path, file: &Path, reader: &mut impl io::Read) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("debuginfo.{}.part", std::process::id()));
    let result = fs::File::create(&tmp).and_then(|mut f| io::copy(reader, &mut f)).and_then(|_| fs::rename(&tmp, file));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
