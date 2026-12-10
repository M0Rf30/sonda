//! A blocking debuginfod client with an on-disk cache shared with nothing else:
//! `$XDG_CACHE_HOME/sonda/debuginfod/<build-id>/debuginfo` (`~/.cache` when unset). A download is
//! kept only when it is an ELF file with the requested build-id.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::{Error, Result};

const FALLBACK_URL: &str = "https://debuginfod.elfutils.org/";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Debug files run to hundreds of MB; this bounds a stalled transfer, not a slow link.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// The largest debug file accepted; a server cannot fill the disk with more.
const MAX_DOWNLOAD: u64 = 4 << 30;
/// How long a build-id every server answered 404 for is not asked for again.
const MISS_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// `$DEBUGINFOD_URLS` (space-separated) or the elfutils public server.
pub fn default_urls() -> Vec<String> {
    let urls = std::env::var("DEBUGINFOD_URLS").unwrap_or_default();
    let urls: Vec<String> = urls.split_whitespace().map(str::to_owned).collect();
    if urls.is_empty() {
        vec![FALLBACK_URL.to_owned()]
    } else {
        urls
    }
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
        let missing = dir.join("missing");
        if file.is_file() {
            let url = fs::read_to_string(&origin)
                .unwrap_or_default()
                .trim()
                .to_owned();
            return Ok(Some(Fetched { path: file, url }));
        }
        let recent_miss = fs::metadata(&missing)
            .and_then(|m| m.modified())
            .is_ok_and(|t| {
                SystemTime::now()
                    .duration_since(t)
                    .is_ok_and(|age| age < MISS_TTL)
            });
        if recent_miss {
            log::debug!("{build_id}: no server had it recently");
            return Ok(None);
        }

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(TOTAL_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into();
        let mut unreachable = Vec::new();
        for base in &self.urls {
            let url = format!(
                "{}/buildid/{build_id}/debuginfo",
                base.trim_end_matches('/')
            );
            match agent.get(&url).call() {
                Ok(resp) if resp.status().is_success() => {
                    let mut body = resp.into_body();
                    let mut reader = body.with_config().limit(MAX_DOWNLOAD).reader();
                    match store(&dir, &file, build_id, &mut reader) {
                        Ok(true) => {
                            // Informational only: losing it merely blanks the source label on a cache hit.
                            let _ = fs::write(&origin, base);
                            return Ok(Some(Fetched {
                                path: file,
                                url: base.clone(),
                            }));
                        }
                        // A captive portal's page, a cut transfer, another file: a miss.
                        Ok(false) => {
                            log::warn!("{url}: not the debug file of build-id {build_id}");
                            unreachable.push(format!("{base}: not an ELF file with that build-id"));
                        }
                        Err(source) => {
                            // Too big, or a broken connection: also a miss, but not a final answer.
                            log::warn!("{url}: {source}");
                            unreachable.push(format!("{base}: {source}"));
                        }
                    }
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
        if unreachable.is_empty() {
            // Every server said 404: don't ask again at the next open. Best effort.
            let _ = fs::create_dir_all(&dir).and_then(|()| fs::write(&missing, b""));
        }
        Ok(None)
    }

    /// Drops the cached debug file of a build-id (it turned out unusable).
    pub fn evict(&self, build_id: &str) {
        if build_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            let _ = fs::remove_file(self.cache.join(build_id).join("debuginfo"));
        }
    }
}

/// Writes the stream to a fresh temporary file beside `file`, and renames it into place when
/// it is an ELF file with build-id `build_id`, so a cut transfer or a wrong body never becomes a
/// cache entry. `Ok(false)`: the body was not what was asked for.
fn store(dir: &Path, file: &Path, build_id: &str, reader: &mut impl io::Read) -> io::Result<bool> {
    fs::create_dir_all(dir)?;
    // Dropping it on any early return removes the file.
    let mut tmp = tempfile::Builder::new()
        .prefix("debuginfo.")
        .suffix(".part")
        .tempfile_in(dir)?;
    io::copy(reader, tmp.as_file_mut())?;
    tmp.as_file_mut().flush()?;
    if !crate::elf::has_build_id(&crate::elf::read_debug_file(tmp.path())?, build_id) {
        return Ok(false);
    }
    tmp.persist(file).map_err(|e| e.error)?;
    Ok(true)
}
