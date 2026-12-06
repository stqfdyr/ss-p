//! Keeping rule-sets current: remote ones downloaded on their interval,
//! local ones read again when their file changes. A set that fails to load
//! leaves the one in force untouched.

use std::{
    io,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, SystemTime},
};

use tokio::{sync::Semaphore, time::sleep};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::{
    config::{Config, Local, Origin, Remote, Stamp, client_only_warning, parse_set},
    fetch::{self, Fetched},
    server::{AbortOnDrop, Live},
};

/// Retry delay after a failed download, capped by the update interval.
const RETRY_AFTER: Duration = Duration::from_mins(5);
/// How often local rule-set files are checked for changes.
pub(crate) const LOCAL_POLL: Duration = Duration::from_secs(2);

/// Rule-sets are parsed one at a time: a parse near the size limit holds the
/// source and its compiled form, and runs to its end on the blocking pool
/// even after a reload aborts the task that started it.
static PARSING: Semaphore = Semaphore::const_new(1);

/// Runs a rule-set parse on the blocking pool once no other parse runs.
async fn parse_off_thread<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let permit = PARSING.acquire().await.map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// The TLS client for remote rule-sets, when any is fetched over HTTPS.
///
/// # Errors
/// The system CA bundle is unusable.
pub(crate) fn tls_for(config: &Config) -> io::Result<Option<TlsConnector>> {
    if config.route.remotes.iter().any(|r| r.url.https) {
        fetch::tls_connector(fetch::CA_BUNDLE)
            .map(Some)
            .map_err(io::Error::other)
    } else {
        Ok(None)
    }
}

/// Starts the upkeep tasks of one configuration generation.
pub(crate) fn start(live: &Rc<Live>, tls: Option<&TlsConnector>) -> Vec<AbortOnDrop> {
    let route = &live.config.route;
    let remotes = route.remotes.iter().map(|remote| {
        tokio::task::spawn_local(keep_updated(Rc::clone(live), remote.clone(), tls.cloned()))
    });
    let locals = route
        .locals
        .iter()
        .map(|local| tokio::task::spawn_local(watch_local(Rc::clone(live), local.clone())));
    remotes.chain(locals).map(AbortOnDrop).collect()
}

/// Reads a rule-set file off the runtime thread and installs it.
async fn load_file(live: &Live, index: usize, tag: &str, path: &Path, binary: bool) {
    let owned: PathBuf = path.to_owned();
    let parsed = parse_off_thread(move || {
        let bytes = std::fs::read(&owned).map_err(|e| e.to_string())?;
        parse_set(&bytes, binary)
    })
    .await;
    match parsed {
        Ok(set) => {
            if let Some(warning) = client_only_warning(tag, &set) {
                warn!("{warning}");
            }
            let rules = set.len();
            live.set_rule_set(index, set);
            info!(tag, rules, "rule-set reloaded from {}", path.display());
        }
        Err(e) => {
            warn!(tag, error = %e, "rule-set file unusable; keeping the rules in force");
        }
    }
}

/// Polls a local rule-set file and installs each new version of it.
async fn watch_local(live: Rc<Live>, local: Local) {
    let mut seen = local.loaded;
    loop {
        sleep(LOCAL_POLL).await;
        let current = Stamp::of(&local.path);
        if current == seen {
            continue;
        }
        seen = current;
        if current.is_none() {
            warn!(tag = %local.tag, "rule-set file {} is gone; keeping the rules in force", local.path.display());
            continue;
        }
        load_file(&live, local.index, &local.tag, &local.path, local.binary).await;
    }
}

/// Downloads a remote rule-set when its copy is missing or older than the
/// update interval, then on every interval; a valid download replaces the
/// set in the router and the copy on disk. Failures keep what was there.
async fn keep_updated(live: Rc<Live>, mut remote: Remote, tls: Option<TlsConnector>) {
    if remote.loaded.is_some() && Stamp::of(&remote.cache) != remote.loaded {
        // The copy changed while this configuration loaded: a download that
        // finished then is on disk but not in the router.
        let mut copy = remote.clone();
        let loaded =
            parse_off_thread(move || copy.load_cache().map(|set| (set, copy.loaded))).await;
        remote.loaded = match loaded {
            Ok((set, stamp)) => {
                if let Some(warning) = client_only_warning(&remote.tag, &set) {
                    warn!("{warning}");
                }
                info!(tag = %remote.tag, rules = set.len(), "rule-set reloaded from its cache");
                live.set_rule_set(remote.index, set);
                stamp
            }
            Err(e) => {
                warn!(tag = %remote.tag, error = %e, "rule-set cache unusable; keeping the rules in force");
                None
            }
        };
    }
    // Without a copy loaded from this URL (none, unparsable, another URL's,
    // half-stored, or of unknown origin) it downloads at once, in full.
    let (mut wait, mut etag) = (Duration::ZERO, None);
    if remote.loaded.is_some() && remote.origin() == Origin::Url {
        let age = std::fs::metadata(&remote.cache)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok());
        if let Some(age) = age {
            wait = remote.update_interval.saturating_sub(age);
            etag = std::fs::read_to_string(&remote.etag)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
        }
    }
    loop {
        sleep(wait).await;
        wait = remote.update_interval;
        // Revalidating a copy that is gone would leave the disk without one.
        if Stamp::of(&remote.cache).is_none() {
            etag = None;
        }
        match fetch::fetch(&live, tls.as_ref(), &remote.url, etag.as_deref()).await {
            Ok(Fetched::NotModified) => {
                debug!(tag = %remote.tag, "rule-set unchanged");
                // Mark the copy fresh so a restart does not download again.
                let _ = std::fs::File::options()
                    .append(true)
                    .open(&remote.cache)
                    .and_then(|f| f.set_modified(SystemTime::now()));
            }
            Ok(Fetched::Body {
                body,
                etag: new_etag,
            }) => {
                // Parsing a set near the size limit takes about half a second,
                // so it runs off the runtime thread. Storing stays here: a
                // generation aborted by a reload then never writes the copy
                // while the next generation does.
                let binary = remote.binary;
                let parsed =
                    parse_off_thread(move || parse_set(&body, binary).map(|set| (set, body))).await;
                match parsed {
                    Ok((set, body)) => {
                        let rules = set.len();
                        live.set_rule_set(remote.index, set);
                        // An ETag is only sent for the copy on disk it names.
                        etag = match store(&remote, &body, new_etag.as_deref()) {
                            Ok(()) => new_etag,
                            Err(e) => {
                                warn!(tag = %remote.tag, error = %e, "rule-set updated but not saved");
                                wait = RETRY_AFTER.min(remote.update_interval);
                                None
                            }
                        };
                        info!(tag = %remote.tag, rules, bytes = body.len(), "rule-set updated");
                    }
                    Err(e) => {
                        warn!(tag = %remote.tag, error = %e, "downloaded rule-set is invalid; keeping the old one");
                        wait = RETRY_AFTER.min(remote.update_interval);
                    }
                }
            }
            Err(e) => {
                warn!(tag = %remote.tag, url = %remote.url, error = %e, "rule-set download failed");
                wait = RETRY_AFTER.min(remote.update_interval);
            }
        }
    }
}

/// Writes the copy, the URL it came from and its `ETag`, each through a
/// temporary file and a rename. The copy and its origin cannot change at
/// once: an origin naming another URL (or none) is emptied before the copy
/// changes, so neither a reader racing this (see `Remote::load_cache`) nor a
/// restart after a crash in between takes one URL's copy for another's; an
/// origin naming this URL stays, true of the old copy and the new. The
/// `ETag` goes before the copy changes and comes back after, so it never
/// names another copy.
fn store(remote: &Remote, body: &[u8], etag: Option<&str>) -> io::Result<()> {
    if let Some(dir) = remote.cache.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let replace = |path: &Path, bytes: &[u8]| {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, path)
    };
    if remote.origin() != Origin::Url {
        replace(&remote.origin, b"")?;
    }
    match std::fs::remove_file(&remote.etag) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    replace(&remote.cache, body)?;
    replace(&remote.origin, remote.url.to_string().as_bytes())?;
    etag.map_or(Ok(()), |etag| replace(&remote.etag, etag.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_parse_keeps_others_out_until_it_ends_even_once_aborted() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let first = tokio::spawn(parse_off_thread(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        }));
        started_rx.await.unwrap();
        // A reload aborts the task; the blocking parse cannot be stopped.
        first.abort();
        let second = tokio::spawn(parse_off_thread(|| Ok(())));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished());
        release_tx.send(()).unwrap();
        second.await.unwrap().unwrap();
    }

    fn config(url: &str) -> Config {
        Config::parse(
            &format!(
                "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
                 psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[route]\ncache_dir = \"/nonexistent\"\n\
                 [[route.rule_set]]\ntag = \"t\"\ntype = \"remote\"\nurl = \"{url}\"\n"
            ),
            Path::new("."),
        )
        .unwrap()
    }

    /// The remote set of a configuration whose cache is in `dir`.
    fn remote_in(dir: &Path, url: &str) -> Remote {
        let text = format!(
            "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
             psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[route]\ncache_dir = \"{}\"\n\
             [[route.rule_set]]\ntag = \"t\"\ntype = \"remote\"\nurl = \"{url}\"\n",
            dir.display()
        );
        Config::parse(&text, Path::new("."))
            .unwrap()
            .route
            .remotes
            .remove(0)
    }

    #[test]
    fn a_failed_store_keeps_an_origin_naming_this_url_and_drops_the_etag() {
        let dir = std::env::temp_dir().join(format!("ssp-test-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let url = "https://h/t.srs";
        let remote = remote_in(&dir, url);
        std::fs::write(&remote.origin, url).unwrap();
        std::fs::write(&remote.etag, "\"v1\"").unwrap();
        // The copy cannot be replaced: a directory with something in it.
        std::fs::create_dir_all(remote.cache.join("x")).unwrap();
        assert!(store(&remote, b"new", Some("\"v2\"")).is_err());
        assert_eq!(std::fs::read_to_string(&remote.origin).unwrap(), url);
        assert!(!remote.etag.exists());
        // An origin naming another URL is emptied first and stays so.
        std::fs::write(&remote.origin, "https://h/other.srs").unwrap();
        assert!(store(&remote, b"new", None).is_err());
        assert_eq!(std::fs::read_to_string(&remote.origin).unwrap(), "");
        std::fs::remove_dir_all(&remote.cache).unwrap();
        store(&remote, b"new", Some("\"v2\"")).unwrap();
        assert_eq!(std::fs::read(&remote.cache).unwrap(), b"new");
        assert_eq!(remote.origin(), Origin::Url);
        assert_eq!(std::fs::read_to_string(&remote.etag).unwrap(), "\"v2\"");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tls_is_set_up_only_for_https_downloads() {
        assert!(
            tls_for(&config("https://example.com/t.srs"))
                .unwrap()
                .is_some()
        );
        assert!(
            tls_for(&config("http://example.com/t.srs"))
                .unwrap()
                .is_none()
        );
    }
}
