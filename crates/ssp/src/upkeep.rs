//! Keeping rule-sets current: remote ones downloaded on their interval,
//! local ones read again when their file changes, either at once when
//! `ssp rule-set update` asks. A set that fails to load leaves the one in
//! force untouched. Each task reports how its set fares for
//! `ssp rule-set status`.

use std::{
    future::Future as _,
    io,
    path::{Path, PathBuf},
    pin::pin,
    rc::Rc,
    task::{Context, Waker},
    time::{Duration, SystemTime},
};

use tokio::{
    sync::{Notify, watch},
    time::sleep,
};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::{
    config::{Config, Local, Origin, Remote, Stamp, client_only_warning, parse_set, read_capped},
    control::UpdateResult,
    fetch::{self, Fetched},
    server::{AbortOnDrop, Live, now},
};

/// Retry delay after a failed download, capped by the update interval.
const RETRY_AFTER: Duration = Duration::from_mins(5);
/// How often local rule-set files are checked for changes.
pub(crate) const LOCAL_POLL: Duration = Duration::from_secs(2);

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

/// How one rule-set has fared in this configuration generation; times are
/// unix seconds.
#[derive(Debug, Clone, Default)]
pub(crate) struct SetState {
    /// When the rules in force were installed.
    pub(crate) loaded_at: Option<u64>,
    /// The last download, or reread of a file.
    pub(crate) checked_at: Option<u64>,
    /// Remote: when the next download is due.
    pub(crate) next_check_at: Option<u64>,
    /// How the last check went, and why it failed.
    pub(crate) last: Option<(UpdateResult, Option<String>)>,
    /// Checks begun; one ahead of `checks` while a check runs.
    pub(crate) started: u64,
    /// Checks finished. A forced update waits for this to pass what
    /// `started` was when it kicked: a check that ran into the kick began
    /// before it, and is not the one asked for.
    pub(crate) checks: u64,
}

/// One rule-set's state, and how to make its task check now.
#[derive(Debug)]
pub(crate) struct SetHandle {
    pub(crate) state: watch::Receiver<SetState>,
    /// None for an inline set: there is nothing to check.
    pub(crate) kick: Option<Rc<Notify>>,
}

/// A task's end of a [`SetHandle`].
struct Reporter {
    state: watch::Sender<SetState>,
    kick: Rc<Notify>,
}

impl Reporter {
    /// Records a check; an update also marks the rules as loaded now.
    fn checked(&self, result: UpdateResult, error: Option<String>) {
        let at = now();
        self.state.send_modify(|s| {
            s.checked_at = Some(at);
            if result == UpdateResult::Updated {
                s.loaded_at = Some(at);
            }
            s.last = Some((result, error));
            s.checks += 1;
        });
    }

    /// Marks the start of a check, which [`Reporter::checked`] ends. A kick
    /// still pending asked for a check begun after it: this one, so it is
    /// taken now rather than running a second check at once.
    fn begin(&self) {
        let mut pending = pin!(self.kick.notified());
        let _ = pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        self.state.send_modify(|s| s.started += 1);
    }

    fn loaded(&self) {
        let at = now();
        self.state.send_modify(|s| s.loaded_at = Some(at));
    }

    /// Sleeps until the next download is due, or a forced update.
    async fn wait(&self, wait: Duration) {
        let due = now().saturating_add(wait.as_secs());
        self.state.send_modify(|s| s.next_check_at = Some(due));
        tokio::select! {
            () = sleep(wait) => {}
            () = self.kick.notified() => {}
        }
    }
}

/// Starts the upkeep tasks of one configuration generation, and hands
/// `live` a handle on each of its rule-sets.
pub(crate) fn start(live: &Rc<Live>, tls: Option<&TlsConnector>) -> Vec<AbortOnDrop> {
    let route = &live.config.route;
    // Loaded now when the configuration installed rules for it: always for
    // an inline set, and when a file or kept copy was read otherwise.
    let initial = |loaded: bool| SetState {
        loaded_at: loaded.then(now),
        ..SetState::default()
    };
    let mut handles: Vec<SetHandle> = route
        .tags
        .iter()
        .map(|_| SetHandle {
            state: watch::channel(initial(true)).1,
            kick: None,
        })
        .collect();
    let mut reporter = |index: usize, loaded: bool| {
        let (state, receiver) = watch::channel(initial(loaded));
        let kick = Rc::new(Notify::new());
        handles[index] = SetHandle {
            state: receiver,
            kick: Some(Rc::clone(&kick)),
        };
        Reporter { state, kick }
    };
    let mut tasks = Vec::new();
    for remote in &route.remotes {
        let reporter = reporter(remote.index, remote.loaded.is_some());
        tasks.push(tokio::task::spawn_local(keep_updated(
            Rc::clone(live),
            remote.clone(),
            tls.cloned(),
            reporter,
        )));
    }
    for local in &route.locals {
        let reporter = reporter(local.index, local.loaded.is_some());
        tasks.push(tokio::task::spawn_local(watch_local(
            Rc::clone(live),
            local.clone(),
            reporter,
        )));
    }
    *live.sets.borrow_mut() = handles;
    tasks.into_iter().map(AbortOnDrop).collect()
}

/// Reads a rule-set file off the runtime thread and installs it.
async fn load_file(
    live: &Live,
    index: usize,
    tag: &str,
    path: &Path,
    binary: bool,
) -> Result<(), String> {
    let owned: PathBuf = path.to_owned();
    let parsed = tokio::task::spawn_blocking(move || {
        let bytes = read_capped(&owned).map_err(|e| e.to_string())?;
        parse_set(&bytes, binary)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match parsed {
        Ok(set) => {
            if let Some(warning) = client_only_warning(tag, &set) {
                warn!("{warning}");
            }
            let (rules, entries) = (set.len(), set.entries());
            live.set_rule_set(index, set);
            info!(tag, rules, entries, path = %path.display(), "rule-set reloaded");
            Ok(())
        }
        Err(e) => {
            warn!(tag, error = %e, "rule-set file unusable; keeping the rules in force");
            Err(e)
        }
    }
}

/// Polls a local rule-set file and installs each new version of it; a
/// forced update reads it whether it changed or not.
async fn watch_local(live: Rc<Live>, local: Local, reporter: Reporter) {
    let mut seen = local.loaded;
    loop {
        let forced = tokio::select! {
            () = sleep(LOCAL_POLL) => false,
            () = reporter.kick.notified() => true,
        };
        let current = Stamp::of(&local.path);
        if current == seen && !forced {
            continue;
        }
        seen = current;
        reporter.begin();
        if current.is_none() {
            warn!(
                tag = %local.tag,
                path = %local.path.display(),
                "rule-set file is gone; keeping the rules in force"
            );
            reporter.checked(
                UpdateResult::Failed,
                Some(format!("{} is gone", local.path.display())),
            );
            continue;
        }
        match load_file(&live, local.index, &local.tag, &local.path, local.binary).await {
            Ok(()) => reporter.checked(UpdateResult::Updated, None),
            Err(e) => reporter.checked(UpdateResult::Failed, Some(e)),
        }
    }
}

/// How long until the first check of a remote set, and the tag to
/// revalidate with: at once and in full without a copy loaded from this URL
/// (none, unparsable, another URL's, half-stored, or of unknown origin).
fn first_check(remote: &Remote) -> (Duration, Option<String>) {
    let (mut wait, mut etag) = (Duration::ZERO, None);
    if remote.loaded.is_some() && remote.origin() == Origin::Url {
        let age = std::fs::metadata(&remote.cache)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok());
        if let Some(age) = age {
            wait = remote.update_interval.saturating_sub(age);
            // The tag goes back out in If-None-Match: only an entity-tag.
            etag = std::fs::read_to_string(&remote.etag)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| fetch::is_entity_tag(s));
        }
    }
    (wait, etag)
}

/// Installs the copy of a remote set that changed while the configuration
/// loaded: a download that finished then is on disk but not in the router.
/// The version of the copy installed, if any.
async fn reload_cache(live: &Live, remote: &Remote, reporter: &Reporter) -> Option<Stamp> {
    let mut copy = remote.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        copy.load_cache()
            .map(|set| (set, copy.loaded))
            .map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match loaded {
        Ok((set, stamp)) => {
            if let Some(warning) = client_only_warning(&remote.tag, &set) {
                warn!("{warning}");
            }
            info!(
                tag = %remote.tag,
                rules = set.len(),
                entries = set.entries(),
                "rule-set reloaded from its cache"
            );
            live.set_rule_set(remote.index, set);
            reporter.loaded();
            stamp
        }
        Err(e) => {
            warn!(tag = %remote.tag, error = %e, "rule-set cache unusable; keeping the rules in force");
            None
        }
    }
}

/// Downloads a remote rule-set when its copy is missing or older than the
/// update interval, then on every interval; a valid download replaces the
/// set in the router and the copy on disk. Failures keep what was there.
async fn keep_updated(
    live: Rc<Live>,
    mut remote: Remote,
    tls: Option<TlsConnector>,
    reporter: Reporter,
) {
    let installed = remote.loaded.is_some();
    if installed && Stamp::of(&remote.cache) != remote.loaded {
        remote.loaded = reload_cache(&live, &remote, &reporter).await;
    }
    let (mut wait, mut etag) = first_check(&remote);
    // An unusable copy was warned about when the configuration loaded.
    if !installed && Stamp::of(&remote.cache).is_none() {
        info!(tag = %remote.tag, "rule-set downloading; matching nothing until it arrives");
    }
    loop {
        reporter.wait(wait).await;
        reporter.begin();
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
                reporter.checked(UpdateResult::Unchanged, None);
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
                let parsed = tokio::task::spawn_blocking(move || {
                    parse_set(&body, binary).map(|set| (set, body))
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                match parsed {
                    Ok((set, body)) => {
                        if let Some(warning) = client_only_warning(&remote.tag, &set) {
                            warn!("{warning}");
                        }
                        let (rules, entries) = (set.len(), set.entries());
                        live.set_rule_set(remote.index, set);
                        // An ETag is only sent for the copy on disk it names.
                        etag = match store(&remote, &body, new_etag.as_deref()) {
                            Ok(()) => {
                                reporter.checked(UpdateResult::Updated, None);
                                new_etag
                            }
                            Err(e) => {
                                warn!(tag = %remote.tag, error = %e, "rule-set updated but not saved");
                                reporter.checked(
                                    UpdateResult::Updated,
                                    Some(format!("not saved: {e}")),
                                );
                                wait = RETRY_AFTER.min(remote.update_interval);
                                None
                            }
                        };
                        info!(
                            tag = %remote.tag,
                            rules,
                            entries,
                            bytes = body.len(),
                            "rule-set updated"
                        );
                    }
                    Err(e) => {
                        warn!(tag = %remote.tag, error = %e, "downloaded rule-set is invalid; keeping the old one");
                        reporter.checked(UpdateResult::Failed, Some(format!("invalid: {e}")));
                        wait = RETRY_AFTER.min(remote.update_interval);
                    }
                }
            }
            Err(e) => {
                warn!(tag = %remote.tag, url = %remote.url, error = %e, "rule-set download failed");
                reporter.checked(UpdateResult::Failed, Some(e.to_string()));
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
        let dir = crate::scratch::Scratch::new("store");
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
