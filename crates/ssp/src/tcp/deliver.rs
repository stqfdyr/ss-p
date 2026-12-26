//! How long peers get to take what was sent to them: while a relay runs, and
//! once it was cut short.

use std::{io, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _},
    net::TcpStream,
    time::{Instant, sleep},
};

use crate::config::TcpConfig;

/// How often to ask what a peer has acknowledged. The send buffer grows to
/// megabytes, and the kernel reports room only once a third of it is free: a slow
/// reader takes minutes over that, or over what is left once all is written, and
/// must not pass for an idle one.
pub(super) const PROGRESS_CHECK: Duration = Duration::from_secs(1);

/// How many times the idle limit a peer gets that has data on its way, which the
/// end of the relay may drop: with a reset, at once or in answer to what the
/// peer sends later. One that reads little at a time out of a full buffer lets
/// its kernel announce no room for minutes, and until then looks like one that
/// does not read. One that vanished is kept as long, or until the kernel gives it
/// up after some quarter of an hour: what the kernel counts does not tell the
/// two apart for sure.
pub(super) const PATIENCE: u32 = 10;

/// How often a relay cut short asks whether all it wrote has arrived, less and
/// less while nothing changes.
const DELIVERY_CHECK: Duration = Duration::from_millis(50);

/// How long a client gets, from when it was last heard of, to read what it has
/// acknowledged: on a reset, a system may drop what the application has yet to
/// read (RFC 9293 3.10.7.4), and nothing tells how much that is. A destination
/// gets none: one whose client went away in the middle of a download would send on
/// for nobody.
const LINGER: Duration = Duration::from_secs(2);

/// How many bytes to drop at most of what a destination sends on for nobody, while
/// the relay goes on and again once it was cut short. It may not read the rest of
/// the upload before it has sent all it has.
pub(super) const DROPPED: u64 = 16 << 20;

/// How long a connection of which one direction has ended may be idle: the
/// general limit still applies, whichever is shorter.
pub(super) fn half_closed_limit(tcp: &TcpConfig) -> Option<Duration> {
    [tcp.half_close_timeout.nonzero(), tcp.idle_timeout.nonzero()]
        .into_iter()
        .flatten()
        .min()
}

/// The same for one that was cut short, which has a limit even where the
/// configuration sets none.
pub(super) fn delivery_limit(tcp: &TcpConfig) -> Duration {
    half_closed_limit(tcp).unwrap_or(TcpConfig::default().half_close_timeout.get())
}

/// Closes each of the `sockets` of a relay that was cut short once its peer has
/// acknowledged all that was written to it, or no longer keeps at it. A client
/// that was `answered`, if only in part, gets [`LINGER`] on top.
pub(super) async fn deliver([client, remote]: [TcpStream; 2], answered: bool, limit: Duration) {
    let linger = if answered { LINGER } else { Duration::ZERO };
    tokio::join!(
        deliver_to(client, u64::MAX, limit, linger),
        deliver_to(remote, DROPPED, limit, Duration::ZERO)
    );
}

/// What the peer sends meanwhile is dropped, `most` bytes of it: it may not read
/// before it has sent all it has, and may still read once it has.
async fn deliver_to(mut socket: TcpStream, most: u64, limit: Duration, linger: Duration) {
    let (read, write) = socket.split();
    let held = || ssp_net::unacknowledged(write.as_ref());
    let delivered = async {
        taken(limit, || held().unwrap_or(0)).await;
        if held().is_ok() {
            let silent = ssp_net::silent_for(write.as_ref()).unwrap_or_default();
            sleep(linger.saturating_sub(silent)).await;
        }
    };
    let gone = async {
        if discard(read.take(most)).await.is_ok() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = delivered => {}
        () = gone => {}
    }
}

/// Waits until nothing is `held` for the peer, or [`PATIENCE`] times `limit` has
/// passed without a change.
async fn taken(limit: Duration, held: impl Fn() -> usize) {
    let mut before = held();
    let mut since = Instant::now();
    let mut check = DELIVERY_CHECK;
    while before > 0 && since.elapsed() < limit * PATIENCE {
        sleep(check).await;
        let after = held();
        if after == before {
            check = PROGRESS_CHECK.min(check * 2);
        } else {
            since = Instant::now();
            check = DELIVERY_CHECK;
        }
        before = after;
    }
}

/// Reads all there is and drops it, no more in a row than a relay moves.
pub(super) async fn discard(mut from: impl AsyncRead + Unpin) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    while from.read(&mut buf).await? > 0 {
        tokio::task::yield_now().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// How long a peer has for whom `held` tells, by the seconds since the
    /// start, what the kernel holds; and how often that was asked.
    fn time_for(held: impl Fn(u64) -> usize) -> (u64, u32) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let looks = Cell::new(0);
        runtime.block_on(async {
            let started = Instant::now();
            let held = || {
                looks.set(looks.get() + 1);
                held(started.elapsed().as_secs())
            };
            taken(Duration::from_secs(60), held).await;
            (started.elapsed().as_secs(), looks.get())
        })
    }

    #[test]
    fn a_peer_has_as_long_as_it_keeps_at_it() {
        assert_eq!(time_for(|_| 0), (0, 1));
        // Takes a byte every five minutes.
        let (took, _) = time_for(|at| 20_usize.saturating_sub(usize::try_from(at / 300).unwrap()));
        assert_eq!(took, 20 * 300);
        // Takes nothing: about a look a second.
        let (took, looks) = time_for(|_| 1);
        assert_eq!(took, 600);
        assert!(looks < 620, "{looks} times");
    }

    /// Rather than being read over and over until the relay is done.
    #[test]
    fn dropping_what_comes_ends_with_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dropped = discard(&b"data"[..]);
            let ended = tokio::time::timeout(Duration::from_secs(1), dropped).await;
            ended.expect("still reading").unwrap();
        });
    }

    #[test]
    fn delivery_has_a_limit_where_none_is_set() {
        for (set, limit) in [("5s", 5), ("0", 60)] {
            let tcp = TcpConfig {
                half_close_timeout: set.parse().unwrap(),
                ..TcpConfig::default()
            };
            assert_eq!(delivery_limit(&tcp), Duration::from_secs(limit));
        }
    }
}
