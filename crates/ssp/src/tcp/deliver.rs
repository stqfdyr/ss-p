//! How long peers get to take what was sent to them: while a relay runs, and
//! once it was cut short.

use std::{cell::Cell, time::Duration};

use ssp_net::Unacknowledged;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _},
    net::TcpStream,
    time::{Instant, sleep},
};

use crate::{config::TcpConfig, stats::Counted};

/// How often to ask what a peer has acknowledged. The send buffer grows to
/// megabytes, and the kernel reports room only once a third of it is free: a slow
/// reader takes minutes over that, or over what is left once all is written, and
/// must not pass for an idle one.
pub(super) const PROGRESS_CHECK: Duration = Duration::from_secs(1);

/// How many times the idle limit a peer gets that has data on its way, which the
/// end of the relay may drop: with a reset, at once or in answer to what the
/// peer sends later. One that reads little at a time out of a full buffer lets
/// its kernel announce no room for minutes, and until then looks like one that
/// does not read. One that no longer answers at all gets no more than others.
const PATIENCE: u32 = 10;

/// How often a relay cut short asks whether all it wrote has arrived, less and
/// less while nothing changes.
const DELIVERY_CHECK: Duration = Duration::from_millis(50);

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

/// What `limit` comes to, given what the kernel holds for the peers.
pub(super) fn patient(limit: Duration, held: &[Unacknowledged]) -> Duration {
    if held.iter().any(|peer| peer.bytes > 0 && !peer.silent) {
        limit * PATIENCE
    } else {
        limit
    }
}

/// Closes each of the `sockets` of a relay that was cut short once its peer has
/// acknowledged all that was written to it, or no longer keeps at it. A system
/// may still drop on a reset what it acknowledged and the application has yet to
/// read (RFC 9293 3.10.7.4); nothing tells.
///
/// `second` counts one of the two for as long as there are two.
pub(super) async fn deliver(sockets: [TcpStream; 2], limit: Duration, second: Counted) {
    let second = Cell::new(Some(second));
    let [client, remote] = sockets.map(async |socket| {
        deliver_to(socket, limit).await;
        second.take();
    });
    tokio::join!(client, remote);
}

/// What the peer sends meanwhile is dropped: it may not read before it has sent
/// all it has.
async fn deliver_to(mut socket: TcpStream, limit: Duration) {
    let (read, write) = socket.split();
    let held = || ssp_net::unacknowledged(write.as_ref()).unwrap_or_default();
    tokio::select! {
        () = taken(limit, held) => {}
        () = async { discard(read).await; std::future::pending().await } => {}
    }
}

/// Waits until nothing is `held` for the peer, or `limit` has passed without a
/// change.
async fn taken(limit: Duration, held: impl Fn() -> Unacknowledged) {
    let mut before = held();
    let mut since = Instant::now();
    let mut check = DELIVERY_CHECK;
    while before.bytes > 0 && since.elapsed() < patient(limit, &[before]) {
        sleep(check).await;
        let after = held();
        if after.bytes == before.bytes {
            check = PROGRESS_CHECK.min(check * 2);
        } else {
            since = Instant::now();
            check = DELIVERY_CHECK;
        }
        before = after;
    }
}

/// Reads all there is and drops it, no more in a row than a relay moves.
async fn discard(mut from: impl AsyncRead + Unpin) {
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(1..) = from.read(&mut buf).await {
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long a peer has for whom `held` tells, by the seconds since the
    /// start, what the kernel holds; and how often that was asked.
    fn time_for(held: impl Fn(u64) -> Unacknowledged) -> (u64, u32) {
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
        let held = |bytes, silent| Unacknowledged { bytes, silent };
        assert_eq!(time_for(|_| held(0, false)), (0, 1));
        // Takes a byte a minute.
        let (took, _) = time_for(|at| {
            let taken = usize::try_from(at / 60).unwrap();
            held(20_usize.saturating_sub(taken), false)
        });
        assert_eq!(took, 20 * 60);
        // Takes nothing: about a look a second.
        let (took, looks) = time_for(|_| held(1, false));
        assert_eq!(took, 600);
        assert!(looks < 620, "{looks} times");
        // No longer answers.
        assert_eq!(time_for(|_| held(1, true)).0, 60);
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
