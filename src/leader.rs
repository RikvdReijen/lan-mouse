//! KVMOps "latest jump leads": one peer at a time controls this device.
//!
//! The peer whose cursor crossed into this device last is the leader. The one
//! it replaces is told to let go ([`Leave`](lan_mouse_proto::ProtoEvent::Leave)),
//! which returns its cursor to its own screen. Messages travel over UDP, so the
//! `Leave` can get lost: input from a replaced peer is dropped, and it is told again.

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

/// A peer repeats `Enter` until it is acknowledged, so one that was just replaced can
/// still have an old `Enter` underway. Ignoring it this long keeps it from taking the
/// lead back. A real new jump is repeated with every mouse move, so it only waits this long.
const STALE_ENTER: Duration = Duration::from_millis(250);
/// how often a replaced peer that keeps sending is told to leave
const REMIND: Duration = Duration::from_millis(250);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Enter {
    /// the peer leads now; `replaced` has to be told to leave
    Leads { replaced: Option<SocketAddr> },
    /// leftover from before the peer was replaced
    Stale,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Input {
    Accept,
    /// not the leader; `remind` = tell the peer to leave (again)
    Drop {
        remind: bool,
    },
}

#[derive(Debug, Default)]
pub(crate) struct Leader {
    current: Option<SocketAddr>,
    /// replaced peers: when they were replaced and when they were last told to leave
    replaced: HashMap<SocketAddr, (Instant, Instant)>,
}

impl Leader {
    /// an allowed peer's cursor crossed into this device
    pub(crate) fn enter(&mut self, addr: SocketAddr, now: Instant) -> Enter {
        if self.current == Some(addr) {
            return Enter::Leads { replaced: None };
        }
        let stale = |(since, _): &(Instant, Instant)| now.duration_since(*since) < STALE_ENTER;
        if self.replaced.get(&addr).is_some_and(stale) {
            return Enter::Stale;
        }
        self.replaced.remove(&addr);
        let replaced = self.current.replace(addr);
        if let Some(old) = replaced {
            self.replaced.insert(old, (now, now));
        }
        Enter::Leads { replaced }
    }

    pub(crate) fn input(&mut self, addr: SocketAddr, now: Instant) -> Input {
        if self.current == Some(addr) {
            return Input::Accept;
        }
        match self.replaced.get_mut(&addr) {
            Some((_, told)) => {
                let remind = now.duration_since(*told) >= REMIND;
                if remind {
                    *told = now;
                }
                Input::Drop { remind }
            }
            // never replaced: nobody took over from this peer (e.g. key releases after it left)
            None => Input::Accept,
        }
    }

    /// The peer left. Its record as a replaced peer stays: the `Leave` can overtake older
    /// packets, and those must not count as a new jump.
    /// true if this peer had the lead
    pub(crate) fn leave(&mut self, addr: SocketAddr) -> bool {
        let led = self.current == Some(addr);
        if led {
            self.current = None;
        }
        led
    }

    pub(crate) fn disconnected(&mut self, addr: SocketAddr) {
        self.leave(addr);
        self.replaced.remove(&addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, n], 4242))
    }
    const NEW: Enter = Enter::Leads { replaced: None };
    fn ms(t: Instant, n: u64) -> Instant {
        t + Duration::from_millis(n)
    }

    #[test]
    fn latest_jump_leads_and_replaces_the_previous_peer() {
        let (asus, msi, t) = (addr(1), addr(2), Instant::now());
        let mut l = Leader::default();
        assert_eq!(l.enter(asus, t), NEW);
        assert_eq!(l.input(asus, t), Input::Accept);
        assert_eq!(
            l.enter(msi, ms(t, 1000)),
            Enter::Leads {
                replaced: Some(asus)
            }
        );
        assert_eq!(l.input(msi, ms(t, 1001)), Input::Accept);
        assert_eq!(l.input(asus, ms(t, 1001)), Input::Drop { remind: false });
    }

    #[test]
    fn repeated_enter_of_the_leader_replaces_nobody() {
        let (asus, t) = (addr(1), Instant::now());
        let mut l = Leader::default();
        assert_eq!(l.enter(asus, t), NEW);
        assert_eq!(l.enter(asus, ms(t, 5)), NEW);
    }

    #[test]
    fn stale_enter_cannot_take_the_lead_back_but_a_new_jump_can() {
        let (asus, msi, t) = (addr(1), addr(2), Instant::now());
        let mut l = Leader::default();
        l.enter(asus, t);
        l.enter(msi, t);
        assert_eq!(l.enter(asus, ms(t, 50)), Enter::Stale);
        assert_eq!(l.input(msi, ms(t, 51)), Input::Accept);
        // the old peer's Leave does not lift the guard, nor end the new peer's lead
        l.leave(asus);
        assert_eq!(l.enter(asus, ms(t, 60)), Enter::Stale);
        assert_eq!(
            l.enter(asus, ms(t, 300)),
            Enter::Leads {
                replaced: Some(msi)
            }
        );
        assert_eq!(l.input(asus, ms(t, 301)), Input::Accept);
    }

    #[test]
    fn a_replaced_peer_that_missed_the_leave_is_reminded_now_and_then() {
        let (asus, msi, t) = (addr(1), addr(2), Instant::now());
        let mut l = Leader::default();
        l.enter(asus, t);
        l.enter(msi, t);
        assert_eq!(l.input(asus, ms(t, 100)), Input::Drop { remind: false });
        assert_eq!(l.input(asus, ms(t, 260)), Input::Drop { remind: true });
        assert_eq!(l.input(asus, ms(t, 270)), Input::Drop { remind: false });
        assert_eq!(l.input(asus, ms(t, 520)), Input::Drop { remind: true });
    }

    #[test]
    fn leaving_or_disconnecting_frees_the_lead() {
        let (asus, msi, t) = (addr(1), addr(2), Instant::now());
        let mut l = Leader::default();
        l.enter(asus, t);
        l.leave(asus);
        assert_eq!(l.enter(msi, t), NEW);
        l.disconnected(msi);
        assert_eq!(l.enter(asus, t), NEW);
    }
}
