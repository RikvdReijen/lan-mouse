//! KVMOps access policy: who may type where.
//!
//! Enforced on the **receiving** device: every peer is identified by its
//! certificate fingerprint (already authorized via `authorized_fingerprints`),
//! and gets an [`Access`] level. A compromised sender cannot override it.
//!
//! ```toml
//! # default for authorized peers without an entry below (KVMOps default: blocked)
//! default_access = "blocked"
//!
//! [access]
//! "37:da:01:...:b3" = "full"     # keyboard + mouse
//! "5d:e5:3a:...:0c" = "mouse"    # mouse only, keyboard events are dropped
//! ```

use std::collections::HashMap;

use input_event::Event;
use serde::{Deserialize, Serialize};

/// What a peer may do on this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// keyboard and mouse
    Full,
    /// pointer motion, buttons and scrolling; keyboard events are dropped
    Mouse,
    /// nothing: the cursor is bounced back at the edge
    #[default]
    Blocked,
}

impl Access {
    pub fn allows(self, event: &Event) -> bool {
        match (self, event) {
            (Access::Full, _) => true,
            (Access::Mouse, Event::Pointer(_)) => true,
            (Access::Mouse, Event::Keyboard(_)) => false,
            (Access::Blocked, _) => false,
        }
    }

    /// may the peer's cursor enter this device at all?
    pub fn allows_enter(self) -> bool {
        self != Access::Blocked
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub default: Access,
    pub peers: HashMap<String, Access>,
}

impl Policy {
    pub fn new(default: Access, peers: HashMap<String, Access>) -> Self {
        Self { default, peers }
    }

    /// access for a peer fingerprint; unknown fingerprints get the default
    pub fn access(&self, fingerprint: &str) -> Access {
        self.peers
            .get(&fingerprint.to_lowercase())
            .copied()
            .unwrap_or(self.default)
    }

    pub fn allows(&self, fingerprint: &str, event: &Event) -> bool {
        self.access(fingerprint).allows(event)
    }
}

/// A device in the KVMOps desk, for the indirect-reach warning.
#[derive(Clone, Debug)]
pub struct Reach<'a> {
    /// (from, to) -> access, as configured on the receiving devices
    pub access: &'a HashMap<(String, String), Access>,
    /// (from, to) pairs where `from` has remote access to `to` (RDP / SSH / T3 / streaming)
    pub remote: &'a [(String, String)],
}

/// A security warning: `from` may type into `via`, may NOT type into `to`,
/// but `via` can remote into `to`, so `from` can still reach `to` indirectly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndirectReach {
    pub from: String,
    pub via: String,
    pub to: String,
}

impl Reach<'_> {
    pub fn warnings(&self) -> Vec<IndirectReach> {
        let get = |a: &str, b: &str| {
            self.access
                .get(&(a.to_string(), b.to_string()))
                .copied()
                .unwrap_or(Access::Blocked)
        };
        let mut out = Vec::new();
        for ((from, via), acc) in self.access.iter() {
            if *acc != Access::Full {
                continue;
            }
            for (r_from, to) in self.remote {
                if r_from != via || to == from || to == via {
                    continue;
                }
                if get(from, to) != Access::Full {
                    out.push(IndirectReach {
                        from: from.clone(),
                        via: via.clone(),
                        to: to.clone(),
                    });
                }
            }
        }
        out.sort_by(|a, b| (&a.from, &a.via, &a.to).cmp(&(&b.from, &b.via, &b.to)));
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use input_event::{KeyboardEvent, PointerEvent};

    fn key() -> Event {
        Event::Keyboard(KeyboardEvent::Key {
            time: 0,
            key: 30,
            state: 1,
        })
    }
    fn motion() -> Event {
        Event::Pointer(PointerEvent::Motion {
            time: 0,
            dx: 1.0,
            dy: 1.0,
        })
    }

    #[test]
    fn levels() {
        assert!(Access::Full.allows(&key()) && Access::Full.allows(&motion()));
        assert!(!Access::Mouse.allows(&key()) && Access::Mouse.allows(&motion()));
        assert!(!Access::Blocked.allows(&key()) && !Access::Blocked.allows(&motion()));
        assert!(!Access::Blocked.allows_enter());
        assert!(Access::Mouse.allows_enter());
    }

    #[test]
    fn unknown_peer_gets_default_blocked() {
        let p = Policy::new(
            Access::Blocked,
            HashMap::from([("aa:bb".to_string(), Access::Full)]),
        );
        assert_eq!(p.access("AA:BB"), Access::Full);
        assert_eq!(p.access("cc:dd"), Access::Blocked);
        assert!(!p.allows("cc:dd", &motion()));
    }

    #[test]
    fn parses_from_toml() {
        #[derive(Deserialize)]
        struct T {
            default_access: Access,
            access: HashMap<String, Access>,
        }
        let t: T = toml_edit::de::from_str(
            "default_access = \"blocked\"\n[access]\n\"aa\" = \"full\"\n\"bb\" = \"mouse\"\n",
        )
        .unwrap();
        assert_eq!(t.default_access, Access::Blocked);
        assert_eq!(t.access["aa"], Access::Full);
        assert_eq!(t.access["bb"], Access::Mouse);
    }

    #[test]
    fn msi_reaches_deepcool_through_asus() {
        let s = |x: &str| x.to_string();
        let access = HashMap::from([
            ((s("MSI"), s("ASUS")), Access::Full),
            ((s("MSI"), s("DC")), Access::Blocked),
            ((s("ASUS"), s("DC")), Access::Full),
            ((s("DC"), s("ASUS")), Access::Full),
        ]);
        let remote = vec![(s("ASUS"), s("DC"))];
        let w = Reach {
            access: &access,
            remote: &remote,
        }
        .warnings();
        assert_eq!(
            w,
            vec![IndirectReach {
                from: s("MSI"),
                via: s("ASUS"),
                to: s("DC")
            }]
        );
    }

    #[test]
    fn no_warning_when_direct_access_exists() {
        let s = |x: &str| x.to_string();
        let access = HashMap::from([
            ((s("DC"), s("ASUS")), Access::Full),
            ((s("DC"), s("MSI")), Access::Full),
        ]);
        let remote = vec![(s("ASUS"), s("MSI"))];
        assert!(
            Reach {
                access: &access,
                remote: &remote
            }
            .warnings()
            .is_empty()
        );
    }
}
