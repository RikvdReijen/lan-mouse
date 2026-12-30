# KVMOps changes in this fork

This fork of [Lan Mouse](https://github.com/feschber/lan-mouse) is the engine of
[KVMOps](https://github.com/RikvdReijen/KVMOps): keyboard and mouse sharing in both directions,
with rules for **who may type where**.

## Access policy (`src/policy.rs`)
Enforced on the **receiving** device, per peer certificate fingerprint. A compromised sender can't override it.

```toml
default_access = "blocked"   # peers without an entry below (default: blocked)

[access]
"<fingerprint>" = "full"     # keyboard + mouse
"<fingerprint>" = "mouse"    # mouse only: keyboard events are dropped
"<fingerprint>" = "blocked"  # cursor is bounced back at the edge (Leave instead of Ack)
```

- A peer must still be in `authorized_fingerprints` to connect at all (DTLS). `access` decides what it may do.
- Changes to `config.toml` apply live (same file watcher as the rest of the config).
- `Reach::warnings()` finds the indirect-reach case for the UI: A→B allowed, A→C not, but B can remote into C.

## No chained hops (Windows)
Emulated input is tagged (`dwExtraInfo = KVMOPS_INJECTED_TAG`, `input-event`). Windows capture
never forwards tagged input. It may still hit the *return* barrier (the way back to the peer it
came from), but a forwarding barrier hit by peer input is released at once
(`CaptureEvent::BeginInjected`, `src/capture.rs`). So "MSI → Asus allowed, MSI → DeepCool blocked"
holds even if the Asus cursor, driven by the MSI, crosses the Asus's edge towards the DeepCool.
Other platforms don't emit `BeginInjected` yet.

## Latest jump leads (`src/leader.rs`)
One peer at a time controls a device: the one whose cursor crossed into it last. The peer it replaces has its
held keys released and gets a `Leave`, so its cursor goes back to its own screen. Input from a replaced peer is
dropped, and it is told to leave again (at most every 250 ms) in case that `Leave` was lost. A blocked peer never
takes over. This is decided on the receiving device, so senders need no update.

It only works between Lan Mouse devices. Don't let another program (Deskflow) use the same screen edge: neither
knows about the other, and the cursor gets stuck.

## Build (Windows, no GTK)
`cargo build --release --no-default-features`. Tests: `cargo test --release --no-default-features`.
