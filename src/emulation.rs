use crate::config::local_commit;
use crate::leader::{self, Leader};
use crate::listen::{LanMouseListener, ListenEvent, ListenerCreationError};
use crate::policy::Policy;
use futures::StreamExt;
use input_emulation::{EmulationHandle, InputEmulation, InputEmulationError};
use input_event::Event;
use lan_mouse_proto::{Position, ProtoEvent};
use local_channel::mpsc::{Receiver, Sender, channel};
use std::{
    cell::Cell,
    collections::HashMap,
    net::SocketAddr,
    rc::Rc,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    select,
    task::{JoinHandle, spawn_local},
};

/// emulation handling events received from a listener
pub(crate) struct Emulation {
    task: JoinHandle<()>,
    request_tx: Sender<EmulationRequest>,
    event_rx: Receiver<EmulationEvent>,
}

pub(crate) enum EmulationEvent {
    Connected {
        addr: SocketAddr,
        fingerprint: String,
    },
    ConnectionAttempt {
        fingerprint: String,
    },
    /// new connection
    Entered {
        /// address of the connection
        addr: SocketAddr,
        /// position of the connection
        pos: lan_mouse_ipc::Position,
        /// certificate fingerprint of the connection
        fingerprint: String,
    },
    /// connection closed
    Disconnected {
        addr: SocketAddr,
    },
    /// the port of the listener has changed
    PortChanged(Result<u16, ListenerCreationError>),
    /// emulation was disabled
    EmulationDisabled,
    /// emulation was enabled
    EmulationEnabled,
    /// capture should be released
    ReleaseNotify,
    /// peer sent us a Hello with its build commit hash. Used to
    /// populate `client_manager.peer_commit` from the listen side
    /// too — without this, peer-version visibility silently fails
    /// whenever the outgoing connection in the *other* direction is
    /// broken (one-way setups, asymmetric NAT, peer's TCP listener
    /// down). The connect-side path stays as the primary source;
    /// this is the defensive fallback.
    PeerHello {
        addr: SocketAddr,
        commit: [u8; 8],
    },
}

enum EmulationRequest {
    Reenable,
    Release(SocketAddr),
    ChangePort(u16),
    Terminate,
}

impl Emulation {
    pub(crate) fn new(
        backend: Option<input_emulation::Backend>,
        listener: LanMouseListener,
        policy: Arc<RwLock<Policy>>,
    ) -> Self {
        let emulation_proxy = EmulationProxy::new(backend);
        let (request_tx, request_rx) = channel();
        let (event_tx, event_rx) = channel();
        let emulation_task = ListenTask {
            listener,
            emulation_proxy,
            request_rx,
            event_tx,
            policy,
            peer_fingerprints: HashMap::new(),
            leader: Leader::default(),
        };
        let task = spawn_local(emulation_task.run());
        Self {
            task,
            request_tx,
            event_rx,
        }
    }

    pub(crate) fn send_leave_event(&self, addr: SocketAddr) {
        self.request_tx
            .send(EmulationRequest::Release(addr))
            .expect("channel closed");
    }

    pub(crate) fn reenable(&self) {
        self.request_tx
            .send(EmulationRequest::Reenable)
            .expect("channel closed");
    }

    pub(crate) fn request_port_change(&self, port: u16) {
        self.request_tx
            .send(EmulationRequest::ChangePort(port))
            .expect("channel closed")
    }

    pub(crate) async fn event(&mut self) -> EmulationEvent {
        self.event_rx.recv().await.expect("channel closed")
    }

    /// wait for termination
    pub(crate) async fn terminate(&mut self) {
        log::debug!("terminating emulation");
        self.request_tx
            .send(EmulationRequest::Terminate)
            .expect("channel closed");
        if let Err(e) = (&mut self.task).await {
            log::warn!("{e}");
        }
    }
}

struct ListenTask {
    listener: LanMouseListener,
    emulation_proxy: EmulationProxy,
    request_rx: Receiver<EmulationRequest>,
    event_tx: Sender<EmulationEvent>,
    /// KVMOps: who may type where (enforced here, on the receiving side)
    policy: Arc<RwLock<Policy>>,
    /// fingerprint per connected peer, so input events need no async lookup
    peer_fingerprints: HashMap<SocketAddr, String>,
    /// KVMOps: the peer that jumped here last is in control
    leader: Leader,
}

impl ListenTask {
    async fn fingerprint(&mut self, addr: SocketAddr) -> Option<String> {
        if let Some(fp) = self.peer_fingerprints.get(&addr) {
            return Some(fp.clone());
        }
        let fp = self.listener.get_certificate_fingerprint(addr).await?;
        self.peer_fingerprints.insert(addr, fp.clone());
        Some(fp)
    }

    async fn run(mut self) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let mut last_response = HashMap::new();
        let mut rejected_connections = HashMap::new();
        loop {
            select! {
                e = self.listener.next() => {match e {
                    Some(ListenEvent::Msg { event, addr }) => {
                        log::trace!("{event} <-<-<-<-<- {addr}");
                        last_response.insert(addr, Instant::now());
                        match event {
                            ProtoEvent::Enter(pos) => {
                                if let Some(fingerprint) = self.fingerprint(addr).await {
                                    let access = self.policy.read().expect("lock").access(&fingerprint);
                                    if !access.allows_enter() {
                                        // KVMOps: blocked peer. Bounce the cursor back at the edge.
                                        log::info!("policy: {addr} ({fingerprint}) is blocked, bouncing");
                                        self.listener.reply(addr, ProtoEvent::Leave(0)).await;
                                        continue;
                                    }
                                    match self.leader.enter(addr, Instant::now()) {
                                        leader::Enter::Stale => continue,
                                        leader::Enter::Leads { replaced: Some(old) } => {
                                            // KVMOps: latest jump leads. Release the old peer's
                                            // keys and send its cursor home.
                                            log::info!("latest jump leads: {addr} takes over from {old}");
                                            self.emulation_proxy.remove(old);
                                            self.listener.reply(old, ProtoEvent::Leave(0)).await;
                                        }
                                        leader::Enter::Leads { replaced: None } => {}
                                    }
                                    log::info!("releasing capture: {addr} entered this device ({access:?})");
                                    self.event_tx.send(EmulationEvent::ReleaseNotify).expect("channel closed");
                                    self.listener.reply(addr, ProtoEvent::Ack(0)).await;
                                    self.event_tx.send(EmulationEvent::Entered{addr, pos: to_ipc_pos(pos), fingerprint}).expect("channel closed");
                                }
                            }
                            ProtoEvent::Leave(_) => {
                                if self.leader.leave(addr) {
                                    input_capture::peer_left();
                                }
                                self.emulation_proxy.remove(addr);
                                self.listener.reply(addr, ProtoEvent::Ack(0)).await;
                            }
                            ProtoEvent::Input(event) => {
                                let allowed = match self.fingerprint(addr).await {
                                    Some(fp) => self.policy.read().expect("lock").allows(&fp, &event),
                                    None => false,
                                };
                                if !allowed {
                                    log::trace!("policy: dropped {event} from {addr}");
                                    continue;
                                }
                                match self.leader.input(addr, Instant::now()) {
                                    leader::Input::Accept => self.emulation_proxy.consume(event, addr),
                                    leader::Input::Drop { remind: true } => {
                                        self.listener.reply(addr, ProtoEvent::Leave(0)).await;
                                    }
                                    leader::Input::Drop { remind: false } => {}
                                }
                            }
                            ProtoEvent::Ping => self.listener.reply(addr, ProtoEvent::Pong(self.emulation_proxy.emulation_active.get())).await,
                            // Peer's version handshake. Echo our own
                            // commit back so the peer's connect-side
                            // receive_loop populates its `peer_commit`,
                            // AND publish a PeerHello upward so our
                            // service can populate ours from the listen
                            // side too — the connect side is the primary
                            // path, but if the outbound direction is
                            // broken (one-way setup, NAT, peer's TCP
                            // listener down) the version display would
                            // otherwise silently say "unknown" while
                            // the peer is in fact happily talking to us.
                            ProtoEvent::Hello { commit } => {
                                self.listener.reply(addr, ProtoEvent::Hello { commit: local_commit() }).await;
                                self.event_tx.send(EmulationEvent::PeerHello { addr, commit }).expect("channel closed");
                            }
                            _ => {}
                        }
                    }
                    Some(ListenEvent::Accept { addr, fingerprint }) => {
                        self.peer_fingerprints.insert(addr, fingerprint.clone());
                        self.event_tx.send(EmulationEvent::Connected { addr, fingerprint }).expect("channel closed");
                    }
                    Some(ListenEvent::Rejected { fingerprint }) => {
                        if rejected_connections.insert(fingerprint.clone(), Instant::now())
                            .is_none_or(|i| i.elapsed() >= Duration::from_secs(2)) {
                                self.event_tx.send(EmulationEvent::ConnectionAttempt { fingerprint }).expect("channel closed");
                            }
                    }
                    None => break
                }}
                event = self.emulation_proxy.event() => {
                    self.event_tx.send(event).expect("channel closed");
                }
                request = self.request_rx.recv() => match request.expect("channel closed") {
                    // reenable emulation
                    EmulationRequest::Reenable => self.emulation_proxy.reenable(),
                    // notify the other end that we hit a barrier (should release capture)
                    EmulationRequest::Release(addr) => self.listener.reply(addr, ProtoEvent::Leave(0)).await,
                    EmulationRequest::ChangePort(port) => {
                        self.listener.request_port_change(port);
                        let result = self.listener.port_changed().await;
                        self.event_tx.send(EmulationEvent::PortChanged(result)).expect("channel closed");
                    }
                    EmulationRequest::Terminate => break,
                },
                _ = interval.tick() => {
                    last_response.retain(|&addr,instant| {
                        if instant.elapsed() > Duration::from_secs(1) {
                            log::warn!("releasing keys: {addr} not responding!");
                            self.emulation_proxy.remove(addr);
                            self.peer_fingerprints.remove(&addr);
                            self.leader.disconnected(addr);
                            self.event_tx.send(EmulationEvent::Disconnected { addr }).expect("channel closed");
                            false
                        } else {
                            true
                        }
                    });
                }
            }
        }
        self.listener.terminate().await;
        self.emulation_proxy.terminate().await;
    }
}

/// proxy handling the actual input emulation,
/// discarding events when it is disabled
pub(crate) struct EmulationProxy {
    emulation_active: Rc<Cell<bool>>,
    exit_requested: Rc<Cell<bool>>,
    request_tx: Sender<ProxyRequest>,
    event_rx: Receiver<EmulationEvent>,
    task: JoinHandle<()>,
}

enum ProxyRequest {
    Input(Event, SocketAddr),
    Remove(SocketAddr),
    Terminate,
    Reenable,
}

impl EmulationProxy {
    fn new(backend: Option<input_emulation::Backend>) -> Self {
        let (request_tx, request_rx) = channel();
        let (event_tx, event_rx) = channel();
        let emulation_active = Rc::new(Cell::new(false));
        let exit_requested = Rc::new(Cell::new(false));
        let emulation_task = EmulationTask {
            backend,
            exit_requested: exit_requested.clone(),
            request_rx,
            event_tx,
            handles: Default::default(),
            next_id: 0,
        };
        let task = spawn_local(emulation_task.run());
        Self {
            emulation_active,
            exit_requested,
            request_tx,
            task,
            event_rx,
        }
    }

    async fn event(&mut self) -> EmulationEvent {
        let event = self.event_rx.recv().await.expect("channel closed");
        if let EmulationEvent::EmulationEnabled = event {
            self.emulation_active.replace(true);
        }
        if let EmulationEvent::EmulationDisabled = event {
            self.emulation_active.replace(false);
        }
        event
    }

    fn consume(&self, event: Event, addr: SocketAddr) {
        // ignore events if emulation is currently disabled
        if self.emulation_active.get() {
            self.request_tx
                .send(ProxyRequest::Input(event, addr))
                .expect("channel closed");
        }
    }

    fn remove(&self, addr: SocketAddr) {
        self.request_tx
            .send(ProxyRequest::Remove(addr))
            .expect("channel closed");
    }

    fn reenable(&self) {
        self.request_tx
            .send(ProxyRequest::Reenable)
            .expect("channel closed");
    }

    async fn terminate(&mut self) {
        self.exit_requested.replace(true);
        self.request_tx
            .send(ProxyRequest::Terminate)
            .expect("channel closed");
        let _ = (&mut self.task).await;
    }
}

struct EmulationTask {
    backend: Option<input_emulation::Backend>,
    exit_requested: Rc<Cell<bool>>,
    request_rx: Receiver<ProxyRequest>,
    event_tx: Sender<EmulationEvent>,
    handles: HashMap<SocketAddr, EmulationHandle>,
    next_id: EmulationHandle,
}

impl EmulationTask {
    async fn run(mut self) {
        loop {
            if let Err(e) = self.do_emulation().await {
                log::warn!("input emulation exited: {e}");
            }
            if self.exit_requested.get() {
                break;
            }
            // wait for reenable request
            loop {
                match self.request_rx.recv().await.expect("channel closed") {
                    ProxyRequest::Reenable => break,
                    ProxyRequest::Terminate => return,
                    ProxyRequest::Input(..) => { /* emulation inactive => ignore */ }
                    ProxyRequest::Remove(..) => { /* emulation inactive => ignore */ }
                }
            }
        }
    }

    async fn do_emulation(&mut self) -> Result<(), InputEmulationError> {
        log::info!("creating input emulation ...");
        let mut emulation = tokio::select! {
            r = InputEmulation::new(self.backend) => r?,
            // allow termination event while requesting input emulation
            _ = wait_for_termination(&mut self.request_rx) => return Ok(()),
        };

        // used to send enabled and disabled events
        let _emulation_guard = DropGuard::new(
            self.event_tx.clone(),
            EmulationEvent::EmulationEnabled,
            EmulationEvent::EmulationDisabled,
        );

        // create active handles
        if let Err(e) = self.create_clients(&mut emulation).await {
            emulation.terminate().await;
            return Err(e);
        }

        let res = self.do_emulation_session(&mut emulation).await;
        // FIXME replace with async drop when stabilized
        emulation.terminate().await;
        res
    }

    async fn create_clients(
        &mut self,
        emulation: &mut InputEmulation,
    ) -> Result<(), InputEmulationError> {
        for handle in self.handles.values() {
            tokio::select! {
                _ = emulation.create(*handle) => {},
                _ = wait_for_termination(&mut self.request_rx) => return Ok(()),
            }
        }
        Ok(())
    }

    async fn do_emulation_session(
        &mut self,
        emulation: &mut InputEmulation,
    ) -> Result<(), InputEmulationError> {
        loop {
            tokio::select! {
                e = self.request_rx.recv() => match e.expect("channel closed") {
                    ProxyRequest::Input(event, addr) => {
                        let handle = match self.handles.get(&addr) {
                            Some(&handle) => handle,
                            None => {
                                let handle = self.next_id;
                                self.next_id += 1;
                                emulation.create(handle).await;
                                self.handles.insert(addr, handle);
                                handle
                            }
                        };
                        emulation.consume(event, handle).await?;
                    },
                    ProxyRequest::Remove(addr) => {
                        if let Some(handle) = self.handles.remove(&addr) {
                            emulation.destroy(handle).await;
                        }
                    }
                    ProxyRequest::Terminate => break Ok(()),
                    ProxyRequest::Reenable => continue,
                },
            }
        }
    }
}

fn to_ipc_pos(pos: Position) -> lan_mouse_ipc::Position {
    match pos {
        Position::Left => lan_mouse_ipc::Position::Left,
        Position::Right => lan_mouse_ipc::Position::Right,
        Position::Top => lan_mouse_ipc::Position::Top,
        Position::Bottom => lan_mouse_ipc::Position::Bottom,
    }
}

async fn wait_for_termination(rx: &mut Receiver<ProxyRequest>) {
    loop {
        match rx.recv().await.expect("channel closed") {
            ProxyRequest::Terminate => return,
            ProxyRequest::Input(_, _) => continue,
            ProxyRequest::Remove(_) => continue,
            ProxyRequest::Reenable => continue,
        }
    }
}

struct DropGuard<T> {
    tx: Sender<T>,
    on_drop: Option<T>,
}

impl<T> DropGuard<T> {
    fn new(tx: Sender<T>, on_new: T, on_drop: T) -> Self {
        tx.send(on_new).expect("channel closed");
        let on_drop = Some(on_drop);
        Self { tx, on_drop }
    }
}

impl<T> Drop for DropGuard<T> {
    fn drop(&mut self) {
        self.tx
            .send(self.on_drop.take().expect("item"))
            .expect("channel closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::certificate_fingerprint;
    use crate::policy::Access;
    use input_event::PointerEvent;
    use lan_mouse_proto::MAX_EVENT_SIZE;
    use tokio::{net::UdpSocket, time::timeout};
    use webrtc_dtls::{
        config::{Config, ExtendedMasterSecretType},
        conn::DTLSConn,
        crypto::Certificate,
    };
    use webrtc_util::Conn;

    struct Peer(DTLSConn);

    impl Peer {
        async fn connect(port: u16, cert: Certificate) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            socket.connect(("127.0.0.1", port)).await.expect("connect");
            let config = Config {
                certificates: vec![cert],
                server_name: "ignored".to_owned(),
                insecure_skip_verify: true,
                extended_master_secret: ExtendedMasterSecretType::Require,
                ..Default::default()
            };
            let conn = DTLSConn::new(Arc::new(socket), config, true, None).await;
            Self(conn.expect("dtls"))
        }

        async fn send(&self, event: ProtoEvent) {
            let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = event.into();
            self.0.send(&buf[..len]).await.expect("send");
        }

        async fn motion(&self) {
            let motion = PointerEvent::Motion {
                time: 0,
                dx: 1.,
                dy: 0.,
            };
            self.send(ProtoEvent::Input(Event::Pointer(motion))).await;
        }

        /// next reply, None if there is none for a while
        async fn reply(&self) -> Option<ProtoEvent> {
            let mut buf = [0u8; MAX_EVENT_SIZE];
            let recv = timeout(Duration::from_millis(150), self.0.recv(&mut buf)).await;
            recv.ok().map(|r| {
                r.expect("recv");
                buf.try_into().expect("event")
            })
        }
    }

    /// Two real (DTLS) peers and one receiving device: the one that jumped in last is in control.
    #[tokio::test]
    async fn latest_jump_sends_the_previous_peer_home() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let cert =
                    || Certificate::generate_self_signed(["ignored".to_owned()]).expect("cert");
                let (device, asus, msi, blocked) = (cert(), cert(), cert(), cert());
                let names = [&asus, &msi, &blocked].map(certificate_fingerprint);
                let access = |i: usize, a| (names[i].clone(), a);
                let policy = Policy::new(
                    Access::Blocked,
                    HashMap::from([access(0, Access::Full), access(1, Access::Full)]),
                );
                let authorized = names.iter().map(|n| (n.clone(), n.clone())).collect();

                let free = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
                let port = free.local_addr().expect("addr").port();
                drop(free);
                let listener =
                    LanMouseListener::new(port, device, Arc::new(RwLock::new(authorized)));
                let _emulation = Emulation::new(
                    Some(input_emulation::Backend::Dummy),
                    listener.await.expect("listener"),
                    Arc::new(RwLock::new(policy)),
                );

                let asus = Peer::connect(port, asus).await;
                let msi = Peer::connect(port, msi).await;
                let blocked = Peer::connect(port, blocked).await;

                asus.send(ProtoEvent::Enter(Position::Top)).await;
                assert!(matches!(asus.reply().await, Some(ProtoEvent::Ack(_))));
                asus.motion().await;
                assert!(asus.reply().await.is_none());

                // a blocked peer is bounced and takes nothing over
                blocked.send(ProtoEvent::Enter(Position::Left)).await;
                assert!(matches!(blocked.reply().await, Some(ProtoEvent::Leave(_))));
                assert!(asus.reply().await.is_none());

                // the MSI jumps in: it gets control, the Asus is sent home
                msi.send(ProtoEvent::Enter(Position::Left)).await;
                assert!(matches!(msi.reply().await, Some(ProtoEvent::Ack(_))));
                assert!(matches!(asus.reply().await, Some(ProtoEvent::Leave(_))));

                // as if that Leave got lost: the Asus keeps sending and is told again
                tokio::time::sleep(Duration::from_millis(300)).await;
                asus.motion().await;
                assert!(matches!(asus.reply().await, Some(ProtoEvent::Leave(_))));
                assert!(msi.reply().await.is_none());

                // a new jump from the Asus leads again
                asus.send(ProtoEvent::Enter(Position::Top)).await;
                assert!(matches!(asus.reply().await, Some(ProtoEvent::Ack(_))));
                assert!(matches!(msi.reply().await, Some(ProtoEvent::Leave(_))));
            })
            .await;
    }
}
