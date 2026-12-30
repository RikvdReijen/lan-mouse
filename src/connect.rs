use crate::client::ClientManager;
use crate::config::local_commit;
use lan_mouse_ipc::{ClientHandle, DEFAULT_PORT};
use lan_mouse_proto::{MAX_EVENT_SIZE, ProtoEvent};
use local_channel::mpsc::{Receiver, Sender, channel};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    net::UdpSocket,
    sync::Mutex,
    task::{JoinSet, spawn_local},
};
use webrtc_dtls::{
    config::{Config, ExtendedMasterSecretType},
    conn::DTLSConn,
    crypto::Certificate,
};
use webrtc_util::Conn;

#[derive(Debug, Error)]
pub(crate) enum LanMouseConnectionError {
    #[error(transparent)]
    Bind(#[from] io::Error),
    #[error(transparent)]
    Dtls(#[from] webrtc_dtls::Error),
    #[error(transparent)]
    Webrtc(#[from] webrtc_util::Error),
    #[error("not connected")]
    NotConnected,
    #[error("emulation is disabled on the target device")]
    TargetEmulationDisabled,
    #[error("Connection timed out")]
    Timeout,
}

const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// KVMOps: wait between attempts to connect to a device nobody has crossed to; doubles up to the maximum
const IDLE_RETRY_MIN: Duration = Duration::from_secs(5);
const IDLE_RETRY_MAX: Duration = Duration::from_secs(60);

type Conns = Mutex<HashMap<SocketAddr, Arc<dyn Conn + Send + Sync>>>;

async fn connect(
    addr: SocketAddr,
    cert: Certificate,
) -> Result<(Arc<dyn Conn + Sync + Send>, SocketAddr), (SocketAddr, LanMouseConnectionError)> {
    log::info!("connecting to {addr} ...");
    let conn = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| (addr, e.into()))?,
    );
    conn.connect(addr).await.map_err(|e| (addr, e.into()))?;
    let config = Config {
        certificates: vec![cert],
        server_name: "ignored".to_owned(),
        insecure_skip_verify: true,
        extended_master_secret: ExtendedMasterSecretType::Require,
        ..Default::default()
    };
    let timeout = tokio::time::sleep(DEFAULT_CONNECTION_TIMEOUT);
    tokio::select! {
        _ = timeout => Err((addr, LanMouseConnectionError::Timeout)),
        result = DTLSConn::new(conn, config, true, None) => match result {
            Ok(dtls_conn) => Ok((Arc::new(dtls_conn), addr)),
            Err(e) => Err((addr, e.into())),
        }
    }
}

async fn connect_any(
    addrs: &[SocketAddr],
    cert: Certificate,
) -> Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), LanMouseConnectionError> {
    let mut joinset = JoinSet::new();
    for &addr in addrs {
        joinset.spawn_local(connect(addr, cert.clone()));
    }
    loop {
        match joinset.join_next().await {
            None => return Err(LanMouseConnectionError::NotConnected),
            Some(r) => match r.expect("join error") {
                Ok(conn) => return Ok(conn),
                Err((a, e)) => {
                    log::warn!("failed to connect to {a}: `{e}`")
                }
            },
        };
    }
}

pub(crate) struct LanMouseConnection {
    cert: Certificate,
    client_manager: ClientManager,
    conns: Rc<Conns>,
    connecting: Rc<Mutex<HashSet<ClientHandle>>>,
    recv_rx: Receiver<(ClientHandle, ProtoEvent)>,
    recv_tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
    /// next background attempt per client, and the wait after that
    idle_retry: RefCell<HashMap<ClientHandle, (Instant, Duration)>>,
}

impl LanMouseConnection {
    pub(crate) fn new(cert: Certificate, client_manager: ClientManager) -> Self {
        let (recv_tx, recv_rx) = channel();
        Self {
            cert,
            client_manager,
            conns: Default::default(),
            connecting: Default::default(),
            recv_rx,
            recv_tx,
            ping_response: Default::default(),
            idle_retry: Default::default(),
        }
    }

    /// KVMOps: connect to every active client that has no connection, without waiting for the cursor to
    /// cross. So a link that broke (sleep, network change) comes back by itself, and the client state
    /// tells whether a link really works. Call this regularly.
    pub(crate) async fn connect_idle(&self) {
        for handle in self.client_manager.active_clients() {
            if self.client_manager.active_addr(handle).is_some() {
                self.idle_retry.borrow_mut().remove(&handle);
                continue;
            }
            let now = Instant::now();
            {
                let mut retry = self.idle_retry.borrow_mut();
                let (next, wait) = retry.entry(handle).or_insert((now, IDLE_RETRY_MIN));
                if now < *next {
                    continue;
                }
                *next = now + *wait;
                *wait = (*wait * 2).min(IDLE_RETRY_MAX);
            }
            self.start_connecting(handle).await;
        }
    }

    /// connect in the background, unless that is already happening
    async fn start_connecting(&self, handle: ClientHandle) {
        if self.connecting.lock().await.insert(handle) {
            spawn_local(connect_to_handle(
                self.client_manager.clone(),
                self.cert.clone(),
                handle,
                self.conns.clone(),
                self.connecting.clone(),
                self.recv_tx.clone(),
                self.ping_response.clone(),
            ));
        }
    }

    pub(crate) async fn recv(&mut self) -> (ClientHandle, ProtoEvent) {
        self.recv_rx.recv().await.expect("channel closed")
    }

    pub(crate) async fn send(
        &self,
        event: ProtoEvent,
        handle: ClientHandle,
    ) -> Result<(), LanMouseConnectionError> {
        let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = event.into();
        let buf = &buf[..len];
        if let Some(addr) = self.client_manager.active_addr(handle) {
            let conn = {
                let conns = self.conns.lock().await;
                conns.get(&addr).cloned()
            };
            if let Some(conn) = conn {
                if !self.client_manager.alive(handle) {
                    return Err(LanMouseConnectionError::TargetEmulationDisabled);
                }
                match conn.send(buf).await {
                    Ok(_) => {}
                    Err(e) => {
                        log::warn!("client {handle} failed to send: {e}");
                        disconnect(&self.client_manager, handle, addr, &conn, &self.conns).await;
                        return Err(LanMouseConnectionError::NotConnected);
                    }
                }
                log::trace!("{event} >->->->->- {addr}");
                return Ok(());
            }
        }

        self.start_connecting(handle).await;
        Err(LanMouseConnectionError::NotConnected)
    }
}

async fn connect_to_handle(
    client_manager: ClientManager,
    cert: Certificate,
    handle: ClientHandle,
    conns: Rc<Conns>,
    connecting: Rc<Mutex<HashSet<ClientHandle>>>,
    tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
) -> Result<(), LanMouseConnectionError> {
    log::info!("client {handle} connecting ...");
    // sending did not work, figure out active conn.
    if let Some(addrs) = client_manager.get_ips(handle) {
        let port = client_manager.get_port(handle).unwrap_or(DEFAULT_PORT);
        let addrs = addrs
            .into_iter()
            .map(|a| SocketAddr::new(a, port))
            .collect::<Vec<_>>();
        log::info!("client ({handle}) connecting ... (ips: {addrs:?})");
        let res = connect_any(&addrs, cert).await;
        let (conn, addr) = match res {
            Ok(c) => c,
            Err(e) => {
                connecting.lock().await.remove(&handle);
                return Err(e);
            }
        };
        log::info!("client ({handle}) connected @ {addr}");
        client_manager.set_active_addr(handle, Some(addr));
        conns.lock().await.insert(addr, conn.clone());
        connecting.lock().await.remove(&handle);

        // Best-effort version handshake. Send our commit hash once
        // immediately after the DTLS handshake; the listen side
        // mirrors a Hello back so the receive loop can populate
        // `peer_commit`. Old peers will silently skip this event
        // per the forward-compat handler in [`receive_loop`].
        let (buf, len) = ProtoEvent::Hello {
            commit: local_commit(),
        }
        .into();
        if let Err(e) = conn.send(&buf[..len]).await {
            log::debug!("hello send to {addr} failed: {e}");
        }

        // poll connection for active
        spawn_local(ping_pong(
            client_manager.clone(),
            handle,
            addr,
            conn.clone(),
            conns.clone(),
            tx.clone(),
            ping_response.clone(),
        ));

        // receiver
        spawn_local(receive_loop(
            client_manager,
            handle,
            addr,
            conn,
            conns,
            tx,
            ping_response.clone(),
        ));
        return Ok(());
    }
    connecting.lock().await.remove(&handle);
    Err(LanMouseConnectionError::NotConnected)
}

/// Ends the connection when the peer stops answering. This also cleans up itself: after a sleep the
/// receive loop may never notice that the connection was closed.
async fn ping_pong(
    client_manager: ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    conn: Arc<dyn Conn + Send + Sync>,
    conns: Rc<Conns>,
    tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
) {
    let (buf, len) = ProtoEvent::Ping.into();
    'alive: loop {
        // send 4 pings, at least one must be answered
        for _ in 0..4 {
            if let Err(e) = conn.send(&buf[..len]).await {
                log::warn!("{addr}: send error `{e}`, closing connection");
                break 'alive;
            }
            log::trace!("PING >->->->->- {addr}");

            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        if !ping_response.borrow_mut().remove(&addr) {
            log::warn!("{addr} did not respond, closing connection");
            break;
        }
    }
    if disconnect(&client_manager, handle, addr, &conn, &conns).await {
        // give mouse and keyboard back now, not at the next input
        let _ = tx.send((handle, ProtoEvent::Leave(0)));
    }
    let _ = conn.close().await;
}

async fn receive_loop(
    client_manager: ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    conn: Arc<dyn Conn + Send + Sync>,
    conns: Rc<Conns>,
    tx: Sender<(ClientHandle, ProtoEvent)>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
) {
    let mut buf = [0u8; MAX_EVENT_SIZE];
    while conn.recv(&mut buf).await.is_ok() {
        match buf.try_into() {
            Ok(event) => {
                log::trace!("{addr} <==<==<== {event}");
                match event {
                    ProtoEvent::Pong(b) => {
                        client_manager.set_active_addr(handle, Some(addr));
                        client_manager.set_alive(handle, b);
                        ping_response.borrow_mut().insert(addr);
                    }
                    ProtoEvent::Hello { commit } => {
                        client_manager.set_peer_commit(handle, Some(commit));
                    }
                    event => tx.send((handle, event)).expect("channel closed"),
                }
            }
            // Skip undecodable datagrams without dropping the
            // connection. Each DTLS recv is one framed message, so
            // skipping is safe and keeps us forward-compatible with
            // peers that send event types we don't yet know about.
            Err(e) => log::debug!("ignoring undecodable event from {addr}: {e}"),
        }
    }
    log::warn!("recv error");
    if disconnect(&client_manager, handle, addr, &conn, &conns).await {
        let _ = tx.send((handle, ProtoEvent::Leave(0)));
    }
}

/// Forget this connection. False if that already happened, or a newer one took its place.
async fn disconnect(
    client_manager: &ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    conn: &Arc<dyn Conn + Send + Sync>,
    conns: &Conns,
) -> bool {
    let mut conns = conns.lock().await;
    if !conns.get(&addr).is_some_and(|c| Arc::ptr_eq(c, conn)) {
        return false;
    }
    conns.remove(&addr);
    log::warn!("client ({handle}) @ {addr} connection closed");
    client_manager.set_active_addr(handle, None);
    client_manager.set_peer_commit(handle, None);
    let active: Vec<SocketAddr> = conns.keys().copied().collect();
    log::info!("active connections: {active:?}");
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::certificate_fingerprint;
    use crate::emulation::Emulation;
    use crate::listen::LanMouseListener;
    use crate::policy::{Access, Policy};
    use std::cell::Cell;
    use std::sync::RwLock;
    use tokio::time::{sleep, timeout};

    /// Passes UDP on to `target`, or drops it while `cut` is set (as when the other PC sleeps)
    async fn cable(target: u16, cut: Rc<Cell<bool>>) -> u16 {
        let front = Rc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
        let port = front.local_addr().expect("addr").port();
        spawn_local(async move {
            let mut backs: HashMap<SocketAddr, Rc<UdpSocket>> = HashMap::new();
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = front.recv_from(&mut buf).await else {
                    continue;
                };
                if cut.get() {
                    continue;
                }
                if !backs.contains_key(&from) {
                    let back = Rc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
                    back.connect(("127.0.0.1", target)).await.expect("connect");
                    backs.insert(from, back.clone());
                    let (front, cut) = (front.clone(), cut.clone());
                    spawn_local(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = back.recv(&mut buf).await {
                            if !cut.get() {
                                let _ = front.send_to(&buf[..n], from).await;
                            }
                        }
                    });
                }
                let _ = backs[&from].send(&buf[..n]).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn a_silent_peer_gives_input_back_and_the_link_returns_by_itself() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let cert =
                    || Certificate::generate_self_signed(["ignored".to_owned()]).expect("cert");
                let (device, me) = (cert(), cert());
                let name = certificate_fingerprint(&me);
                let free = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
                let port = free.local_addr().expect("addr").port();
                drop(free);
                let authorized = HashMap::from([(name.clone(), "me".to_owned())]);
                let listener =
                    LanMouseListener::new(port, device, Arc::new(RwLock::new(authorized)));
                let policy = Policy::new(Access::Blocked, HashMap::from([(name, Access::Full)]));
                let _emulation = Emulation::new(
                    Some(input_emulation::Backend::Dummy),
                    listener.await.expect("listener"),
                    Arc::new(RwLock::new(policy)),
                );

                let cut = Rc::new(Cell::new(false));
                let clients = ClientManager::default();
                let handle = clients.add_client();
                clients.set_port(handle, cable(port, cut.clone()).await);
                clients.set_fix_ips(handle, vec!["127.0.0.1".parse().expect("ip")]);
                clients.activate_client(handle);
                let mut conn = LanMouseConnection::new(me, clients.clone());

                let up = async |conn: &LanMouseConnection| {
                    while !(clients.active_addr(handle).is_some() && clients.alive(handle)) {
                        conn.connect_idle().await;
                        sleep(Duration::from_millis(50)).await;
                    }
                };

                // connects without anybody crossing
                let connected = timeout(Duration::from_secs(8), up(&conn)).await;
                connected.expect("connect in the background");
                conn.send(ProtoEvent::Enter(lan_mouse_proto::Position::Top), handle)
                    .await
                    .expect("send");
                let ack = timeout(Duration::from_secs(1), conn.recv()).await;
                assert!(matches!(ack, Ok((_, ProtoEvent::Ack(_)))));

                // the other PC goes silent: input comes back without any new input
                cut.set(true);
                let leave = timeout(Duration::from_secs(6), conn.recv()).await;
                assert!(matches!(leave, Ok((_, ProtoEvent::Leave(_)))));
                assert!(clients.active_addr(handle).is_none());
                let input = conn.send(ProtoEvent::Ping, handle).await;
                assert!(matches!(input, Err(LanMouseConnectionError::NotConnected)));

                // and it is back when the other PC is
                cut.set(false);
                let back = timeout(Duration::from_secs(20), up(&conn)).await;
                back.expect("reconnect");
            })
            .await;
    }
}
