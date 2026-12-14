//! Server and client over real netcode on localhost: encrypted UDP, connect tokens, and
//! dream-net's lifecycle on top.

// CI passes -W clippy::pedantic on the command line, overriding the manifest's lint table;
// test code casts freely between widths it controls.
#![allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{test_schema, test_schema_versioned};
use dream_net::{
    ChannelId, Client, ClientConfig, ClientEvent, ClientStatus, DisconnectReason, EventTypeId,
    Failure, Key, PeerId, Schema, SendError, Server, ServerConfig, ServerEvent, TransportConfig,
    USER_DATA_BYTES,
};

const PROTOCOL: u64 = 0xD4EA_4E70_0000_0001;

/// How long a test waits for something over real sockets before failing. A wall-clock bound,
/// not a step count: a loaded CI runner may take many times longer per step than a workstation.
const DEADLINE: Duration = Duration::from_secs(20);

/// Hosts over real sockets, on the wall clock. netcode's and dream-net's timers then measure
/// the same time the sockets take to deliver, however slowly the runner steps; a fixed step of
/// simulated time would let their timeouts expire before packets that are merely late arrive.
struct World {
    key: Key,
    server: Server,
    /// The wall-clock second the server started in, or a later one.
    server_started: u64,
    clients: Vec<Client>,
    started: Instant,
    time: f64,
    server_events: Vec<ServerEvent<Vec<u8>>>,
    client_events: Vec<Vec<ClientEvent<Vec<u8>>>>,
}

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// The wall clock in whole Unix seconds: the clock netcode stamps tokens and its start floor
/// with.
fn unix_second() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Waits until the wall clock is past `second`, plus 60 ms: netcode reads `time(NULL)`, a
/// coarse clock that can lag `SystemTime` by a few milliseconds at a second boundary.
fn wait_past_second(second: u64) {
    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        if now.as_secs() > second + 1 || (now.as_secs() == second + 1 && now.subsec_millis() >= 60)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl World {
    fn new(max_clients: usize, transport: TransportConfig) -> Self {
        let key = dream_net::generate_key();
        let server = Server::new(
            ServerConfig {
                public_address: localhost(),
                bind_address: None,
                protocol_id: PROTOCOL,
                max_clients,
                transport,
            },
            &key,
            test_schema(),
            0.0,
        )
        .unwrap();
        Self {
            key,
            server,
            server_started: unix_second(),
            clients: Vec::new(),
            started: Instant::now(),
            time: 0.0,
            server_events: Vec::new(),
            client_events: Vec::new(),
        }
    }

    /// A 30-second token, as a host using the server's default maximum lifetime mints them.
    ///
    /// The server refuses a token that expires no later than its start second plus that
    /// maximum (30 s), so a 30-second token is minted only once the wall clock has left the
    /// start second: exactly what a real backend's tokens look like, rather than a longer
    /// lifetime that would pass the floor by sidestepping it.
    fn token(&self, client_id: u64) -> [u8; dream_net::CONNECT_TOKEN_BYTES] {
        wait_past_second(self.server_started);
        let address = self.server.address();
        let mut user_data = [0u8; USER_DATA_BYTES];
        user_data[..8].copy_from_slice(&client_id.to_le_bytes());
        dream_net::generate_connect_token(
            &[address],
            &[address],
            30,
            5,
            client_id,
            PROTOCOL,
            &self.key,
            &user_data,
        )
        .unwrap()
    }

    fn add_client(&mut self, schema: Schema, client_id: u64) -> usize {
        let mut client = Client::new(
            ClientConfig {
                bind_address: localhost(),
                transport: TransportConfig::default(),
            },
            schema,
            self.time,
        )
        .unwrap();
        client.connect(&self.token(client_id)).unwrap();
        self.clients.push(client);
        self.client_events.push(Vec::new());
        self.clients.len() - 1
    }

    /// Moves the hosts' clock to the wall clock.
    fn tick(&mut self) {
        self.time = self.started.elapsed().as_secs_f64();
    }

    fn step(&mut self) {
        self.tick();
        self.server.update(self.time);
        for client in &mut self.clients {
            client.update(self.time);
        }
        while let Some(event) = self.server.poll() {
            self.server_events.push(owned_server(event));
        }
        for (client, events) in self.clients.iter_mut().zip(&mut self.client_events) {
            while let Some(event) = client.poll() {
                events.push(owned_client(event));
            }
        }
        self.server.flush();
        for client in &mut self.clients {
            client.flush();
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    fn run_until(&mut self, mut done: impl FnMut(&Self) -> bool) -> bool {
        let deadline = Instant::now() + DEADLINE;
        while Instant::now() < deadline {
            if done(self) {
                return true;
            }
            self.step();
        }
        done(self)
    }

    fn connected_peer(&self) -> Option<PeerId> {
        self.server_events.iter().rev().find_map(|e| match e {
            ServerEvent::Connected { peer, .. } => Some(*peer),
            _ => None,
        })
    }
}

fn owned_server(event: ServerEvent<&[u8]>) -> ServerEvent<Vec<u8>> {
    match event {
        ServerEvent::Connected { peer, client_id } => ServerEvent::Connected { peer, client_id },
        ServerEvent::Disconnected { peer, reason } => ServerEvent::Disconnected { peer, reason },
        ServerEvent::Rejected {
            peer,
            client_id,
            failure,
        } => ServerEvent::Rejected {
            peer,
            client_id,
            failure,
        },
        ServerEvent::Message {
            peer,
            event,
            channel,
            payload,
        } => ServerEvent::Message {
            peer,
            event,
            channel,
            payload: payload.to_vec(),
        },
    }
}

fn owned_client(event: ClientEvent<&[u8]>) -> ClientEvent<Vec<u8>> {
    match event {
        ClientEvent::Connected => ClientEvent::Connected,
        ClientEvent::Disconnected { reason } => ClientEvent::Disconnected { reason },
        ClientEvent::ConnectFailed { reason, failure } => {
            ClientEvent::ConnectFailed { reason, failure }
        }
        ClientEvent::Message {
            event,
            channel,
            payload,
        } => ClientEvent::Message {
            event,
            channel,
            payload: payload.to_vec(),
        },
    }
}

fn event(name: &str) -> EventTypeId {
    test_schema().event_id(name).unwrap()
}

#[test]
fn connect_exchange_and_disconnect() {
    let mut world = World::new(4, TransportConfig::default());
    let c = world.add_client(test_schema(), 42);
    assert_eq!(world.clients[c].status(), ClientStatus::Connecting);
    assert_eq!(
        world.clients[c].send(event("Chat"), b"early"),
        Err(SendError::NotConnected)
    );
    assert!(world.run_until(
        |w| w.connected_peer().is_some() && w.clients[c].status() == ClientStatus::Connected
    ));
    let peer = world.connected_peer().unwrap();
    assert_eq!(world.server.client_id(peer), Some(42));
    assert_eq!(
        world.server.client_user_data(peer).unwrap()[..8],
        42u64.to_le_bytes()
    );
    assert_eq!(world.client_events[c], vec![ClientEvent::Connected]);

    world.clients[c]
        .send(event("Chat"), b"hello server")
        .unwrap();
    world.clients[c].send(event("Move"), &[7; 12]).unwrap();
    world
        .server
        .send(peer, event("Spawn"), b"hello client")
        .unwrap();
    assert_eq!(world.server.broadcast(event("Ping"), b"").unwrap(), 0);
    assert!(world.run_until(|w| {
        w.server_events
            .iter()
            .filter(|e| matches!(e, ServerEvent::Message { .. }))
            .count()
            == 2
            && w.client_events[c].len() == 3
    }));
    let messages: Vec<_> = world
        .server_events
        .iter()
        .filter(|e| matches!(e, ServerEvent::Message { .. }))
        .cloned()
        .collect();
    assert!(messages.contains(&ServerEvent::Message {
        peer,
        event: event("Chat"),
        channel: ChannelId(0),
        payload: b"hello server".to_vec(),
    }));
    assert!(messages.contains(&ServerEvent::Message {
        peer,
        event: event("Move"),
        channel: ChannelId(1),
        payload: vec![7; 12],
    }));
    assert!(world.client_events[c].contains(&ClientEvent::Message {
        event: event("Spawn"),
        channel: ChannelId(0),
        payload: b"hello client".to_vec(),
    }));
    assert!(world.server.stats(peer).is_some());
    assert!(world.server.memory_usage().total() > 0);

    world.clients[c].disconnect();
    assert!(
        world.run_until(|w| w.server_events.contains(&ServerEvent::Disconnected {
            peer,
            reason: DisconnectReason::Remote
        }))
    );
    assert_eq!(
        world.server.send(peer, event("Chat"), b"gone"),
        Err(SendError::UnknownPeer(peer))
    );
    world.step();
    assert_eq!(
        world.client_events[c].last(),
        Some(&ClientEvent::Disconnected {
            reason: DisconnectReason::Requested
        })
    );
}

#[test]
fn schema_mismatch_is_rejected_on_both_ends() {
    let mut world = World::new(4, TransportConfig::default());
    let theirs = test_schema_versioned(9);
    let c = world.add_client(theirs.clone(), 7);
    assert!(world.run_until(|w| !w.server_events.is_empty() && !w.client_events[c].is_empty()));
    let ours = test_schema().fingerprint();
    assert!(matches!(
        world.server_events[0],
        ServerEvent::Rejected {
            client_id: 7,
            failure: Failure::SchemaMismatch { local, remote },
            ..
        } if local == ours && remote == theirs.fingerprint()
    ));
    assert_eq!(
        world.client_events[c][0],
        ClientEvent::ConnectFailed {
            reason: DisconnectReason::SchemaMismatch,
            failure: Some(Failure::SchemaMismatch {
                local: theirs.fingerprint(),
                remote: ours
            })
        }
    );
    assert_eq!(world.server.num_connected(), 0);
    assert_eq!(world.clients[c].status(), ClientStatus::Disconnected);
}

/// The race behind the previous test: the client reads the server's hello and fails before the
/// server has read the client's. Had the client disconnected at once, its disconnect would
/// reach the server with its hello, and netcode, freeing the slot, would discard the hello
/// unread: the server would report nothing. The client lingers instead.
#[test]
fn a_mismatched_client_lingers_until_the_server_reads_its_hello() {
    let mut world = World::new(4, TransportConfig::default());
    let theirs = test_schema_versioned(9);
    let c = world.add_client(theirs.clone(), 7);
    // until netcode connects the client: the server holds its slot and has sent its hello. The
    // client may already have read that hello and failed within the same update; either way the
    // server, updated before the client in each step, has read nothing the client's connection
    // sent
    assert!(world.run_until(|w| w.clients[c].status() != ClientStatus::Connecting));
    assert_eq!(world.server_events, []);

    // only the client runs now: it reads the server's hello, fails, and keeps sending its own
    let deadline = Instant::now() + DEADLINE;
    while world.client_events[c].is_empty() {
        assert!(
            Instant::now() < deadline,
            "the client never saw the server's hello"
        );
        std::thread::sleep(Duration::from_millis(1));
        world.tick();
        world.clients[c].update(world.time);
        while let Some(event) = world.clients[c].poll() {
            world.client_events[c].push(owned_client(event));
        }
        world.clients[c].flush();
    }
    assert!(matches!(
        world.client_events[c][0],
        ClientEvent::ConnectFailed {
            reason: DisconnectReason::SchemaMismatch,
            ..
        }
    ));
    assert_eq!(world.clients[c].status(), ClientStatus::Disconnected);
    assert_eq!(world.clients[c].server_address(), None);
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(2));
        world.tick();
        world.clients[c].update(world.time);
        world.clients[c].flush();
    }
    assert!(world.client_events[c].len() == 1 && world.clients[c].poll().is_none());

    // the server's next update reads the client's hello, and no disconnect with it
    std::thread::sleep(Duration::from_millis(20));
    world.tick();
    world.server.update(world.time);
    while let Some(event) = world.server.poll() {
        world.server_events.push(owned_server(event));
    }
    let ours = test_schema().fingerprint();
    assert!(
        matches!(
            world.server_events.as_slice(),
            [ServerEvent::Rejected {
                client_id: 7,
                failure: Failure::SchemaMismatch { local, remote },
                ..
            }] if *local == ours && *remote == theirs.fingerprint()
        ),
        "{:?}",
        world.server_events
    );
}

#[test]
fn server_disconnect_reaches_the_client() {
    let mut world = World::new(4, TransportConfig::default());
    let c = world.add_client(test_schema(), 1);
    assert!(world.run_until(|w| w.connected_peer().is_some()));
    let peer = world.connected_peer().unwrap();
    world.server.disconnect(peer);
    world.step();
    assert!(world.server_events.contains(&ServerEvent::Disconnected {
        peer,
        reason: DisconnectReason::Requested
    }));
    assert!(
        world.run_until(|w| w.client_events[c].contains(&ClientEvent::Disconnected {
            reason: DisconnectReason::Remote
        }))
    );
}

#[test]
fn a_reused_slot_never_answers_to_the_old_handle() {
    let mut world = World::new(1, TransportConfig::default());
    let first = world.add_client(test_schema(), 1);
    assert!(world.run_until(|w| w.connected_peer().is_some()));
    let old = world.connected_peer().unwrap();
    world.clients[first].disconnect();
    assert!(world.run_until(|w| w.server.num_connected() == 0));
    world.server_events.clear();
    world.add_client(test_schema(), 2);
    assert!(world.run_until(|w| w.connected_peer().is_some()));
    let new = world.connected_peer().unwrap();
    assert_eq!(old.slot(), new.slot());
    assert_ne!(old, new);
    assert_eq!(world.server.client_id(old), None);
    assert_eq!(
        world.server.send(old, event("Chat"), b"x"),
        Err(SendError::UnknownPeer(old))
    );
    world.server.send(new, event("Chat"), b"x").unwrap();
}

#[test]
fn a_full_server_denies() {
    let mut world = World::new(1, TransportConfig::default());
    world.add_client(test_schema(), 1);
    assert!(world.run_until(|w| w.connected_peer().is_some()));
    let second = world.add_client(test_schema(), 2);
    assert!(world.run_until(|w| !w.client_events[second].is_empty()));
    assert_eq!(
        world.client_events[second][0],
        ClientEvent::ConnectFailed {
            reason: DisconnectReason::Denied,
            failure: None
        }
    );
}

#[test]
fn an_invalid_token_fails_authentication() {
    let mut world = World::new(1, TransportConfig::default());
    let mut client = Client::new(
        ClientConfig {
            bind_address: localhost(),
            transport: TransportConfig::default(),
        },
        test_schema(),
        0.0,
    )
    .unwrap();
    assert!(
        client
            .connect(&[0u8; dream_net::CONNECT_TOKEN_BYTES])
            .is_err()
    );
    assert_eq!(
        client.poll(),
        Some(ClientEvent::ConnectFailed {
            reason: DisconnectReason::Authentication,
            failure: None
        })
    );
    world.step();
}

#[test]
fn a_peer_that_never_says_hello_is_rejected() {
    let mut world = World::new(
        2,
        TransportConfig {
            handshake_timeout: 0.5,
            ..TransportConfig::default()
        },
    );
    // a bare netcode client authenticates but never speaks dream-net
    let mut raw = dream_net::native::netcode::Client::new(localhost(), 0.0).unwrap();
    raw.connect(&world.token(99)).unwrap();
    let mut rejected = false;
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        raw.update(world.time);
        world.step();
        if world.server_events.iter().any(|e| {
            matches!(
                e,
                ServerEvent::Rejected {
                    client_id: 99,
                    failure: Failure::HandshakeTimeout,
                    ..
                }
            )
        }) {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "{:?}", world.server_events);
    assert_eq!(world.server.num_connected(), 0);
}

#[test]
fn poll_into_reports_small_buffers_without_consuming() {
    let mut world = World::new(1, TransportConfig::default());
    let c = world.add_client(test_schema(), 1);
    assert!(world.run_until(
        |w| w.connected_peer().is_some() && w.clients[c].status() == ClientStatus::Connected
    ));
    world.clients[c].send(event("Chat"), &[9; 100]).unwrap();
    // step without the harness draining the server
    let mut buffer = [0u8; 10];
    let mut big = [0u8; 256];
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        world.tick();
        world.server.update(world.time);
        world.clients[c].update(world.time);
        world.clients[c].flush();
        world.server.flush();
        if let Err(dream_net::BufferTooSmall { needed }) = world.server.poll_into(&mut buffer) {
            assert_eq!(needed, 100);
            let got = world.server.poll_into(&mut big).unwrap().unwrap();
            assert!(matches!(got, ServerEvent::Message { payload: 100, .. }));
            assert_eq!(big[..100], [9; 100]);
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("the event never arrived");
}

/// Where `Connected` sits among a host's records, and where the first message does.
fn connected_and_first_message<T>(
    records: &[T],
    is_connected: impl Fn(&T) -> bool,
    is_message: impl Fn(&T) -> bool,
) -> (usize, usize) {
    let connected = records.iter().position(is_connected).expect("no Connected");
    let message = records.iter().position(is_message).expect("no message");
    (connected, message)
}

#[test]
fn the_server_announces_a_peer_before_its_first_event() {
    // The client's first packet carries its hello and an event together, as it does when the
    // hello-only packet before it is lost.
    let mut world = World::new(1, TransportConfig::default());
    let c = world.add_client(test_schema(), 5);
    let mut sent = false;
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        world.tick();
        world.server.update(world.time);
        world.clients[c].update(world.time);
        while let Some(event) = world.server.poll() {
            world.server_events.push(owned_server(event));
        }
        while let Some(event) = world.clients[c].poll() {
            world.client_events[c].push(owned_client(event));
        }
        if !sent && world.clients[c].status() == ClientStatus::Connected {
            world.clients[c].send(event("Chat"), b"first").unwrap();
            sent = true;
        }
        world.server.flush();
        if sent {
            world.clients[c].flush();
        }
        if world
            .server_events
            .iter()
            .any(|e| matches!(e, ServerEvent::Message { .. }))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let (connected, message) = connected_and_first_message(
        &world.server_events,
        |e| matches!(e, ServerEvent::Connected { .. }),
        |e| matches!(e, ServerEvent::Message { .. }),
    );
    assert!(connected < message, "{:?}", world.server_events);
}

#[test]
fn the_client_reports_connected_before_the_servers_first_event() {
    // The server's first packet the client reads carries its hello and an event together, as
    // it does when the hello-only packet before it is lost.
    let mut world = World::new(1, TransportConfig::default());
    let c = world.add_client(test_schema(), 6);
    // netcode connects without the server flushing, so the client's connection starts
    // before any server hello exists
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        world.tick();
        world.server.update(world.time);
        world.clients[c].update(world.time);
        world.clients[c].flush();
        if world.clients[c].status() == ClientStatus::Handshaking {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(world.clients[c].status(), ClientStatus::Handshaking);
    let mut peer = None;
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        world.tick();
        world.server.update(world.time);
        while let Some(event) = world.server.poll() {
            if let ServerEvent::Connected { peer: p, .. } = event {
                peer = Some(p);
            }
        }
        if let Some(peer) = peer {
            world.server.send(peer, event("Spawn"), b"first").unwrap();
            world.server.flush();
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(peer.is_some(), "the server never connected the client");
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
        world.tick();
        world.clients[c].update(world.time);
        while let Some(event) = world.clients[c].poll() {
            world.client_events[c].push(owned_client(event));
        }
        if world.client_events[c]
            .iter()
            .any(|e| matches!(e, ClientEvent::Message { .. }))
        {
            break;
        }
    }
    let (connected, message) = connected_and_first_message(
        &world.client_events[c],
        |e| *e == ClientEvent::Connected,
        |e| matches!(e, ClientEvent::Message { .. }),
    );
    assert!(connected < message, "{:?}", world.client_events[c]);
}

#[test]
fn the_client_reports_stats_through_the_handshake() {
    let mut world = World::new(1, TransportConfig::default());
    let c = world.add_client(test_schema(), 7);
    assert_eq!(world.clients[c].status(), ClientStatus::Connecting);
    assert_eq!(world.clients[c].stats(), None);
    assert_eq!(world.clients[c].counters(), None);
    // the server never flushes, so no hello reaches the client and it stays handshaking
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        world.tick();
        world.server.update(world.time);
        world.clients[c].update(world.time);
        world.clients[c].flush();
        if world.clients[c].status() == ClientStatus::Handshaking {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(world.clients[c].status(), ClientStatus::Handshaking);
    assert!(world.clients[c].stats().is_some());
    let counters = world.clients[c]
        .counters()
        .expect("counters while handshaking");
    assert!(counters.packets_sent > 0, "the hello was not counted");

    world.clients[c].disconnect();
    assert_eq!(world.clients[c].stats(), None);
    assert_eq!(world.clients[c].counters(), None);
}
