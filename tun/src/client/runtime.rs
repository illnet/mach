use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use log::{debug, error, info, warn};
use net::mc::{
    HandshakeC2s, HandshakeNextState, PacketDecode, PacketDecoder, StatusRequestC2s,
    StatusResponseS2c, encode_packet,
};
use serde::Deserialize;

use super::config::{
    MiniTunConfig, TunConfig, ensure_parent_dir, load_config, resolve_endpoint,
    resolve_endpoint_all,
};
use crate::{AgentHello, ControlMessage, Intent, ServerMsg};

async fn read_server_msg(
    conn: &mut net::sock::LureConnection,
    buf: &mut Vec<u8>,
    read_buf: &mut Vec<u8>,
) -> anyhow::Result<ServerMsg> {
    loop {
        if let Some((msg, consumed)) = crate::decode_server_msg(buf)? {
            buf.drain(..consumed);
            return Ok(msg);
        }
        // `read_server_msg` is used inside `tokio::select!`; a canceled read can drop the
        // buffer after `mem::take`, so restore capacity before the next socket read.
        if read_buf.is_empty() {
            read_buf.resize(1024, 0);
        }
        let (n, next) = conn.read_chunk(std::mem::take(read_buf)).await?;
        *read_buf = next;
        if n == 0 {
            anyhow::bail!("server closed connection");
        }
        buf.extend_from_slice(&read_buf[..n]);
    }
}

async fn send_agent_hello(
    conn: &mut net::sock::LureConnection,
    hello: AgentHello,
) -> anyhow::Result<()> {
    let mut buf = Vec::new();
    crate::encode_agent_hello(&hello, &mut buf)?;
    conn.write_all(buf).await?;
    Ok(())
}

async fn send_health_beacon(ingress: SocketAddr, config: &TunConfig) -> anyhow::Result<()> {
    let mut beacon = crate::connect_agent(ingress).await?;
    tune_socket(&beacon);

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let hmac = crate::compute_agent_hmac(
        &config.secret,
        &config.key_id,
        timestamp,
        Intent::Beacon,
        None,
        None,
        0,
        None,
    );

    send_agent_hello(
        &mut beacon,
        AgentHello {
            version: crate::V5_VERSION,
            intent: Intent::Beacon,
            key_id: config.key_id,
            timestamp,
            hmac,
            session: None,
            forward: None,
            query: None,
        },
    )
    .await?;

    let mut buf = Vec::new();
    let mut read_buf = vec![0u8; 1024];
    let ack = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        read_server_msg(&mut beacon, &mut buf, &mut read_buf),
    )
    .await
    .context("timed out waiting for beacon ack")??;

    match ack {
        ServerMsg::ForwardAck(token) if token == hmac => {
            beacon.shutdown().await?;
            Ok(())
        }
        ServerMsg::ForwardAck(_) => anyhow::bail!("beacon ack token mismatch"),
        other => anyhow::bail!("unexpected beacon ack message: {other:?}"),
    }
}

fn spawn_backend_task<F>(future: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + 'static,
{
    match net::sock::backend_kind() {
        net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
            tokio::task::spawn_local(future)
        }
        net::sock::BackendKind::Uring => net::sock::uring::spawn(future),
    }
}

fn spawn_health_beacon_probe(
    ingress: SocketAddr,
    config: TunConfig,
) -> tokio::sync::oneshot::Receiver<anyhow::Result<()>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    spawn_backend_task(async move {
        let result = send_health_beacon(ingress, &config).await;
        let _ = tx.send(result);
    });
    rx
}

fn tune_socket(conn: &net::sock::LureConnection) {
    if std::env::var("NO_NODELAY").is_ok() {
        return;
    }

    let nodelay_result = conn.set_nodelay(true);
    if let Err(err) = nodelay_result {
        debug!("failed to enable TCP_NODELAY: {err}");
    }
}

// =============================================================================
// Shared State
// =============================================================================

struct SharedState {
    config: Arc<tokio::sync::RwLock<MiniTunConfig>>,
    session_slots: Arc<tokio::sync::Semaphore>,
    control_tx: tokio::sync::RwLock<
        HashMap<([u8; 8], SocketAddr), tokio::sync::mpsc::Sender<ControlMessage>>,
    >,
}

struct BackendReport {
    key_id: [u8; 8],
    edge: SocketAddr,
    session: [u8; 32],
    ok: bool,
    error: Option<String>,
}

impl BackendReport {
    fn ready(key_id: [u8; 8], edge: SocketAddr, session: [u8; 32]) -> Self {
        Self {
            key_id,
            edge,
            session,
            ok: true,
            error: None,
        }
    }

    fn failed(
        key_id: [u8; 8],
        edge: SocketAddr,
        session: [u8; 32],
        error: impl Into<String>,
    ) -> Self {
        Self {
            key_id,
            edge,
            session,
            ok: false,
            error: Some(error.into()),
        }
    }
}

impl SharedState {
    async fn report_backend(&self, report: BackendReport) {
        let sender = self
            .control_tx
            .read()
            .await
            .get(&(report.key_id, report.edge))
            .cloned();
        let Some(sender) = sender else {
            warn!(
                "cannot report backend_ready (no active control channel): \
                 key_id={} edge={} session={:02x} ok={}",
                hex::encode(report.key_id),
                report.edge,
                report.session[0],
                report.ok
            );
            return;
        };
        let msg = ControlMessage::BackendReady {
            id: hex::encode(report.session),
            ok: report.ok,
            error: report.error,
        };
        if tokio::time::timeout(Duration::from_secs(1), sender.send(msg))
            .await
            .is_err()
        {
            warn!(
                "failed to enqueue backend_ready on control channel: \
                 key_id={} edge={} session={:02x}",
                hex::encode(report.key_id),
                report.edge,
                report.session[0]
            );
        }
    }
}

const MAX_CONCURRENT_TUNNEL_SESSIONS: usize = 1000;
const MAX_SEEN_OFFERS: usize = 10_000;
const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(250);
const HEALTHY_CONNECTION_THRESHOLD: Duration = Duration::from_secs(2);
const HEALTH_BEACON_INTERVAL: Duration = Duration::from_secs(15);
const HEALTH_BEACON_WARN_EVERY: u8 = 3;
const HEALTH_BEACON_RECONNECT_AFTER: u8 = 2;

#[derive(Deserialize)]
struct TunmasterOffer {
    id: String,
    key_id: String,
    edge: SocketAddr,
    target: SocketAddr,
    client_addr: Option<SocketAddr>,
    expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SseEvent {
    event: Option<String>,
    data: String,
}

#[derive(Debug, Default)]
struct SseParser {
    event: Option<String>,
    data_lines: Vec<String>,
}

impl SseParser {
    fn feed_line(&mut self, line: &[u8]) -> Result<Option<SseEvent>, std::str::Utf8Error> {
        if line.is_empty() {
            let event = self.event.take();
            if self.data_lines.is_empty() {
                return Ok(None);
            }
            let data = std::mem::take(&mut self.data_lines).join("\n");
            return Ok(Some(SseEvent { event, data }));
        }
        if line.starts_with(b":") {
            return Ok(None);
        }
        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                let raw_val = &line[colon + 1..];
                let val = raw_val.strip_prefix(b" ").unwrap_or(raw_val);
                (&line[..colon], val)
            }
            None => (line, &[][..]),
        };
        match field {
            b"event" => {
                self.event = Some(std::str::from_utf8(value)?.to_owned());
            }
            b"data" => {
                self.data_lines.push(std::str::from_utf8(value)?.to_owned());
            }
            _ => {}
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferDedupResult {
    Accepted,
    Duplicate,
    CapacityExceeded,
}

fn record_seen_offer(
    seen: &mut HashMap<[u8; 32], u64>,
    session: [u8; 32],
    expires_at: u64,
    now: u64,
) -> OfferDedupResult {
    if seen.get(&session).is_some_and(|exp| *exp > now) {
        return OfferDedupResult::Duplicate;
    }
    if seen.len() >= MAX_SEEN_OFFERS {
        seen.retain(|_, exp| *exp > now);
        if seen.len() >= MAX_SEEN_OFFERS {
            return OfferDedupResult::CapacityExceeded;
        }
    }
    seen.insert(session, expires_at);
    OfferDedupResult::Accepted
}

fn matches_any_resolved_addr(edge: SocketAddr, resolved: &[SocketAddr]) -> bool {
    resolved.contains(&edge)
}

async fn endpoint_matches_edge(endpoints: &[String], edge: SocketAddr) -> bool {
    for endpoint in endpoints {
        if resolve_endpoint_all(endpoint)
            .await
            .is_ok_and(|addrs| matches_any_resolved_addr(edge, &addrs))
        {
            return true;
        }
    }
    false
}

fn unix_millis() -> anyhow::Result<u64> {
    Ok(u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?)
}

async fn consume_offer(
    offer: TunmasterOffer,
    config: &TunConfig,
    shared: &Arc<SharedState>,
    seen: &mut HashMap<[u8; 32], u64>,
) -> anyhow::Result<()> {
    let now = unix_millis()?;
    if offer.key_id != config.label || offer.expires_at <= now {
        return Ok(());
    }
    if offer.expires_at > now.saturating_add(30_000) {
        return Ok(());
    }
    if !endpoint_matches_edge(&config.endpoints, offer.edge).await {
        warn!(
            "ignoring tunmaster offer for {}: unconfigured Mach edge {}",
            config.label, offer.edge
        );
        return Ok(());
    }
    let bytes = hex::decode(&offer.id)?;
    let session: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid offer id"))?;
    match record_seen_offer(seen, session, offer.expires_at, now) {
        OfferDedupResult::Accepted => {}
        OfferDedupResult::Duplicate => return Ok(()),
        OfferDedupResult::CapacityExceeded => {
            anyhow::bail!("too many outstanding Tunmaster offer IDs");
        }
    }
    let config = config.clone();
    let shared = Arc::clone(shared);
    spawn_backend_task(async move {
        if let Err(err) = handle_session(
            shared,
            offer.edge,
            config,
            session,
            offer.client_addr,
            Some(offer.target),
        )
        .await
        {
            error!("tunmaster session failed: {err}");
        }
    });
    Ok(())
}

async fn listen_tunmaster_once(
    url: &str,
    config: &TunConfig,
    shared: &Arc<SharedState>,
    seen: &mut HashMap<[u8; 32], u64>,
    connected: &mut bool,
) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .build()?;
    let url = format!("{}/v1/offers", url.trim_end_matches('/'));
    let credential = format!("{}:{}", config.label, hex::encode(config.secret));
    let mut response = client
        .get(url)
        .bearer_auth(credential)
        .send()
        .await?
        .error_for_status()?;
    *connected = true;
    let mut pending = Vec::new();
    let mut parser = SseParser::default();
    while let Some(chunk) = response.chunk().await? {
        pending.extend_from_slice(&chunk);
        if pending.len() > 64 * 1024 {
            anyhow::bail!("tunmaster SSE event exceeded 64 KiB");
        }
        while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
            let mut line: Vec<u8> = pending.drain(..=index).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            match parser.feed_line(&line) {
                Ok(Some(sse)) if sse.event.as_deref() == Some("offer") => {
                    match serde_json::from_str::<TunmasterOffer>(&sse.data) {
                        Ok(offer) => {
                            if let Err(err) = consume_offer(offer, config, shared, seen).await {
                                warn!("ignoring tunmaster offer for {}: {err}", config.label);
                            }
                        }
                        Err(err) => {
                            warn!(
                                "ignoring malformed tunmaster offer JSON for {}: {err}",
                                config.label
                            );
                        }
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(err) => {
                    warn!("ignoring non-UTF-8 SSE line for {}: {err}", config.label);
                }
            }
        }
    }
    anyhow::bail!("tunmaster SSE stream closed")
}

struct StatusQueryRequest<'a> {
    target: SocketAddr,
    protocol_version: i32,
    host: &'a str,
    port: u16,
    client_addr: Option<SocketAddr>,
    proxy_protocol: bool,
}

async fn fetch_mc_status(req: &StatusQueryRequest<'_>) -> anyhow::Result<String> {
    let mut conn = net::sock::LureConnection::connect(req.target).await?;
    tune_socket(&conn);
    if req.proxy_protocol {
        let client_addr = req
            .client_addr
            .context("missing client address for PROXY header")?;
        let header = build_proxy_protocol_v2_header(client_addr, req.target)?;
        conn.write_all(header).await?;
    }
    let handshake = HandshakeC2s {
        protocol_version: net::mc::VarInt(req.protocol_version),
        server_address: net::mc::BoundedStr(req.host),
        server_port: net::mc::BEu16(req.port),
        next_state: HandshakeNextState::Status,
    };
    let mut bytes = Vec::new();
    encode_packet(&mut bytes, &handshake)?;
    encode_packet(&mut bytes, &StatusRequestC2s)?;
    conn.write_all(bytes).await?;

    let mut decoder = PacketDecoder::new();
    let mut buffer = vec![0u8; 4096];
    loop {
        let (size, next) = conn.read_chunk(buffer).await?;
        buffer = next;
        if size == 0 {
            anyhow::bail!("backend closed before status response");
        }
        decoder.queue_slice(&buffer[..size]);
        if let Some(packet) = decoder.try_next_packet()? {
            if packet.id != StatusResponseS2c::ID {
                anyhow::bail!("unexpected backend status packet id {}", packet.id);
            }
            let mut body = packet.body.as_slice();
            return Ok(StatusResponseS2c::decode_body(&mut body)?.json.0.to_owned());
        }
    }
}

async fn query_status(
    shared: &SharedState,
    req: &StatusQueryRequest<'_>,
) -> anyhow::Result<String> {
    {
        let cfg = shared.config.read().await;
        if cfg.strict {
            let target_str = req.target.to_string();
            if !cfg.map.values().any(|value| value == &target_str) {
                anyhow::bail!("strict mode rejected status target");
            }
        }
    }
    fetch_mc_status(req).await
}

fn encode_control_message(msg: &ControlMessage) -> anyhow::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    Ok(bytes)
}

async fn control_once(
    edge: SocketAddr,
    config: &TunConfig,
    shared: &Arc<SharedState>,
    connected: &mut bool,
) -> anyhow::Result<()> {
    let mut conn = crate::connect_agent(edge).await?;
    tune_socket(&conn);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let hmac = crate::compute_agent_hmac(
        &config.secret,
        &config.key_id,
        timestamp,
        Intent::Control,
        None,
        None,
        0,
        None,
    );
    send_agent_hello(
        &mut conn,
        AgentHello {
            version: crate::VERSION,
            intent: Intent::Control,
            key_id: config.key_id,
            timestamp,
            hmac,
            session: None,
            forward: None,
            query: None,
        },
    )
    .await?;
    let mut hello_buf = Vec::new();
    let mut read_buf = vec![0; 1024];
    match tokio::time::timeout(
        Duration::from_secs(5),
        read_server_msg(&mut conn, &mut hello_buf, &mut read_buf),
    )
    .await??
    {
        ServerMsg::ForwardAck(token) if token == hmac => {}
        _ => anyhow::bail!("unexpected edge control registration ack"),
    }
    *connected = true;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ControlMessage>(256);
    shared
        .control_tx
        .write()
        .await
        .insert((config.key_id, edge), tx.clone());
    let result: anyhow::Result<()> = async {
        let mut pending = hello_buf;
        let mut heartbeat = tokio::time::interval(Duration::from_secs(10));
        loop {
            while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = pending.drain(..=index).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.is_empty() {
                    continue;
                }
                let msg: ControlMessage = match serde_json::from_slice(&line) {
                    Ok(msg) => msg,
                    Err(err) => {
                        warn!("ignoring invalid control message from {edge}: {err}");
                        continue;
                    }
                };
                match msg {
                    ControlMessage::Status {
                        id,
                        host,
                        target,
                        port,
                        protocol_version,
                        client_addr,
                        proxy_protocol,
                    } => {
                        let tx = tx.clone();
                        let shared = Arc::clone(shared);
                        spawn_backend_task(async move {
                            let Ok(_permit) = shared.session_slots.clone().try_acquire_owned()
                            else {
                                let response = ControlMessage::StatusResult {
                                    id,
                                    ok: false,
                                    json: None,
                                    error: Some("agent session limit exceeded".to_owned()),
                                };
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(1), tx.send(response))
                                        .await;
                                return;
                            };
                            let req = StatusQueryRequest {
                                target,
                                protocol_version,
                                host: &host,
                                port,
                                client_addr,
                                proxy_protocol,
                            };
                            let result = tokio::time::timeout(
                                Duration::from_secs(8),
                                query_status(&shared, &req),
                            )
                            .await;
                            let response = match result {
                                Ok(Ok(json)) => ControlMessage::StatusResult {
                                    id,
                                    ok: true,
                                    json: Some(json),
                                    error: None,
                                },
                                Ok(Err(err)) => ControlMessage::StatusResult {
                                    id,
                                    ok: false,
                                    json: None,
                                    error: Some(err.to_string()),
                                },
                                Err(_) => ControlMessage::StatusResult {
                                    id,
                                    ok: false,
                                    json: None,
                                    error: Some("backend status timeout".to_owned()),
                                },
                            };
                            let _ = tokio::time::timeout(Duration::from_secs(1), tx.send(response))
                                .await;
                        });
                    }
                    ControlMessage::Close => return Ok(()),
                    ControlMessage::Heartbeat
                    | ControlMessage::StatusResult { .. }
                    | ControlMessage::BackendReady { .. } => {}
                }
            }
            if pending.len() > 64 * 1024 {
                anyhow::bail!("edge control frame exceeded 64 KiB");
            }
            let read = conn.read_chunk(vec![0; 4096]);
            tokio::select! {
                message = rx.recv() => {
                    let Some(message) = message else {
                        anyhow::bail!("control sender closed");
                    };
                    conn.write_all(encode_control_message(&message)?).await?;
                }
                incoming = read => {
                    let (size, buffer) = incoming?;
                    if size == 0 {
                        anyhow::bail!("edge closed control connection");
                    }
                    pending.extend_from_slice(&buffer[..size]);
                }
                _ = heartbeat.tick() => {
                    conn.write_all(encode_control_message(&ControlMessage::Heartbeat)?).await?;
                }
            }
        }
    }
    .await;
    {
        let mut map = shared.control_tx.write().await;
        if map
            .get(&(config.key_id, edge))
            .is_some_and(|active| active.same_channel(&tx))
        {
            map.remove(&(config.key_id, edge));
        }
    }
    result
}

async fn run_tunmaster(url: String, config: TunConfig, shared: Arc<SharedState>) {
    struct ControlTasks(Vec<tokio::task::JoinHandle<()>>);
    impl Drop for ControlTasks {
        fn drop(&mut self) {
            for task in &self.0 {
                task.abort();
            }
        }
    }
    let mut control_tasks = ControlTasks(Vec::new());
    for endpoint in &config.endpoints {
        let endpoint = endpoint.clone();
        let config = config.clone();
        let shared = Arc::clone(&shared);
        control_tasks.0.push(spawn_backend_task(async move {
            let mut delay = {
                let max_delay = shared.config.read().await.reconnect.as_duration();
                initial_reconnect_delay(max_delay)
            };
            loop {
                let max_delay = shared.config.read().await.reconnect.as_duration();
                delay = delay.min(max_delay);
                let started = tokio::time::Instant::now();
                let mut connected = false;
                let reset_backoff = match resolve_endpoint(&endpoint).await {
                    Ok(edge) => match control_once(edge, &config, &shared, &mut connected).await {
                        Ok(()) => true,
                        Err(err) => {
                            warn!("edge control disconnected: edge={edge} err={err}");
                            connected && started.elapsed() >= HEALTHY_CONNECTION_THRESHOLD
                        }
                    },
                    Err(err) => {
                        warn!("cannot resolve control edge {endpoint}: {err}");
                        false
                    }
                };
                if reset_backoff {
                    delay = initial_reconnect_delay(max_delay);
                }
                tokio::time::sleep(delay).await;
                delay = next_reconnect_delay(delay, max_delay);
            }
        }));
    }
    let mut seen = HashMap::new();
    let mut delay = {
        let max_delay = shared.config.read().await.reconnect.as_duration();
        initial_reconnect_delay(max_delay)
    };
    loop {
        let max_delay = shared.config.read().await.reconnect.as_duration();
        delay = delay.min(max_delay);
        let started = tokio::time::Instant::now();
        let mut connected = false;
        let reset_backoff =
            match listen_tunmaster_once(&url, &config, &shared, &mut seen, &mut connected).await {
                Ok(()) => true,
                Err(err) => {
                    warn!(
                        "tunmaster subscription disconnected for {}: {err}",
                        config.label
                    );
                    connected && started.elapsed() >= HEALTHY_CONNECTION_THRESHOLD
                }
            };
        if reset_backoff {
            delay = initial_reconnect_delay(max_delay);
        }
        tokio::time::sleep(delay).await;
        delay = next_reconnect_delay(delay, max_delay);
    }
}

fn initial_reconnect_delay(max_delay: std::time::Duration) -> std::time::Duration {
    INITIAL_RECONNECT_BACKOFF.min(max_delay)
}

fn next_reconnect_delay(
    current: std::time::Duration,
    max_delay: std::time::Duration,
) -> std::time::Duration {
    current.saturating_mul(2).min(max_delay)
}

// =============================================================================
// Session and Tunnel Handling
// =============================================================================

/// Build a minimal PROXY protocol v2 binary header with source and target addresses.
/// No TLV extensions — just the proxy address block.
fn build_proxy_protocol_v2_header(
    client_addr: SocketAddr,
    target_addr: SocketAddr,
) -> anyhow::Result<Vec<u8>> {
    let (family, address) = match (client_addr, target_addr) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            (net::ha::Family::Inet, net::ha::AddressInfo::Ipv4(src, dst))
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            (net::ha::Family::Inet6, net::ha::AddressInfo::Ipv6(src, dst))
        }
        (src, dst) => {
            anyhow::bail!("cannot build PPv2 header for mixed families: src={src} dst={dst}")
        }
    };
    let header = net::ha::Header {
        command: net::ha::Command::Proxy,
        family,
        protocol: net::ha::Protocol::Stream,
        address,
        tlvs: vec![],
    };
    header.serialize().context("PPv2 serialize failed")
}

async fn handle_session(
    shared: Arc<SharedState>,
    ingress: SocketAddr,
    config: TunConfig,
    session: [u8; 32],
    client_addr: Option<SocketAddr>, // v4: real client IP for PPv2
    target_override: Option<SocketAddr>, // v4: skip TargetAddr round-trip
) -> anyhow::Result<()> {
    let session_prefix = format!("{:02x}", session[0]);
    let _permit = match shared.session_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            warn!(
                "dropping session offer: session={session_prefix} \
                 active_session_limit={MAX_CONCURRENT_TUNNEL_SESSIONS}"
            );
            shared
                .report_backend(BackendReport::failed(
                    config.key_id,
                    ingress,
                    session,
                    "agent session limit exceeded",
                ))
                .await;
            return Ok(());
        }
    };
    let connect_version = if target_override.is_some() {
        crate::V5_VERSION
    } else {
        crate::V3_VERSION
    };
    info!(
        "session forwarded: key_id={} session={session_prefix} (connecting back to edge, wire_version={})",
        config.label, connect_version
    );
    let mut agent_conn = crate::connect_agent(ingress).await?;
    tune_socket(&agent_conn);

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    let hmac = crate::compute_agent_hmac(
        &config.secret,
        &config.key_id,
        timestamp,
        Intent::Connect,
        Some(&session),
        None,
        0,
        None,
    );

    send_agent_hello(
        &mut agent_conn,
        AgentHello {
            version: connect_version,
            intent: Intent::Connect,
            key_id: config.key_id,
            timestamp,
            hmac,
            session: Some(session),
            forward: None,
            query: None,
        },
    )
    .await?;

    let mut buf = Vec::new();
    let mut read_buf = vec![0u8; 1024];
    let target = if let Some(override_addr) = target_override {
        // v4: target was included in ForwardRequestV4; skip the TargetAddr round-trip
        override_addr
    } else {
        loop {
            match read_server_msg(&mut agent_conn, &mut buf, &mut read_buf).await? {
                ServerMsg::TargetAddr(addr) => break addr,
                _ => continue,
            }
        }
    };

    // Strict mode check
    {
        let cfg = shared.config.read().await;
        if cfg.strict {
            let target_str = target.to_string();
            let allowed = cfg.map.values().any(|v| v == &target_str);
            if !allowed {
                warn!(
                    "strict mode: rejected target {target} for key_id={} session={session_prefix}",
                    config.label
                );
                shared
                    .report_backend(BackendReport::failed(
                        config.key_id,
                        ingress,
                        session,
                        "strict mode rejected target",
                    ))
                    .await;
                return Ok(());
            }
        }
    }

    info!(
        "tunnel target received: key_id={} session={session_prefix} target={target}",
        config.label
    );
    let mut target_conn = match tokio::time::timeout(
        Duration::from_secs(8),
        net::sock::LureConnection::connect(target),
    )
    .await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            shared
                .report_backend(BackendReport::failed(
                    config.key_id,
                    ingress,
                    session,
                    err.to_string(),
                ))
                .await;
            return Err(err.into());
        }
        Err(_) => {
            shared
                .report_backend(BackendReport::failed(
                    config.key_id,
                    ingress,
                    session,
                    "backend connect timeout",
                ))
                .await;
            anyhow::bail!("backend connect timeout");
        }
    };
    tune_socket(&target_conn);
    debug!(
        "backend connected: session={session_prefix} local={:?} peer={:?}",
        target_conn.local_addr().ok(),
        target_conn.peer_addr().ok()
    );
    // v4 request includes client_addr only when Lure wants early PP authoring.
    if let Some(caddr) = client_addr {
        let result: anyhow::Result<()> = async {
            let pp = build_proxy_protocol_v2_header(caddr, target)
                .context("failed to build PPv2 header")?;
            target_conn
                .write_all(pp)
                .await
                .context("failed to send PPv2 header to backend")?;
            Ok(())
        }
        .await;
        if let Err(err) = result {
            shared
                .report_backend(BackendReport::failed(
                    config.key_id,
                    ingress,
                    session,
                    err.to_string(),
                ))
                .await;
            return Err(err);
        }
        debug!("PPv2 sent: session={session_prefix} client_addr={caddr}");
    }
    shared
        .report_backend(BackendReport::ready(config.key_id, ingress, session))
        .await;
    if !buf.is_empty() {
        debug!(
            "forwarding buffered tunneled bytes: session={session_prefix} bytes={}",
            buf.len()
        );
        target_conn.write_all(std::mem::take(&mut buf)).await?;
    }
    info!(
        "tunnel passthrough start: key_id={} session={session_prefix}",
        config.label
    );
    let handle = agent_conn.into_proxy(target_conn)?;
    handle
        .future
        .await
        .context("proxy handle failed while bridging agent connection to backend")?;
    info!(
        "tunnel passthrough end: key_id={} session={session_prefix}",
        config.label
    );
    Ok(())
}

async fn handle_query(
    ingress: SocketAddr,
    config: &TunConfig,
    query: crate::QueryRequestV5Msg,
) -> anyhow::Result<()> {
    const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
    tokio::time::timeout(
        QUERY_TIMEOUT,
        handle_query_inner(ingress, config, query.clone()),
    )
    .await
    .unwrap_or_else(|_| Err(anyhow::anyhow!("query timed out")))
}

async fn handle_query_inner(
    ingress: SocketAddr,
    config: &TunConfig,
    query: crate::QueryRequestV5Msg,
) -> anyhow::Result<()> {
    let session_prefix = format!("{:02x}", query.session[0]);
    info!(
        "query request: session={session_prefix} target={}",
        query.target
    );

    let server_host = query.server_address.to_string();
    let json = fetch_mc_status(&StatusQueryRequest {
        target: query.target,
        protocol_version: query.protocol_version,
        host: &server_host,
        port: query.server_address.port(),
        client_addr: None,
        proxy_protocol: false,
    })
    .await?;

    let mut agent_conn = crate::connect_agent(ingress).await?;
    tune_socket(&agent_conn);

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let hmac = crate::compute_agent_hmac(
        &config.secret,
        &config.key_id,
        timestamp,
        Intent::Query,
        Some(&query.session),
        None,
        0,
        None,
    );

    send_agent_hello(
        &mut agent_conn,
        AgentHello {
            version: crate::V5_VERSION,
            intent: Intent::Query,
            key_id: config.key_id,
            timestamp,
            hmac,
            session: None,
            forward: None,
            query: Some(crate::QueryResponseV5Msg {
                session: query.session,
                json,
            }),
        },
    )
    .await?;

    info!("query response sent: session={session_prefix}");
    Ok(())
}

async fn listen_once(
    ingress: SocketAddr,
    config: &TunConfig,
    shared: Arc<SharedState>,
) -> anyhow::Result<()> {
    let mut listener = crate::connect_agent(ingress).await?;
    tune_socket(&listener);
    debug!(
        "connected to proxy: local={:?} peer={:?}",
        listener.local_addr().ok(),
        listener.peer_addr().ok()
    );
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    let hmac = crate::compute_agent_hmac(
        &config.secret,
        &config.key_id,
        timestamp,
        Intent::Listen,
        None,
        None,
        0,
        None,
    );

    send_agent_hello(
        &mut listener,
        AgentHello {
            version: crate::V5_VERSION,
            intent: Intent::Listen,
            key_id: config.key_id,
            timestamp,
            hmac,
            session: None,
            forward: None,
            query: None,
        },
    )
    .await?;

    info!(
        "sent listen hello: key_id={} wire_version={}",
        config.label,
        crate::V5_VERSION
    );

    let mut buf = Vec::new();
    let mut read_buf = vec![0u8; 1024];
    let mut beacon_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + HEALTH_BEACON_INTERVAL,
        HEALTH_BEACON_INTERVAL,
    );
    beacon_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut beacon_failures: u8 = 0;
    let mut beacon_probe: Option<tokio::sync::oneshot::Receiver<anyhow::Result<()>>> = None;
    loop {
        let msg = tokio::select! {
            maybe_beacon_result = async {
                if let Some(probe) = &mut beacon_probe {
                    Some(probe.await)
                } else {
                    None
                }
            }, if beacon_probe.is_some() => {
                match maybe_beacon_result {
                    Some(Ok(Ok(()))) => {
                        if beacon_failures > 0 {
                            info!(
                                "health beacon recovered: key_id={} endpoint={ingress}",
                                config.label
                            );
                        }
                        beacon_failures = 0;
                    }
                    Some(Ok(Err(err))) => {
                        beacon_failures = beacon_failures.saturating_add(1);
                        if beacon_failures == 1
                            || beacon_failures.is_multiple_of(HEALTH_BEACON_WARN_EVERY)
                        {
                            warn!(
                                "health beacon failed: key_id={} endpoint={ingress} failures={} err={err}",
                                config.label,
                                beacon_failures
                            );
                        }
                        if beacon_failures >= HEALTH_BEACON_RECONNECT_AFTER {
                            anyhow::bail!(
                                "health beacon failed {beacon_failures} times; reconnecting listen channel"
                            );
                        }
                    }
                    Some(Err(_)) => {
                        beacon_failures = beacon_failures.saturating_add(1);
                        if beacon_failures == 1
                            || beacon_failures.is_multiple_of(HEALTH_BEACON_WARN_EVERY)
                        {
                            warn!(
                                "health beacon probe task dropped: key_id={} endpoint={ingress} failures={}",
                                config.label,
                                beacon_failures
                            );
                        }
                        if beacon_failures >= HEALTH_BEACON_RECONNECT_AFTER {
                            anyhow::bail!(
                                "health beacon probe dropped {beacon_failures} times; reconnecting listen channel"
                            );
                        }
                    }
                    None => {}
                }
                beacon_probe = None;
                continue;
            }
            msg = read_server_msg(&mut listener, &mut buf, &mut read_buf) => msg?,
            _ = beacon_interval.tick() => {
                if beacon_probe.is_none() {
                    beacon_probe = Some(spawn_health_beacon_probe(ingress, config.clone()));
                }
                continue;
            }
        };
        let (session, ingress, client_addr, target_override) = match msg {
            ServerMsg::ForwardRequest(forward) => {
                (forward.session, forward.request.from, None, None)
            }
            ServerMsg::ForwardRequestV4(forward) => (
                forward.session,
                forward.request.from,
                forward.client_addr,
                Some(forward.request.to),
            ),
            ServerMsg::QueryRequestV5(query) => {
                let config = config.clone();
                spawn_backend_task(async move {
                    if let Err(e) = handle_query(ingress, &config, query).await {
                        error!("minitun handle_query failed: {e}");
                    }
                });
                continue;
            }
            _ => continue,
        };
        let session_prefix = format!("{:02x}", session[0]);
        info!(
            "session forwarded: session={session_prefix} ingress={ingress} client={client_addr:?}",
        );
        let config = config.clone();
        let shared = Arc::clone(&shared);
        spawn_backend_task(async move {
            if let Err(e) = handle_session(
                shared,
                ingress,
                config,
                session,
                client_addr,
                target_override,
            )
            .await
            {
                error!("minitun handle_session failed: {e}");
            }
        });
    }
}

async fn run(config: TunConfig, shared: Arc<SharedState>) {
    if let Ok(url) = std::env::var("TUNMASTER_URL") {
        if !url.trim().is_empty() {
            run_tunmaster(url, config, shared).await;
            return;
        }
    }
    let mut delay = {
        let cfg = shared.config.read().await;
        initial_reconnect_delay(cfg.reconnect.as_duration())
    };
    let mut endpoint_idx: usize = 0;

    loop {
        let max_delay = {
            let cfg = shared.config.read().await;
            cfg.reconnect.as_duration()
        };
        delay = delay.min(max_delay);

        let endpoints = &config.endpoints;
        if endpoints.is_empty() {
            error!("tunnel key_id={} has no endpoints; stopping", config.label);
            return;
        }
        let endpoint_str = &endpoints[endpoint_idx % endpoints.len()];

        let ingress = match resolve_endpoint(endpoint_str).await {
            Ok(addr) => addr,
            Err(e) => {
                error!(
                    "cannot resolve endpoint {endpoint_str} for key_id={}: {e}; \
                     retrying in {delay:?}",
                    config.label
                );
                tokio::time::sleep(delay).await;
                delay = next_reconnect_delay(delay, max_delay);
                endpoint_idx = endpoint_idx.wrapping_add(1);
                continue;
            }
        };

        match listen_once(ingress, &config, Arc::clone(&shared)).await {
            Ok(()) => {
                delay = initial_reconnect_delay(max_delay);
            }
            Err(e) => {
                error!(
                    "listener disconnected: key_id={} endpoint={endpoint_str} err={e}; \
                     reconnecting in {delay:?}",
                    config.label
                );
                tokio::time::sleep(delay).await;
                delay = next_reconnect_delay(delay, max_delay);
                endpoint_idx = endpoint_idx.wrapping_add(1);
            }
        }
    }
}

fn spawn_tunnel_task(tc: TunConfig, shared: Arc<SharedState>) -> tokio::task::JoinHandle<()> {
    spawn_backend_task(async move {
        run(tc, shared).await;
    })
}

// =============================================================================
// PID File Management
// =============================================================================

fn write_pid_file(path: &Path) -> anyhow::Result<()> {
    ensure_parent_dir(path)?;
    let pid = std::process::id();
    std::fs::write(path, format!("{pid}\n"))?;
    Ok(())
}

struct PidFileGuard(PathBuf);

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// =============================================================================
// Orchestrator and Reload Logic
// =============================================================================

async fn apply_reload(
    task_map: &mut HashMap<[u8; 8], tokio::task::JoinHandle<()>>,
    active_configs: &mut HashMap<[u8; 8], TunConfig>,
    shared: &Arc<SharedState>,
    new_config: MiniTunConfig,
) {
    // Build new tunnel map by key_id.
    let mut new_entries: HashMap<[u8; 8], TunConfig> = HashMap::new();
    for entry in &new_config.tunnels {
        match TunConfig::from_entry(entry) {
            Ok(tc) => {
                new_entries.insert(tc.key_id, tc);
            }
            Err(e) => {
                error!("skipping invalid tunnel entry: {e}");
            }
        }
    }

    // Find and remove tunnels that are no longer in config.
    let removed: Vec<[u8; 8]> = task_map
        .keys()
        .filter(|k| !new_entries.contains_key(*k))
        .copied()
        .collect();
    for key_id in removed {
        info!("reload: removing tunnel key_id={}", hex::encode(key_id));
        if let Some(handle) = task_map.remove(&key_id) {
            handle.abort();
        }
        active_configs.remove(&key_id);
    }

    // Check for changed endpoints/token in existing tunnels.
    let to_restart: Vec<[u8; 8]> = active_configs
        .iter()
        .filter_map(|(key_id, old_config)| match new_entries.get(key_id) {
            Some(new_config) => {
                if old_config.endpoints != new_config.endpoints
                    || old_config.secret != new_config.secret
                    || old_config.proxy_protocol != new_config.proxy_protocol
                {
                    Some(*key_id)
                } else {
                    None
                }
            }
            None => None,
        })
        .collect();

    for key_id in to_restart {
        info!(
            "reload: restarting tunnel key_id={} (config changed)",
            hex::encode(key_id)
        );
        if let Some(handle) = task_map.remove(&key_id) {
            handle.abort();
        }
        if let Some(new_tc) = new_entries.get(&key_id) {
            let handle = spawn_tunnel_task(new_tc.clone(), Arc::clone(shared));
            task_map.insert(key_id, handle);
            active_configs.insert(key_id, new_tc.clone());
        }
    }

    // Add new tunnels.
    for (key_id, tc) in &new_entries {
        if !task_map.contains_key(key_id) {
            info!("reload: adding tunnel key_id={}", hex::encode(key_id));
            let handle = spawn_tunnel_task(tc.clone(), Arc::clone(shared));
            task_map.insert(*key_id, handle);
            active_configs.insert(*key_id, tc.clone());
        }
    }

    // Update shared config for map/strict changes.
    {
        let mut cfg = shared.config.write().await;
        *cfg = new_config;
    }

    info!("reload complete: {} active tunnels", task_map.len());
}

pub(super) async fn run_orchestrator(
    initial_config: MiniTunConfig,
    config_path: PathBuf,
    pid_path: PathBuf,
) -> anyhow::Result<()> {
    // Write PID file.
    write_pid_file(&pid_path)?;
    let _pid_guard = PidFileGuard(pid_path.clone());

    let shared_config = Arc::new(tokio::sync::RwLock::new(initial_config.clone()));
    let session_slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TUNNEL_SESSIONS));
    let shared = Arc::new(SharedState {
        config: Arc::clone(&shared_config),
        session_slots,
        control_tx: tokio::sync::RwLock::new(HashMap::new()),
    });

    let mut task_map: HashMap<[u8; 8], tokio::task::JoinHandle<()>> = HashMap::new();
    let mut active_configs: HashMap<[u8; 8], TunConfig> = HashMap::new();

    // Spawn initial tasks.
    for entry in &initial_config.tunnels {
        let tc = TunConfig::from_entry(entry).map_err(|e| anyhow::anyhow!("invalid token: {e}"))?;
        let key_id = tc.key_id;
        let handle = spawn_tunnel_task(tc.clone(), Arc::clone(&shared));
        task_map.insert(key_id, handle);
        active_configs.insert(key_id, tc);
    }

    info!(
        "minitun started: {} tunnels, config={}",
        initial_config.tunnels.len(),
        config_path.display()
    );

    // Set up SIGHUP handler.
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    loop {
        #[cfg(unix)]
        {
            sighup.recv().await;
        }
        #[cfg(not(unix))]
        {
            if let Err(err) = tokio::signal::ctrl_c().await {
                error!("ctrl_c signal handler failed: {err}");
                continue;
            }
        }

        info!(
            "SIGHUP received, reloading config from {}",
            config_path.display()
        );
        let new_config = match load_config(&config_path) {
            Ok(c) => c,
            Err(e) => {
                error!("config reload failed: {e}; keeping current config");
                continue;
            }
        };

        apply_reload(&mut task_map, &mut active_configs, &shared, new_config).await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::Duration,
    };

    use super::{
        MAX_SEEN_OFFERS, OfferDedupResult, SseEvent, SseParser, TunmasterOffer,
        initial_reconnect_delay, matches_any_resolved_addr, next_reconnect_delay,
        record_seen_offer,
    };

    #[test]
    fn reconnect_backoff_starts_at_initial_when_cap_is_larger() {
        assert_eq!(
            initial_reconnect_delay(Duration::from_secs(5)),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn reconnect_backoff_uses_config_as_max_cap() {
        let cap = Duration::from_millis(100);

        assert_eq!(initial_reconnect_delay(cap), cap);
        assert_eq!(next_reconnect_delay(cap, cap), cap);
    }

    #[test]
    fn reconnect_backoff_doubles_until_config_cap() {
        let cap = Duration::from_secs(1);

        let first = initial_reconnect_delay(cap);
        let second = next_reconnect_delay(first, cap);
        let third = next_reconnect_delay(second, cap);
        let fourth = next_reconnect_delay(third, cap);

        assert_eq!(first, Duration::from_millis(250));
        assert_eq!(second, Duration::from_millis(500));
        assert_eq!(third, Duration::from_secs(1));
        assert_eq!(fourth, Duration::from_secs(1));
    }

    #[test]
    fn sse_parser_handles_single_line_data() {
        let mut parser = SseParser::default();
        assert_eq!(parser.feed_line(b"event: offer").unwrap(), None);
        assert_eq!(parser.feed_line(b"data: {\"id\":\"abc\"}").unwrap(), None);
        assert_eq!(
            parser.feed_line(b"").unwrap(),
            Some(SseEvent {
                event: Some("offer".to_owned()),
                data: "{\"id\":\"abc\"}".to_owned(),
            })
        );
    }

    #[test]
    fn sse_parser_joins_multiline_data_with_newlines() {
        let mut parser = SseParser::default();
        assert_eq!(parser.feed_line(b"event: offer").unwrap(), None);
        assert_eq!(parser.feed_line(b"data: {\"a\":").unwrap(), None);
        assert_eq!(parser.feed_line(b"data: 1}").unwrap(), None);
        assert_eq!(
            parser.feed_line(b"").unwrap(),
            Some(SseEvent {
                event: Some("offer".to_owned()),
                data: "{\"a\":\n1}".to_owned(),
            })
        );
    }

    #[test]
    fn sse_parser_accepts_no_space_after_colon() {
        let mut parser = SseParser::default();
        assert_eq!(parser.feed_line(b"event:offer").unwrap(), None);
        assert_eq!(parser.feed_line(b"data:{\"ok\":true}").unwrap(), None);
        assert_eq!(
            parser.feed_line(b"").unwrap(),
            Some(SseEvent {
                event: Some("offer".to_owned()),
                data: "{\"ok\":true}".to_owned(),
            })
        );
    }

    #[test]
    fn sse_parser_ignores_comments_and_unknown_events() {
        let mut parser = SseParser::default();
        assert_eq!(parser.feed_line(b":keepalive").unwrap(), None);
        assert_eq!(parser.feed_line(b"").unwrap(), None);

        assert_eq!(parser.feed_line(b"event: ping").unwrap(), None);
        assert_eq!(parser.feed_line(b"data: pong").unwrap(), None);
        let event = parser.feed_line(b"").unwrap().unwrap();
        assert_ne!(event.event.as_deref(), Some("offer"));
        assert_eq!(event.data, "pong");
    }

    #[test]
    fn sse_parser_survives_malformed_json_and_continues_stream() {
        let mut parser = SseParser::default();

        // First event has malformed JSON
        assert_eq!(parser.feed_line(b"event: offer").unwrap(), None);
        assert_eq!(parser.feed_line(b"data: {not valid json").unwrap(), None);
        let bad = parser.feed_line(b"").unwrap().unwrap();
        assert_eq!(bad.event.as_deref(), Some("offer"));
        assert!(serde_json::from_str::<TunmasterOffer>(&bad.data).is_err());

        // Subsequent valid offer still parses cleanly
        let valid_json = concat!(
            "{\"id\":\"0000000000000000000000000000000000000000000000000000000000000001\",",
            "\"key_id\":\"0102030405060708\",",
            "\"edge\":\"127.0.0.1:25565\",",
            "\"target\":\"127.0.0.1:25566\",",
            "\"client_addr\":null,",
            "\"expires_at\":9999999999999}"
        );
        assert_eq!(parser.feed_line(b"event: offer").unwrap(), None);
        let data_line = format!("data: {valid_json}");
        assert_eq!(parser.feed_line(data_line.as_bytes()).unwrap(), None);
        let good = parser.feed_line(b"").unwrap().unwrap();
        assert_eq!(good.event.as_deref(), Some("offer"));
        let offer: TunmasterOffer = serde_json::from_str(&good.data).unwrap();
        assert_eq!(offer.key_id, "0102030405060708");
    }

    #[test]
    fn offer_replay_dedup_keyed_by_session_bytes() {
        let mut seen: HashMap<[u8; 32], u64> = HashMap::new();
        let session = [0xABu8; 32];

        assert_eq!(
            record_seen_offer(&mut seen, session, 2_000, 1_000),
            OfferDedupResult::Accepted
        );
        assert_eq!(
            record_seen_offer(&mut seen, session, 2_000, 1_500),
            OfferDedupResult::Duplicate
        );
        // Once expired, same session ID can be accepted again
        assert_eq!(
            record_seen_offer(&mut seen, session, 3_000, 2_000),
            OfferDedupResult::Accepted
        );
    }

    #[test]
    fn offer_replay_dedup_prunes_expired_at_capacity() {
        let mut seen: HashMap<[u8; 32], u64> = HashMap::with_capacity(MAX_SEEN_OFFERS);
        for i in 0..MAX_SEEN_OFFERS {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            seen.insert(id, 500);
        }
        let fresh = [0xFFu8; 32];
        assert_eq!(
            record_seen_offer(&mut seen, fresh, 2_000, 1_000),
            OfferDedupResult::Accepted
        );
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn multi_address_endpoint_matching_checks_all_records() {
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 25577);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 25577);
        let addr_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 25577);
        let wrong_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 25578);
        let unknown = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 25577);

        let resolved = [addr_a, addr_b, addr_v6];
        assert!(matches_any_resolved_addr(addr_a, &resolved));
        assert!(matches_any_resolved_addr(addr_b, &resolved));
        assert!(matches_any_resolved_addr(addr_v6, &resolved));
        assert!(!matches_any_resolved_addr(wrong_port, &resolved));
        assert!(!matches_any_resolved_addr(unknown, &resolved));
    }
}
