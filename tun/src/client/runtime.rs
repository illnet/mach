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

use super::config::{MiniTunConfig, TunConfig, ensure_parent_dir, load_config, resolve_endpoint};
use crate::{AgentHello, Intent, ServerMsg};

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

fn spawn_health_beacon_probe(
    ingress: SocketAddr,
    config: TunConfig,
) -> tokio::sync::oneshot::Receiver<anyhow::Result<()>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    match net::sock::backend_kind() {
        net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
            tokio::task::spawn_local(async move {
                let result = send_health_beacon(ingress, &config).await;
                let _ = tx.send(result);
            });
        }
        net::sock::BackendKind::Uring => {
            net::sock::uring::spawn(async move {
                let result = send_health_beacon(ingress, &config).await;
                let _ = tx.send(result);
            });
        }
    }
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
    control_tx:
        tokio::sync::RwLock<HashMap<([u8; 8], SocketAddr), tokio::sync::mpsc::Sender<String>>>,
}

const MAX_CONCURRENT_TUNNEL_SESSIONS: usize = 1000;
const INITIAL_RECONNECT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);
const HEALTH_BEACON_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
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
    seen: &mut HashMap<String, u64>,
) -> anyhow::Result<()> {
    let now = unix_millis()?;
    if offer.key_id != config.label || offer.expires_at <= now {
        return Ok(());
    }
    if offer.expires_at > now.saturating_add(30_000) {
        return Ok(());
    }
    let mut known_edge = false;
    for endpoint in &config.endpoints {
        if resolve_endpoint(endpoint)
            .await
            .is_ok_and(|addr| addr == offer.edge)
        {
            known_edge = true;
            break;
        }
    }
    if !known_edge {
        anyhow::bail!("offer refers to an unconfigured Mach edge");
    }
    let bytes = hex::decode(&offer.id)?;
    let session: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid offer id"))?;
    if seen
        .get(&offer.id)
        .is_some_and(|expires_at| *expires_at > now)
    {
        return Ok(());
    }
    if seen.len() >= 10_000 {
        seen.retain(|_, expires_at| *expires_at > now);
        if seen.len() >= 10_000 {
            anyhow::bail!("too many outstanding Tunmaster offer IDs");
        }
    }
    seen.insert(offer.id.clone(), offer.expires_at);
    let config = config.clone();
    let shared = Arc::clone(shared);
    let task = async move {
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
    };
    match net::sock::backend_kind() {
        net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
            tokio::task::spawn_local(task);
        }
        net::sock::BackendKind::Uring => {
            net::sock::uring::spawn(task);
        }
    }
    Ok(())
}

async fn listen_tunmaster_once(
    url: &str,
    config: &TunConfig,
    shared: &Arc<SharedState>,
    seen: &mut HashMap<String, u64>,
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
    let mut pending = Vec::new();
    let mut event_offer = false;
    let mut event_data: Option<String> = None;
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
            if line.is_empty() {
                if event_offer {
                    if let Some(data) = event_data.take() {
                        let offer: TunmasterOffer = serde_json::from_str(&data)?;
                        consume_offer(offer, config, shared, seen).await?;
                    }
                }
                event_offer = false;
                event_data = None;
                continue;
            }
            if line == b"event: offer" {
                event_offer = true;
            } else if let Some(value) = line.strip_prefix(b"data: ") {
                event_data = Some(String::from_utf8(value.to_vec())?);
            }
        }
    }
    anyhow::bail!("tunmaster SSE stream closed")
}

async fn report_backend(
    shared: &SharedState,
    config: &TunConfig,
    edge: SocketAddr,
    session: [u8; 32],
    ok: bool,
    error: Option<&str>,
) {
    let sender = shared
        .control_tx
        .read()
        .await
        .get(&(config.key_id, edge))
        .cloned();
    if let Some(sender) = sender {
        let report = serde_json::json!({
            "kind": "backend_ready", "id": hex::encode(session), "ok": ok, "error": error
        });
        let _ = tokio::time::timeout(Duration::from_secs(1), sender.send(report.to_string())).await;
    }
}

async fn query_status(
    shared: &SharedState,
    target: SocketAddr,
    protocol_version: i32,
    host: &str,
    port: u16,
    client_addr: Option<SocketAddr>,
    proxy_protocol: bool,
) -> anyhow::Result<String> {
    if shared.config.read().await.strict {
        let target_str = target.to_string();
        let cfg = shared.config.read().await;
        if !cfg.map.values().any(|value| value == &target_str) {
            anyhow::bail!("strict mode rejected status target");
        }
    }
    let mut conn = net::sock::LureConnection::connect(target).await?;
    if proxy_protocol {
        let client_addr = client_addr.context("missing client address for PROXY header")?;
        let header = build_proxy_protocol_v2_header(client_addr, target)?;
        conn.write_all(header).await?;
    }
    let handshake = HandshakeC2s {
        protocol_version: net::mc::VarInt(protocol_version),
        server_address: net::mc::BoundedStr(host),
        server_port: net::mc::BEu16(port),
        next_state: HandshakeNextState::Status,
    };
    let mut bytes = Vec::new();
    encode_packet(&mut bytes, &handshake)?;
    encode_packet(&mut bytes, &StatusRequestC2s)?;
    conn.write_all(bytes).await?;
    let mut decoder = PacketDecoder::new();
    let mut buffer = vec![0; 4096];
    loop {
        let (size, next) = conn.read_chunk(buffer).await?;
        buffer = next;
        if size == 0 {
            anyhow::bail!("backend closed before status response");
        }
        decoder.queue_slice(&buffer[..size]);
        if let Some(packet) = decoder.try_next_packet()? {
            if packet.id != StatusResponseS2c::ID {
                anyhow::bail!("unexpected backend status packet");
            }
            let mut body = packet.body.as_slice();
            return Ok(StatusResponseS2c::decode_body(&mut body)?.json.0.to_owned());
        }
    }
}

async fn control_once(
    edge: SocketAddr,
    config: &TunConfig,
    shared: &Arc<SharedState>,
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
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
    shared
        .control_tx
        .write()
        .await
        .insert((config.key_id, edge), tx.clone());
    let result = async {
        let mut pending = hello_buf;
        let mut heartbeat = tokio::time::interval(Duration::from_secs(10));
        loop {
            while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = pending.drain(..=index).collect();
                line.pop();
                if line.last() == Some(&b'\r') { line.pop(); }
                if line.is_empty() { continue; }
                let request: serde_json::Value = serde_json::from_slice(&line)?;
                if request["kind"] != "status" { continue; }
                let id = request["id"].as_str().context("status id missing")?.to_string();
                let host = request["host"].as_str().context("status host missing")?.to_string();
                let target: SocketAddr = request["target"].as_str().context("status target missing")?.parse()?;
                let port = u16::try_from(request["port"].as_u64().context("status port missing")?)?;
                let protocol_version = i32::try_from(request["protocol_version"].as_i64().context("status protocol missing")?)?;
                let client_addr = request["client_addr"].as_str().map(str::parse).transpose()?;
                let proxy_protocol = request["proxy_protocol"].as_bool().unwrap_or(false);
                let tx = tx.clone();
                let shared = Arc::clone(shared);
                let task = async move {
                    let permit = shared.session_slots.clone().try_acquire_owned();
                    if permit.is_err() {
                        let response = serde_json::json!({"kind":"status_result","id":id,"ok":false,"error":"agent session limit exceeded"});
                        let _ = tokio::time::timeout(Duration::from_secs(1), tx.send(response.to_string())).await;
                        return;
                    }
                    let _permit = permit.unwrap();
                    let result = tokio::time::timeout(
                        Duration::from_secs(8),
                        query_status(&shared, target, protocol_version, &host, port, client_addr, proxy_protocol),
                    ).await;
                    let response = match result {
                        Ok(Ok(json)) => serde_json::json!({"kind":"status_result","id":id,"ok":true,"json":json}),
                        Ok(Err(err)) => serde_json::json!({"kind":"status_result","id":id,"ok":false,"error":err.to_string()}),
                        Err(_) => serde_json::json!({"kind":"status_result","id":id,"ok":false,"error":"backend status timeout"}),
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(1), tx.send(response.to_string())).await;
                };
                match net::sock::backend_kind() {
                    net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => { tokio::task::spawn_local(task); }
                    net::sock::BackendKind::Uring => { net::sock::uring::spawn(task); }
                }
            }
            if pending.len() > 64 * 1024 { anyhow::bail!("edge control frame exceeded 64 KiB"); }
            let read = conn.read_chunk(vec![0; 4096]);
            tokio::select! {
                message = rx.recv() => {
                    let Some(message) = message else { anyhow::bail!("control sender closed"); };
                    conn.write_all(format!("{message}\n").into_bytes()).await?;
                }
                incoming = read => {
                    let (size, buffer) = incoming?;
                    if size == 0 { anyhow::bail!("edge closed control connection"); }
                    pending.extend_from_slice(&buffer[..size]);
                }
                _ = heartbeat.tick() => {
                    conn.write_all(b"{\"kind\":\"heartbeat\"}\n".to_vec()).await?;
                }
            }
        }
    }.await;
    shared
        .control_tx
        .write()
        .await
        .remove(&(config.key_id, edge));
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
        let task = async move {
            let mut delay = INITIAL_RECONNECT_BACKOFF;
            loop {
                match resolve_endpoint(&endpoint).await {
                    Ok(edge) => {
                        if let Err(err) = control_once(edge, &config, &shared).await {
                            warn!("edge control disconnected: edge={edge} err={err}");
                        }
                    }
                    Err(err) => warn!("cannot resolve control edge {endpoint}: {err}"),
                }
                tokio::time::sleep(delay).await;
                delay = next_reconnect_delay(delay, Duration::from_secs(5));
            }
        };
        match net::sock::backend_kind() {
            net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
                control_tasks.0.push(tokio::task::spawn_local(task));
            }
            net::sock::BackendKind::Uring => {
                control_tasks.0.push(net::sock::uring::spawn(task));
            }
        }
    }
    let mut seen = HashMap::new();
    let mut delay = INITIAL_RECONNECT_BACKOFF;
    loop {
        if let Err(err) = listen_tunmaster_once(&url, &config, &shared, &mut seen).await {
            warn!(
                "tunmaster subscription disconnected for {}: {err}",
                config.label
            );
        }
        tokio::time::sleep(delay).await;
        delay = next_reconnect_delay(delay, Duration::from_secs(5));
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
                "dropping session offer: session={session_prefix} active_session_limit={MAX_CONCURRENT_TUNNEL_SESSIONS}"
            );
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
                report_backend(
                    &shared,
                    &config,
                    ingress,
                    session,
                    false,
                    Some("strict mode rejected target"),
                )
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
            report_backend(
                &shared,
                &config,
                ingress,
                session,
                false,
                Some(&err.to_string()),
            )
            .await;
            return Err(err.into());
        }
        Err(_) => {
            report_backend(
                &shared,
                &config,
                ingress,
                session,
                false,
                Some("backend connect timeout"),
            )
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
            report_backend(
                &shared,
                &config,
                ingress,
                session,
                false,
                Some(&err.to_string()),
            )
            .await;
            return Err(err);
        }
        debug!("PPv2 sent: session={session_prefix} client_addr={caddr}");
    }
    report_backend(&shared, &config, ingress, session, true, None).await;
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

    let mut target_conn = net::sock::LureConnection::connect(query.target).await?;
    tune_socket(&target_conn);

    let hs = HandshakeC2s {
        protocol_version: net::mc::VarInt(query.protocol_version),
        server_address: net::mc::BoundedStr(&query.server_address.to_string()),
        server_port: net::mc::BEu16(query.server_address.port()),
        next_state: HandshakeNextState::Status,
    };
    let mut enc_buf = Vec::new();
    encode_packet(&mut enc_buf, &hs)?;
    target_conn.write_all(enc_buf).await?;
    let mut enc_buf = Vec::new();
    encode_packet(&mut enc_buf, &StatusRequestC2s)?;
    target_conn.write_all(enc_buf).await?;

    let mut read_buf: Vec<u8> = vec![0u8; 1024];
    let mut dec = PacketDecoder::new();
    loop {
        let (n, next) = target_conn.read_chunk(read_buf).await?;
        read_buf = next;
        if n == 0 {
            anyhow::bail!("backend closed during status query");
        }
        dec.queue_slice(&read_buf[..n]);
        if let Some(frame) = dec.try_next_packet()? {
            if frame.id != StatusResponseS2c::ID {
                anyhow::bail!(
                    "unexpected backend packet id {} during status query",
                    frame.id
                );
            }
            let mut body = frame.body.as_slice();
            let response = StatusResponseS2c::decode_body(&mut body)?;
            let json = response.json.0.to_owned();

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

            info!("query response sent: session={session_prefix}",);
            return Ok(());
        }
    }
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
                let config = TunConfig {
                    key_id: config.key_id,
                    secret: config.secret,
                    label: config.label.clone(),
                    endpoints: config.endpoints.clone(),
                    proxy_protocol: config.proxy_protocol,
                };
                match net::sock::backend_kind() {
                    net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
                        tokio::task::spawn_local(async move {
                            if let Err(e) = handle_query(ingress, &config, query).await {
                                error!("minitun handle_query failed: {e}");
                            }
                        });
                    }
                    net::sock::BackendKind::Uring => {
                        net::sock::uring::spawn(async move {
                            if let Err(e) = handle_query(ingress, &config, query).await {
                                error!("minitun handle_query failed: {e}");
                            }
                        });
                    }
                }
                continue;
            }
            _ => continue,
        };
        let session_prefix = format!("{:02x}", session[0]);
        info!(
            "session forwarded: session={session_prefix} ingress={ingress} client={client_addr:?}",
        );
        let config = TunConfig {
            key_id: config.key_id,
            secret: config.secret,
            label: config.label.clone(),
            endpoints: config.endpoints.clone(),
            proxy_protocol: config.proxy_protocol,
        };
        let shared = Arc::clone(&shared);
        match net::sock::backend_kind() {
            net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
                tokio::task::spawn_local(async move {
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
            net::sock::BackendKind::Uring => {
                net::sock::uring::spawn(async move {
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
    match net::sock::backend_kind() {
        net::sock::BackendKind::Tokio | net::sock::BackendKind::Epoll => {
            tokio::task::spawn_local(async move {
                run(tc, shared).await;
            })
        }
        net::sock::BackendKind::Uring => net::sock::uring::spawn(async move {
            run(tc, shared).await;
        }),
    }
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
    use std::time::Duration;

    use super::{initial_reconnect_delay, next_reconnect_delay};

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
}
