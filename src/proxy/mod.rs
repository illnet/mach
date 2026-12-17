use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use getrandom::fill as fill_random;
use log::{debug, error, info};
use net::mc::{
    HandshakeNextState, PacketDecoder, StatusPingC2s, StatusPongS2c, StatusRequestC2s,
    StatusResponseS2c, encode_raw_packet,
};
use tokio::{
    sync::{RwLock, Semaphore},
    task::yield_now,
    time::{error::Elapsed, interval, timeout},
};

use crate::{
    config::LureConfig,
    connection::{EncodedConnection, SocketIntent},
    error::{ErrorResponder, ReportableError},
    packet::{OwnedHandshake, OwnedLoginStart, OwnedPacket},
    router::{Profile, ResolvedRoute, Route, RouterInstance, Session, SessionHandle},
    rpc::init_event,
    sock::{BackendKind, LureListener, backend_kind, passthrough_now},
    telemetry::{get_meter, metrics::HandshakeMetrics},
    threat::{
        ClientFail, ClientIntent, IntentTag, ThreatControlService, ratelimit::RateLimiterController,
    },
    tunnel::{
        MasterForwardTunnelRequest, SessionToken, TokenKeyId, TunnelAgentController,
        TunnelAgentDispatch, TunnelAgentMode, TunnelRegistry,
    },
    utils::{OwnedStatic, leak, logging::LureLogger, spawn_named},
};
mod backend;
mod event_ident;
mod helpers;
mod query;
pub(crate) use event_ident::EventIdent;
use helpers::{
    IngressHello, decode_handshake_frame, enforce_local_ip_block, is_local_ip,
    is_routable_forward_ip, normalize_optional_url, resolve_socket_addr, route_requests_tunnel,
    should_pretend_tunnel_key, socket_backend_label, unsupported_tunnel_version,
};

fn rpc_url_from_env() -> Option<String> {
    dotenvy::var("MACH_RPC").ok()
}

fn configured_tunmaster_url(config: &LureConfig) -> Option<&str> {
    config
        .tunnel
        .tunmaster_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
}

/// Read and parse an incoming HAProxy PROXY protocol v2 header from a
/// freshly-accepted connection, returning the real client address and any
/// leftover bytes after the header (e.g., pipelined handshake data).
async fn read_proxy_protocol_addr(
    client: &mut crate::sock::LureConnection,
) -> anyhow::Result<(SocketAddr, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut read_buf = vec![0u8; 1024];

    loop {
        let (n, next) = client.read_chunk(read_buf).await?;
        read_buf = next;
        if n == 0 {
            anyhow::bail!("unexpected eof while reading proxy protocol header");
        }
        buf.extend_from_slice(&read_buf[..n]);
        if buf.len() >= 16 {
            break;
        }
    }

    let var_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total_len = 16 + var_len;

    while buf.len() < total_len {
        let (n, next) = client.read_chunk(read_buf).await?;
        read_buf = next;
        if n == 0 {
            anyhow::bail!("unexpected eof while reading proxy protocol header");
        }
        buf.extend_from_slice(&read_buf[..n]);
    }

    let header = net::ha::parse(&buf[..total_len])?;
    let leftovers = buf[total_len..].to_vec();

    let real_addr = match header.address {
        net::ha::AddressInfo::Ipv4(src, _) => SocketAddr::V4(src),
        net::ha::AddressInfo::Ipv6(src, _) => SocketAddr::V6(src),
        net::ha::AddressInfo::Unix(_, _) => {
            anyhow::bail!("proxy protocol UNIX address family not supported for client address");
        }
        net::ha::AddressInfo::None => {
            return Ok((*client.addr(), leftovers));
        }
    };

    Ok((real_addr, leftovers))
}

/// Main proxy runtime service orchestrating routing, tunnels, and telemetry.
pub struct Lure {
    config: RwLock<LureConfig>,
    router: &'static RouterInstance,
    threat: &'static ThreatControlService,
    metrics: HandshakeMetrics,
    errors: ErrorResponder,
    tunnels: Arc<TunnelRegistry>,
    tunnel_agents: Arc<TunnelAgentController>,
    bootstrap_poller: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Lure {
    #[must_use]
    pub fn new(config: LureConfig) -> Self {
        let router = leak(RouterInstance::new());
        router.set_instance_name(config.inst.clone());
        // Not Send/Sync (connection types), but used on a LocalSet. Arc is fine for shared ownership.
        #[allow(clippy::arc_with_non_send_sync)]
        let tunnels = Arc::new(TunnelRegistry::default());
        #[allow(clippy::arc_with_non_send_sync)]
        let tunnel_agents = Arc::new(TunnelAgentController::new(Arc::clone(&tunnels)));

        // Load token registry from config
        let tunnel_config = config.tunnel.clone();
        let tunnels_clone = Arc::clone(&tunnels);
        spawn_named("tunnel-config-loader", async move {
            if let Err(e) = tunnels_clone.load_tokens(&tunnel_config).await {
                error!("failed to load tunnel tokens: {e}");
            } else {
                info!("loaded tunnel token registry");
            }
        })
        .ok();

        let bootstrap_poller = normalize_optional_url(config.tunnel.bootstrap_url.as_deref())
            .and_then(|url| Self::spawn_bootstrap_poller(&tunnels, url));

        // Spawn cleanup task for tunnel registry
        let tunnels_clone = Arc::clone(&tunnels);
        spawn_named("tunnel-cleanup-task", async move {
            let mut cleanup_interval = interval(Duration::from_secs(5));
            loop {
                cleanup_interval.tick().await;
                tunnels_clone.cleanup_expired_sessions().await;
                tunnels_clone.cleanup_stale_agents().await;
            }
        })
        .ok(); // Ignore spawn errors during initialization

        Self {
            config: RwLock::new(config),
            router,
            threat: leak(ThreatControlService::new()),
            metrics: HandshakeMetrics::new(&get_meter()),
            errors: ErrorResponder::new(),
            tunnels,
            tunnel_agents,
            bootstrap_poller: Mutex::new(bootstrap_poller),
        }
    }

    fn spawn_bootstrap_poller(
        tunnels: &Arc<TunnelRegistry>,
        url: String,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let tunnels_clone = Arc::clone(tunnels);
        match spawn_named("tunnel-bootstrap-start", async move {
            tunnels_clone.start_bootstrap_poller(url).await;
        }) {
            Ok(handle) => Some(handle),
            Err(err) => {
                error!("failed to spawn tunnel bootstrap poller: {err}");
                None
            }
        }
    }

    fn replace_bootstrap_poller(&self, bootstrap_url: Option<String>) {
        let mut poller = self
            .bootstrap_poller
            .lock()
            .expect("bootstrap poller mutex poisoned");
        if let Some(handle) = poller.take() {
            handle.abort();
        }
        *poller = bootstrap_url.and_then(|url| Self::spawn_bootstrap_poller(&self.tunnels, url));
    }

    async fn config_snapshot(&self) -> LureConfig {
        self.config.read().await.clone()
    }

    async fn install_routes(&'static self, routes: Vec<Route>) {
        self.router.clear_routes().await;
        for route in routes {
            self.router.apply_route(route).await;
        }
    }

    pub async fn sync_routes_from_config(&'static self) -> anyhow::Result<()> {
        let snapshot = self.config_snapshot().await;
        let routes = snapshot.default_routes()?;
        self.install_routes(routes).await;
        Ok(())
    }

    pub async fn reload_config(&'static self, config: LureConfig) -> anyhow::Result<()> {
        let old_bootstrap_url = {
            let snapshot = self.config.read().await;
            normalize_optional_url(snapshot.tunnel.bootstrap_url.as_deref())
        };
        let new_bootstrap_url = normalize_optional_url(config.tunnel.bootstrap_url.as_deref());
        let routes = config.default_routes()?;
        self.install_routes(routes).await;
        // Keep the tunnel registry in sync with runtime config reloads.
        self.tunnels.load_tokens(&config.tunnel).await?;
        {
            *self.config.write().await = config;
        }
        if old_bootstrap_url != new_bootstrap_url {
            self.replace_bootstrap_poller(new_bootstrap_url);
        }
        Ok(())
    }

    pub async fn sync_tunnel_tokens_from_config(&self) -> anyhow::Result<()> {
        let snapshot = self.config_snapshot().await;
        self.tunnels.load_tokens(&snapshot.tunnel).await
    }

    pub async fn inspect_stats(&self) -> crate::router::inspect::StatsSnapshot {
        self.router.inspect_stats().await
    }

    pub async fn start_with_shutdown(
        &'static self,
        ready: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
        mut shutdown: tokio::sync::oneshot::Receiver<()>,
    ) -> anyhow::Result<()> {
        // Listener config.
        let config = self.config_snapshot().await;
        let listener_cfg = config.bind.clone();
        LureLogger::preparing_socket(&listener_cfg);
        let address: SocketAddr = listener_cfg.parse()?;
        let max_connections = config.max_conn as usize;
        let cooldown = Duration::from_secs(config.cooldown);
        let rate_limit_by_ip = config.rate_limit_by_ip;
        let proxy_protocol = config.proxy_protocol;
        let inst = config.inst.clone();
        drop(config);

        if let Some(rpc_url) = rpc_url_from_env() {
            // TunnelRegistry is not Send due to connection types; bridge RPC events to a local task.
            let (tun_tx, mut tun_rx) = tokio::sync::mpsc::unbounded_channel();
            let tunnels = Arc::clone(&self.tunnels);
            spawn_named("tunnel-rpc-sync", async move {
                while let Some(msg) = tun_rx.recv().await {
                    match msg {
                        crate::tunnel::TunnelControlMsg::Flush => {
                            tunnels.clear_runtime().await;
                        }
                        crate::tunnel::TunnelControlMsg::Upsert(entry) => {
                            if let Err(e) = tunnels.upsert_token(&entry).await {
                                error!("failed to upsert tunnel token from rpc: {e}");
                            }
                        }
                    }
                }
            })
            .ok();

            // Tunnel inspect snapshots are requested over RPC. The registry isn't Send, so answer
            // requests via a local task.
            let (tun_inspect_tx, mut tun_inspect_rx) = tokio::sync::mpsc::unbounded_channel();
            let tunnels = Arc::clone(&self.tunnels);
            spawn_named("tunnel-inspect", async move {
                while let Some(msg) = tun_inspect_rx.recv().await {
                    match msg {
                        crate::tunnel::TunnelInspectMsg::Snapshot { req: _, respond } => {
                            let snapshot = tunnels.inspect_snapshot().await;
                            let _ = respond.send(snapshot);
                        }
                    }
                }
            })
            .ok();

            let is_master = {
                let cfg = self.config.read().await;
                cfg.tunnel
                    .master_url
                    .as_ref()
                    .is_none_or(|v| v.trim().is_empty())
            };
            let event = init_event(rpc_url);
            event
                .hook(EventIdent {
                    id: inst.clone(),
                    is_master,
                })
                .await;
            event.hook(OwnedStatic::from(self.router)).await;
            event
                .hook(crate::rpc::inspect::InspectHook::new(
                    self.router,
                    inst.clone(),
                ))
                .await;
            event
                .hook(crate::tunnel::TunnelControlHook::new(tun_tx))
                .await;
            event
                .hook(crate::tunnel::TunnelInspectHook::new(
                    tun_inspect_tx,
                    is_master,
                    inst.clone(),
                ))
                .await;
            event.clone().start();
        }

        // Start server.
        let listener = LureListener::bind(address).await?;
        if let Some(tx) = ready {
            let _ = tx.send(listener.local_addr()?);
        }
        let semaphore = Arc::new(Semaphore::new(max_connections));
        let rate_limiter: Option<RateLimiterController<IpAddr>> = if rate_limit_by_ip == 0 {
            None
        } else {
            Some(RateLimiterController::new(rate_limit_by_ip, cooldown))
        };

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                res = listener.accept() => {
                    let (mut client, addr) = res?;

                    self.metrics.record_open();

                    // Read incoming PROXY protocol header if enabled
                    let (client_addr, leftover) = if proxy_protocol {
                        match read_proxy_protocol_addr(&mut client).await {
                            Ok((real_addr, leftover)) => (real_addr, leftover),
                            Err(e) => {
                                LureLogger::proxy_protocol_failure(&addr, &e);
                                drop(client);
                                continue;
                            }
                        }
                    } else {
                        (addr, Vec::new())
                    };

                    // Apply IP-based rate limiting against the real client IP
                    let ip = client_addr.ip();
                    if let Some(rate_limiter) = &rate_limiter
                        && let crate::threat::ratelimit::RateLimitResult::Disallowed { retry_after: _ra } =
                            rate_limiter.check(&ip)
                    {
                            LureLogger::rate_limited(&ip);
                            drop(client);
                            continue;
                    }

                    // Try to acquire semaphore (non-blocking)
                    match semaphore.clone().try_acquire_owned() {
                        Ok(permit) => {
                            if dotenvy::var("NO_NODELAY").is_err()
                                && let Err(e) = client.set_nodelay(true)
                            {
                                LureLogger::tcp_nodelay_failed(&e);
                            }

                            let lure = self;
                            let handler = async move {
                                if let Err(e) = lure.handle_connection(client, client_addr, leftover).await {
                                    LureLogger::connection_closed(&client_addr, &e);
                                }
                                drop(permit);
                            };
                            if backend_kind() == BackendKind::Uring {
                                net::sock::uring::spawn(handler);
                            } else {
                                spawn_named("Connection handler", handler)?;
                            }
                        }
                        Err(_) => {
                            // Too many connections, reject immediately
                            drop(client);
                        }
                    }
                    yield_now().await;
                }
            }
        }

        Ok(())
    }

    pub async fn start(&'static self) -> anyhow::Result<()> {
        // Listener config.
        let config = self.config_snapshot().await;
        let listener_cfg = config.bind.clone();
        LureLogger::preparing_socket(&listener_cfg);
        let address: SocketAddr = listener_cfg.parse()?;
        let max_connections = config.max_conn as usize;
        let cooldown = Duration::from_secs(config.cooldown);
        let rate_limit_by_ip = config.rate_limit_by_ip;
        let proxy_protocol = config.proxy_protocol;
        let inst = config.inst.clone();
        drop(config);

        if let Some(rpc_url) = rpc_url_from_env() {
            // TunnelRegistry is not Send due to connection types; bridge RPC events to a local task.
            let (tun_tx, mut tun_rx) = tokio::sync::mpsc::unbounded_channel();
            let tunnels = Arc::clone(&self.tunnels);
            spawn_named("tunnel-rpc-sync", async move {
                while let Some(msg) = tun_rx.recv().await {
                    match msg {
                        crate::tunnel::TunnelControlMsg::Flush => {
                            tunnels.clear_runtime().await;
                        }
                        crate::tunnel::TunnelControlMsg::Upsert(entry) => {
                            if let Err(e) = tunnels.upsert_token(&entry).await {
                                error!("failed to upsert tunnel token from rpc: {e}");
                            }
                        }
                    }
                }
            })
            .ok();

            // Tunnel inspect snapshots are requested over RPC. The registry isn't Send, so answer
            // requests via a local task.
            let (tun_inspect_tx, mut tun_inspect_rx) = tokio::sync::mpsc::unbounded_channel();
            let tunnels = Arc::clone(&self.tunnels);
            spawn_named("tunnel-inspect", async move {
                while let Some(msg) = tun_inspect_rx.recv().await {
                    match msg {
                        crate::tunnel::TunnelInspectMsg::Snapshot { req: _, respond } => {
                            let snapshot = tunnels.inspect_snapshot().await;
                            let _ = respond.send(snapshot);
                        }
                    }
                }
            })
            .ok();

            let is_master = {
                let cfg = self.config.read().await;
                cfg.tunnel
                    .master_url
                    .as_ref()
                    .is_none_or(|v| v.trim().is_empty())
            };
            let event = init_event(rpc_url);
            event
                .hook(EventIdent {
                    id: inst.clone(),
                    is_master,
                })
                .await;
            event.hook(OwnedStatic::from(self.router)).await;
            event
                .hook(crate::rpc::inspect::InspectHook::new(
                    self.router,
                    inst.clone(),
                ))
                .await;
            event
                .hook(crate::tunnel::TunnelControlHook::new(tun_tx))
                .await;
            event
                .hook(crate::tunnel::TunnelInspectHook::new(
                    tun_inspect_tx,
                    is_master,
                    inst.clone(),
                ))
                .await;
            event.clone().start();
        }

        // Start server.
        let listener = LureListener::bind(address).await?;
        let semaphore = Arc::new(Semaphore::new(max_connections));
        let rate_limiter: Option<RateLimiterController<IpAddr>> = if rate_limit_by_ip == 0 {
            None
        } else {
            Some(RateLimiterController::new(rate_limit_by_ip, cooldown))
        };

        loop {
            let (mut client, addr) = listener.accept().await?;

            self.metrics.record_open();

            // Read incoming PROXY protocol header if enabled
            let (client_addr, leftover) = if proxy_protocol {
                match read_proxy_protocol_addr(&mut client).await {
                    Ok((real_addr, leftover)) => (real_addr, leftover),
                    Err(e) => {
                        LureLogger::proxy_protocol_failure(&addr, &e);
                        drop(client);
                        continue;
                    }
                }
            } else {
                (addr, Vec::new())
            };

            // Apply IP-based rate limiting against the real client IP
            let ip = client_addr.ip();
            if let Some(rate_limiter) = &rate_limiter
                && let crate::threat::ratelimit::RateLimitResult::Disallowed { retry_after: _ra } =
                    rate_limiter.check(&ip)
            {
                LureLogger::rate_limited(&ip);
                drop(client);
                continue;
            }

            // Try to acquire semaphore (non-blocking)
            match semaphore.clone().try_acquire_owned() {
                Ok(permit) => {
                    if dotenvy::var("NO_NODELAY").is_err()
                        && let Err(e) = client.set_nodelay(true)
                    {
                        LureLogger::tcp_nodelay_failed(&e);
                    }

                    let lure = self;
                    let handler = async move {
                        if let Err(e) = lure.handle_connection(client, client_addr, leftover).await
                        {
                            LureLogger::connection_closed(&client_addr, &e);
                        }
                        drop(permit);
                    };
                    if backend_kind() == BackendKind::Uring {
                        net::sock::uring::spawn(handler);
                    } else {
                        spawn_named("Connection handler", handler)?;
                    }
                }
                Err(_) => {
                    // Too many connections, reject immediately
                    drop(client);
                }
            }
            yield_now().await;
        }
    }

    async fn handle_connection(
        &self,
        client_socket: crate::sock::LureConnection,
        address: SocketAddr,
        leftover: Vec<u8>,
    ) -> anyhow::Result<()> {
        LureLogger::new_connection(&address);

        self.handle_handshake(client_socket, address, leftover)
            .await?;
        Ok(())
    }

    async fn handle_handshake(
        &self,
        mut connection: crate::sock::LureConnection,
        client_addr: SocketAddr,
        leftover: Vec<u8>,
    ) -> anyhow::Result<()> {
        let start = Instant::now();
        const HANDSHAKE_INTENT: ClientIntent = ClientIntent {
            tag: IntentTag::Handshake,
            duration: Duration::from_secs(5),
        };
        let ingress = self
            .threat
            .nuisance(
                self.read_ingress_hello(&mut connection, leftover),
                HANDSHAKE_INTENT,
            )
            .await
            .inspect_err(|err| {
                if let Some(ClientFail::Timeout { intent, .. }) = err.downcast_ref::<ClientFail>() {
                    LureLogger::deadline_missed(
                        "client handshake",
                        intent.duration,
                        Some(&client_addr),
                        None,
                    );
                } else {
                    if let Some(version) = unsupported_tunnel_version(err) {
                        LureLogger::tunnel_protocol_rejected(&client_addr, version, tun::VERSION);
                    }
                    LureLogger::parser_failure(&client_addr, "client handshake", err);
                }
            })?
            .inspect_err(|err| {
                if let Some(version) = unsupported_tunnel_version(err) {
                    LureLogger::tunnel_protocol_rejected(&client_addr, version, tun::VERSION);
                }
                LureLogger::parser_failure(&client_addr, "client handshake", err);
            })?;

        let (hs, buffered, handshake_raw) = match ingress {
            IngressHello::Minecraft {
                handshake,
                buffered,
                raw,
            } => (handshake, buffered, raw),
            IngressHello::Tunnel { hello } => {
                if hello.version < tun::V5_VERSION {
                    LureLogger::tunnel_legacy_protocol(
                        &client_addr,
                        hello.version,
                        tun::VERSION,
                        hello.intent,
                    );
                }
                if let Err(err) = self.handle_tunnel_ingress(connection, hello).await {
                    LureLogger::tunnel_ingress_error("handle_tunnel_ingress", &err);
                    return Err(err);
                }
                return Ok(());
            }
        };

        let handler =
            EncodedConnection::with_buffered(connection, SocketIntent::GreetToProxy, buffered);
        let state_attr = match hs.next_state {
            HandshakeNextState::Status => "status",
            HandshakeNextState::Login => "login",
        };
        self.metrics.record_attempt(state_attr);
        let elapsed_ms = start.elapsed().as_millis() as u64;
        LureLogger::handshake_completed(elapsed_ms, state_attr);
        self.metrics.record_duration(elapsed_ms, state_attr);

        let resolved = if let Ok(resolved) = timeout(
            Duration::from_secs(1),
            self.router.resolve(&hs.get_stripped_hostname()),
        )
        .await
        {
            resolved
        } else {
            LureLogger::deadline_missed(
                "router.resolve",
                Duration::from_secs(1),
                Some(&client_addr),
                Some(&hs.server_address),
            );
            None
        };

        match hs.next_state {
            HandshakeNextState::Status => {
                self.handle_status(handler, &hs, resolved, handshake_raw, client_addr)
                    .await
            }
            HandshakeNextState::Login => {
                self.handle_proxy(handler, &hs, resolved, handshake_raw, client_addr)
                    .await
            }
        }
    }

    async fn handle_status(
        &self,
        mut client: EncodedConnection,
        handshake: &OwnedHandshake,
        resolved: Option<ResolvedRoute>,
        _handshake_raw: Vec<u8>,
        client_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        const INTENT: ClientIntent = ClientIntent {
            tag: IntentTag::Query,
            duration: Duration::from_secs(1),
        };
        let config = self.config_snapshot().await;
        let req = match self
            .threat
            .nuisance(client.recv::<StatusRequestC2s>(), INTENT)
            .await
        {
            Ok(Ok(packet)) => packet,
            Ok(Err(err)) | Err(err) => {
                if let Some(ClientFail::Timeout { intent, .. }) = err.downcast_ref::<ClientFail>() {
                    LureLogger::deadline_missed(
                        "client status query request",
                        intent.duration,
                        Some(&client_addr),
                        None,
                    );
                } else {
                    LureLogger::parser_failure(&client_addr, "client status query request", &err);
                }
                return Err(err);
            }
        };
        let Some(resolved) = resolved else {
            self.status_error(
                &mut client,
                &config,
                "ROUTE_NOT_FOUND",
                "Server route not found",
            )
            .await?;
            query::handle_ping_pong_local(&mut client, self.threat).await?;
            return Ok(());
        };

        let route = &resolved.route;
        let route_id = route.id;
        let tunnel = resolved.tunnel;
        let requested_tunnel = route_requests_tunnel(route, tunnel);
        let resolved_key_id = if requested_tunnel {
            self.resolve_tunnel_key_id(route, tunnel).await
        } else {
            None
        };
        let pretend_tunnel =
            resolved_key_id.is_some_and(|key_id| should_pretend_tunnel_key(&config, key_id));
        let use_tunnel = requested_tunnel && !pretend_tunnel;

        // Check OverrideQuery flag: serve placeholder without contacting backend
        if route.override_query() {
            debug!(
                "OverrideQuery set for route {}, serving placeholder",
                route_id
            );
            query::send_status_failure(&mut client, &config, "OVERRIDE_QUERY").await?;
            query::handle_ping_pong_local(&mut client, self.threat).await?;
            return Ok(());
        }

        // Check CacheQuery flag: try cache before backend
        if route.cache_query() {
            if let Some(cached_json) = self.router.query_cache().get(route_id).await {
                debug!(
                    "CacheQuery cache hit for route {}, serving from cache",
                    route_id
                );
                query::send_status_response(&mut client, &cached_json).await?;
                query::handle_ping_pong_local(&mut client, self.threat).await?;
                return Ok(());
            }
            debug!(
                "CacheQuery cache miss for route {}, querying backend",
                route_id
            );
        }

        // Live backend query path (used when cache_query is false, or on cache miss)
        let backend_addr = resolved.endpoint;
        let backend_label = backend_addr.to_string();

        let mut server = if use_tunnel {
            let Some(key_id) = resolved_key_id else {
                self.status_error(
                    &mut client,
                    &config,
                    "TUNNEL_TOKEN_MISSING",
                    "Tunnel is unavailable for this route",
                )
                .await?;
                return Ok(());
            };

            if configured_tunmaster_url(&config).is_some() {
                if let Err(err) = self
                    .tunnels
                    .authorize_route_key(key_id, &route.auth_mode)
                    .await
                {
                    LureLogger::backend_failure(
                        Some(&client_addr),
                        backend_addr,
                        "tunnel auth",
                        &err,
                    );
                    self.status_error(
                        &mut client,
                        &config,
                        "TUNNEL_UNAVAILABLE",
                        "Tunnel is unavailable for this route",
                    )
                    .await?;
                    query::handle_ping_pong_local(&mut client, self.threat).await?;
                    return Ok(());
                }
                let mut session = [0u8; 32];
                fill_random(&mut session)?;
                let request = tun::ControlMessage::Status {
                    id: hex::encode(session),
                    host: handshake.server_address.to_string(),
                    target: backend_addr,
                    port: handshake.server_port,
                    protocol_version: handshake.protocol_version,
                    client_addr: Some(client_addr),
                    proxy_protocol: route.proxied(),
                };
                match self
                    .tunnels
                    .request_control_status(key_id, SessionToken(session), request)
                    .await
                {
                    Ok(json) => {
                        if route.cache_query() {
                            self.router
                                .query_cache()
                                .set(route_id, json.as_bytes().to_vec())
                                .await;
                        }
                        query::send_status_response(&mut client, json.as_bytes()).await?;
                        query::handle_ping_pong_local(&mut client, self.threat).await?;
                    }
                    Err(err) => {
                        LureLogger::backend_failure(
                            Some(&client_addr),
                            backend_addr,
                            "edge status",
                            &err,
                        );
                        self.status_error(
                            &mut client,
                            &config,
                            "TUNNEL_UNAVAILABLE",
                            "Tunnel is unavailable or not ready",
                        )
                        .await?;
                        query::handle_ping_pong_local(&mut client, self.threat).await?;
                    }
                }
                return Ok(());
            }

            // v5+ fast path: agent performs MC status handshake locally, returns just JSON
            if let Some(json) = self
                .try_tunnel_status_query_fast_path(
                    route.as_ref(),
                    backend_addr,
                    key_id,
                    handshake,
                    client_addr,
                )
                .await?
            {
                if route.cache_query() {
                    self.router
                        .query_cache()
                        .set(route_id, json.as_bytes().to_vec())
                        .await;
                    debug!("CacheQuery cached response for route {}", route_id);
                }
                query::send_status_response(&mut client, json.as_bytes()).await?;
                query::handle_ping_pong_local(&mut client, self.threat).await?;
                return Ok(());
            }

            match self
                .open_tunnel_status_connection(
                    route.as_ref(),
                    backend_addr,
                    key_id,
                    handshake,
                    client_addr,
                )
                .await
            {
                Ok(server) => server,
                Err(err) => {
                    LureLogger::backend_failure(
                        Some(&client_addr),
                        backend_addr,
                        "tunnel connect",
                        &err,
                    );
                    self.status_error(
                        &mut client,
                        &config,
                        "TUNNEL_UNAVAILABLE",
                        "Tunnel is unavailable or not ready",
                    )
                    .await?;
                    return Ok(());
                }
            }
        } else {
            let backend = match backend::connect(
                backend_addr,
                handshake,
                Some(resolved.endpoint_host.as_str()),
                backend_addr.port(),
                route.preserve_host(),
                route.proxied(),
                &config,
                client_addr,
            )
            .await
            {
                Ok(connection) => connection,
                Err(backend::BackendConnectError::Connect(err)) => {
                    if err.downcast_ref::<Elapsed>().is_some() {
                        LureLogger::deadline_missed(
                            "backend connect",
                            Duration::from_secs(3),
                            Some(&client_addr),
                            Some(&backend_label),
                        );
                    } else {
                        LureLogger::backend_failure(
                            Some(&client_addr),
                            backend_addr,
                            "connect",
                            &err,
                        );
                    }
                    self.status_error(
                        &mut client,
                        &config,
                        "MESSAGE_CANNOT_CONNECT",
                        "Backend is offline or unreachable",
                    )
                    .await?;
                    return Ok(());
                }
                Err(backend::BackendConnectError::Handshake(err)) => {
                    if err.downcast_ref::<Elapsed>().is_some() {
                        LureLogger::deadline_missed(
                            "backend handshake",
                            Duration::from_secs(1),
                            Some(&client_addr),
                            Some(&backend_label),
                        );
                    } else {
                        LureLogger::backend_failure(
                            Some(&client_addr),
                            backend_addr,
                            "handshake",
                            &err,
                        );
                    }
                    self.status_error(
                        &mut client,
                        &config,
                        "STATUS_HANDSHAKE_FAILED",
                        "Backend did not complete the handshake",
                    )
                    .await?;
                    return Ok(());
                }
            };

            EncodedConnection::new(backend, SocketIntent::GreetToBackend)
        };

        server.send(&req).await?;

        let response = match server.recv::<StatusResponseS2c>().await {
            Ok(r) => r,
            Err(err) => {
                LureLogger::parser_failure(&client_addr, "backend status response", &err);
                self.status_error(
                    &mut client,
                    &config,
                    "STATUS_INVALID_RESPONSE",
                    "Backend returned an invalid status response",
                )
                .await?;
                return Ok(());
            }
        };

        // If CacheQuery is set, intercept and cache the response JSON before sending to client
        if route.cache_query() {
            let json_bytes = response.json.0.as_bytes().to_vec();
            self.router.query_cache().set(route_id, json_bytes).await;
            debug!("CacheQuery cached response for route {}", route_id);
        }

        client.send(&response).await?;

        // Handle ping/pong locally if CacheQuery is active, otherwise proxy to backend
        if route.cache_query() {
            query::handle_ping_pong_local(&mut client, self.threat).await?;
        } else {
            let ping = match self
                .threat
                .nuisance(client.recv::<StatusPingC2s>(), INTENT)
                .await
            {
                Ok(Ok(packet)) => packet,
                Ok(Err(err)) => {
                    LureLogger::parser_failure(&client_addr, "client status ping", &err);
                    return Err(err);
                }
                Err(err) => {
                    if let Some(ClientFail::Timeout { intent, .. }) =
                        err.downcast_ref::<ClientFail>()
                    {
                        LureLogger::deadline_missed(
                            "client status ping",
                            intent.duration,
                            Some(&client_addr),
                            None,
                        );
                    } else {
                        LureLogger::parser_failure(&client_addr, "client status ping", &err);
                    }
                    return Err(err);
                }
            };
            server.send(&ping).await?;
            match server.recv::<StatusPongS2c>().await {
                Ok(pong_packet) => client.send(&pong_packet).await?,
                Err(err) => {
                    LureLogger::parser_failure(&client_addr, "backend status pong", &err);
                    self.metrics.record_failure("status");
                    client
                        .send(&StatusPongS2c {
                            payload: ping.payload,
                        })
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn handle_proxy(
        &self,
        mut client: EncodedConnection,
        handshake: &OwnedHandshake,
        resolved: Option<ResolvedRoute>,
        handshake_raw: Vec<u8>,
        address: SocketAddr,
    ) -> anyhow::Result<()> {
        const INTENT: ClientIntent = ClientIntent {
            tag: IntentTag::Handshake,
            duration: Duration::from_secs(5),
        };

        let (login, login_raw) = {
            let login_frame = self
                .threat
                .nuisance(client.recv_login_start(handshake.protocol_version), INTENT)
                .await??;
            (
                OwnedLoginStart::from_packet(login_frame.packet),
                login_frame.raw,
            )
        };
        let profile = Arc::new(Profile {
            name: Arc::clone(&login.username),
            uuid: login.profile_id,
        });
        let hostname = handshake.get_stripped_hostname();
        let hostname = hostname.as_ref();

        let Some(resolved) = resolved else {
            self.disconnect_login(&mut client, address, |config| {
                (
                    config.string_value("ROUTE_NOT_FOUND"),
                    format!("ROUTE_NOT_FOUND: route '{hostname}' not found"),
                )
            })
            .await;
            return Ok(());
        };

        let tunnel = resolved.tunnel;
        let requested_tunnel = route_requests_tunnel(resolved.route.as_ref(), tunnel);

        // Block local IP clients unless route explicitly permits or the effective route uses a
        // tunnel-backed target.
        if enforce_local_ip_block() && !resolved.route.allows_local() && !requested_tunnel {
            let ip = address.ip();
            if is_local_ip(ip) {
                self.disconnect_login(&mut client, address, |config| {
                    (
                        config.string_value("LOCAL_NOT_ALLOWED"),
                        format!(
                            "LOCAL_NOT_ALLOWED: local address {ip} not permitted on this route"
                        ),
                    )
                })
                .await;
                return Ok(());
            }
        }

        // Transfer packets are Configuration-state only. This login-stage path must not emit them
        // until the proxy has explicit configuration-state support, so fall through for now.
        const TRANSFER_MIN_PROTOCOL: i32 = 766; // MC 1.20.5+
        if resolved.route.redirection() && handshake.protocol_version >= TRANSFER_MIN_PROTOCOL {
            debug!(
                "route redirection requested for host={}, but configuration-state transfer \
                 is not implemented yet; using normal proxy flow",
                hostname
            );
        }

        let Some((session, route)) = self
            .create_proxy_session(&mut client, address, hostname, &resolved, profile)
            .await
        else {
            return Ok(());
        };

        let server_address = session.destination_addr;
        // Tenant tunnel key is optional. We only hard-require it when an endpoint explicitly opts
        // into tunnel mode with @tunnel-key or @<key_id>.
        let resolved_key_id = self.resolve_tunnel_key_id(route.as_ref(), tunnel).await;
        let config = self.config_snapshot().await;
        let pretend_tunnel =
            resolved_key_id.is_some_and(|key_id| should_pretend_tunnel_key(&config, key_id));

        if requested_tunnel && !pretend_tunnel {
            if let Some(key_id) = resolved_key_id {
                session.inspect.set_tunnel(true);
                let _ = self
                    .handle_tunnel_session(
                        client,
                        handshake_raw,
                        &login_raw,
                        route.as_ref(),
                        &session,
                        key_id,
                        address,
                    )
                    .await
                    .map_err(|e| {
                        let re = ReportableError::from(e);
                        LureLogger::tunnel_session_error(
                            "session handling",
                            &server_address,
                            Some(socket_backend_label(backend_kind())),
                            &re,
                        );
                        re
                    });
                let _ = session.terminate().await;
                return Ok(());
            }

            // Endpoint explicitly requested tunnel but there is no usable key.
            if !matches!(tunnel, crate::router::TunnelOpt::None) {
                let () = self
                    .disconnect_login(&mut client, session.client_addr, |config| {
                        (
                            config.string_value("TUNNEL_TOKEN_MISSING"),
                            "TUNNEL_TOKEN_MISSING: missing tenant tunnel key or route token for endpoint @tunnel-key/@<key_id>",
                        )
                    })
                    .await;
                let _ = session.terminate().await;
                return Ok(());
            }
        }

        // Either tunnel wasn't requested, or it was best-effort and no key exists: use normal proxy.
        {
            session.inspect.set_tunnel(false);
            let _ = self
                .handle_proxy_session(client, handshake, route.as_ref(), &session, &login_raw)
                .await
                .map_err(|e| {
                    let re = ReportableError::from(e);
                    LureLogger::connection_error(&address, Some(&server_address), &re);
                    re
                });
        }
        let _ = session.terminate().await;

        Ok(())
    }

    async fn handle_tunnel_session(
        &self,
        mut client: EncodedConnection,
        handshake_raw: Vec<u8>,
        login_raw: &[u8],
        route: &Route,
        session: &Session,
        key_id: TokenKeyId,
        client_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        let _ = route; // key selection is performed in the caller

        let agent_connection = self
            .open_tunnel_connection(route, session.destination_addr, key_id, client_addr)
            .await?;

        let mut agent = EncodedConnection::new(agent_connection, SocketIntent::GreetToBackend);
        agent.send_raw(&handshake_raw).await?;
        agent.send_raw(login_raw).await?;

        let pending = client.take_pending_inbound();
        if !pending.is_empty() {
            agent.send_raw(&pending).await?;
        }

        passthrough_now(client.into_inner(), agent.into_inner(), session).await?;
        Ok(())
    }

    async fn try_tunnel_status_query_fast_path(
        &self,
        _route: &Route,
        target: SocketAddr,
        key_id: TokenKeyId,
        handshake: &OwnedHandshake,
        _client_addr: SocketAddr,
    ) -> anyhow::Result<Option<String>> {
        let agent_version = self.tunnels.agent_version(key_id).await.unwrap_or(0);
        if agent_version < tun::V5_VERSION {
            return Ok(None);
        }

        let mut session_bytes = [0u8; 32];
        fill_random(&mut session_bytes)?;
        let session_token = SessionToken(session_bytes);

        let server_addr_str = format!("{}:{}", handshake.server_address, handshake.server_port);
        let server_address = resolve_socket_addr(&server_addr_str).map_err(|e| {
            anyhow::anyhow!("failed to resolve handshake server address {server_addr_str}: {e}")
        })?;

        let receiver = self
            .tunnels
            .request_query_from_agent(
                key_id,
                session_token,
                handshake.protocol_version,
                server_address,
                target,
            )
            .await?;

        match timeout(Duration::from_secs(10), receiver).await {
            Ok(Ok(response)) => Ok(Some(response.json)),
            Ok(Err(_)) => anyhow::bail!("tunnel agent dropped query session"),
            Err(_) => anyhow::bail!("tunnel agent query timeout"),
        }
    }

    async fn open_tunnel_status_connection(
        &self,
        route: &Route,
        target: SocketAddr,
        key_id: TokenKeyId,
        handshake: &OwnedHandshake,
        client_addr: SocketAddr,
    ) -> anyhow::Result<EncodedConnection> {
        let connection = self
            .open_tunnel_connection(route, target, key_id, client_addr)
            .await?;
        let mut server = EncodedConnection::new(connection, SocketIntent::GreetToBackend);
        let packet = net::mc::HandshakeC2s {
            protocol_version: net::mc::VarInt(handshake.protocol_version),
            server_address: net::mc::BoundedStr(&handshake.server_address),
            server_port: net::mc::BEu16(handshake.server_port),
            next_state: HandshakeNextState::Status,
        };
        let encoded = crate::packet::encode_uncompressed_packet(&packet)?;
        server.send_raw(&encoded).await?;
        Ok(server)
    }

    async fn open_tunnel_connection(
        &self,
        route: &Route,
        target: SocketAddr,
        key_id: TokenKeyId,
        client_addr: SocketAddr,
    ) -> anyhow::Result<crate::sock::LureConnection> {
        let mut session_bytes = [0u8; 32];
        fill_random(&mut session_bytes)?;
        let session_token = SessionToken(session_bytes);
        let from = self.tunnel_forward_addr().await?;
        let dispatch = self.tunnel_agent_dispatch().await?;
        let tunmaster_enabled = matches!(dispatch, TunnelAgentDispatch::Tunmaster(_));
        let ready = if tunmaster_enabled {
            Some(self.tunnels.prepare_control_ready(session_token).await)
        } else {
            None
        };

        let receiver = self
            .tunnel_agents
            .dispatch_router_request(
                MasterForwardTunnelRequest {
                    tunnel_id: key_id,
                    session: session_token,
                    ttl: 1,
                    client_addr: route.proxied().then_some(client_addr),
                    tunnel_agent_request: tun::TunnelAgentRequest { from, to: target },
                },
                target,
                &route.auth_mode,
                dispatch,
            )
            .await;
        let mut receiver = match receiver {
            Ok(receiver) => receiver,
            Err(err) => {
                self.tunnels.clear_control_ready(session_token).await;
                return Err(err);
            }
        };

        let accepted = if let Some(ready) = ready {
            tokio::select! {
                accepted = &mut receiver => {
                    self.tunnels.clear_control_ready(session_token).await;
                    match accepted {
                        Ok(accepted) => Some(accepted),
                        Err(_) => {
                            self.tunnels
                                .rollback_local_session(key_id, session_token)
                                .await;
                            anyhow::bail!("tunnel agent dropped session");
                        }
                    }
                }
                ready_res = timeout(Duration::from_secs(8), ready) => {
                    match ready_res {
                        Ok(Ok(Ok(()))) => None,
                        Ok(Ok(Err(err))) => {
                            self.tunnels
                                .rollback_local_session(key_id, session_token)
                                .await;
                            return Err(err);
                        }
                        Ok(Err(_)) => {
                            self.tunnels.clear_control_ready(session_token).await;
                            self.tunnels
                                .rollback_local_session(key_id, session_token)
                                .await;
                            anyhow::bail!("tunnel backend readiness channel closed");
                        }
                        Err(_) => {
                            self.tunnels.clear_control_ready(session_token).await;
                            self.tunnels
                                .rollback_local_session(key_id, session_token)
                                .await;
                            anyhow::bail!("tunnel backend readiness timeout");
                        }
                    }
                }
            }
        } else {
            None
        };

        let mut accepted = match accepted {
            Some(accepted) => accepted,
            None => match timeout(Duration::from_secs(10), receiver).await {
                Ok(Ok(accepted)) => accepted,
                Ok(Err(_)) => {
                    self.tunnels
                        .rollback_local_session(key_id, session_token)
                        .await;
                    anyhow::bail!("tunnel agent dropped session");
                }
                Err(_) => {
                    self.tunnels
                        .rollback_local_session(key_id, session_token)
                        .await;
                    anyhow::bail!("tunnel agent connect timeout");
                }
            },
        };

        if route.proxied() && accepted.agent_version < tun::V5_VERSION {
            let config = self.config_snapshot().await;
            let header = backend::proxy_protocol_header(&config, client_addr)?;
            accepted.connection.write_all(header).await?;
        }
        Ok(accepted.connection)
    }

    async fn handle_tunnel_ingress(
        &self,
        connection: crate::sock::LureConnection,
        hello: tun::AgentHello,
    ) -> anyhow::Result<()> {
        let key_id = TokenKeyId(hello.key_id);
        match hello.intent {
            tun::Intent::Listen => {
                self.tunnels
                    .register_listener(
                        key_id,
                        hello.timestamp,
                        hello.hmac,
                        connection,
                        hello.version,
                    )
                    .await?;
            }
            tun::Intent::Connect => {
                let Some(session) = hello.session else {
                    anyhow::bail!("tunnel connect missing session token");
                };
                self.tunnels
                    .accept_connect(
                        key_id,
                        hello.timestamp,
                        hello.hmac,
                        SessionToken(session),
                        connection,
                        hello.version,
                    )
                    .await?;
            }
            tun::Intent::Forward => {
                let Some(forward) = hello.forward else {
                    anyhow::bail!("forwarded tunnel hello missing payload");
                };
                self.tunnel_agents
                    .dispatch_external_request(
                        // dispatch_external_request only consumes the
                        // MasterForwardTunnelRequest, so connection remains
                        // available for the ForwardAck write below.
                        MasterForwardTunnelRequest {
                            tunnel_id: key_id,
                            session: SessionToken(forward.session),
                            ttl: forward.ttl,
                            tunnel_agent_request: forward.request,
                            client_addr: forward.client_addr,
                        },
                        hello.timestamp,
                        hello.hmac,
                        self.tunnel_agent_mode().await,
                    )
                    .await?;
                let mut buf = Vec::new();
                tun::encode_server_msg(&tun::ServerMsg::ForwardAck(forward.session), &mut buf);
                let mut connection = connection;
                connection.write_all(buf).await?;
            }
            tun::Intent::Beacon => {
                self.tunnels
                    .record_beacon(key_id, hello.timestamp, hello.hmac)
                    .await?;
                let mut buf = Vec::new();
                tun::encode_server_msg(&tun::ServerMsg::ForwardAck(hello.hmac), &mut buf);
                let mut connection = connection;
                connection.write_all(buf).await?;
            }
            tun::Intent::Query => {
                let Some(query) = hello.query else {
                    anyhow::bail!("query intent hello missing query payload");
                };
                self.tunnels
                    .accept_query_response(
                        key_id,
                        hello.timestamp,
                        hello.hmac,
                        SessionToken(query.session),
                        query.json,
                        hello.version,
                    )
                    .await?;
            }
            tun::Intent::Control => {
                if hello.version < tun::VERSION {
                    anyhow::bail!("control connection requires current tunnel wire version");
                }
                self.tunnels
                    .register_control(key_id, hello.timestamp, hello.hmac, connection)
                    .await?;
            }
        }
        Ok(())
    }

    async fn tunnel_agent_mode(&self) -> TunnelAgentMode {
        if self
            .config
            .read()
            .await
            .tunnel
            .master_url
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty())
        {
            TunnelAgentMode::Slave
        } else {
            TunnelAgentMode::Master
        }
    }

    async fn resolve_tunnel_key_id(
        &self,
        route: &Route,
        tunnel: crate::router::TunnelOpt,
    ) -> Option<TokenKeyId> {
        match tunnel {
            crate::router::TunnelOpt::KeyId(id) => Some(TokenKeyId(id)),
            crate::router::TunnelOpt::ZoneDefault => {
                self.tunnels.key_id_for_zone(route.zone).await.or_else(|| {
                    route.tunnel_token.map(|token| {
                        TokenKeyId({
                            let mut arr = [0u8; 8];
                            arr.copy_from_slice(&token[..8]);
                            arr
                        })
                    })
                })
            }
            crate::router::TunnelOpt::None => {
                if let Some(token) = route.tunnel_token {
                    Some(TokenKeyId({
                        let mut arr = [0u8; 8];
                        arr.copy_from_slice(&token[..8]);
                        arr
                    }))
                } else {
                    self.tunnels.key_id_for_zone(route.zone).await
                }
            }
        }
    }

    async fn tunnel_agent_dispatch(&self) -> anyhow::Result<TunnelAgentDispatch> {
        let config = self.config.read().await;
        if let Some(url) = configured_tunmaster_url(&config) {
            return Ok(TunnelAgentDispatch::Tunmaster(url.to_owned()));
        }
        let master_url = config.tunnel.master_url.clone();
        drop(config);
        let Some(master_url) = master_url.filter(|value| !value.trim().is_empty()) else {
            return Ok(TunnelAgentDispatch::LocalAgent);
        };
        Ok(TunnelAgentDispatch::Master(resolve_socket_addr(
            &master_url,
        )?))
    }

    async fn tunnel_forward_addr(&self) -> anyhow::Result<SocketAddr> {
        let (selected, source) = {
            let config = self.config.read().await;
            if let Some(advertised_addr) = config
                .advertised_addr
                .as_ref()
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
            {
                (advertised_addr.to_string(), "advertised_addr")
            } else {
                (config.bind.clone(), "bind")
            }
        };

        let addr = resolve_socket_addr(&selected)?;
        if !is_routable_forward_ip(addr.ip()) {
            anyhow::bail!(
                "tunnel forward address {addr} from {source} is not remotely routable; \
                 configure advertised_addr with a public host:port"
            );
        }
        Ok(addr)
    }

    async fn read_ingress_hello(
        &self,
        connection: &mut crate::sock::LureConnection,
        initial: Vec<u8>,
    ) -> anyhow::Result<IngressHello> {
        let mut buf = initial;
        let mut read_buf = vec![0u8; 1024];
        loop {
            if !buf.is_empty() && buf.len() >= 4 {
                break;
            }
            let (n, next) = connection.read_chunk(read_buf).await?;
            read_buf = next;
            if n == 0 {
                anyhow::bail!("unexpected eof while reading hello");
            }
            buf.extend_from_slice(&read_buf[..n]);
            if buf.len() >= 4 {
                break;
            }
        }

        if buf.starts_with(&tun::MAGIC) {
            let hello = self.read_tunnel_hello(connection, buf).await?;
            return Ok(IngressHello::Tunnel { hello });
        }

        let mut decoder = PacketDecoder::new();
        decoder.queue_slice(&buf);
        loop {
            if let Some(frame) = decoder.try_next_packet()? {
                let handshake = decode_handshake_frame(&frame)?;
                let mut raw = Vec::new();
                encode_raw_packet(&mut raw, frame.id, &frame.body)?;
                let pending = decoder.take_pending_bytes();
                return Ok(IngressHello::Minecraft {
                    handshake: OwnedHandshake::from_packet(handshake),
                    buffered: pending,
                    raw,
                });
            }
            let (n, next) = connection.read_chunk(read_buf).await?;
            read_buf = next;
            if n == 0 {
                return Err(anyhow::anyhow!("unexpected eof while reading handshake"));
            }
            decoder.queue_slice(&read_buf[..n]);
        }
    }

    async fn read_tunnel_hello(
        &self,
        connection: &mut crate::sock::LureConnection,
        mut buf: Vec<u8>,
    ) -> anyhow::Result<tun::AgentHello> {
        loop {
            if let Some((hello, _consumed)) = tun::decode_agent_hello(&buf)? {
                return Ok(hello);
            }

            let mut read_buf = vec![0u8; 1024];
            let (n, next) = connection.read_chunk(read_buf).await?;
            read_buf = next;
            if n == 0 {
                anyhow::bail!("unexpected eof while reading tunnel hello");
            }
            buf.extend_from_slice(&read_buf[..n]);
        }
    }

    async fn handle_proxy_session(
        &self,
        mut client: EncodedConnection,
        handshake: &OwnedHandshake,
        route: &Route,
        session: &Session,
        login_raw: &[u8],
    ) -> anyhow::Result<()> {
        let config = self.config_snapshot().await;
        let server_address = session.destination_addr;
        let client_addr = session.client_addr;
        let hostname = handshake.server_address.as_ref();

        let owned_stream = match backend::connect(
            server_address,
            handshake,
            Some(session.endpoint_host.as_str()),
            server_address.port(),
            route.preserve_host(),
            route.proxied(),
            &config,
            client_addr,
        )
        .await
        {
            Ok(stream) => stream,
            Err(backend::BackendConnectError::Connect(err)) => {
                let err = self
                    .disconnect_backend_error(
                        &mut client,
                        client_addr,
                        server_address,
                        hostname,
                        "connection",
                        err,
                    )
                    .await?;
                return Err(err.into());
            }
            Err(backend::BackendConnectError::Handshake(err)) => {
                let err = self
                    .disconnect_backend_error(
                        &mut client,
                        client_addr,
                        server_address,
                        hostname,
                        "handshake",
                        err,
                    )
                    .await?;
                return Err(err.into());
            }
        };
        let mut server = EncodedConnection::new(owned_stream, SocketIntent::GreetToBackend);
        server.send_raw(login_raw).await?;

        let pending = client.take_pending_inbound();
        if !pending.is_empty() {
            server.send_raw(&pending).await?;
        }

        passthrough_now(client.into_inner(), server.into_inner(), session).await?;
        Ok(())
    }

    async fn status_error(
        &self,
        client: &mut EncodedConnection,
        config: &LureConfig,
        label: &str,
        fallback: &str,
    ) -> anyhow::Result<()> {
        self.metrics.record_failure("status");
        query::send_status_failure_with_fallback(client, config, label, fallback).await
    }

    async fn disconnect_login<F, S, L>(
        &self,
        client: &mut EncodedConnection,
        address: SocketAddr,
        make_reason: F,
    ) where
        F: FnOnce(&LureConfig) -> (S, L),
        S: AsRef<str>,
        L: AsRef<str>,
    {
        let config = self.config_snapshot().await;
        let (public_reason, log_reason) = make_reason(&config);
        self.metrics.record_failure("login");
        if let Err(err) = self
            .errors
            .disconnect_with_log(client, address, || (public_reason, log_reason))
            .await
        {
            LureLogger::disconnect_failure(&address, &err);
        }
    }

    async fn create_proxy_session(
        &self,
        client: &mut EncodedConnection,
        address: SocketAddr,
        hostname: &str,
        resolved: &ResolvedRoute,
        profile: Arc<Profile>,
    ) -> Option<(SessionHandle, Arc<Route>)> {
        let session_result = timeout(
            Duration::from_secs(1),
            self.router
                .create_session_with_resolved(resolved, address, hostname, profile),
        )
        .await;

        match session_result {
            Ok(Ok((session, route))) => Some((session, route)),
            Ok(Err(e)) => {
                LureLogger::session_creation_failed(&address, hostname, &e);
                self.disconnect_login(client, address, |config| {
                    (
                        config.string_value("ERROR"),
                        format!("ERROR: session creation failed for host '{hostname}': {e}"),
                    )
                })
                .await;
                None
            }
            Err(_) => {
                LureLogger::deadline_missed(
                    "router.create_session",
                    Duration::from_secs(1),
                    Some(&address),
                    Some(hostname),
                );
                LureLogger::session_creation_timeout(&address, hostname);
                self.disconnect_login(client, address, |config| {
                    (
                        config.string_value("ERROR"),
                        format!("ERROR: session creation timed out for host '{hostname}'"),
                    )
                })
                .await;
                None
            }
        }
    }

    async fn disconnect_backend_error(
        &self,
        client: &mut EncodedConnection,
        client_addr: SocketAddr,
        server_address: SocketAddr,
        hostname: &str,
        stage: &str,
        err: anyhow::Error,
    ) -> anyhow::Result<ReportableError> {
        let config = self.config_snapshot().await;
        let err = ReportableError::from(err);
        let key = "MESSAGE_CANNOT_CONNECT";
        self.errors
            .disconnect_with_log(client, client_addr, || {
                (
                    config.string_value(key),
                    format!(
                        "{key}: backend {stage} to {server_address} for host '{hostname}': {err}"
                    ),
                )
            })
            .await?;
        Ok(err)
    }
}
