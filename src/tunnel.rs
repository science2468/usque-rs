use anyhow::{bail, Result};
use portable_atomic::{AtomicU64, Ordering};
use quiche::h3::NameValue;
use ring::rand::SecureRandom;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::icmp;
use crate::packet;
use crate::tls;

const MAX_DATAGRAM_SIZE: usize = 1350;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const STABLE_SESSION_DURATION: Duration = Duration::from_secs(30);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);
const QUIC_IDLE_TIMEOUT: u64 = 5_000;
const HEALTH_CHECK_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_CHECK_MAX_MISSES: u8 = 3;

/// Configuration for a MASQUE tunnel session.
pub struct TunnelConfig {
    pub endpoint: SocketAddr,
    pub sni: String,
    pub keepalive_period: Duration,
    pub mtu: u32,
    pub health_check_source: Option<Ipv4Addr>,
}

#[derive(Debug, thiserror::Error)]
#[error("data-plane health check failed: no response from {target} after {missed_probes} probes")]
struct HealthCheckFailed {
    target: Ipv4Addr,
    missed_probes: u8,
}

struct HealthCheck {
    source: Ipv4Addr,
    identifier: u16,
    next_sequence: u16,
    pending: Option<(u16, tokio::time::Instant)>,
    consecutive_misses: u8,
    next_probe_at: tokio::time::Instant,
}

impl HealthCheck {
    fn new(source: Ipv4Addr, identifier: u16) -> Self {
        Self {
            source,
            identifier,
            next_sequence: 0,
            pending: None,
            consecutive_misses: 0,
            next_probe_at: tokio::time::Instant::now(),
        }
    }

    fn deadline(&self) -> tokio::time::Instant {
        self.pending
            .map_or(self.next_probe_at, |(_, deadline)| deadline)
    }

    fn next_probe(&mut self) -> (u16, Vec<u8>) {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        (
            sequence,
            icmp::compose_ipv4_echo_request(
                self.source,
                HEALTH_CHECK_TARGET,
                self.identifier,
                sequence,
            ),
        )
    }

    fn mark_probe_sent(&mut self, sequence: u16, now: tokio::time::Instant) {
        self.pending = Some((sequence, now + HEALTH_CHECK_TIMEOUT));
    }

    fn defer_probe(&mut self, now: tokio::time::Instant) {
        self.next_probe_at = now + Duration::from_secs(1);
    }

    fn handle_reply(&mut self, packet: &[u8], now: tokio::time::Instant) -> bool {
        let Some(sequence) =
            icmp::parse_ipv4_echo_reply(packet, HEALTH_CHECK_TARGET, self.source, self.identifier)
        else {
            return false;
        };

        if self.pending.is_some_and(|(pending, _)| pending == sequence) {
            self.pending = None;
            self.consecutive_misses = 0;
            self.next_probe_at = now + HEALTH_CHECK_INTERVAL;
        }
        true
    }

    fn mark_data_received(&mut self, now: tokio::time::Instant) {
        self.pending = None;
        self.consecutive_misses = 0;
        self.next_probe_at = now + HEALTH_CHECK_INTERVAL;
    }

    fn record_timeout(&mut self, now: tokio::time::Instant) -> bool {
        if self.pending.is_some_and(|(_, deadline)| now >= deadline) {
            self.pending = None;
            self.consecutive_misses += 1;
            log::warn!(
                "data-plane probe timed out ({}/{})",
                self.consecutive_misses,
                HEALTH_CHECK_MAX_MISSES
            );
        }
        self.consecutive_misses >= HEALTH_CHECK_MAX_MISSES
    }
}

struct Stats {
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    dropped: AtomicU64,
    quic_lost: AtomicU64,
    quic_retrans: AtomicU64,
}

impl Stats {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            quic_lost: AtomicU64::new(0),
            quic_retrans: AtomicU64::new(0),
        })
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!(
            "{}h {:02}m {:02}s",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }
}

/// Run the MASQUE tunnel, reconnecting automatically when the session ends.
pub async fn maintain_tunnel(
    config: &Config,
    tunnel_cfg: &TunnelConfig,
    tun_dev: tun::Device,
) -> Result<()> {
    let async_dev = tun::AsyncDevice::new(tun_dev)
        .map_err(|e| anyhow::anyhow!("failed to create async TUN device: {e}"))?;
    let (mut tun_reader, mut tun_writer) = tokio::io::split(async_dev);

    let mut reconnect_delay = Duration::from_secs(1);
    let mut reconnect_attempt = 0u64;

    loop {
        reconnect_attempt += 1;
        eprintln!(
            "\r\x1b[2K[connecting attempt={reconnect_attempt}] {} ...",
            tunnel_cfg.endpoint
        );

        match run_tunnel_session(config, tunnel_cfg, &mut tun_reader, &mut tun_writer).await {
            Ok(session_duration) => {
                eprintln!(
                    "\r\x1b[2K[disconnected] Session ended after {}",
                    format_duration(session_duration)
                );
                if session_duration >= STABLE_SESSION_DURATION {
                    reconnect_delay = Duration::from_secs(1);
                }
            }
            Err(e) => {
                eprintln!("\r\x1b[2K[connection failed] {e:#}");
                if e.downcast_ref::<HealthCheckFailed>().is_some() {
                    reconnect_delay = Duration::from_secs(1);
                }
            }
        }

        eprintln!(
            "\r\x1b[2K[reconnecting] Retrying in {}s",
            reconnect_delay.as_secs()
        );
        tokio::time::sleep(reconnect_delay).await;
        reconnect_delay = reconnect_delay.saturating_mul(2).min(MAX_RECONNECT_DELAY);
    }
}

async fn run_tunnel_session<R, W>(
    config: &Config,
    tunnel_cfg: &TunnelConfig,
    tun_reader: &mut R,
    tun_writer: &mut W,
) -> Result<Duration>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let tls_material = tls::prepare_tls_material(config)?;

    let mut quic_config = quiche::Config::new(quiche::PROTOCOL_VERSION)
        .map_err(|e| anyhow::anyhow!("quiche config: {e}"))?;

    quic_config.verify_peer(false);
    quic_config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .map_err(|e| anyhow::anyhow!("set ALPN: {e}"))?;
    quic_config
        .load_cert_chain_from_pem_file(tls_material.cert_pem_file.path().to_str().unwrap())
        .map_err(|e| anyhow::anyhow!("load cert: {e}"))?;
    quic_config
        .load_priv_key_from_pem_file(tls_material.key_pem_file.path().to_str().unwrap())
        .map_err(|e| anyhow::anyhow!("load key: {e}"))?;

    quic_config.set_max_idle_timeout(QUIC_IDLE_TIMEOUT);
    quic_config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    quic_config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    quic_config.set_initial_max_data(10_000_000);
    quic_config.set_initial_max_stream_data_bidi_local(1_000_000);
    quic_config.set_initial_max_stream_data_bidi_remote(1_000_000);
    quic_config.set_initial_max_stream_data_uni(1_000_000);
    quic_config.set_initial_max_streams_bidi(100);
    quic_config.set_initial_max_streams_uni(100);
    quic_config.set_disable_active_migration(true);
    quic_config.enable_dgram(true, 1000, 1000);

    let bind_addr: SocketAddr = match tunnel_cfg.endpoint {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };

    let socket = tokio::net::UdpSocket::bind(bind_addr).await?;
    socket.connect(tunnel_cfg.endpoint).await?;
    let local_addr = socket.local_addr()?;
    eprintln!(
        "\r\x1b[2K[udp] Socket ready: local={local_addr}, remote={}",
        tunnel_cfg.endpoint
    );

    let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut scid)
        .map_err(|_| anyhow::anyhow!("RNG failure"))?;
    let scid = quiche::ConnectionId::from_ref(&scid);

    let mut conn = quiche::connect(
        Some(&tunnel_cfg.sni),
        &scid,
        local_addr,
        tunnel_cfg.endpoint,
        &mut quic_config,
    )
    .map_err(|e| anyhow::anyhow!("quiche connect: {e}"))?;

    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut buf = vec![0u8; 65535];

    let (write, send_info) = conn
        .send(&mut out)
        .map_err(|e| anyhow::anyhow!("initial send: {e}"))?;
    socket.send_to(&out[..write], send_info.to).await?;

    eprintln!(
        "\r\x1b[2K[quic] Handshake started (timeout={}s)",
        CONNECTION_TIMEOUT.as_secs()
    );
    let handshake_started = Instant::now();
    let handshake_deadline = tokio::time::Instant::now() + CONNECTION_TIMEOUT;
    loop {
        let remaining = handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!(
                "QUIC handshake timed out after {}s",
                CONNECTION_TIMEOUT.as_secs()
            );
        }
        let timeout = conn
            .timeout()
            .unwrap_or(Duration::from_millis(100))
            .min(remaining);

        tokio::select! {
            result = socket.recv(&mut buf) => {
                let len = result?;
                let recv_info = quiche::RecvInfo {
                    to: local_addr,
                    from: tunnel_cfg.endpoint,
                };
                if let Err(e) = conn.recv(&mut buf[..len], recv_info) {
                    log::debug!("QUIC handshake receive error: {e}");
                }
            }
            () = tokio::time::sleep(timeout) => {
                conn.on_timeout();
            }
        }

        loop {
            match conn.send(&mut out) {
                Ok((write, send_info)) => {
                    socket.send_to(&out[..write], send_info.to).await?;
                }
                Err(quiche::Error::Done) => break,
                Err(e) => bail!("send during handshake: {e}"),
            }
        }

        if conn.is_established() {
            eprintln!(
                "\r\x1b[2K[quic] Handshake succeeded in {:.1}s",
                handshake_started.elapsed().as_secs_f64()
            );
            break;
        }
        if conn.is_closed() {
            bail!(
                "QUIC connection closed during handshake: {}",
                connection_close_reason(&conn)
            );
        }
    }

    // Verify endpoint key pinning
    if let Some(peer_cert) = conn.peer_cert() {
        if !tls::verify_endpoint_key(peer_cert, &tls_material.endpoint_pub_key_spki_der) {
            bail!("peer certificate public key does not match pinned endpoint key");
        }
        log::debug!("Endpoint key pinning verified");
    } else {
        log::warn!("No peer certificate received; skipping key pinning");
    }

    // Set up HTTP/3
    let mut h3_config = quiche::h3::Config::new().map_err(|e| anyhow::anyhow!("h3 config: {e}"))?;
    h3_config.enable_extended_connect(true);

    let mut h3_conn = quiche::h3::Connection::with_transport(&mut conn, &h3_config)
        .map_err(|e| anyhow::anyhow!("h3 connection: {e}"))?;

    // Send CONNECT request for cf-connect-ip
    let req = vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"cf-connect-ip"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"cloudflareaccess.com"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"capsule-protocol", b"?1"),
        quiche::h3::Header::new(b"user-agent", b""),
    ];

    let stream_id = h3_conn
        .send_request(&mut conn, &req, false)
        .map_err(|e| anyhow::anyhow!("send CONNECT request: {e}"))?;

    let flow_id = stream_id / 4;
    eprintln!(
        "\r\x1b[2K[masque] CONNECT-IP request sent (stream={stream_id}, flow={flow_id}); awaiting HTTP status"
    );

    loop {
        match conn.send(&mut out) {
            Ok((write, send_info)) => {
                socket.send_to(&out[..write], send_info.to).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => bail!("send after CONNECT: {e}"),
        }
    }

    // Wait for the CONNECT response, but never let a stalled peer block reconnects indefinitely.
    let mut connect_established = false;
    let connect_deadline = tokio::time::Instant::now() + CONNECT_RESPONSE_TIMEOUT;
    let mut response_status: Option<String> = None;
    while !connect_established {
        let remaining = connect_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!(
                "timed out waiting {}s for CONNECT response (last HTTP status: {})",
                CONNECT_RESPONSE_TIMEOUT.as_secs(),
                response_status.as_deref().unwrap_or("none")
            );
        }
        let timeout = conn
            .timeout()
            .unwrap_or(Duration::from_millis(100))
            .min(remaining);

        tokio::select! {
            result = socket.recv(&mut buf) => {
                let len = result?;
                let recv_info = quiche::RecvInfo {
                    to: local_addr,
                    from: tunnel_cfg.endpoint,
                };
                if let Err(e) = conn.recv(&mut buf[..len], recv_info) {
                    log::debug!("QUIC CONNECT receive error: {e}");
                }
            }
            () = tokio::time::sleep(timeout) => {
                conn.on_timeout();
            }
        }

        loop {
            match h3_conn.poll(&mut conn) {
                Ok((sid, quiche::h3::Event::Headers { list, has_body: _ })) if sid == stream_id => {
                    for h in &list {
                        if h.name() == b":status" {
                            let status = std::str::from_utf8(h.value()).unwrap_or("?");
                            response_status = Some(status.to_string());
                            eprintln!("\r\x1b[2K[masque] CONNECT response: HTTP {status}");
                            if status.starts_with('2') {
                                connect_established = true;
                            } else {
                                bail!("CONNECT rejected with HTTP status {status}");
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => bail!("h3 poll error: {e}"),
            }
        }

        // Flush
        loop {
            match conn.send(&mut out) {
                Ok((write, send_info)) => {
                    socket.send_to(&out[..write], send_info.to).await?;
                }
                Err(quiche::Error::Done) => break,
                Err(e) => bail!("send during CONNECT wait: {e}"),
            }
        }

        if conn.is_closed() {
            bail!(
                "QUIC connection closed before CONNECT response (last HTTP status: {}): {}",
                response_status.as_deref().unwrap_or("none"),
                connection_close_reason(&conn)
            );
        }
    }

    eprintln!(
        "\r\x1b[2K[connected] MASQUE tunnel established (HTTP {})",
        response_status.as_deref().unwrap_or("2xx")
    );

    let mut health_check = if let Some(source) = tunnel_cfg.health_check_source {
        let mut identifier = [0u8; 2];
        ring::rand::SystemRandom::new()
            .fill(&mut identifier)
            .map_err(|_| anyhow::anyhow!("RNG failure for data-plane health check"))?;
        eprintln!(
            "\r\x1b[2K[health] Probing {HEALTH_CHECK_TARGET} every {}s; reconnecting after {} missed probes",
            HEALTH_CHECK_INTERVAL.as_secs(),
            HEALTH_CHECK_MAX_MISSES
        );
        Some(HealthCheck::new(source, u16::from_be_bytes(identifier)))
    } else {
        eprintln!("\r\x1b[2K[health] IPv4 data-plane health check disabled");
        None
    };

    let stats = Stats::new();
    let session_start = Instant::now();

    // Spawn stats display task
    let stats_display = stats.clone();
    let stats_handle =
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                let tx_p = stats_display.tx_packets.load(Ordering::Relaxed);
                let rx_p = stats_display.rx_packets.load(Ordering::Relaxed);
                let tx_b = stats_display.tx_bytes.load(Ordering::Relaxed);
                let rx_b = stats_display.rx_bytes.load(Ordering::Relaxed);
                let dropped = stats_display.dropped.load(Ordering::Relaxed);
                let lost = stats_display.quic_lost.load(Ordering::Relaxed);
                let retrans = stats_display.quic_retrans.load(Ordering::Relaxed);
                let uptime = session_start.elapsed();
                eprint!(
                "\r\x1b[2K[connected {}] tx: {} ({})  rx: {} ({})  drop: {}  lost: {}  retrans: {}",
                format_duration(uptime),
                tx_p, format_bytes(tx_b),
                rx_p, format_bytes(rx_b),
                dropped, lost, retrans,
            );
            }
        });

    // Build the flow_id varint prefix + context_id zero
    let mut flow_prefix = Vec::with_capacity(16);
    {
        let mut tmp = [0u8; 8];
        let mut b = octets::OctetsMut::with_slice(&mut tmp);
        b.put_varint(flow_id).unwrap();
        let len = b.off();
        flow_prefix.extend_from_slice(&tmp[..len]);
    }
    flow_prefix.push(0x00);

    // Main data forwarding loop
    let mtu = tunnel_cfg.mtu as usize;
    let mut tun_buf = vec![0u8; mtu + 128];
    let keepalive_interval = tunnel_cfg.keepalive_period.max(Duration::from_secs(1));
    let mut keepalive_deadline = tokio::time::Instant::now() + keepalive_interval;
    eprintln!(
        "\r\x1b[2K[quic] Keepalive every {}s; idle timeout={}s",
        keepalive_interval.as_secs(),
        QUIC_IDLE_TIMEOUT / 1000
    );
    let result: Result<Duration> = loop {
        let quic_timeout = conn.timeout();
        let health_deadline = health_check.as_ref().map(HealthCheck::deadline);

        tokio::select! {
            // Read from TUN -> send to QUIC
            result = tokio::io::AsyncReadExt::read(tun_reader, &mut tun_buf) => {
                let n = result?;
                if n == 0 {
                    bail!("TUN device closed");
                }

                let pkt = &mut tun_buf[..n];
                match packet::prepare_outgoing(pkt) {
                    Ok(_) => {
                        let pkt_len = n as u64;
                        let mut dgram = Vec::with_capacity(flow_prefix.len() + n);
                        dgram.extend_from_slice(&flow_prefix);
                        dgram.extend_from_slice(pkt);

                        match conn.dgram_send_vec(dgram) {
                            Ok(()) => {
                                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.tx_bytes.fetch_add(pkt_len, Ordering::Relaxed);
                            }
                            Err(quiche::Error::InvalidState) => {
                                log::warn!("datagram send: peer doesn't support datagrams");
                            }
                            Err(quiche::Error::Done) => {
                                stats.dropped.fetch_add(1, Ordering::Relaxed);
                                log::trace!("datagram send queue full, dropping packet");
                            }
                            Err(e) => {
                                stats.dropped.fetch_add(1, Ordering::Relaxed);
                                log::debug!("datagram send error: {e}, generating ICMP");
                                if let Some(icmp_pkt) = icmp::compose_icmp_too_large(&tun_buf[..n], 1280) {
                                    tokio::io::AsyncWriteExt::write_all(tun_writer, &icmp_pkt).await.ok();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        stats.dropped.fetch_add(1, Ordering::Relaxed);
                        log::trace!("dropping outgoing packet: {e}");
                    }
                }
            }

            // Read from QUIC socket
            result = socket.recv(&mut buf) => {
                let len = result?;
                let recv_info = quiche::RecvInfo {
                    to: local_addr,
                    from: tunnel_cfg.endpoint,
                };
                if let Err(e) = conn.recv(&mut buf[..len], recv_info) {
                    log::debug!("quic recv error: {e}");
                }
            }

            // Timeout handling
            () = async {
                if let Some(timeout) = quic_timeout {
                    tokio::time::sleep(timeout).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                conn.on_timeout();
            }

            () = tokio::time::sleep_until(keepalive_deadline) => {
                conn.send_ack_eliciting()
                    .map_err(|e| anyhow::anyhow!("failed to schedule QUIC keepalive: {e}"))?;
                keepalive_deadline = tokio::time::Instant::now() + keepalive_interval;
            }

            () = async {
                if let Some(deadline) = health_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let now = tokio::time::Instant::now();
                let health = health_check.as_mut().expect("deadline requires health check");
                if health.record_timeout(now) {
                    break Err(anyhow::Error::new(HealthCheckFailed {
                        target: HEALTH_CHECK_TARGET,
                        missed_probes: health.consecutive_misses,
                    }));
                }

                let (sequence, mut probe) = health.next_probe();
                if let Err(e) = packet::prepare_outgoing(&mut probe) {
                    break Err(anyhow::anyhow!("failed to prepare health probe: {e}"));
                }
                let mut datagram = Vec::with_capacity(flow_prefix.len() + probe.len());
                datagram.extend_from_slice(&flow_prefix);
                datagram.extend_from_slice(&probe);

                match conn.dgram_send_vec(datagram) {
                    Ok(()) => health.mark_probe_sent(sequence, now),
                    Err(quiche::Error::Done) => health.defer_probe(now),
                    Err(e) => break Err(anyhow::anyhow!("failed to send health probe: {e}")),
                }
            }
        }

        // After any event, drain all pending UDP packets from the socket.
        // This prevents stale ACKs and reduces unnecessary retransmissions
        // when the TUN or timeout branch wins the select.
        while let Ok(len) = socket.try_recv(&mut buf) {
            let recv_info = quiche::RecvInfo {
                to: local_addr,
                from: tunnel_cfg.endpoint,
            };
            conn.recv(&mut buf[..len], recv_info).ok();
        }

        // Process H3 events (capsules, etc.)
        loop {
            match h3_conn.poll(&mut conn) {
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => {
                    log::warn!("h3 poll error: {e}");
                    break;
                }
            }
        }

        // Drain received datagrams -> TUN
        loop {
            match conn.dgram_recv_vec() {
                Ok(dgram) => {
                    if let Some(ip_payload) = parse_datagram(&dgram, flow_id) {
                        if packet::validate_incoming(ip_payload).is_ok() {
                            let now = tokio::time::Instant::now();
                            if health_check
                                .as_mut()
                                .is_some_and(|health| health.handle_reply(ip_payload, now))
                            {
                                continue;
                            }
                            if let Some(health) = health_check.as_mut() {
                                health.mark_data_received(now);
                            }
                            stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                            stats
                                .rx_bytes
                                .fetch_add(ip_payload.len() as u64, Ordering::Relaxed);
                            tokio::io::AsyncWriteExt::write_all(tun_writer, ip_payload)
                                .await
                                .ok();
                        }
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    log::debug!("dgram recv error: {e}");
                    break;
                }
            }
        }

        // Always flush outgoing QUIC packets
        loop {
            match conn.send(&mut out) {
                Ok((write, send_info)) => {
                    if let Err(e) = socket.send_to(&out[..write], send_info.to).await {
                        log::warn!("UDP send error: {e}");
                        break;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    log::error!("quic send error: {e}");
                    bail!("quic send error: {e}");
                }
            }
        }

        // Update QUIC-level stats
        let qs = conn.stats();
        stats.quic_lost.store(qs.lost as u64, Ordering::Relaxed);
        stats
            .quic_retrans
            .store(qs.retrans as u64, Ordering::Relaxed);

        if conn.is_closed() {
            let reason = connection_close_reason(&conn);
            eprintln!(
                "\r\x1b[2K[quic] Connection closed after {}: {reason}",
                format_duration(session_start.elapsed())
            );
            break Ok(session_start.elapsed());
        }
    };

    stats_handle.abort();
    result
}

fn connection_close_reason(conn: &quiche::Connection) -> String {
    if conn.is_timed_out() {
        return "QUIC idle timeout".to_string();
    }

    if let Some(error) = conn.peer_error() {
        return format_connection_error("peer", error);
    }

    if let Some(error) = conn.local_error() {
        return format_connection_error("local", error);
    }

    "closed without a reported QUIC error code or reason".to_string()
}

fn format_connection_error(side: &str, error: &quiche::ConnectionError) -> String {
    let error_type = if error.is_app {
        "application"
    } else {
        "transport"
    };
    let reason = String::from_utf8_lossy(&error.reason);
    format!(
        "{side} {error_type} close code=0x{:x} ({}), reason={reason:?}",
        error.error_code, error.error_code
    )
}

/// Parse an H3 datagram: `varint(flow_id)` + `varint(context_id)` + IP packet
/// Returns the IP payload slice if `flow_id` matches and `context_id` == 0.
fn parse_datagram(dgram: &[u8], expected_flow_id: u64) -> Option<&[u8]> {
    let mut b = octets::Octets::with_slice(dgram);

    let fid = b.get_varint().ok()?;
    if fid != expected_flow_id {
        return None;
    }

    let ctx_id = b.get_varint().ok()?;
    if ctx_id != 0 {
        return None;
    }

    let off = b.off();
    if off >= dgram.len() {
        return None;
    }

    Some(&dgram[off..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += u32::from(word);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn health_check_reconnects_after_three_unanswered_probes() {
        let start = tokio::time::Instant::now();
        let mut health = HealthCheck::new(Ipv4Addr::new(172, 16, 0, 2), 42);
        let mut now = start;

        for missed in 1..=HEALTH_CHECK_MAX_MISSES {
            let (sequence, _) = health.next_probe();
            health.mark_probe_sent(sequence, now);
            now += HEALTH_CHECK_TIMEOUT;
            assert_eq!(
                health.record_timeout(now),
                missed == HEALTH_CHECK_MAX_MISSES
            );
            assert_eq!(health.consecutive_misses, missed);
        }
    }

    #[test]
    fn health_check_reply_resets_missed_probes() {
        let start = tokio::time::Instant::now();
        let source = Ipv4Addr::new(172, 16, 0, 2);
        let mut health = HealthCheck::new(source, 42);

        let (first_sequence, _) = health.next_probe();
        health.mark_probe_sent(first_sequence, start);
        assert!(!health.record_timeout(start + HEALTH_CHECK_TIMEOUT));

        let now = start + HEALTH_CHECK_TIMEOUT;
        let (sequence, mut reply) = health.next_probe();
        health.mark_probe_sent(sequence, now);
        reply[12..16].copy_from_slice(&HEALTH_CHECK_TARGET.octets());
        reply[16..20].copy_from_slice(&source.octets());
        reply[10..12].fill(0);
        reply[20] = 0;
        reply[22..24].fill(0);
        let icmp_checksum = checksum(&reply[20..]);
        reply[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
        let ip_checksum = checksum(&reply[..20]);
        reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        let received_at = now + Duration::from_secs(1);
        assert!(health.handle_reply(&reply, received_at));
        assert_eq!(health.consecutive_misses, 0);
        assert_eq!(health.deadline(), received_at + HEALTH_CHECK_INTERVAL);
    }

    // ---- parse_datagram tests ----

    fn encode_varint(val: u64) -> Vec<u8> {
        let mut tmp = [0u8; 8];
        let mut b = octets::OctetsMut::with_slice(&mut tmp);
        b.put_varint(val).unwrap();
        let len = b.off();
        tmp[..len].to_vec()
    }

    fn make_datagram(flow_id: u64, context_id: u64, payload: &[u8]) -> Vec<u8> {
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&encode_varint(flow_id));
        dgram.extend_from_slice(&encode_varint(context_id));
        dgram.extend_from_slice(payload);
        dgram
    }

    #[test]
    fn parse_datagram_valid() {
        let payload = b"hello world";
        let dgram = make_datagram(0, 0, payload);
        let result = parse_datagram(&dgram, 0);
        assert_eq!(result, Some(payload.as_ref()));
    }

    #[test]
    fn parse_datagram_flow_id_mismatch() {
        let dgram = make_datagram(1, 0, b"data");
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_nonzero_context() {
        let dgram = make_datagram(0, 1, b"data");
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_empty_payload() {
        let dgram = make_datagram(0, 0, b"");
        // Empty payload means off == dgram.len(), should return None
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_large_flow_id() {
        // flow_id that requires 4-byte varint encoding
        let flow_id = 16384;
        let payload = vec![0xABu8; 1300];
        let dgram = make_datagram(flow_id, 0, &payload);
        let result = parse_datagram(&dgram, flow_id);
        assert_eq!(result, Some(payload.as_ref()));
    }

    #[test]
    fn parse_datagram_truncated() {
        // Just a single byte - can't even decode flow_id
        let dgram = vec![0xFF];
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    // ---- format_bytes tests ----

    #[test]
    fn format_bytes_values() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1_048_576), "1.0 MiB");
        assert_eq!(format_bytes(1_073_741_824), "1.0 GiB");
    }

    // ---- format_duration tests ----

    #[test]
    fn format_duration_values() {
        assert_eq!(format_duration(Duration::from_secs(0)), "0s");
        assert_eq!(format_duration(Duration::from_secs(59)), "59s");
        assert_eq!(format_duration(Duration::from_secs(60)), "1m 00s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m 30s");
        assert_eq!(format_duration(Duration::from_secs(3600)), "1h 00m 00s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h 01m 01s");
    }

    #[test]
    fn format_connection_error_includes_type_code_and_reason() {
        let error = quiche::ConnectionError {
            is_app: true,
            error_code: 0x42,
            reason: b"connection rejected".to_vec(),
        };
        assert_eq!(
            format_connection_error("peer", &error),
            "peer application close code=0x42 (66), reason=\"connection rejected\""
        );
    }
}
