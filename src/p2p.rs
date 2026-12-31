//! Pure Zcash mainnet P2P wire-protocol codec and async peer discovery.
//!
//! Implements Bitcoin/Zcash P2P message framing (magic, 12-byte command,
//! length, double-SHA-256 checksum), CompactSize varints, `version`/`verack`
//! handshakes, BIP 155 `sendaddrv2` / `addrv2` decoding (IPv4, IPv6, Tor v3
//! `.onion`), legacy `addr` decoding, ephemeral-port canonicalization, DNS seed
//! resolution, single-peer probing, and bounded-concurrency peer crawling.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Mainnet P2P constants
// ---------------------------------------------------------------------------

/// Zcash mainnet P2P network magic bytes (`24 e9 27 64`).
pub const MAINNET_MAGIC: [u8; 4] = [0x24, 0xe9, 0x27, 0x64];

/// Protocol version advertised in outbound `version` messages.
pub const PROTOCOL_VERSION: i32 = 170_160;

/// Minimum peer protocol version accepted as Zcash mainnet (NU5-era floor;
/// excludes foreign zcashd forks that share mainnet magic on lower versions).
pub const MIN_MAINNET_PROTOCOL_VERSION: i32 = 170_100;

/// Default Zcash mainnet P2P listening port.
pub const DEFAULT_PORT: u16 = 8233;

/// Ephemeral (dynamic) source-port floor. Clearnet addresses gossiped with
/// ports at or above this threshold are outbound source ports rather than
/// listening ports.
pub const EPHEMERAL_PORT_FLOOR: u16 = 32_768;

/// Default user-agent string advertised in outbound `version` messages.
pub const USER_AGENT: &str = concat!("/zecstats_core:", env!("CARGO_PKG_VERSION"), "/");

/// Maximum accepted P2P message payload length (4 MB).
pub const MAX_MESSAGE_LEN: usize = 4_000_000;

/// Maximum address entries decoded from a single `addr` or `addrv2` message.
pub const MAX_ADDR_ENTRIES_PER_MESSAGE: usize = 2_000;

/// Maximum total discovered addresses collected during one peer probe.
pub const MAX_DISCOVERED_PER_PROBE: usize = 6_000;

/// Official Zcash mainnet DNS seed hostnames.
pub const DNS_SEEDS: &[&str] = &[
    "dnsseed.z.cash",
    "dnsseed.str4d.xyz",
    "mainnet.seeder.zfnd.org",
    "mainnet.seeder.shieldedinfra.net",
];

/// NODE_NETWORK service flag advertised in outbound `version` messages.
const NODE_NETWORK_SERVICE: u64 = 1;

// ---------------------------------------------------------------------------
// Wire-protocol primitives
// ---------------------------------------------------------------------------

fn read_slice<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| anyhow!("buffer offset overflow reading {n} bytes"))?;
    if end > buf.len() {
        bail!(
            "unexpected EOF: needed {n} bytes at offset {}, len {}",
            *pos,
            buf.len()
        );
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(read_slice(buf, pos, 1)?[0])
}

fn read_u16_be(buf: &[u8], pos: &mut usize) -> Result<u16> {
    let b = read_slice(buf, pos, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32> {
    let b = read_slice(buf, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_i32_le(buf: &[u8], pos: &mut usize) -> Result<i32> {
    let b = read_slice(buf, pos, 4)?;
    Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let b = read_slice(buf, pos, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_i64_le(buf: &[u8], pos: &mut usize) -> Result<i64> {
    let b = read_slice(buf, pos, 8)?;
    Ok(i64::from_le_bytes(b.try_into().unwrap()))
}

/// Encode `n` as a Bitcoin/Zcash CompactSize varint.
pub fn write_varint(buf: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

/// Decode a Bitcoin/Zcash CompactSize varint from `buf` starting at `*pos`.
pub fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let first = read_u8(buf, pos)?;
    match first {
        0xfd => {
            let b = read_slice(buf, pos, 2)?;
            Ok(u16::from_le_bytes([b[0], b[1]]) as u64)
        }
        0xfe => {
            let b = read_slice(buf, pos, 4)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
        }
        0xff => read_u64_le(buf, pos),
        n => Ok(n as u64),
    }
}

/// Encode a length-prefixed UTF-8 string (`varint(len) || bytes`).
pub fn write_var_str(buf: &mut Vec<u8>, s: &str) {
    write_varint(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

/// Decode a length-prefixed string (`varint(len) || bytes`) from `buf`.
pub fn read_var_str(buf: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_varint(buf, pos)?;
    let len_usize = usize::try_from(len).map_err(|_| anyhow!("var_str length overflow"))?;
    let bytes = read_slice(buf, pos, len_usize)?;
    Ok(String::from_utf8_lossy(bytes).to_string())
}

/// Compute the 4-byte Zcash/Bitcoin P2P message checksum: first 4 bytes of
/// `SHA-256(SHA-256(payload))`.
pub fn p2p_checksum(payload: &[u8]) -> [u8; 4] {
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    [h2[0], h2[1], h2[2], h2[3]]
}

/// Frame a Zcash mainnet P2P message with its 24-byte header (magic, 12-byte
/// NUL-padded command, little-endian payload length, and 4-byte checksum).
pub fn frame_message(command: &str, payload: &[u8]) -> Vec<u8> {
    debug_assert!(
        payload.len() <= MAX_MESSAGE_LEN,
        "P2P message payload length {} exceeds MAX_MESSAGE_LEN ({MAX_MESSAGE_LEN})",
        payload.len()
    );
    assert!(
        payload.len() <= MAX_MESSAGE_LEN,
        "P2P message payload length {} exceeds MAX_MESSAGE_LEN ({MAX_MESSAGE_LEN})",
        payload.len()
    );
    let payload_len =
        u32::try_from(payload.len()).expect("P2P message payload length overflows u32");
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&MAINNET_MAGIC);
    let mut cmd_bytes = [0u8; 12];
    let cb = command.as_bytes();
    let copy_len = cb.len().min(12);
    cmd_bytes[..copy_len].copy_from_slice(&cb[..copy_len]);
    out.extend_from_slice(&cmd_bytes);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&p2p_checksum(payload));
    out.extend_from_slice(payload);
    out
}

/// Read and validate a single Zcash mainnet P2P message from an async reader.
///
/// Validates [`MAINNET_MAGIC`], payload length `<= MAX_MESSAGE_LEN`, and the
/// double-SHA-256 checksum. Grows the payload buffer incrementally rather than
/// pre-allocating up to `MAX_MESSAGE_LEN` up front on an unauthenticated header.
pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(String, Vec<u8>)> {
    let mut header = [0u8; 24];
    reader.read_exact(&mut header).await?;
    if header[0..4] != MAINNET_MAGIC {
        bail!("bad magic bytes: {:02x?}", &header[0..4]);
    }
    let command = String::from_utf8_lossy(&header[4..16])
        .trim_end_matches('\0')
        .to_string();
    let len = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
    if len > MAX_MESSAGE_LEN {
        bail!("oversized message {command} ({len} bytes > {MAX_MESSAGE_LEN})");
    }
    let expected_checksum = &header[20..24];
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    let mut limited = (&mut *reader).take(len as u64);
    limited.read_to_end(&mut payload).await?;
    if payload.len() != len {
        bail!(
            "unexpected EOF reading {command} payload (got {} of {len} bytes)",
            payload.len()
        );
    }
    if p2p_checksum(&payload) != expected_checksum {
        bail!("checksum mismatch on {command} message");
    }
    Ok((command, payload))
}

// ---------------------------------------------------------------------------
// Message payloads & address codecs
// ---------------------------------------------------------------------------

/// Decoded identity fields from a peer's `version` handshake message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerVersion {
    pub protocol_version: i32,
    pub services: u64,
    pub user_agent: String,
    pub start_height: i32,
}

/// A single peer address decoded from an `addr` or BIP 155 `addrv2` message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredAddr {
    pub host: String,
    pub port: u16,
    pub services: u64,
    pub timestamp: u32,
    pub network: String,
}

fn ip_to_v6_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Build a serialized Zcash/Bitcoin `version` message payload.
#[allow(clippy::too_many_arguments)]
pub fn build_version_payload(
    protocol_version: i32,
    services: u64,
    timestamp: i64,
    recv_ip: IpAddr,
    recv_port: u16,
    nonce: u64,
    user_agent: &str,
    start_height: i32,
    relay: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96 + user_agent.len());
    buf.extend_from_slice(&protocol_version.to_le_bytes());
    buf.extend_from_slice(&services.to_le_bytes());
    buf.extend_from_slice(&timestamp.to_le_bytes());
    // addr_recv: services (8 LE) + ip (16) + port (2 BE)
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&ip_to_v6_bytes(recv_ip));
    buf.extend_from_slice(&recv_port.to_be_bytes());
    // addr_from: placeholder
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&ip_to_v6_bytes(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&nonce.to_le_bytes());
    write_var_str(&mut buf, user_agent);
    buf.extend_from_slice(&start_height.to_le_bytes());
    buf.push(u8::from(relay));
    buf
}

/// Parse a peer's `version` message payload into a [`PeerVersion`].
pub fn parse_version_payload(payload: &[u8]) -> Result<PeerVersion> {
    let mut pos = 0;
    let protocol_version = read_i32_le(payload, &mut pos)?;
    let services = read_u64_le(payload, &mut pos)?;
    let _timestamp = read_i64_le(payload, &mut pos)?;
    let _addr_recv = read_slice(payload, &mut pos, 26)?;
    let _addr_from = read_slice(payload, &mut pos, 26)?;
    let _nonce = read_u64_le(payload, &mut pos)?;
    let user_agent = read_var_str(payload, &mut pos)?;
    let start_height = read_i32_le(payload, &mut pos).unwrap_or(0);
    Ok(PeerVersion {
        protocol_version,
        services,
        user_agent,
        start_height,
    })
}

/// Parse a legacy `addr` message payload into [`DiscoveredAddr`] entries.
///
/// Decodes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as `"ipv4"`, skips retired
/// OnionCat Tor v2 (`fd87:d87e:eb43::/48`) entries, and decodes all other
/// 16-byte addresses as `"ipv6"`. Capped at [`MAX_ADDR_ENTRIES_PER_MESSAGE`].
pub fn parse_addr_payload(payload: &[u8]) -> Result<Vec<DiscoveredAddr>> {
    let mut pos = 0;
    let count = read_varint(payload, &mut pos)?;
    let limit = usize::try_from(count)
        .unwrap_or(MAX_ADDR_ENTRIES_PER_MESSAGE)
        .min(MAX_ADDR_ENTRIES_PER_MESSAGE);
    let mut out = Vec::with_capacity(limit.min(64));

    for _ in 0..limit {
        let Ok(timestamp) = read_u32_le(payload, &mut pos) else {
            break;
        };
        let Ok(services) = read_u64_le(payload, &mut pos) else {
            break;
        };
        let Ok(ip_bytes) = read_slice(payload, &mut pos, 16) else {
            break;
        };
        let Ok(port) = read_u16_be(payload, &mut pos) else {
            break;
        };

        // IPv4-mapped IPv6 prefix ::ffff:a.b.c.d
        if ip_bytes[0..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
            let ip = Ipv4Addr::new(ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15]);
            out.push(DiscoveredAddr {
                host: ip.to_string(),
                port,
                services,
                timestamp,
                network: "ipv4".to_string(),
            });
            continue;
        }
        // Retired OnionCat (Tor v2) prefix fd87:d87e:eb43::/48
        if ip_bytes[0..6] == [0xfd, 0x87, 0xd8, 0x7e, 0xeb, 0x43] {
            continue;
        }
        let arr: [u8; 16] = ip_bytes.try_into().unwrap();
        out.push(DiscoveredAddr {
            host: Ipv6Addr::from(arr).to_string(),
            port,
            services,
            timestamp,
            network: "ipv6".to_string(),
        });
    }

    Ok(out)
}

fn base32_encode_rfc4648(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u64 = 0;
    let mut bits_in_buffer: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u64::from(byte);
        bits_in_buffer += 8;
        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let idx = ((buffer >> bits_in_buffer) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_in_buffer > 0 {
        let idx = ((buffer << (5 - bits_in_buffer)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Derive a Tor v3 `.onion` hostname from a 32-byte Ed25519 public key per
/// Tor `rend-spec-v3` §6:
/// `base32(pubkey || SHA3-256(".onion checksum" || pubkey || 0x03)[0..2] || 0x03).onion`.
pub fn onion_v3_from_pubkey(pubkey: &[u8; 32]) -> String {
    const VERSION: u8 = 0x03;
    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update([VERSION]);
    let digest = hasher.finalize();

    let mut raw = [0u8; 35];
    raw[..32].copy_from_slice(pubkey);
    raw[32..34].copy_from_slice(&digest[..2]);
    raw[34] = VERSION;
    format!("{}.onion", base32_encode_rfc4648(&raw).to_ascii_lowercase())
}

/// Parse a BIP 155 `addrv2` message payload into [`DiscoveredAddr`] entries.
///
/// Supports IPv4 (network ID 1, 4 bytes), IPv6 (network ID 2, 16 bytes), and
/// Tor v3 (network ID 4, 32 bytes -> `.onion`). Unsupported network IDs (such
/// as retired Tor v2, I2P, and CJDNS) are safely skipped.
pub fn parse_addrv2_payload(payload: &[u8]) -> Result<Vec<DiscoveredAddr>> {
    let mut pos = 0;
    let count = read_varint(payload, &mut pos)?;
    let limit = usize::try_from(count)
        .unwrap_or(MAX_ADDR_ENTRIES_PER_MESSAGE)
        .min(MAX_ADDR_ENTRIES_PER_MESSAGE);
    let mut out = Vec::with_capacity(limit.min(64));

    for _ in 0..limit {
        let Ok(timestamp) = read_u32_le(payload, &mut pos) else {
            break;
        };
        let Ok(services) = read_varint(payload, &mut pos) else {
            break;
        };
        let Ok(net_id) = read_u8(payload, &mut pos) else {
            break;
        };
        let Ok(addr_len) = read_varint(payload, &mut pos) else {
            break;
        };
        let Ok(addr_len_usize) = usize::try_from(addr_len) else {
            break;
        };
        let Ok(addr_bytes) = read_slice(payload, &mut pos, addr_len_usize) else {
            break;
        };
        let Ok(port) = read_u16_be(payload, &mut pos) else {
            break;
        };

        match (net_id, addr_bytes.len()) {
            (1, 4) => {
                let ip = Ipv4Addr::new(addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]);
                out.push(DiscoveredAddr {
                    host: ip.to_string(),
                    port,
                    services,
                    timestamp,
                    network: "ipv4".to_string(),
                });
            }
            (2, 16) => {
                let arr: [u8; 16] = addr_bytes.try_into().unwrap();
                let ip = Ipv6Addr::from(arr);
                // BIP 155: reject IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) addresses.
                if ip.to_ipv4_mapped().is_some() || ip.segments()[0..6] == [0; 6] {
                    continue;
                }
                out.push(DiscoveredAddr {
                    host: ip.to_string(),
                    port,
                    services,
                    timestamp,
                    network: "ipv6".to_string(),
                });
            }
            (4, 32) => {
                let key: [u8; 32] = addr_bytes.try_into().unwrap();
                out.push(DiscoveredAddr {
                    host: onion_v3_from_pubkey(&key),
                    port,
                    services,
                    timestamp,
                    network: "onion".to_string(),
                });
            }
            _ => {}
        }
    }

    Ok(out)
}

/// Map ephemeral clearnet source ports (`>= 32768`) back to [`DEFAULT_PORT`]
/// (`8233`), leaving `.onion` service ports and non-ephemeral ports unchanged.
pub fn canonicalize_peer_port(host: &str, port: u16) -> u16 {
    if !host.to_ascii_lowercase().ends_with(".onion") && port >= EPHEMERAL_PORT_FLOOR {
        DEFAULT_PORT
    } else {
        port
    }
}

/// Returns `true` only if `ip` is a globally routable public unicast address,
/// rejecting loopback, private RFC1918, CGNAT (`100.64/10`), link-local, ULA
/// (`fc00::/7`), multicast, broadcast, unspecified, reserved, documentation,
/// and IPv4-mapped/compatible IPv6 ranges (SSRF protection for untrusted peer
/// gossip).
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            if v4.is_unspecified()
                || a == 0 // 0.0.0.0/8 ("this network")
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (a == 100 && (b & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
                || (a == 192 && b == 0 && c == 0) // IETF protocol assignments 192.0.0.0/24
                || (a == 198 && (b == 18 || b == 19)) // Benchmarking 198.18.0.0/15
                || a >= 240
            // Reserved 240.0.0.0/4
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some()
                || seg[0..6] == [0; 6] // IPv4-compatible ::/96
                || (seg[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
            // Documentation 2001:db8::/32
            {
                return false;
            }
            // Global unicast space 2000::/3
            (seg[0] & 0xe000) == 0x2000
        }
    }
}

// ---------------------------------------------------------------------------
// Async peer probing & network discovery
// ---------------------------------------------------------------------------

/// Result of a successful Zcash mainnet P2P probe (`version`/`verack`/`getaddr`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerProbeResult {
    pub addr: String,
    pub version: PeerVersion,
    pub discovered: Vec<DiscoveredAddr>,
    pub latency_ms: u64,
}

/// Aggregate result returned by [`crawl_peers`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrawlSummary {
    pub probed: usize,
    pub reachable: usize,
    pub mainnet_peers: Vec<PeerProbeResult>,
    pub discovered_addrs: Vec<String>,
}

fn next_nonce() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ COUNTER
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Resolve all Zcash mainnet [`DNS_SEEDS`] on [`DEFAULT_PORT`], returning a
/// deduplicated list of socket addresses (each DNS query bounded by a 5-second
/// timeout).
pub async fn resolve_dns_seeds() -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for seed in DNS_SEEDS {
        if let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((*seed, DEFAULT_PORT)),
        )
        .await
        {
            for addr in addrs {
                let normalized = SocketAddr::new(addr.ip(), DEFAULT_PORT);
                if seen.insert(normalized) {
                    out.push(normalized);
                }
            }
        }
    }
    out
}

async fn write_all_with_deadline(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: tokio::time::Instant,
) -> Result<()> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        bail!("write timed out");
    }
    tokio::time::timeout(remaining, stream.write_all(bytes))
        .await
        .map_err(|_| anyhow!("write timed out"))??;
    Ok(())
}

/// Connect to a Zcash peer over TCP, perform a `version` -> `sendaddrv2` ->
/// `verack` handshake, verify `protocol_version >= MIN_MAINNET_PROTOCOL_VERSION`,
/// send `getaddr`, and collect `addr`/`addrv2` gossip while answering `ping`
/// messages with `pong`.
pub async fn probe_peer(
    addr: SocketAddr,
    start_height_hint: i32,
    timeout: Duration,
) -> Result<PeerProbeResult> {
    let started = Instant::now();
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr)).await??;

    let handshake_deadline = tokio::time::Instant::now() + timeout;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ver_payload = build_version_payload(
        PROTOCOL_VERSION,
        NODE_NETWORK_SERVICE,
        now_secs,
        addr.ip(),
        addr.port(),
        next_nonce(),
        USER_AGENT,
        start_height_hint,
        false,
    );
    write_all_with_deadline(
        &mut stream,
        &frame_message("version", &ver_payload),
        handshake_deadline,
    )
    .await?;

    let mut peer_version: Option<PeerVersion> = None;
    let mut sent_our_verack = false;
    let mut got_their_verack = false;

    while peer_version.is_none() || !got_their_verack {
        let remaining = handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("handshake timed out");
        }
        let (command, payload) = tokio::time::timeout(remaining, read_message(&mut stream)).await??;
        match command.as_str() {
            "version" => {
                peer_version = Some(parse_version_payload(&payload)?);
                if !sent_our_verack {
                    write_all_with_deadline(
                        &mut stream,
                        &frame_message("sendaddrv2", &[]),
                        handshake_deadline,
                    )
                    .await?;
                    write_all_with_deadline(
                        &mut stream,
                        &frame_message("verack", &[]),
                        handshake_deadline,
                    )
                    .await?;
                    sent_our_verack = true;
                }
            }
            "verack" => got_their_verack = true,
            "ping" if payload.len() >= 8 => {
                let _ = write_all_with_deadline(
                    &mut stream,
                    &frame_message("pong", &payload),
                    handshake_deadline,
                )
                .await;
            }
            _ => {}
        }
    }

    let version = peer_version.ok_or_else(|| anyhow!("no version message received"))?;
    if version.protocol_version < MIN_MAINNET_PROTOCOL_VERSION {
        bail!(
            "peer protocol {} is below Zcash mainnet minimum {} (user agent {:?})",
            version.protocol_version,
            MIN_MAINNET_PROTOCOL_VERSION,
            version.user_agent
        );
    }

    let latency_ms = started.elapsed().as_millis() as u64;

    let addr_window = timeout.min(Duration::from_secs(5));
    let addr_deadline = tokio::time::Instant::now() + addr_window;
    write_all_with_deadline(
        &mut stream,
        &frame_message("getaddr", &[]),
        addr_deadline,
    )
    .await?;
    let mut discovered = Vec::new();

    loop {
        if discovered.len() >= MAX_DISCOVERED_PER_PROBE {
            break;
        }
        let remaining = addr_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, read_message(&mut stream)).await {
            Ok(Ok((command, payload))) => match command.as_str() {
                "addr" => {
                    if let Ok(entries) = parse_addr_payload(&payload) {
                        discovered.extend(entries);
                    }
                }
                "addrv2" => {
                    if let Ok(entries) = parse_addrv2_payload(&payload) {
                        discovered.extend(entries);
                    }
                }
                "ping" if payload.len() >= 8 => {
                    let _ = write_all_with_deadline(
                        &mut stream,
                        &frame_message("pong", &payload),
                        addr_deadline,
                    )
                    .await;
                }
                _ => {}
            },
            _ => break,
        }
    }

    discovered.truncate(MAX_DISCOVERED_PER_PROBE);
    Ok(PeerProbeResult {
        addr: addr.to_string(),
        version,
        discovered,
        latency_ms,
    })
}

fn format_discovered_addr(entry: &DiscoveredAddr) -> String {
    let port = canonicalize_peer_port(&entry.host, entry.port);
    if entry.network == "ipv6" {
        format!("[{}]:{port}", entry.host)
    } else {
        format!("{}:{port}", entry.host)
    }
}

/// Crawl Zcash mainnet peers starting from `seeds`, probing up to `max_probes`
/// unique clearnet addresses with up to `concurrency` (clamped to `1..=256`)
/// concurrent probes.
///
/// Untrusted gossiped addresses with `port == 0` or non-globally-routable IPs
/// are never queued onto the crawl frontier (SSRF protection). Explicit
/// caller-supplied `seeds` remain dialable for local/private testing.
pub async fn crawl_peers(
    seeds: Vec<SocketAddr>,
    max_probes: usize,
    concurrency: usize,
    timeout: Duration,
) -> CrawlSummary {
    let limit = max_probes;
    let max_in_flight = concurrency.clamp(1, 256);
    let mut frontier: VecDeque<SocketAddr> = VecDeque::new();
    let mut queued: HashSet<SocketAddr> = HashSet::new();

    for addr in seeds {
        if queued.insert(addr) {
            frontier.push_back(addr);
        }
    }

    let mut probed = 0usize;
    let mut launched = 0usize;
    let mut mainnet_peers = Vec::new();
    let mut discovered_set: BTreeSet<String> = BTreeSet::new();
    let mut in_flight = FuturesUnordered::new();

    loop {
        while in_flight.len() < max_in_flight && launched < limit {
            let Some(next_addr) = frontier.pop_front() else {
                break;
            };
            launched += 1;
            in_flight.push(async move { probe_peer(next_addr, 0, timeout).await });
        }

        let Some(outcome) = in_flight.next().await else {
            break;
        };
        probed += 1;

        if let Ok(res) = outcome {
            for entry in &res.discovered {
                discovered_set.insert(format_discovered_addr(entry));
                if (entry.network == "ipv4" || entry.network == "ipv6")
                    && entry.port != 0
                    && let Ok(ip) = entry.host.parse::<IpAddr>()
                    && is_globally_routable_ip(ip)
                {
                    let port = canonicalize_peer_port(&entry.host, entry.port);
                    let sock = SocketAddr::new(ip, port);
                    if queued.insert(sock) {
                        frontier.push_back(sock);
                    }
                }
            }
            mainnet_peers.push(res);
        }
    }

    CrawlSummary {
        probed,
        reachable: mainnet_peers.len(),
        mainnet_peers,
        discovered_addrs: discovered_set.into_iter().collect(),
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn varint_and_var_str_round_trip() {
        for &n in &[0u64, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000] {
            let mut buf = Vec::new();
            write_varint(&mut buf, n);
            let mut pos = 0;
            assert_eq!(read_varint(&buf, &mut pos).unwrap(), n);
            assert_eq!(pos, buf.len());
        }

        let mut buf = Vec::new();
        write_var_str(&mut buf, USER_AGENT);
        let mut pos = 0;
        assert_eq!(read_var_str(&buf, &mut pos).unwrap(), USER_AGENT);
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn var_str_rejects_overflow_and_truncated_input() {
        // 0xff followed by u64::MAX must fail cleanly rather than wrapping/panicking.
        let crafted = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let mut pos = 0;
        assert!(read_var_str(&crafted, &mut pos).is_err());
    }

    #[tokio::test]
    async fn frame_and_read_message_validates_magic_len_and_checksum() {
        let framed = frame_message("verack", &[]);
        assert_eq!(framed.len(), 24);
        assert_eq!(&framed[0..4], &MAINNET_MAGIC);

        let mut cursor = Cursor::new(framed.clone());
        let (cmd, payload) = read_message(&mut cursor).await.unwrap();
        assert_eq!(cmd, "verack");
        assert!(payload.is_empty());

        // Corrupt magic
        let mut bad_magic = framed.clone();
        bad_magic[0] ^= 0xff;
        assert!(read_message(&mut Cursor::new(bad_magic)).await.is_err());

        // Corrupt checksum
        let mut bad_ck = framed.clone();
        bad_ck[20] ^= 0x01;
        assert!(read_message(&mut Cursor::new(bad_ck)).await.is_err());

        // Oversized length header
        let mut oversized = framed;
        oversized[16..20].copy_from_slice(&((MAX_MESSAGE_LEN as u32) + 1).to_le_bytes());
        assert!(read_message(&mut Cursor::new(oversized)).await.is_err());
    }

    #[test]
    fn version_payload_round_trip() {
        let payload = build_version_payload(
            PROTOCOL_VERSION,
            1,
            1_750_000_000,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            DEFAULT_PORT,
            0xdead_beef_cafe_babe,
            "/Zebra:6.0.0/",
            3_685_000,
            false,
        );
        let parsed = parse_version_payload(&payload).unwrap();
        assert_eq!(
            parsed,
            PeerVersion {
                protocol_version: PROTOCOL_VERSION,
                services: 1,
                user_agent: "/Zebra:6.0.0/".to_string(),
                start_height: 3_685_000,
            }
        );
    }

    #[test]
    fn onion_v3_encoding_matches_tor_spec_shape() {
        // Test vector: 32-byte key produces 56 base32 chars + ".onion" (62 chars total).
        let key = [0x42u8; 32];
        let onion = onion_v3_from_pubkey(&key);
        assert!(onion.ends_with(".onion"));
        assert_eq!(onion.len(), 56 + 6);
        assert!(onion[..56]
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '2'..='7')));
    }

    #[test]
    fn parse_addr_and_addrv2_decode_all_supported_networks() {
        // Build legacy `addr` with IPv4, IPv6, and retired OnionCat (skipped).
        let mut addr_buf = Vec::new();
        write_varint(&mut addr_buf, 3);
        // Entry 1: IPv4 203.0.113.10:8233
        addr_buf.extend_from_slice(&1_750_000_000u32.to_le_bytes());
        addr_buf.extend_from_slice(&1u64.to_le_bytes());
        addr_buf.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 10]);
        addr_buf.extend_from_slice(&8233u16.to_be_bytes());
        // Entry 2: IPv6 2001:db8::1:8233
        addr_buf.extend_from_slice(&1_750_000_001u32.to_le_bytes());
        addr_buf.extend_from_slice(&1u64.to_le_bytes());
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        addr_buf.extend_from_slice(&v6.octets());
        addr_buf.extend_from_slice(&8233u16.to_be_bytes());
        // Entry 3: OnionCat Tor v2 -> skipped
        addr_buf.extend_from_slice(&1_750_000_002u32.to_le_bytes());
        addr_buf.extend_from_slice(&1u64.to_le_bytes());
        addr_buf.extend_from_slice(&[
            0xfd, 0x87, 0xd8, 0x7e, 0xeb, 0x43, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        ]);
        addr_buf.extend_from_slice(&8233u16.to_be_bytes());

        let legacy = parse_addr_payload(&addr_buf).unwrap();
        assert_eq!(legacy.len(), 2);
        assert_eq!(legacy[0].host, "203.0.113.10");
        assert_eq!(legacy[0].network, "ipv4");
        assert_eq!(legacy[1].host, "2001:db8::1");
        assert_eq!(legacy[1].network, "ipv6");

        // Build BIP 155 `addrv2` with IPv4, IPv6, Tor v3, and unsupported I2P (skipped).
        let mut v2 = Vec::new();
        write_varint(&mut v2, 4);
        // IPv4
        v2.extend_from_slice(&1_750_000_010u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(1);
        write_varint(&mut v2, 4);
        v2.extend_from_slice(&[198, 51, 100, 7]);
        v2.extend_from_slice(&8233u16.to_be_bytes());
        // IPv6
        v2.extend_from_slice(&1_750_000_011u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(2);
        write_varint(&mut v2, 16);
        v2.extend_from_slice(&v6.octets());
        v2.extend_from_slice(&8233u16.to_be_bytes());
        // Tor v3
        let pubkey = [0x11u8; 32];
        v2.extend_from_slice(&1_750_000_012u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(4);
        write_varint(&mut v2, 32);
        v2.extend_from_slice(&pubkey);
        v2.extend_from_slice(&8233u16.to_be_bytes());
        // I2P (network ID 5, 32 bytes) -> skipped
        v2.extend_from_slice(&1_750_000_013u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(5);
        write_varint(&mut v2, 32);
        v2.extend_from_slice(&[0x22u8; 32]);
        v2.extend_from_slice(&0u16.to_be_bytes());

        let parsed_v2 = parse_addrv2_payload(&v2).unwrap();
        assert_eq!(parsed_v2.len(), 3);
        assert_eq!(parsed_v2[0].host, "198.51.100.7");
        assert_eq!(parsed_v2[0].network, "ipv4");
        assert_eq!(parsed_v2[1].host, "2001:db8::1");
        assert_eq!(parsed_v2[1].network, "ipv6");
        assert_eq!(parsed_v2[2].host, onion_v3_from_pubkey(&pubkey));
        assert_eq!(parsed_v2[2].network, "onion");
    }

    #[test]
    fn canonicalize_peer_port_rewrites_clearnet_ephemeral_only() {
        assert_eq!(canonicalize_peer_port("1.2.3.4", 8233), 8233);
        assert_eq!(canonicalize_peer_port("1.2.3.4", 18233), 18233);
        assert_eq!(canonicalize_peer_port("1.2.3.4", 32_768), DEFAULT_PORT);
        assert_eq!(canonicalize_peer_port("2001:db8::1", 54_321), DEFAULT_PORT);
        assert_eq!(
            canonicalize_peer_port("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", 45_000),
            45_000
        );
    }

    #[tokio::test]
    async fn probe_peer_completes_full_mock_zcash_exchange() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let onion_key = [0xab_u8; 32];
        let expected_onion = onion_v3_from_pubkey(&onion_key);

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();

            // 1. Expect client `version`
            let (cmd, payload) = read_message(&mut sock).await.unwrap();
            assert_eq!(cmd, "version");
            let client_ver = parse_version_payload(&payload).unwrap();
            assert_eq!(client_ver.protocol_version, PROTOCOL_VERSION);
            assert_eq!(client_ver.user_agent, USER_AGENT);
            assert_eq!(client_ver.start_height, 3_685_000);

            // 2. Send server `version` + `ping` during handshake + `verack`
            let srv_ver = build_version_payload(
                PROTOCOL_VERSION,
                1,
                1_750_000_000,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                DEFAULT_PORT,
                12345,
                "/Zebra:6.1.0/",
                3_685_123,
                false,
            );
            sock.write_all(&frame_message("version", &srv_ver))
                .await
                .unwrap();
            let ping_nonce = 0x1122_3344_5566_7788u64.to_le_bytes();
            sock.write_all(&frame_message("ping", &ping_nonce))
                .await
                .unwrap();
            sock.write_all(&frame_message("verack", &[]))
                .await
                .unwrap();

            // 3. Drain client `sendaddrv2`, `verack`, `pong`, and `getaddr`
            let mut saw_sendaddrv2 = false;
            let mut saw_verack = false;
            let mut saw_pong = false;
            let mut saw_getaddr = false;
            while !saw_getaddr {
                let (c, p) = read_message(&mut sock).await.unwrap();
                match c.as_str() {
                    "sendaddrv2" => saw_sendaddrv2 = true,
                    "verack" => saw_verack = true,
                    "pong" => {
                        assert_eq!(p, ping_nonce);
                        saw_pong = true;
                    }
                    "getaddr" => saw_getaddr = true,
                    other => panic!("unexpected command: {other}"),
                }
            }
            assert!(saw_sendaddrv2);
            assert!(saw_verack);
            assert!(saw_pong);

            // 4. Reply with legacy `addr`, BIP 155 `addrv2`, and a second `ping`
            let mut addr_payload = Vec::new();
            write_varint(&mut addr_payload, 1);
            addr_payload.extend_from_slice(&1_750_000_100u32.to_le_bytes());
            addr_payload.extend_from_slice(&1u64.to_le_bytes());
            addr_payload.extend_from_slice(&[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 55,
            ]);
            addr_payload.extend_from_slice(&44_000u16.to_be_bytes()); // ephemeral port
            sock.write_all(&frame_message("addr", &addr_payload))
                .await
                .unwrap();

            let mut addrv2_payload = Vec::new();
            write_varint(&mut addrv2_payload, 1);
            addrv2_payload.extend_from_slice(&1_750_000_101u32.to_le_bytes());
            write_varint(&mut addrv2_payload, 1);
            addrv2_payload.push(4);
            write_varint(&mut addrv2_payload, 32);
            addrv2_payload.extend_from_slice(&onion_key);
            addrv2_payload.extend_from_slice(&8233u16.to_be_bytes());
            sock.write_all(&frame_message("addrv2", &addrv2_payload))
                .await
                .unwrap();

            // Close stream cleanly so client finishes collecting immediately.
            sock.shutdown().await.unwrap();
        });

        let res = probe_peer(peer_addr, 3_685_000, Duration::from_secs(3))
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(res.version.protocol_version, PROTOCOL_VERSION);
        assert_eq!(res.version.user_agent, "/Zebra:6.1.0/");
        assert_eq!(res.version.start_height, 3_685_123);
        assert_eq!(res.discovered.len(), 2);
        assert_eq!(res.discovered[0].host, "192.0.2.55");
        assert_eq!(res.discovered[0].network, "ipv4");
        assert_eq!(res.discovered[1].host, expected_onion);
        assert_eq!(res.discovered[1].network, "onion");
    }

    #[tokio::test]
    async fn probe_peer_rejects_foreign_chain_protocol_version() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_message(&mut sock).await;
            let foreign = build_version_payload(
                170_021, // below MIN_MAINNET_PROTOCOL_VERSION (170_100)
                1,
                1_750_000_000,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                16125,
                99,
                "/MagicBean:9.1.0/",
                2_874_407,
                false,
            );
            let _ = sock.write_all(&frame_message("version", &foreign)).await;
            let _ = sock.write_all(&frame_message("verack", &[])).await;
            // Keep connection alive while client sends sendaddrv2/verack and closes on rejection.
            while read_message(&mut sock).await.is_ok() {}
        });

        let err = probe_peer(peer_addr, 3_685_000, Duration::from_secs(2))
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(
            err.to_string().contains("below Zcash mainnet minimum"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn crawl_peers_aggregates_mock_peer_and_canonicalizes_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_message(&mut sock).await.unwrap();
            let srv_ver = build_version_payload(
                PROTOCOL_VERSION,
                1,
                1_750_000_000,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                DEFAULT_PORT,
                77,
                "/Zebra:6.1.0/",
                3_685_200,
                false,
            );
            sock.write_all(&frame_message("version", &srv_ver))
                .await
                .unwrap();
            sock.write_all(&frame_message("verack", &[]))
                .await
                .unwrap();
            loop {
                let (c, _) = read_message(&mut sock).await.unwrap();
                if c == "getaddr" {
                    break;
                }
            }
            let mut addr_payload = Vec::new();
            write_varint(&mut addr_payload, 1);
            addr_payload.extend_from_slice(&1_750_000_100u32.to_le_bytes());
            addr_payload.extend_from_slice(&1u64.to_le_bytes());
            addr_payload.extend_from_slice(&[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 9,
            ]);
            addr_payload.extend_from_slice(&51_234u16.to_be_bytes());
            sock.write_all(&frame_message("addr", &addr_payload))
                .await
                .unwrap();
            sock.shutdown().await.unwrap();
        });

        let summary = crawl_peers(vec![peer_addr], 1, 2, Duration::from_secs(2)).await;
        server.await.unwrap();

        assert_eq!(summary.probed, 1);
        assert_eq!(summary.reachable, 1);
        assert_eq!(summary.mainnet_peers.len(), 1);
        assert_eq!(summary.discovered_addrs, vec!["203.0.113.9:8233"]);
    }

    #[test]
    fn is_globally_routable_ip_rejects_private_local_special_and_accepts_public() {
        for pub_ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            assert!(
                is_globally_routable_ip(pub_ip.parse().unwrap()),
                "expected {pub_ip} to be globally routable"
            );
        }
        for bad_ip in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "::1.2.3.4",
        ] {
            assert!(
                !is_globally_routable_ip(bad_ip.parse().unwrap()),
                "expected {bad_ip} to be rejected as non-globally-routable"
            );
        }
    }

    #[test]
    fn parse_addrv2_rejects_ipv4_mapped_and_ipv4_compatible_ipv6() {
        let mut v2 = Vec::new();
        write_varint(&mut v2, 3);

        // 1. IPv4-mapped IPv6 ::ffff:127.0.0.1 -> MUST be rejected
        v2.extend_from_slice(&1_750_000_001u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(2);
        write_varint(&mut v2, 16);
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        v2.extend_from_slice(&mapped.octets());
        v2.extend_from_slice(&8233u16.to_be_bytes());

        // 2. IPv4-compatible IPv6 ::127.0.0.1 -> MUST be rejected
        v2.extend_from_slice(&1_750_000_002u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(2);
        write_varint(&mut v2, 16);
        let compat = Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1]);
        v2.extend_from_slice(&compat.octets());
        v2.extend_from_slice(&8233u16.to_be_bytes());

        // 3. Real global IPv6 2606:4700:4700::1111 -> accepted
        v2.extend_from_slice(&1_750_000_003u32.to_le_bytes());
        write_varint(&mut v2, 1);
        v2.push(2);
        write_varint(&mut v2, 16);
        let real_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        v2.extend_from_slice(&real_v6.octets());
        v2.extend_from_slice(&8233u16.to_be_bytes());

        let parsed = parse_addrv2_payload(&v2).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host, "2606:4700:4700::1111");
        assert_eq!(parsed[0].network, "ipv6");
    }

    #[tokio::test]
    async fn crawl_peers_refuses_to_dial_gossiped_loopback_address() {
        let seed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seed_addr = seed_listener.local_addr().unwrap();

        // Bind a decoy local listener that must NEVER be dialed via gossip!
        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_port = decoy_listener.local_addr().unwrap().port();
        let decoy_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let decoy_hits_clone = std::sync::Arc::clone(&decoy_hits);
        let decoy_task = tokio::spawn(async move {
            if decoy_listener.accept().await.is_ok() {
                decoy_hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let server = tokio::spawn(async move {
            let (mut sock, _) = seed_listener.accept().await.unwrap();
            let _ = read_message(&mut sock).await.unwrap();
            let srv_ver = build_version_payload(
                PROTOCOL_VERSION,
                1,
                1_750_000_000,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                DEFAULT_PORT,
                88,
                "/Zebra:6.1.0/",
                3_685_200,
                false,
            );
            sock.write_all(&frame_message("version", &srv_ver))
                .await
                .unwrap();
            sock.write_all(&frame_message("verack", &[]))
                .await
                .unwrap();
            loop {
                let (c, _) = read_message(&mut sock).await.unwrap();
                if c == "getaddr" {
                    break;
                }
            }
            // Gossip 127.0.0.1:<decoy_port> and a port-0 entry via addrv2.
            let mut addrv2 = Vec::new();
            write_varint(&mut addrv2, 2);
            // Loopback with decoy port
            addrv2.extend_from_slice(&1_750_000_100u32.to_le_bytes());
            write_varint(&mut addrv2, 1);
            addrv2.push(1);
            write_varint(&mut addrv2, 4);
            addrv2.extend_from_slice(&[127, 0, 0, 1]);
            addrv2.extend_from_slice(&decoy_port.to_be_bytes());
            // Public IP with port 0
            addrv2.extend_from_slice(&1_750_000_101u32.to_le_bytes());
            write_varint(&mut addrv2, 1);
            addrv2.push(1);
            write_varint(&mut addrv2, 4);
            addrv2.extend_from_slice(&[1, 1, 1, 1]);
            addrv2.extend_from_slice(&0u16.to_be_bytes());
            sock.write_all(&frame_message("addrv2", &addrv2))
                .await
                .unwrap();
            sock.shutdown().await.unwrap();
        });

        let summary = crawl_peers(vec![seed_addr], 10, 4, Duration::from_secs(2)).await;
        server.await.unwrap();
        decoy_task.abort();

        // Only the explicit seed was probed; gossiped 127.0.0.1 and port-0 were skipped!
        assert_eq!(summary.probed, 1);
        assert_eq!(summary.reachable, 1);
        assert_eq!(decoy_hits.load(Ordering::SeqCst), 0);
    }
}
