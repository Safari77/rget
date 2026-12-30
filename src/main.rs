// SPDX-License-Identifier: GPL-3.0-only
// Copyright 2026 Sami Farin

//! Secure file downloader with wget-like functionality.
//!
//! Features:
//! - Secure by default (HTTPS only with valid certificates); safe file operations on Unix (pinned directory handles, `O_EXCL`/`O_NOFOLLOW`/`O_NOCTTY`, device and owner UID checks; Windows omits post-open/netrc checks and Android falls back to non-atomic check-then-rename when `RENAME_NOREPLACE` is unsupported)
//! - DNS Rebinding Protection (Resolve-and-Override for direct connections; proxy mode delegates target DNS resolution to the configured HTTP proxy)
//! - IPv4/IPv6 enforcement (-4 / -6)
//! - Content-Disposition header parsing with charset support (RFC 5987, RFC 6266)
//! - Connection reuse when downloading multiple files
//! - Redirect handling (Location header on 3xx responses for HEAD and GET, --max-redirects, --no-redirect, --same-host-redirect)
//! - Atomic file writing with --temp flag (and automatically when --overwrite -N replaces an existing file from byte 0), renameat2 `RENAME_NOREPLACE` support
//!   - Deterministic temp filenames generated with SHAKE256
//! - Resume support with --continue flag (works with --temp too)
//! - Safe open flags when creating files (`O_EXCL` `O_NOFOLLOW` `O_NOCTTY`)
//! - Windows Reserved Filename protection
//! - Mutual TLS (mTLS) support via --cert and --key
//! - Custom CA certificate bundle support via --cafile
//! - TLS protocol version selection via --tls12 and --tls13
//! - HTTP/1.1, HTTP/2, and HTTP/3 support (--http1.1, --http2, --http3)
//! - .netrc credential lookup via --netrc and --netrc-file
//! - In-memory ETag / If-None-Match / If-Range validation for mid-download changes
//! - Slow-drip transfer detection via configurable --min-speed (BYTES/WINDOW)
//! - Parallel downloads with --max-concurrent and --max-concurrent-per-domain
//! - Distinct exit codes for CLI/config/URL, DNS, connect, timeout, TLS, auth, HTTP, I/O, and checksum errors
//! - HSTS Persistence to enforce HTTPS for known hosts
//! - End-of-stream Content-Length verification (truncated download detection)
//! - Hash verification (--json-verify-hash) always writes via temp file + atomic rename
//! - --timeout applies to connection establishment and stalled reads

//     This program is free software: you can redistribute it and/or modify it under the terms of the
//     GNU General Public License as published by the Free Software Foundation, either version 3 of
//     the License, or (at your option) any later version.

//     This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
//     without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See
//     the GNU General Public License for more details.

//     You should have received a copy of the GNU General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    fmt::Write as _,
    fs::{self, File},
    io::{BufWriter, ErrorKind, IsTerminal, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use clap::{Parser, builder::TypedValueParser};
use data_encoding::BASE32_NOPAD;
use hickory_resolver::{
    TokioResolver,
    config::{QUAD9, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
};
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;
use reqwest::{
    Client, Identity, Method, Response, StatusCode,
    header::{
        AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE,
        ETAG, HeaderMap, HeaderName, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE,
        LAST_MODIFIED, LOCATION, PROXY_AUTHORIZATION, RANGE, STRICT_TRANSPORT_SECURITY,
    },
};
use rustls::ClientConfig;
use rustls_platform_verifier::BuilderVerifierExt;
use sha2::{Digest as Sha2Digest, Sha256};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufWriter as TokBufWriter},
    time::{Instant, sleep},
};
use tokio_stream::StreamExt;
use url::Url;

use crate::{
    content_disposition::{
        DispositionType, header_bytes_to_string, is_http_token, parse_content_disposition,
    },
    ratelimit::{RateLimitTracker, extract_ratelimit_wait, handle_error_response},
};

mod content_disposition;
mod netrc;
mod ratelimit;

static DNS_RESOLVER: LazyLock<TokioResolver> = LazyLock::new(|| {
    TokioResolver::builder_tokio().ok().and_then(|builder| builder.build().ok()).unwrap_or_else(
        || {
            TokioResolver::builder_with_config(
                ResolverConfig::default(),
                TokioRuntimeProvider::default(),
            )
            .build()
            .expect("failed to initialize fallback DNS resolver")
        },
    )
});

static DOH_RESOLVER: OnceLock<TokioResolver> = OnceLock::new();

static EMBEDDED_PSL_FST_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_psl.fst"));

struct PslMatcher {
    embedded_fst: Option<fst::raw::Fst<&'static [u8]>>,
    dict_size: usize,
}

impl PslMatcher {
    pub fn new() -> Self {
        Self { embedded_fst: None, dict_size: 0 }.with_embedded_dictionary()
    }

    pub fn with_embedded_dictionary(mut self) -> Self {
        if let Ok(raw_fst) = fst::raw::Fst::new(EMBEDDED_PSL_FST_BYTES) {
            self.dict_size = raw_fst.len();
            if self.dict_size > 0 {
                self.embedded_fst = Some(raw_fst);
            } else {
                self.embedded_fst = None;
            }
        }
        self
    }

    fn lookup_flags(&self, domain: &str) -> u64 {
        let Some(ref raw) = self.embedded_fst else {
            return 0;
        };
        raw.get(domain.as_bytes()).map_or(0, fst::raw::Output::value)
    }

    /// Returns `true` if `domain` (already normalized: lowercase, no trailing dot)
    /// is a Public Suffix (e.g. `com`, `co.uk`, `foo.appspot.com` under `*.appspot.com`,
    /// unless exempted by `!city.kawasaki.jp`).
    pub fn is_public_suffix(&self, domain: &str) -> bool {
        const PSL_EXACT: u64 = 1;
        const PSL_WILDCARD: u64 = 2;
        const PSL_EXCEPTION: u64 = 4;

        if domain.is_empty() {
            return false;
        }
        // Unlisted 1-label TLDs are always public suffixes per PSL §2 ("*" implicit rule)
        if !domain.contains('.') {
            return true;
        }

        let flags = self.lookup_flags(domain);
        if (flags & PSL_EXCEPTION) != 0 {
            return false;
        }
        if (flags & PSL_EXACT) != 0 {
            return true;
        }

        // Check parent for "*.parent" wildcard rule
        if let Some((_, parent)) = domain.split_once('.') {
            let parent_flags = self.lookup_flags(parent);
            if (parent_flags & PSL_WILDCARD) != 0 {
                return true;
            }
        }

        false
    }
}

static PSL_MATCHER: LazyLock<PslMatcher> = LazyLock::new(PslMatcher::new);

fn log_psl_debug(debug: bool) {
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if debug && !LOGGED.swap(true, Ordering::Relaxed) {
        eprintln!(
            "[DEBUG] HSTS: Public Suffix List loaded with {} entries from public_suffix_list.dat",
            PSL_MATCHER.dict_size
        );
    }
}

static BLOCKED_IPV4_NETS: LazyLock<[Ipv4Net; 6]> = LazyLock::new(|| {
    [
        // "This network" (RFC 6890): 0.0.0.0/8
        "0.0.0.0/8".parse().expect("valid IPv4 CIDR"),
        // Shared Address Space / CGNAT (RFC 6598): 100.64.0.0/10
        "100.64.0.0/10".parse().expect("valid IPv4 CIDR"),
        // IETF Protocol Assignments (RFC 6890): 192.0.0.0/24
        "192.0.0.0/24".parse().expect("valid IPv4 CIDR"),
        // Deprecated 6to4 Relay Anycast (RFC 3068 / RFC 7526): 192.88.99.0/24
        "192.88.99.0/24".parse().expect("valid IPv4 CIDR"),
        // Benchmarking (RFC 2544): 198.18.0.0/15
        "198.18.0.0/15".parse().expect("valid IPv4 CIDR"),
        // Reserved for future use (RFC 1112 §4): 240.0.0.0/4
        "240.0.0.0/4".parse().expect("valid IPv4 CIDR"),
    ]
});

// IPv4-translated IPv6 (RFC 2765 SIIT): ::ffff:0:a.b.c.d (::ffff:0:0:0/96)
static IPV4_TRANSLATED_IPV6_NET: LazyLock<Ipv6Net> =
    LazyLock::new(|| "::ffff:0:0:0/96".parse().expect("valid IPv6 CIDR"));

static BLOCKED_IPV6_NETS: LazyLock<[Ipv6Net; 9]> = LazyLock::new(|| {
    [
        // Link-local: fe80::/10 (first 10 bits are 1111111010)
        "fe80::/10".parse().expect("valid IPv6 CIDR"),
        // Unique Local Address (ULA): fc00::/7 (first 7 bits are 1111110)
        "fc00::/7".parse().expect("valid IPv6 CIDR"),
        // Documentation: 2001:db8::/32
        "2001:db8::/32".parse().expect("valid IPv6 CIDR"),
        // Documentation: 3fff::/20 (RFC 9637)
        "3fff::/20".parse().expect("valid IPv6 CIDR"),
        // Teredo tunneling (RFC 4380 / RFC 6890): 2001:0::/32 (can reach private IPv4)
        "2001::/32".parse().expect("valid IPv6 CIDR"),
        // Benchmarking (RFC 5180 / RFC 6890): 2001:2::/48
        "2001:2::/48".parse().expect("valid IPv6 CIDR"),
        // ORCHIDv2 (RFC 7343 / RFC 6890): 2001:20::/28
        "2001:20::/28".parse().expect("valid IPv6 CIDR"),
        // Discard-only: 100::/64 (RFC 6666)
        "100::/64".parse().expect("valid IPv6 CIDR"),
        // Segment Routing (SRv6) SIDs: 5f00::/16 (RFC 9602)
        "5f00::/16".parse().expect("valid IPv6 CIDR"),
    ]
});

static IPV6_6TO4_NET: LazyLock<Ipv6Net> =
    LazyLock::new(|| "2002::/16".parse().expect("valid IPv6 CIDR"));

static NAT64_LOCAL_NET: LazyLock<Ipv6Net> =
    LazyLock::new(|| "64:ff9b:1::/48".parse().expect("valid IPv6 CIDR"));

static NAT64_WELL_KNOWN_NET: LazyLock<Ipv6Net> =
    LazyLock::new(|| "64:ff9b::/96".parse().expect("valid IPv6 CIDR"));

static IPV4_COMPAT_IPV6_NET: LazyLock<Ipv6Net> =
    LazyLock::new(|| "::/96".parse().expect("valid IPv6 CIDR"));

/// Global flag to track if we should keep temp files on cancellation
static KEEP_TEMP_ON_CANCEL: AtomicBool = AtomicBool::new(false);

/// Global storage for the temp file during download (for cleanup decision): the
/// pinned parent directory handle plus the temp file's path. The signal handler
/// unlinks through the handle (unlinkat) rather than the ambient path, so a
/// swapped directory component cannot redirect the unlink.
static CURRENT_TEMP_PATHS: LazyLock<std::sync::Mutex<HashMap<PathBuf, Dir>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

// A cache to keep directory handles permanently open during the run
type DirCache = std::collections::HashMap<PathBuf, Dir>;

struct ResolvedTarget {
    client: Client,
    final_url: Url,
    content_length: Option<u64>,
    content_disposition: Option<String>,
    last_modified: Option<String>,
    etag: Option<String>,
    same_host: bool,
    /// True when the preliminary HEAD request returned a non-405 4xx/5xx error so
    /// no HEAD metadata was obtained and GET can supply `Content-Disposition`
    /// or `Last-Modified`/`Content-Length`.
    head_failed: bool,
    /// Redirect scope (with HTTPS ratchet applied) carried into GET redirect hops.
    redirect_scope: Option<CredentialScope>,
    /// Number of redirects already consumed during HEAD resolution.
    redirect_count: usize,
    /// Present when a 405 fallback GET ignored `Range: bytes=0-0` and returned a
    /// full `200 OK` body stream — reusing it avoids aborting the socket and
    /// wasting bandwidth.
    prefetched_get: Option<Response>,
}

/// RAII guard that registers `(temp_path, Dir)` in `CURRENT_TEMP_PATHS` for the
/// signal handler and guarantees it is cleared on all return paths (including `?`
/// errors and panics).
#[must_use = "dropping TempPathGuard immediately unregisters the temp file from signal cleanup"]
struct TempPathGuard {
    key: Option<PathBuf>,
}

impl TempPathGuard {
    fn arm(pinned_dir: Option<Dir>, temp_path: &Path) -> Self {
        let key = pinned_dir.map(|d| {
            let path = temp_path.to_path_buf();
            let mut guard =
                CURRENT_TEMP_PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(path.clone(), d);
            path
        });
        Self { key }
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(ref key) = self.key {
            let mut guard =
                CURRENT_TEMP_PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(key);
        }
    }
}

const EXIT_CLI_OR_CONFIG: u8 = 2;
const EXIT_PROXY_DNS: u8 = 5;
const EXIT_HOST_DNS: u8 = 6;
const EXIT_CONNECT: u8 = 7;
const EXIT_AUTH: u8 = 22;
const EXIT_FILE_WRITE: u8 = 23;
const EXIT_FILE_READ: u8 = 26;
const EXIT_TIMEOUT: u8 = 28;
const EXIT_CHECKSUM: u8 = 30;
const EXIT_TLS_HANDSHAKE: u8 = 35;
const EXIT_HTTP_4XX: u8 = 40;
const EXIT_HTTP_5XX: u8 = 50;
const EXIT_TLS_CERT_VERIFY: u8 = 60;

#[derive(Debug)]
struct ExitCodeError {
    code: u8,
    source: anyhow::Error,
}

impl std::fmt::Display for ExitCodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for ExitCodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

#[derive(Debug)]
struct ProxyRequestError(anyhow::Error);

impl std::fmt::Display for ProxyRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ProxyRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// Collect every error in `err`'s cause chain, expanding transparent wrappers
/// (`ExitCodeError`, `ProxyRequestError`) so callers can inspect both wrapper
/// metadata and wrapped error types while `{:#}` formatting prints each cause once.
fn collect_error_causes<'a>(err: &'a anyhow::Error) -> Vec<&'a (dyn std::error::Error + 'static)> {
    fn push_from<'a>(err: &'a anyhow::Error, out: &mut Vec<&'a (dyn std::error::Error + 'static)>) {
        let mut cur: Option<&'a (dyn std::error::Error + 'static)> = Some(err.as_ref());
        while let Some(cause) = cur {
            out.push(cause);
            if let Some(ec) = cause.downcast_ref::<ExitCodeError>() {
                push_from(&ec.source, out);
                break;
            }
            if let Some(pe) = cause.downcast_ref::<ProxyRequestError>() {
                push_from(&pe.0, out);
                break;
            }
            cur = cause.source();
        }
    }
    let mut out = Vec::new();
    push_from(err, &mut out);
    out
}

fn with_exit_code(code: u8, err: impl Into<anyhow::Error>) -> anyhow::Error {
    ExitCodeError { code, source: err.into() }.into()
}

fn wrap_send_err(via_proxy: bool, err: reqwest::Error, context: &'static str) -> anyhow::Error {
    let err = anyhow::Error::from(err).context(context);
    if via_proxy { ProxyRequestError(err).into() } else { err }
}

fn is_cert_verify_message(msg: &str) -> bool {
    msg.contains("invalid peer certificate")
        || msg.contains("certificate expired")
        || msg.contains("unknown issuer")
        || msg.contains("cert is not valid")
        || msg.contains("self signed")
        || msg.contains("certificate verify failed")
        || msg.contains("bad certificate")
        || msg.contains("revoked")
        || msg.contains("invalid certificate")
}

fn is_tls_handshake_message(msg: &str) -> bool {
    msg.contains("unrecognized name")
        || msg.contains("handshake failure")
        || msg.contains("tls handshake")
        || msg.contains("received corrupt message")
        || msg.contains("no application protocol")
        || msg.contains("protocol version")
        || msg.contains("alert received")
        || msg.contains("unexpected message")
        || msg.contains("rustls")
}

fn is_dns_message(msg: &str) -> bool {
    msg.contains("failed to resolve")
        || msg.contains("dns error")
        || msg.contains("failed to lookup address")
        || msg.contains("no record found")
        || msg.contains("name or service not known")
        || msg.contains("nodename nor servname")
        || msg.contains("temporary failure in name resolution")
        || msg.contains("nxdomain")
}

fn is_connect_message(msg: &str) -> bool {
    msg.contains("connection refused")
        || msg.contains("connection reset")
        || msg.contains("network is unreachable")
        || msg.contains("host is unreachable")
        || msg.contains("failed to connect")
}

fn exit_code_for_http_status(status: u16) -> Option<u8> {
    match status {
        401 | 407 => Some(EXIT_AUTH),
        400..=499 => Some(EXIT_HTTP_4XX),
        500..=599 => Some(EXIT_HTTP_5XX),
        _ => None,
    }
}

fn classify_exit_code(err: &anyhow::Error) -> u8 {
    let causes = collect_error_causes(err);
    let via_proxy = causes.iter().any(|c| c.downcast_ref::<ProxyRequestError>().is_some());

    for &cause in &causes {
        if cause.downcast_ref::<ReadTimeout>().is_some() {
            return EXIT_TIMEOUT;
        }
        if let Some(pe) = cause.downcast_ref::<PermanentError>() {
            return match pe {
                PermanentError::HttpClientError(code)
                | PermanentError::HttpRateLimited { status: code, .. } => {
                    exit_code_for_http_status(*code).unwrap_or(1)
                },
                PermanentError::JsonHashMismatch { .. }
                | PermanentError::JsonHashMissing(_)
                | PermanentError::JsonHashUnsupportedAlgo(_)
                | PermanentError::JsonHashInvalidFormat { .. } => EXIT_CHECKSUM,
                PermanentError::CaFileError { .. } => EXIT_TLS_CERT_VERIFY,
                PermanentError::ClientCertError { .. } => EXIT_TLS_HANDSHAKE,
                PermanentError::NoSafeIpv4(_)
                | PermanentError::NoSafeIpv6(_)
                | PermanentError::NoSafePublicIp(_) => EXIT_HOST_DNS,
                PermanentError::InvalidArguments(_)
                | PermanentError::NoIfModifiedSinceWithoutNewer
                | PermanentError::KeepExtensionWithoutMultipleCopies
                | PermanentError::OutputDirNotFound(_)
                | PermanentError::OutputDirNotADirectory(_)
                | PermanentError::JsonVerifyHashWithoutHashField
                | PermanentError::JsonUrlFieldRequired
                | PermanentError::ProxyIpPolicyConflict(_)
                | PermanentError::InsecureUrl(_)
                | PermanentError::UnsupportedScheme(_)
                | PermanentError::ClientBuilderError { .. }
                | PermanentError::NetrcError { .. } => EXIT_CLI_OR_CONFIG,
                PermanentError::FileAlreadyExists(_)
                | PermanentError::TruncatedFilenameExists(_)
                | PermanentError::FilenameTooLong
                | PermanentError::IsASymlink(_)
                | PermanentError::FileAppearedDuringDownload(_)
                | PermanentError::BlockDeviceNotAllowed(_)
                | PermanentError::CharDeviceNotAllowed(_)
                | PermanentError::FileOwnerMismatch { .. } => EXIT_FILE_WRITE,
                _ => 1,
            };
        }
        if let Some(tls_err) = cause.downcast_ref::<rustls::Error>() {
            return match tls_err {
                rustls::Error::InvalidCertificate(_)
                | rustls::Error::InvalidCertRevocationList(_) => EXIT_TLS_CERT_VERIFY,
                _ => EXIT_TLS_HANDSHAKE,
            };
        }
    }

    for &cause in &causes {
        if let Some(req_err) = cause.downcast_ref::<reqwest::Error>() {
            if let Some(status) = req_err.status()
                && let Some(code) = exit_code_for_http_status(status.as_u16())
            {
                return code;
            }
            if req_err.is_timeout() {
                return EXIT_TIMEOUT;
            }
        }
    }

    for &cause in &causes {
        let msg = cause.to_string().to_lowercase();
        if is_cert_verify_message(&msg) {
            return EXIT_TLS_CERT_VERIFY;
        }
        if is_tls_handshake_message(&msg) {
            return EXIT_TLS_HANDSHAKE;
        }
    }

    for &cause in &causes {
        let msg = cause.to_string().to_lowercase();
        if is_dns_message(&msg) {
            return if via_proxy { EXIT_PROXY_DNS } else { EXIT_HOST_DNS };
        }
    }

    for &cause in &causes {
        if let Some(req_err) = cause.downcast_ref::<reqwest::Error>()
            && req_err.is_connect()
        {
            return EXIT_CONNECT;
        }
        let msg = cause.to_string().to_lowercase();
        if is_connect_message(&msg) {
            return EXIT_CONNECT;
        }
    }

    for &cause in &causes {
        if let Some(tagged) = cause.downcast_ref::<ExitCodeError>() {
            return tagged.code;
        }
    }

    1
}

#[derive(Debug, thiserror::Error)]
pub enum PermanentError {
    // Size limits
    #[error("File size ({}) exceeds limit ({}) for {}", HumanBytes(*.size), HumanBytes(*.max), terminal_safe(.url))]
    FileSizeExceedsLimit { size: u64, max: u64, url: String },
    #[error("Download exceeded maximum allowed size ({})", HumanBytes(*.max))]
    DownloadExceedsLimit { max: u64 },

    // File conflicts
    #[error("File '{}' already exists. Use --continue to resume or --overwrite to replace, --newer to download if newer, or --multiple-copies (possibly with --keep-extension) to download into different files.", .0.display())]
    FileAlreadyExists(PathBuf),
    #[error("Truncated filename '{}' already exists. Use --overwrite to replace or --multiple-copies to save with a different name.", .0.display())]
    TruncatedFilenameExists(PathBuf),
    #[error("Filename too long and cannot be truncated")]
    FilenameTooLong,
    #[error("Refusing to write to symlink: '{}'", .0.display())]
    IsASymlink(PathBuf),

    // URL/scheme/TLS builder errors
    #[error("Refusing insecure HTTP URL: {}. Use --allow-http to allow.", terminal_safe(.0))]
    InsecureUrl(String),
    #[error("Unsupported URL scheme: {0}")]
    UnsupportedScheme(String),
    #[error("Failed to initialize HTTP client: {message}")]
    ClientBuilderError {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    // DNS resolution (user config mismatch)
    #[error("Could not resolve '{0}' to a safe IPv4 address")]
    NoSafeIpv4(String),
    #[error("Could not resolve '{0}' to a safe IPv6 address")]
    NoSafeIpv6(String),
    #[error("Could not resolve '{0}' to a safe public IP")]
    NoSafePublicIp(String),

    // A proxy is configured through the environment, but the IP-level policy
    // flags (--no-private-ips, -4, -6) cannot be enforced through a proxy
    #[error(
        "A proxy is configured in the environment (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY), but {0} cannot be enforced through a proxy because the proxy resolves names and connects on its own. Use --no-proxy to connect directly, or unset the proxy variables."
    )]
    ProxyIpPolicyConflict(String),

    // Server misbehavior (won't change on retry)
    #[error("Too many redirects (maximum: {0})")]
    TooManyRedirects(usize),
    #[error("Redirect ({status}) not followed (--no-redirect). Target: {}", terminal_safe(.location))]
    RedirectDisallowed { status: u16, location: String },
    #[error("Cross-host redirect ({status}) blocked by --same-host-redirect: {} -> {}", terminal_safe(.from), terminal_safe(.to))]
    CrossHostRedirect { status: u16, from: String, to: String },
    #[error(
        "Content-Range mismatch: requested byte {requested}, server returned byte {received}. Aborting to prevent file corruption."
    )]
    ContentRangeMismatch { requested: u64, received: u64 },
    #[error("Remote file '{}' kept changing mid-download (ETag mismatch). Aborting to prevent file corruption.", terminal_safe(.0))]
    RemoteFileChanged(String),
    #[error("Server returned redirect ({0}) but no Location header")]
    RedirectWithoutLocation(u16),
    #[error("Server returned redirect on GET ({status}) with manual-redirects disabled. Redirect target: {}", terminal_safe(.location))]
    RedirectOnGet { status: u16, location: String },

    // HTTP errors (4xx = permanent, 5xx = transient)
    #[error("Download failed with HTTP status: {0}")]
    HttpClientError(u16), /* any HTTP error status; 5xx and 429 are transient (see is_permanent_error) */
    #[error("{}", format_rate_limited(*.status, *.wait, .problem_detail.as_deref()))]
    HttpRateLimited { status: u16, wait: Option<Duration>, problem_detail: Option<String> },

    // TOCTOU: file appeared during download
    #[error("File '{}' appeared during download (TOCTOU race). Use --overwrite to replace or --multiple-copies to save with a different name.", .0.display())]
    FileAppearedDuringDownload(PathBuf),

    // Arguments
    #[error("{0}")]
    InvalidArguments(String),

    // Device type errors - block and char devices are not allowed
    #[error("Refusing to write to block device: '{}'", .0.display())]
    BlockDeviceNotAllowed(PathBuf),
    #[error("Refusing to write to character device: '{}'", .0.display())]
    CharDeviceNotAllowed(PathBuf),

    // Owner verification - file must be owned by current user when opening preexisting files
    #[error("File '{}' owner mismatch: expected UID {expected_uid}, got UID {actual_uid}. Use --insecure-owner to allow.", .path.display())]
    FileOwnerMismatch { path: PathBuf, expected_uid: u32, actual_uid: u32 },

    // --cert and --key
    #[error("Client certificate/key error: {message}")]
    ClientCertError {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    // --cafile
    #[error("CA certificate file error: {message}")]
    CaFileError {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    // --netrc / --netrc-file
    #[error("netrc error: {message}")]
    NetrcError {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    // Stdout safety
    #[error("{}", format_binary_to_terminal(.0.as_deref()))]
    BinaryToTerminal(Option<String>),

    // -N / --newer related
    #[error("--no-if-modified-since can only be used with -N (--newer)")]
    NoIfModifiedSinceWithoutNewer,
    #[error("--keep-extension can only be used with --multiple-copies")]
    KeepExtensionWithoutMultipleCopies,

    // --output-dir related
    #[error("Output directory '{}' does not exist (will not create it automatically)", .0.display())]
    OutputDirNotFound(PathBuf),
    #[error("Output path '{}' is not a directory", .0.display())]
    OutputDirNotADirectory(PathBuf),

    // --json-parse related
    #[error("--json-parse requires Content-Type: application/json but got: {0}")]
    JsonContentTypeExpected(String),
    #[error("Failed to parse JSON response: {message}")]
    JsonParseError {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    #[error("JSON path expression error: {0}")]
    JsonPathError(String),
    #[error("No download URLs were extracted from JSON (after filtering)")]
    JsonNoUrlsExtracted,
    #[error(
        "--json-url-field extracted {urls} URLs but --json-hash-field extracted {hashes} hashes (must be equal)"
    )]
    JsonUrlHashCountMismatch { urls: usize, hashes: usize },
    #[error(
        "--json-url-field extracted {urls} URLs but --json-name-field extracted {names} names (must be equal)"
    )]
    JsonUrlNameCountMismatch { urls: usize, names: usize },
    #[error(
        "--json-url-field extracted {urls} URLs but --json-size-field extracted {sizes} sizes (must be equal)"
    )]
    JsonUrlSizeCountMismatch { urls: usize, sizes: usize },
    #[error("--json-verify-hash: no hash found in JSON for file '{}'", terminal_safe(.0))]
    JsonHashMissing(String),
    #[error("SHA256 verification FAILED for '{file}': expected {expected} got {actual}")]
    JsonHashMismatch { file: String, expected: String, actual: String },
    #[error("Unsupported hash algorithm in JSON digest field: '{}' (only sha256 supported)", terminal_safe(.0))]
    JsonHashUnsupportedAlgo(String),
    #[error("--json-verify-hash: unparseable digest field {digest:?} for {}", terminal_safe(.url))]
    JsonHashInvalidFormat { url: String, digest: String },
    #[error("--json-verify-hash requires --json-hash-field")]
    JsonVerifyHashWithoutHashField,
    #[error("--json-parse requires --json-url-field")]
    JsonUrlFieldRequired,
    #[error(
        "JSON download mode: {failed} of {total} downloads failed (per-entry retries already exhausted)"
    )]
    JsonDownloadsFailed { failed: usize, total: usize },
}

fn format_rate_limited(
    status: u16,
    wait: Option<Duration>,
    problem_detail: Option<&str>,
) -> String {
    let mut out = format!("Download throttled with HTTP status: {status}");
    if let Some(w) = wait {
        let _ = write!(out, " (retry after {}s)", w.as_secs());
    }
    if let Some(detail) = problem_detail {
        let _ = write!(out, " [{detail}]");
    }
    out
}

fn format_binary_to_terminal(ct: Option<&str>) -> String {
    if let Some(ct) = ct {
        format!(
            "Refusing to write binary data (Content-Type: {ct}) to terminal. Use shell redirection (>) or --output."
        )
    } else {
        "Refusing to write data (Content-Type: unknown) to terminal. Use shell redirection (>) or --output."
            .to_string()
    }
}

impl PermanentError {
    fn client_builder(
        message: impl Into<String>,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::ClientBuilderError { message: message.into(), source }
    }

    fn client_cert(
        message: impl Into<String>,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::ClientCertError { message: message.into(), source }
    }

    fn ca_file(
        message: impl Into<String>,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::CaFileError { message: message.into(), source }
    }

    fn netrc(
        message: impl Into<String>,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::NetrcError { message: message.into(), source }
    }

    fn json_parse(
        message: impl Into<String>,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::JsonParseError { message: message.into(), source }
    }
}

/// Maximum number of redirects to follow
const MAX_REDIRECTS: usize = 20;

const BUFFER_SIZE: usize = 1024 * 1024;

/// Maximum size of a JSON body fetched with --json-parse. The JSON metadata is
/// parsed fully in memory, so it must be bounded regardless of --max-size
/// (--max-size tightens this cap further when it is smaller).
const MAX_JSON_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of URL entries accepted from a single JSON manifest.
const MAX_JSON_ENTRIES: usize = 10_000;

/// Maximum number of cached `reqwest::Client` instances kept in memory.
const MAX_CLIENT_CACHE_ENTRIES: usize = 64;

/// Maximum size in bytes of an on-disk `hsts.json` database file read at startup.
const MAX_HSTS_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Upper bound in seconds for `--timeout` and `--min-speed` windows (1 year),
/// staying safely below OS `Instant` and Tokio timer wheel overflow limits.
const MAX_TIMEOUT_SECS: u64 = 365 * 24 * 60 * 60;

/// Default personalization string if config file doesn't exist
const DEFAULT_PERSONALIZATION: &str = "rget-default-key-v1";

/// Maximum filename length in bytes (POSIX `NAME_MAX` is typically 255)
const MAX_FILENAME_BYTES: usize = 255;

/// Longest suffix (including the leading dot) still treated as an extension
/// when a filename has to be shortened. Anything longer is considered part of
/// the name itself and is truncated away like the rest of it.
const MAX_EXTENSION_BYTES: usize = 20;

/// Config file name (placed in platform-specific config directory)
/// - Linux: ~/.config/rget/resumekey.conf
/// - macOS: ~/Library/Application Support/rget/resumekey.conf
/// - Windows: C:\Users\<User>\AppData\Roaming\rget\resumekey.conf
const RESUME_KEY_FILENAME: &str = "resumekey.conf";

/// HSTS database filename
const HSTS_DB_FILENAME: &str = "hsts.json";

/// Maximum number of HSTS entries retained in memory and persisted to disk.
/// When an update would push the cache above this cap, the entries with the
/// soonest expiry are evicted first (curl uses a comparable fixed cap).
const MAX_HSTS_ENTRIES: usize = 5000;

const VERSION_MESSAGE: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\nLicense: ",
    env!("CARGO_PKG_LICENSE"),
    "\nCopyright ",
    env!("BUILD_YEAR"),
    " ",
    env!("CARGO_PKG_AUTHORS"),
);

/// Check if `io::Error` is ENAMETOOLONG or equivalent
fn is_name_too_long(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::InvalidFilename
}

/// Check if a `sync_all()` error can be safely ignored.
/// This handles filesystems / targets that don't support fsync:
/// - Unix: EINVAL and ENOTSUP (e.g. /dev/null, some pseudo-fs)
/// - Windows: `ERROR_INVALID_FUNCTION` (1) and `ERROR_NOT_SUPPORTED` (50)
fn is_sync_ignorable(e: &std::io::Error) -> bool {
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    #[cfg(unix)]
    {
        code == libc::EINVAL || code == libc::ENOTSUP
    }
    #[cfg(windows)]
    {
        // ERROR_INVALID_FUNCTION = 1, ERROR_NOT_SUPPORTED = 50
        code == 1 || code == 50
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = code;
        false
    }
}

/// Normalize a hostname by stripping brackets/trailing dots and ASCII-lowercasing.
fn normalize_host(host: &str) -> String {
    let bare = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    bare.strip_suffix('.').unwrap_or(bare).to_ascii_lowercase()
}

fn get_doh_resolver(args: &Args) -> &'static TokioResolver {
    DOH_RESOLVER.get_or_init(|| {
        let mut name_servers = ResolverConfig::https(&QUAD9).name_servers().to_vec();
        if args.ipv4_only {
            name_servers.retain(|ns| ns.ip.is_ipv4());
        } else if args.ipv6_only {
            name_servers.retain(|ns| ns.ip.is_ipv6());
        }
        let config = ResolverConfig::from_name_servers(name_servers);
        TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .expect("failed to initialize Quad9 DoH resolver")
    })
}

struct DohReqwestResolver;

impl reqwest::dns::Resolve for DohReqwestResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let resolver = DOH_RESOLVER.get().expect("DOH_RESOLVER must be initialized");
            let lookup = resolver
                .lookup_ip(host)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let addrs: reqwest::dns::Addrs =
                Box::new(lookup.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlowDripRule {
    min_bytes: u64,
    window: Duration,
}

impl std::fmt::Display for SlowDripRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}B/{:?}", self.min_bytes, self.window)
    }
}

#[derive(Debug, thiserror::Error)]
enum ReadTimeout {
    #[error("Timed out waiting for data ({secs}s)")]
    Stalled { secs: u64 },
    #[error(
        "Transfer too slow (slow-drip): received {received} of {required} required bytes within {window:?}"
    )]
    SlowDrip { received: u64, required: u64, window: Duration },
}

fn split_number_and_unit(raw: &str) -> Result<(u64, &str), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("missing numeric value".to_string());
    }
    let split_idx = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_str, unit_str) = s.split_at(split_idx);
    if num_str.is_empty() {
        return Err(format!("expected positive integer in '{s}'"));
    }
    let value = num_str.parse::<u64>().map_err(|e| format!("invalid integer '{num_str}': {e}"))?;
    Ok((value, unit_str.trim()))
}

fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let (value, unit) = split_number_and_unit(raw)?;
    if value == 0 {
        return Err("byte threshold must be greater than 0".to_string());
    }
    let multiplier: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" | "byte" | "bytes" => 1,
        "k" | "kib" => 1024,
        "kb" => 1000,
        "m" | "mib" => 1024 * 1024,
        "mb" => 1000 * 1000,
        "g" | "gib" => 1024 * 1024 * 1024,
        "gb" => 1000 * 1000 * 1000,
        other => return Err(format!("unknown byte unit '{other}'")),
    };
    value.checked_mul(multiplier).ok_or_else(|| format!("byte threshold overflows u64: '{raw}'"))
}

fn parse_window_duration(raw: &str) -> Result<Duration, String> {
    let (value, unit) = split_number_and_unit(raw)?;
    if value == 0 {
        return Err("window duration must be greater than 0".to_string());
    }
    let dur = match unit.to_ascii_lowercase().as_str() {
        "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => Duration::from_millis(value),
        "" | "s" | "sec" | "secs" | "second" | "seconds" => Duration::from_secs(value),
        "m" | "min" | "mins" | "minute" | "minutes" => value
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("window duration overflows: '{raw}'"))?,
        "h" | "hr" | "hrs" | "hour" | "hours" => {
            value
                .checked_mul(3600)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("window duration overflows: '{raw}'"))?
        },
        other => return Err(format!("unknown duration unit '{other}'")),
    };
    if dur > Duration::from_secs(MAX_TIMEOUT_SECS) {
        return Err(format!(
            "window duration exceeds maximum allowed ({MAX_TIMEOUT_SECS}s): '{raw}'"
        ));
    }
    Ok(dur)
}

/// Parse a slow-drip rule in `BYTES/WINDOW` form, e.g. `100 KiB/42 seconds`.
fn parse_min_speed(spec: &str) -> Result<SlowDripRule, String> {
    let (bytes_part, window_part) = spec.split_once('/').ok_or_else(|| {
        format!("invalid --min-speed '{spec}' (expected BYTES/WINDOW, e.g. '100 KiB/42s')")
    })?;
    let min_bytes = parse_byte_size(bytes_part)?;
    let window = parse_window_duration(window_part)?;
    Ok(SlowDripRule { min_bytes, window })
}

/// Parse an octal Unix file permission mode (`0..=7777`) once at the CLI boundary.
fn parse_filemode(raw: &str) -> Result<u32, String> {
    match u32::from_str_radix(raw, 8) {
        Ok(m) if m <= 0o7777 => Ok(m),
        _ => Err(format!("Invalid file mode: '{raw}' (expect octal digits 0-7, value <= 7777)")),
    }
}

/// Validated TLS protocol version restriction derived from CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsVersionPolicy {
    Default,
    Tls12Only,
    Tls13Only,
}

/// Validated HTTP protocol version restriction derived from CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpVersionPolicy {
    Auto,
    Http1_1,
    Http2,
    Http3,
}

/// Secure file downloader - works like wget
#[derive(Parser, Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap CLI flag definition; mutually exclusive groups are validated via typed enum accessors"
)]
#[command(name = env!("CARGO_PKG_NAME"), author, version = VERSION_MESSAGE, about, long_about = None)]
struct Args {
    /// URL(s) to download
    #[arg(required_unless_present = "input_file", help = "URL(s) to download")]
    urls: Vec<String>,

    /// Output filename (optional, derived from URL or Content-Disposition if not specified)
    #[arg(short = 'O', long = "output")]
    output: Option<String>,

    /// Output directory for downloads (must already exist, will not be created)
    #[arg(
        short = 'P',
        long = "output-dir",
        conflicts_with = "output",
        help = "Output directory (must exist, not created automatically)"
    )]
    output_dir: Option<String>,

    /// Allow plaintext http:// URLs while keeping strict TLS verification for https://
    #[arg(
        long = "allow-http",
        help = "Allow plaintext http:// URLs (keeps strict TLS verification for https://)"
    )]
    allow_http: bool,

    /// Disable TLS certificate and hostname verification (incompatible with --cafile)
    #[arg(
        long = "insecure",
        conflicts_with = "cafile",
        help = "Disable TLS certificate and hostname verification (incompatible with --cafile)"
    )]
    insecure: bool,

    /// Disable system proxy detection
    #[arg(long = "no-proxy", help = "Disable system proxy and use direct connection")]
    no_proxy: bool,

    /// Maximum number of redirects to follow (default: 20, 0 disables redirects)
    #[arg(
        long = "max-redirects",
        default_value_t = MAX_REDIRECTS,
        conflicts_with = "no_redirect",
        help = "Maximum number of redirects to follow (0 disables redirects)"
    )]
    max_redirects: usize,

    /// Do not follow HTTP redirects
    #[arg(
        long = "no-redirect",
        conflicts_with = "max_redirects",
        help = "Do not follow HTTP redirects"
    )]
    no_redirect: bool,

    /// Only follow redirects to the same host and port (blocks HTTPS-to-HTTP downgrades)
    #[arg(
        long = "same-host-redirect",
        help = "Only follow redirects to the same host and port (no HTTPS->HTTP downgrade)"
    )]
    same_host_redirect: bool,

    /// Resolve name to IPv4 address
    #[arg(
        short = '4',
        long = "ipv4",
        conflicts_with = "ipv6_only",
        help = "Connect only to IPv4 addresses"
    )]
    ipv4_only: bool,

    /// Resolve name to IPv6 address
    #[arg(
        short = '6',
        long = "ipv6",
        conflicts_with = "ipv4_only",
        help = "Connect only to IPv6 addresses"
    )]
    ipv6_only: bool,

    /// Use DNS-over-HTTPS (Quad9 by default) for DNS resolution
    #[arg(long = "doh", help = "Use DNS-over-HTTPS (Quad9) for DNS resolution")]
    doh: bool,

    /// Overwrite existing file without prompting; forces re-download even if the local file size matches Content-Length (unless -N/--newer is also set, in which case timestamp checks take precedence)
    #[arg(
        long = "overwrite",
        help = "Overwrite existing file (forces re-download unless -N/--newer is also specified)"
    )]
    overwrite: bool,

    /// Write to a temporary file first, then atomically rename
    #[arg(
        long = "temp",
        help = "Use atomic write via temporary file (supports resuming with --continue, see resumekey.conf)"
    )]
    temp: bool,

    /// Length of the random characters in temporary filename
    #[arg(
        long = "tempnamelen",
        default_value_t = 16,
        value_parser = clap::builder::RangedU64ValueParser::<u64>::new().range(4..=200).map(|v| v as usize),
        help = "Length of temp filename hash when using --temp")]
    tempnamelen: usize,

    /// Keep temporary file on cancellation (CTRL-C)
    #[arg(long = "keep-temp", help = "Keep temporary file if download is cancelled")]
    keep_temp: bool,

    /// Resume a partially downloaded file
    #[arg(short = 'c', long = "continue", help = "Resume partial download")]
    resume: bool,

    /// Quiet mode - minimal output
    #[arg(short = 'q', long = "quiet", conflicts_with = "verbose")]
    quiet: bool,

    /// Verbose output
    #[arg(short = 'v', long = "verbose", conflicts_with = "quiet")]
    verbose: bool,

    /// Debug output (implies --verbose, shows internal details with secrets redacted)
    #[arg(
        long = "debug",
        conflicts_with = "quiet",
        help = "Debug output (implies --verbose; secrets are printed as [Redacted])"
    )]
    debug: bool,

    /// Debug output including secrets (implies --debug; prints unredacted keys, headers, and URL tokens)
    #[arg(
        long = "debug-secrets",
        conflicts_with = "quiet",
        help = "Debug output including unredacted secrets (implies --debug)"
    )]
    debug_secrets: bool,

    /// Maximum file size to download in bytes
    #[arg(long = "max-size")]
    max_size: Option<u64>,

    /// Block connections to private/local IP addresses (SSRF protection)
    #[arg(long = "no-private-ips", help = "Block private/localhost IPs")]
    no_private_ips: bool,

    /// Timeout in seconds if no data is received (default: 300, must be >= 1)
    #[arg(
        long = "timeout",
        default_value_t = 300,
        value_parser = clap::builder::RangedU64ValueParser::<u64>::new().range(1..=MAX_TIMEOUT_SECS),
        help = "Timeout in seconds (connection establishment + stalled reads, must be 1..=31536000)"
    )]
    timeout: u64,

    /// Number of retries on connection failure or timeout (default: 1, 0 = infinite)
    #[arg(long = "retries", default_value_t = 1, help = "Number of retries (0 = infinite)")]
    retries: u64,

    /// Abort transfer if fewer than BYTES arrive within WINDOW (e.g. '100 KiB/42s')
    #[arg(
        long = "min-speed",
        value_name = "BYTES/WINDOW",
        value_parser = parse_min_speed,
        help = "Abort slow-drip transfers below BYTES per WINDOW (e.g. '100 KiB/42s')"
    )]
    min_speed: Option<SlowDripRule>,

    /// Maximum number of concurrent downloads (default: 1)
    #[arg(
        long = "max-concurrent",
        default_value_t = 1,
        value_parser = clap::builder::RangedU64ValueParser::<u64>::new().range(1..).map(|v| v as usize),
        help = "Maximum number of concurrent downloads (default: 1, must be >= 1)"
    )]
    max_concurrent: usize,

    /// Maximum number of concurrent connections per domain, ignoring http/https and port (default: 1)
    #[arg(
        long = "max-concurrent-per-domain",
        default_value_t = 1,
        value_parser = clap::builder::RangedU64ValueParser::<u64>::new().range(1..).map(|v| v as usize),
        help = "Maximum concurrent downloads per domain, ignoring http/https and port (default: 1)"
    )]
    max_concurrent_per_domain: usize,

    /// Identify as agent-string to the HTTP server
    #[arg(short = 'U', long = "user-agent", help = "Identify as agent-string to the HTTP server")]
    user_agent: Option<String>,

    /// Send header-line along with the rest of the headers
    #[arg(long = "header", help = "Send header-line (e.g. 'Accept-Encoding: gzip')")]
    header: Vec<String>,

    /// Include 'Referer: url' header in HTTP request
    #[arg(long = "referer", help = "Include 'Referer: url' header in HTTP request")]
    referer: Option<String>,

    /// Read URLs from a local file ('-' for stdin); lines starting with '#' are comments
    #[arg(
        short = 'i',
        long = "input-file",
        help = "Read URLs from a local file, '-' for stdin ('#' lines are comments)"
    )]
    input_file: Option<String>,

    /// Specify username for HTTP authentication
    #[arg(long = "user", help = "Specify username for HTTP authentication")]
    user: Option<String>,

    /// Specify password for HTTP authentication
    #[arg(long = "password", help = "Specify password for HTTP authentication")]
    password: Option<String>,

    /// Read HTTP credentials from ~/.netrc
    #[arg(long = "netrc", help = "Read HTTP credentials from ~/.netrc")]
    netrc: bool,

    /// Read HTTP credentials from a specific netrc file
    #[arg(long = "netrc-file", conflicts_with = "netrc", help = "Path to netrc credentials file")]
    netrc_file: Option<String>,

    /// Output content even if server returns error (e.g. 404, 500)
    #[arg(long = "content-on-error", help = "Output content even if server returns error")]
    content_on_error: bool,

    /// Allow appending to files owned by different users
    #[arg(long = "insecure-owner", help = "Allow appending to files not owned by current user")]
    insecure_owner: bool,

    /// Set file permissions (octal, e.g. 644). Default: based on umask.
    #[arg(
        long = "filemode",
        value_parser = parse_filemode,
        help = "Set file permissions (octal, e.g. 644)"
    )]
    filemode: Option<u32>,

    /// Client certificate file (PEM) for Mutual TLS
    #[arg(long = "cert", requires = "key", help = "Client certificate file (PEM) for Mutual TLS")]
    cert: Option<String>,

    /// Private key file (PEM) for Mutual TLS
    #[arg(long = "key", requires = "cert", help = "Private key file (PEM) for Mutual TLS")]
    key: Option<String>,

    /// CA certificate file (PEM) used as the CA cert list to verify peer certificates
    #[arg(long = "cafile", help = "CA certificate file (PEM) to verify peer certificates")]
    cafile: Option<String>,

    /// Use only TLS 1.2 when connecting
    #[arg(long = "tls12", conflicts_with = "tls13", help = "Use only TLS 1.2 when connecting")]
    tls12: bool,

    /// Use only TLS 1.3 when connecting
    #[arg(long = "tls13", conflicts_with = "tls12", help = "Use only TLS 1.3 when connecting")]
    tls13: bool,

    /// Use only HTTP/1.1
    #[arg(
        long = "http1.1",
        conflicts_with_all = ["http2", "http3"],
        help = "Use only HTTP/1.1"
    )]
    http1_1: bool,

    /// Use only HTTP/2 (via ALPN over HTTPS or prior knowledge over HTTP)
    #[arg(
        long = "http2",
        conflicts_with_all = ["http1_1", "http3"],
        help = "Use only HTTP/2"
    )]
    http2: bool,

    /// Use only HTTP/3 over QUIC (requires HTTPS and TLS 1.3)
    #[arg(
        long = "http3",
        conflicts_with_all = ["http1_1", "http2", "tls12"],
        help = "Use only HTTP/3 over QUIC (requires HTTPS and TLS 1.3)"
    )]
    http3: bool,

    /// Force writing to terminal even for binary or unknown content types
    #[arg(
        long = "force-tty-write",
        help = "Allow writing binary/unknown content to terminal with -O-"
    )]
    force_tty_write: bool,

    /// HSTS cache file path
    #[arg(
        long = "hsts-file",
        help = "Path to HSTS cache file (default: ~/.config/rget/hsts.json)"
    )]
    hsts_file: Option<String>,

    /// Disable HSTS processing (ignore cached HSTS entries, skip upgrades, and skip updates)
    #[arg(long = "disable-hsts", help = "Disable HSTS processing and upgrades")]
    disable_hsts: bool,

    /// Disable loading, updating, and saving the HSTS database
    #[arg(long = "no-hsts-update", help = "Disable HSTS database persistence and updates")]
    no_hsts_update: bool,

    /// Download only if remote file is newer than local file (takes precedence over --overwrite)
    #[arg(
        short = 'N',
        long = "newer",
        help = "Download only if remote file is newer than local (takes precedence over --overwrite)"
    )]
    newer: bool,

    /// Suppress the If-Modified-Since header on GET in -N mode and rely strictly on HEAD Last-Modified
    #[arg(
        long = "no-if-modified-since",
        help = "In -N mode, suppress If-Modified-Since on GET and rely only on HEAD Last-Modified"
    )]
    no_if_modified_since: bool,

    /// After downloading, set file modification time to server's Last-Modified
    #[arg(
        long = "server-timestamps",
        help = "Set file modification time to server's Last-Modified header"
    )]
    server_timestamps: bool,

    /// Allow multiple copies when same output filename is generated during one execution
    #[arg(
        long = "multiple-copies",
        help = "Rename duplicate filenames with numeric suffix (file.ext.1, file.ext.2, ...)"
    )]
    multiple_copies: bool,

    /// Place number before extension when numbering copies (file.1.ext instead of file.ext.1)
    #[arg(
        long = "keep-extension",
        help = "Place number before extension in --multiple-copies mode"
    )]
    keep_extension: bool,

    /// Parse JSON response and extract download URLs
    #[arg(long = "json-parse", help = "Parse JSON response to extract and download file URLs")]
    json_parse: bool,

    /// JSON path expression to extract download URLs (required with --json-parse)
    /// Uses jq-like dot notation: .assets[].`browser_download_url`
    #[arg(
        long = "json-url-field",
        help = "JSON path to download URL field (e.g. .assets[].browser_download_url)"
    )]
    json_url_field: Option<String>,

    /// JSON path expression to extract hash digests (parallel to --json-url-field)
    #[arg(
        long = "json-hash-field",
        help = "JSON path to hash digest field (e.g. .assets[].digest)"
    )]
    json_hash_field: Option<String>,

    /// JSON path expression to extract output filenames (parallel to --json-url-field)
    #[arg(
        long = "json-name-field",
        help = "JSON path to output filename field (e.g. .assets[].name)"
    )]
    json_name_field: Option<String>,

    /// JSON path expression to extract expected file size (parallel to --json-url-field)
    #[arg(long = "json-size-field", help = "JSON path to file size field (e.g. .assets[].size)")]
    json_size_field: Option<String>,

    /// Regex to filter URLs extracted from JSON
    #[arg(
        long = "json-filter",
        help = "Regex to filter URLs extracted from JSON (e.g. '\\.mmdb$')"
    )]
    json_filter: Option<String>,

    /// Verify SHA256 hash of downloaded files against JSON hash field
    #[arg(
        long = "json-verify-hash",
        help = "Verify SHA256 of downloaded files against hash from JSON"
    )]
    json_verify_hash: bool,
}

impl Args {
    fn tls_version_policy(&self) -> Result<TlsVersionPolicy> {
        match (self.tls12, self.tls13) {
            (true, true) => bail!("--tls12 and --tls13 cannot be used together"),
            (true, false) => Ok(TlsVersionPolicy::Tls12Only),
            (false, true) => Ok(TlsVersionPolicy::Tls13Only),
            (false, false) => Ok(TlsVersionPolicy::Default),
        }
    }

    fn http_version_policy(&self) -> Result<HttpVersionPolicy> {
        let selected = u8::from(self.http1_1) + u8::from(self.http2) + u8::from(self.http3);
        if selected > 1 {
            bail!("--http1.1, --http2, and --http3 cannot be used together");
        }
        if self.http3 && self.tls12 {
            bail!("--http3 requires TLS 1.3 and cannot be used with --tls12");
        }
        if self.http3 {
            Ok(HttpVersionPolicy::Http3)
        } else if self.http2 {
            Ok(HttpVersionPolicy::Http2)
        } else if self.http1_1 {
            Ok(HttpVersionPolicy::Http1_1)
        } else {
            Ok(HttpVersionPolicy::Auto)
        }
    }
}

/// Evict soonest-expiring HSTS entries until `map.len() <= MAX_HSTS_ENTRIES`.
fn enforce_hsts_cap(map: &mut HstsMap, keep_host: Option<&str>) {
    if map.len() <= MAX_HSTS_ENTRIES {
        return;
    }
    let excess = map.len() - MAX_HSTS_ENTRIES;
    let mut by_expiry: Vec<(String, u64)> = map
        .iter()
        .filter(|(k, _)| keep_host.is_none_or(|kh| k.as_str() != kh))
        .map(|(k, v)| (k.clone(), v.expiry))
        .collect();
    by_expiry.sort_by_key(|(_, e)| *e);
    for (k, _) in by_expiry.into_iter().take(excess) {
        map.remove(&k);
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct HstsEntry {
    expiry: u64, // Unix timestamp
    include_subdomains: bool,
}

type HstsMap = HashMap<String, HstsEntry>;

fn get_default_hsts_path() -> PathBuf {
    dirs::config_dir().map_or_else(
        || PathBuf::from(HSTS_DB_FILENAME),
        |d| d.join(env!("CARGO_PKG_NAME")).join(HSTS_DB_FILENAME),
    )
}

fn load_hsts_db(path: &Path) -> HstsMap {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};

        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let fd = match open(path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return HashMap::new(),
            Err(e) => {
                eprintln!(
                    "Warning: Failed to open HSTS cache '{}', starting fresh. Error: {}",
                    path.display(),
                    std::io::Error::from(e)
                );
                return HashMap::new();
            },
        };
        let stat = match fstat(&fd) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "Warning: Failed to stat HSTS cache '{}', starting fresh. Error: {}",
                    path.display(),
                    std::io::Error::from(e)
                );
                return HashMap::new();
            },
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            eprintln!(
                "Warning: Refusing non-regular HSTS cache '{}', starting fresh.",
                path.display()
            );
            return HashMap::new();
        }
        File::from(fd)
    };

    #[cfg(not(unix))]
    let file = {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return HashMap::new(),
            Err(e) => {
                eprintln!(
                    "Warning: Failed to open HSTS cache '{}', starting fresh. Error: {}",
                    path.display(),
                    e
                );
                return HashMap::new();
            },
        };
        match file.metadata() {
            Ok(meta) if meta.is_file() => file,
            Ok(_) => {
                eprintln!(
                    "Warning: Refusing non-regular HSTS cache '{}', starting fresh.",
                    path.display()
                );
                return HashMap::new();
            },
            Err(e) => {
                eprintln!(
                    "Warning: Failed to stat HSTS cache '{}', starting fresh. Error: {}",
                    path.display(),
                    e
                );
                return HashMap::new();
            },
        }
    };

    let mut raw = Vec::new();
    if let Err(e) = file.take(MAX_HSTS_FILE_BYTES + 1).read_to_end(&mut raw) {
        eprintln!(
            "Warning: Failed to read HSTS cache '{}', starting fresh. Error: {}",
            path.display(),
            e
        );
        return HashMap::new();
    }
    if raw.len() as u64 > MAX_HSTS_FILE_BYTES {
        eprintln!(
            "Warning: HSTS cache '{}' exceeds maximum allowed size ({MAX_HSTS_FILE_BYTES} bytes), starting fresh.",
            path.display()
        );
        return HashMap::new();
    }

    // Parse JSON
    match serde_json::from_slice::<HstsMap>(&raw) {
        Ok(mut map) => {
            // Prune expired entries immediately on load and enforce the entry cap
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            map.retain(|_, entry| entry.expiry > now);
            enforce_hsts_cap(&mut map, None);
            map
        },
        Err(e) => {
            eprintln!(
                "Warning: Failed to parse HSTS cache '{}', starting fresh. Error: {}",
                path.display(),
                e
            );
            HashMap::new()
        },
    }
}

/// Upgrades an HTTP URL to HTTPS if the domain is a known HSTS host and HSTS is not disabled.
///
/// RFC 6797 §8.3: Known HSTS hosts automatically rewrite http:// requests to https://
/// before emitting any traffic over the network. Port 80 is rewritten to 443, while
/// explicit non-80 ports are preserved.
fn try_hsts_upgrade(url: &mut Url, hsts_db: &HstsMap, args: &Args) -> Result<bool> {
    if !args.disable_hsts
        && url.scheme() == "http"
        && let Some(host) = url.host_str()
    {
        log_psl_debug(args.debug);
        if check_hsts(hsts_db, host) {
            if args.verbose {
                eprintln!("HSTS: Upgrading insecure request to {host}");
            }
            // RFC 6797 §8.3: when upgrading to https, an explicit port of 80
            // MUST be converted to 443; any other explicit port is preserved;
            // and if no explicit port is present, none is added. url::Url's
            // set_scheme does not touch the port for us, so do it here.
            // Both setters are fallible (e.g. cannot-be-a-base URLs): failing
            // silently must NOT leave the request on http://, so error out.
            if url.port() == Some(80) {
                let display_url = redact_url(url, args.debug_secrets).into_owned();
                url.set_port(Some(443)).map_err(|()| {
                    anyhow::anyhow!("HSTS upgrade: cannot set port 443 on '{display_url}'")
                })?;
            }
            let display_url = redact_url(url, args.debug_secrets).into_owned();
            url.set_scheme("https").map_err(|()| {
                anyhow::anyhow!("HSTS upgrade: cannot set scheme to https on '{display_url}'")
            })?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn save_hsts_db(path: &Path, map: &HstsMap) {
    // Attempt to create parent directories with restrictive 0700 permissions on Unix
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut dir_builder = fs::DirBuilder::new();
        dir_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir_builder.mode(0o700);
        }
        if let Err(e) = dir_builder.create(parent) {
            eprintln!(
                "Warning: Failed to create HSTS config directory '{}': {}",
                parent.display(),
                e
            );
        }
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

    // Filter out expired entries before saving
    let valid_entries: HstsMap = map
        .iter()
        .filter(|(_, entry)| entry.expiry > now)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // Atomic write via the tempfile crate.
    let parent = safe_parent(path);
    let mut tmp = match tempfile::Builder::new().prefix(".hsts-").suffix(".tmp").tempfile_in(parent)
    {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Failed to create temp file for HSTS DB in '{}': {}", parent.display(), e);
            return;
        },
    };
    let tmp_path_display = tmp.path().display().to_string();

    {
        let mut writer = BufWriter::new(tmp.as_file_mut());
        if let Err(e) = serde_json::to_writer_pretty(&mut writer, &valid_entries) {
            eprintln!("Failed to serialize HSTS DB to '{tmp_path_display}': {e}");
            return;
        }
        if let Err(e) = writer.flush() {
            eprintln!("Failed to flush HSTS DB to '{tmp_path_display}': {e}");
            return;
        }
    }

    // Make the bytes durable on disk before the atomic rename, so a crash
    // cannot leave an empty or truncated HSTS DB behind.
    if let Err(e) = tmp.as_file().sync_all() {
        eprintln!("Failed to sync HSTS DB '{tmp_path_display}': {e}");
        return;
    }

    // Atomically rename the temp file over the target.
    if let Err(e) = tmp.persist(path) {
        eprintln!("Failed to atomically replace HSTS DB '{}': {}", path.display(), e);
    }
}

fn check_hsts(map: &HstsMap, host: &str) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

    // RFC 6797 §8.3 / §8.1.1: IP-literal hosts are never Known HSTS Hosts.
    let bare = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok() {
        return false;
    }

    let host_norm = normalize_host(host);
    if host_norm.is_empty() {
        return false;
    }

    // Exact match is allowed even on a public suffix if the host itself set HSTS
    // without superdomain expansion, unless you want to block PSL exact too;
    // RFC 6797 allows exact host match, while superdomain matching MUST stop at PSL.
    if let Some(entry) = map.get(&host_norm)
        && entry.expiry > now
    {
        return true;
    }

    // Walk superdomains, stopping as soon as a superdomain is a Public Suffix.
    let mut rest = host_norm.as_str();
    while let Some((_, superdomain)) = rest.split_once('.') {
        if PSL_MATCHER.is_public_suffix(superdomain) {
            break;
        }
        if let Some(entry) = map.get(superdomain)
            && entry.include_subdomains
            && entry.expiry > now
        {
            return true;
        }
        rest = superdomain;
    }

    false
}

fn update_hsts(map: &mut HstsMap, url: &Url, headers: &HeaderMap, debug: bool) {
    let Some(hsts_val) = headers.get(STRICT_TRANSPORT_SECURITY) else {
        return;
    };
    let Ok(hsts_str) = hsts_val.to_str() else {
        return;
    };
    log_psl_debug(debug);

    let host_raw = match url.host() {
        Some(url::Host::Domain(d)) => d,
        Some(_) => {
            if debug {
                eprintln!("[DEBUG] HSTS: ignoring STS header for IP-literal host");
            }
            return;
        },
        None => return,
    };

    let host = normalize_host(host_raw);
    if host.is_empty() {
        return;
    }

    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;
    let mut seen_max_age = false;
    let mut seen_isd = false;

    for part in hsts_str.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        if part.eq_ignore_ascii_case("includeSubDomains") {
            if seen_isd {
                if debug {
                    eprintln!("[DEBUG] HSTS: duplicate includeSubDomains, ignoring header");
                }
                return;
            }
            seen_isd = true;
            include_subdomains = true;
        } else if let Some((key, val)) = part.split_once('=') {
            let key = key.trim();
            if key.eq_ignore_ascii_case("max-age") {
                if seen_max_age {
                    if debug {
                        eprintln!("[DEBUG] HSTS: duplicate max-age, ignoring header");
                    }
                    return;
                }
                seen_max_age = true;
                let mut v = val.trim();
                if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    v = &v[1..v.len() - 1];
                }
                if let Some(age) = parse_decimal(v) {
                    max_age = Some(age);
                } else {
                    if debug {
                        eprintln!("[DEBUG] HSTS: malformed max-age '{val}', ignoring header");
                    }
                    return;
                }
            }
        }
    }

    let Some(age) = max_age else {
        if debug {
            eprintln!("[DEBUG] HSTS: max-age missing, ignoring header");
        }
        return;
    };

    if age == 0 {
        if map.remove(&host).is_some() && debug {
            eprintln!("[DEBUG] HSTS: removed entry for '{host}' (max-age=0)");
        }
        return;
    }

    // Never allow a Public Suffix (e.g. "co.uk" or "github.io") to assert
    // includeSubDomains across unrelated tenants.
    if include_subdomains && PSL_MATCHER.is_public_suffix(&host) {
        if debug {
            eprintln!("[DEBUG] HSTS: stripping includeSubDomains on public suffix '{host}'");
        }
        include_subdomains = false;
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let expiry = now.saturating_add(age);

    map.insert(host.clone(), HstsEntry { expiry, include_subdomains });
    enforce_hsts_cap(map, Some(&host));

    if debug {
        eprintln!(
            "[DEBUG] HSTS: Added/Updated entry for '{host}' (max-age={age}, includeSubDomains={include_subdomains})"
        );
    }
}

/// Safely extracts the parent directory from a path.
/// If the path is just a filename (e.g., "ur.bin"), it returns "." instead of "".
fn safe_parent(path: &Path) -> &Path {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if parent.as_os_str().is_empty() { Path::new(".") } else { parent }
}

/// Load CA certificates from a PEM file into a fresh `RootCertStore`.
/// Used by `--cafile` to replace the default CA certificate list.
fn load_ca_root_store(path: &str, quiet: bool, debug: bool) -> Result<rustls::RootCertStore> {
    use rustls::pki_types::pem::{Error as PemError, PemObject};

    let certs = rustls::pki_types::CertificateDer::pem_file_iter(path)
        .map_err(|e| {
            PermanentError::ca_file(format!("Failed to open '{path}': {e}"), Some(Box::new(e)))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| match e {
            PemError::Io(io_err) => PermanentError::ca_file(
                format!("Failed to read '{path}': {io_err}"),
                Some(Box::new(io_err)),
            ),
            other => PermanentError::ca_file(
                format!("Invalid PEM in '{path}': {other}"),
                Some(Box::new(other)),
            ),
        })?;

    if certs.is_empty() {
        return Err(
            PermanentError::ca_file(format!("No CA certificates found in '{path}'"), None).into()
        );
    }

    let mut root_store = rustls::RootCertStore::empty();
    let (added, ignored) = root_store.add_parsable_certificates(certs);

    if added == 0 {
        return Err(PermanentError::ca_file(
            format!("No valid CA certificates found in '{path}' ({ignored} failed to parse)"),
            None,
        )
        .into());
    }

    if ignored > 0 && !quiet {
        eprintln!(
            "Warning: Ignored {ignored} unparsable CA certificate(s) in '{path}' (loaded {added})"
        );
    }

    if debug {
        eprintln!("[DEBUG] Loaded {added} CA certificate(s) from '{path}'");
    }

    Ok(root_store)
}

fn apply_http_version(request: reqwest::RequestBuilder, args: &Args) -> reqwest::RequestBuilder {
    match args.http_version_policy().unwrap_or(HttpVersionPolicy::Auto) {
        HttpVersionPolicy::Http3 => request.version(reqwest::Version::HTTP_3),
        HttpVersionPolicy::Http1_1 => request.version(reqwest::Version::HTTP_11),
        HttpVersionPolicy::Http2 => request.version(reqwest::Version::HTTP_2),
        HttpVersionPolicy::Auto => request,
    }
}

/// Build the TLS `ClientConfig` once per invocation.
/// Returns `None` in `--insecure` mode (TLS verification disabled).
fn build_tls_config(args: &Args) -> Result<Option<ClientConfig>> {
    let tls_policy = args.tls_version_policy()?;
    let http_policy = args.http_version_policy()?;

    if args.debug {
        match tls_policy {
            TlsVersionPolicy::Tls12Only => {
                eprintln!("[DEBUG] Restricting TLS protocol version to TLS 1.2");
            },
            TlsVersionPolicy::Tls13Only => {
                eprintln!("[DEBUG] Restricting TLS protocol version to TLS 1.3");
            },
            TlsVersionPolicy::Default => {},
        }
    }

    if args.insecure {
        if args.cafile.is_some() {
            return Err(PermanentError::InvalidArguments(
                "--insecure cannot be used together with --cafile (certificate verification cannot be both disabled and pinned)".to_string(),
            )
            .into());
        }
        if !args.quiet {
            eprintln!(
                "Warning: --insecure specified; TLS certificate and hostname verification are DISABLED!"
            );
        }
        return Ok(None);
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let make_builder = || -> Result<_> {
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let builder = match (tls_policy, http_policy) {
            (TlsVersionPolicy::Tls12Only, _) => {
                builder.with_protocol_versions(&[&rustls::version::TLS12])
            },
            (TlsVersionPolicy::Tls13Only, _) | (_, HttpVersionPolicy::Http3) => {
                // HTTP/3 over QUIC mandates TLS 1.3.
                builder.with_protocol_versions(&[&rustls::version::TLS13])
            },
            (TlsVersionPolicy::Default, _) => builder.with_safe_default_protocol_versions(),
        }
        .context("Failed to configure TLS protocol versions")?;
        Ok(builder)
    };

    let tls_builder = if let Some(ref cafile_path) = args.cafile {
        let root_store = load_ca_root_store(cafile_path, args.quiet, args.debug)?;
        make_builder()?.with_root_certificates(root_store)
    } else {
        // Try platform verifier, fallback to WebPKI roots if failed.
        // On Android, we explicitly skip platform verifier to avoid panics in CLI environments (missing JNI).
        #[cfg(not(target_os = "android"))]
        {
            match make_builder()?.with_platform_verifier() {
                Ok(builder) => builder,
                Err(e) => {
                    if args.debug || args.verbose {
                        eprintln!(
                            "Warning: Platform verifier unavailable ({e}). Falling back to WebPKI roots."
                        );
                    }
                    let mut root_store = rustls::RootCertStore::empty();
                    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                    make_builder()?.with_root_certificates(root_store)
                },
            }
        }

        #[cfg(target_os = "android")]
        {
            if args.debug {
                eprintln!(
                    "[DEBUG] Android detected: Skipping platform verifier (requires JNI), using bundled WebPKI roots."
                );
            }
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            make_builder()?.with_root_certificates(root_store)
        }
    };

    let mut client_config = if let (Some(cert_path), Some(key_path)) = (&args.cert, &args.key) {
        if args.debug {
            let verifier = if args.cafile.is_some() { "cafile" } else { "platform-verifier" };
            eprintln!("[DEBUG] Loading client certificate ({verifier}): {cert_path}");
        }
        let certs = load_certs(cert_path)?;
        let key = load_key(key_path)?;

        tls_builder.with_client_auth_cert(certs, key).context("Failed to configure client auth")?
    } else {
        tls_builder.with_no_client_auth()
    };

    client_config.alpn_protocols = if args.http3 {
        vec![b"h3".to_vec()]
    } else if args.http2 {
        vec![b"h2".to_vec()]
    } else if args.http1_1 {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };

    Ok(Some(client_config))
}

/// Look up a proxy environment variable pair `(lower, upper)` where lowercase takes
/// precedence (including shadowing uppercase when set to an empty string). When
/// `skip_upper_if_cgi` is true and `REQUEST_METHOD` is set, the uppercase variable is
/// ignored (RFC 3875 / HTTPoxy protection, matching `hyper-util` / `reqwest`).
fn env_var_case_precedence(lower: &str, upper: &str, skip_upper_if_cgi: bool) -> Option<String> {
    if let Ok(val) = std::env::var(lower) {
        let trimmed = val.trim();
        return if trimmed.is_empty() { None } else { Some(trimmed.to_string()) };
    }
    if skip_upper_if_cgi && std::env::var_os("REQUEST_METHOD").is_some() {
        return None;
    }
    if let Ok(val) = std::env::var(upper) {
        let trimmed = val.trim();
        return if trimmed.is_empty() { None } else { Some(trimmed.to_string()) };
    }
    None
}

/// Split an optional `:port` suffix from a `NO_PROXY` entry, respecting bracketed IPv6.
fn split_no_proxy_host_port(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some(end_bracket) = rest.find(']') {
            let host = &rest[..end_bracket];
            let after = &rest[end_bracket + 1..];
            if let Some(port_str) = after.strip_prefix(':')
                && let Ok(port) = port_str.parse::<u16>()
            {
                return (host, Some(port));
            }
            return (host, None);
        }
        return (entry, None);
    }
    if let Some((host, port_str)) = entry.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }
    (entry, None)
}

/// Evaluate whether `url` matches a comma-separated `NO_PROXY` / `no_proxy` list
/// (supporting `*`, CIDR subnets, exact IPs, domain suffixes, and optional `:port`).
fn no_proxy_matches(url: &Url, no_proxy_list: &str) -> bool {
    let Some(host_raw) = url.host_str() else {
        return false;
    };
    let url_port = url.port_or_known_default();
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    let url_ip = host_unbracketed.parse::<IpAddr>().ok();
    let host_norm = normalize_host(host_unbracketed);

    for raw_entry in no_proxy_list.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (entry_host, entry_port) = split_no_proxy_host_port(entry);
        if let Some(ep) = entry_port
            && url_port != Some(ep)
        {
            continue;
        }
        if let Some(ip) = url_ip {
            if let Ok(net) = entry_host.parse::<IpNet>() {
                if net.contains(&ip) {
                    return true;
                }
                continue;
            }
            if let Ok(entry_ip) = entry_host.parse::<IpAddr>() {
                if entry_ip == ip {
                    return true;
                }
                continue;
            }
        }
        let pattern = entry_host.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
        if pattern.is_empty() {
            continue;
        }
        if host_norm == pattern
            || (host_norm.len() > pattern.len()
                && host_norm.ends_with(&pattern)
                && host_norm.as_bytes()[host_norm.len() - pattern.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

/// Resolve the active proxy URL for `url` from environment variables, applying
/// `NO_PROXY`/`no_proxy`, CGI `REQUEST_METHOD`, lowercase precedence, and proxy URI
/// validation. Returning `None` guarantees a direct connection (with `builder.no_proxy()`).
fn resolve_env_proxy_url(url: &Url, args: &Args) -> Option<String> {
    if args.no_proxy {
        return None;
    }

    if let Some(no_proxy) = env_var_case_precedence("no_proxy", "NO_PROXY", false)
        && no_proxy_matches(url, &no_proxy)
    {
        return None;
    }

    let candidate = match url.scheme() {
        "http" => env_var_case_precedence("http_proxy", "HTTP_PROXY", true),
        "https" => env_var_case_precedence("https_proxy", "HTTPS_PROXY", false),
        _ => None,
    }
    .or_else(|| env_var_case_precedence("all_proxy", "ALL_PROXY", false))?;

    // Only treat the proxy as active if reqwest accepts the proxy URI; otherwise
    // fall back to pinned direct resolution (with builder.no_proxy()).
    if reqwest::Proxy::all(&candidate).is_ok() { Some(candidate) } else { None }
}

/// Check whether an active, valid proxy environment variable applies to `url`.
fn is_env_proxy_configured(url: &Url, args: &Args) -> bool {
    resolve_env_proxy_url(url, args).is_some()
}

/// Parse an RFC 9110 §14.4 `unsatisfied-range` `Content-Range` header
/// (`bytes */<complete-length>`), returning `Some(complete_length)`.
fn parse_unsatisfied_content_range(header_value: &str) -> Option<u64> {
    let value = header_value.trim_matches(|c| c == ' ' || c == '\t');
    let (unit, rest) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let complete_length = rest.strip_prefix("*/")?;
    parse_decimal(complete_length)
}

#[cfg(test)]
fn build_client(
    args: &Args,
    resolve_addrs: Option<(&str, &[SocketAddr])>,
    tls_config: Option<&ClientConfig>,
) -> Result<Client> {
    build_client_with_proxy(args, resolve_addrs, None, tls_config)
}

fn build_client_with_proxy(
    args: &Args,
    resolve_addrs: Option<(&str, &[SocketAddr])>,
    proxy_url: Option<&str>,
    tls_config: Option<&ClientConfig>,
) -> Result<Client> {
    let http_policy = args.http_version_policy()?;
    let tls_policy = args.tls_version_policy()?;

    // Always disable reqwest's implicit system proxy matcher so rget's proxy decision
    // is the single source of truth: direct clients always use resolve_to_addrs, and
    // proxied clients always route through the explicitly matched proxy URL.
    let mut builder = Client::builder()
        .use_rustls_tls()
        .hickory_dns(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(args.user_agent.as_deref().unwrap_or(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        )))
        .connect_timeout(Duration::from_secs(args.timeout))
        .read_timeout(Duration::from_secs(args.timeout))
        .no_gzip()
        .no_brotli()
        .no_deflate();

    match http_policy {
        HttpVersionPolicy::Http1_1 => {
            builder = builder.http1_only();
        },
        HttpVersionPolicy::Http2 => {
            builder = builder.http2_prior_knowledge();
        },
        HttpVersionPolicy::Http3 => {
            builder = builder.http3_prior_knowledge();
        },
        HttpVersionPolicy::Auto => {},
    }

    if args.doh {
        let _ = get_doh_resolver(args);
        builder = builder.dns_resolver(Arc::new(DohReqwestResolver));
    }
    if let Some(proxy_str) = proxy_url {
        let proxy = reqwest::Proxy::all(proxy_str).map_err(|e| {
            let safe_proxy = redact_url_str(proxy_str, args.debug_secrets);
            PermanentError::client_builder(
                format!("Invalid proxy URL '{safe_proxy}': {e}"),
                Some(Box::new(e)),
            )
        })?;
        builder = builder.proxy(proxy);
    }

    if args.insecure {
        builder = builder.danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true);

        match tls_policy {
            TlsVersionPolicy::Tls12Only => {
                builder = builder
                    .min_tls_version(reqwest::tls::Version::TLS_1_2)
                    .max_tls_version(reqwest::tls::Version::TLS_1_2);
            },
            TlsVersionPolicy::Tls13Only => {
                builder = builder
                    .min_tls_version(reqwest::tls::Version::TLS_1_3)
                    .max_tls_version(reqwest::tls::Version::TLS_1_3);
            },
            TlsVersionPolicy::Default => {},
        }

        if let (Some(cert_path), Some(key_path)) = (&args.cert, &args.key) {
            if args.debug {
                eprintln!("[DEBUG] Loading client certificate (insecure mode): {cert_path}");
            }

            let cert_pem = fs::read(cert_path).map_err(|e| {
                PermanentError::client_cert(
                    format!("Failed to read certificate file '{cert_path}': {e}"),
                    Some(Box::new(e)),
                )
            })?;

            let key_pem = fs::read(key_path).map_err(|e| {
                PermanentError::client_cert(
                    format!("Failed to read key file '{key_path}': {e}"),
                    Some(Box::new(e)),
                )
            })?;

            let mut combined_pem = cert_pem;
            combined_pem.push(b'\n');
            combined_pem.extend_from_slice(&key_pem);

            let identity = Identity::from_pem(&combined_pem)
                .context("Failed to parse client certificate/key (PEM format required)")?;

            builder = builder.identity(identity);
        }
    } else {
        let config = tls_config.expect("secure mode requires cached TLS config");
        builder = builder.use_preconfigured_tls(config.clone());
    }

    let mut headers = HeaderMap::new();
    if let Some(ref ref_url) = args.referer {
        if let Ok(val) = HeaderValue::from_str(ref_url) {
            headers.insert(reqwest::header::REFERER, val);
        } else if !args.quiet {
            eprintln!("Warning: Invalid referer URL ignored");
        }
    }
    let (custom_headers, _) = parse_custom_headers(args, !args.quiet);
    for (name, value) in &custom_headers {
        headers.insert(name.clone(), value.clone());
    }
    if !headers.is_empty() {
        builder = builder.default_headers(headers);
    }

    // Pass all safe resolved addresses so reqwest can fail over across healthy IPs
    if let Some((host, addrs)) = resolve_addrs {
        builder = builder.resolve_to_addrs(host, addrs);
    }

    builder.build().map_err(|e| {
        PermanentError::client_builder(format!("TLS/Builder error: {e}"), Some(Box::new(e))).into()
    })
}

/// Header names that carry credentials. The same set curl strips on a
/// cross-host redirect.
fn is_sensitive_header(name: &HeaderName) -> bool {
    *name == AUTHORIZATION || *name == COOKIE || *name == PROXY_AUTHORIZATION
}

/// Parse the user's --header values into (ordinary headers, credential-bearing
/// headers). Malformed entries are skipped, with a warning when `warn` is set.
/// Unless `--debug-secrets` is enabled, invalid header values are redacted as
/// `[Redacted]` so secrets in malformed `Authorization`/`Cookie` headers are
/// never echoed to stderr.
fn parse_custom_headers(args: &Args, warn: bool) -> (HeaderMap, HeaderMap) {
    let mut plain = HeaderMap::new();
    let mut sensitive = HeaderMap::new();
    for h in &args.header {
        if let Some((k, v)) = h.split_once(':') {
            let parsed_name = HeaderName::from_bytes(k.trim().as_bytes());
            let parsed_val = HeaderValue::from_str(v.trim());
            if let (Ok(k_name), Ok(v_val)) = (&parsed_name, &parsed_val) {
                if is_sensitive_header(k_name) {
                    sensitive.insert(k_name.clone(), v_val.clone());
                } else {
                    plain.insert(k_name.clone(), v_val.clone());
                }
            } else if warn {
                if args.debug_secrets {
                    eprintln!("Warning: Invalid header ignored: {h}");
                } else if let Ok(k_name) = parsed_name {
                    eprintln!("Warning: Invalid header ignored: {k_name}: [Redacted]");
                } else {
                    eprintln!("Warning: Invalid header ignored: [Redacted]");
                }
            }
        } else if warn {
            if args.debug_secrets {
                eprintln!("Warning: Invalid header format (missing colon): {h}");
            } else {
                eprintln!("Warning: Invalid header format (missing colon): [Redacted]");
            }
        }
    }
    (plain, sensitive)
}

/// Resolve the default netrc path (`~/.netrc` on Unix, `%USERPROFILE%\_netrc` on Windows).
fn default_netrc_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| {
        PermanentError::netrc("Could not determine home directory for --netrc", None)
    })?;
    #[cfg(windows)]
    let filename = "_netrc";
    #[cfg(not(windows))]
    let filename = ".netrc";
    Ok(home.join(filename))
}

/// Load and validate a netrc file when `--netrc` or `--netrc-file` is passed.
/// On Unix, opens with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, refuses
/// non-regular files, and rejects group or world permissions (`mode & 0o077 != 0`).
fn load_netrc_from_path(path: &Path, debug: bool) -> Result<netrc::Netrc> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};

        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let fd = open(path, flags, Mode::empty()).map_err(|e| {
            let io_err = std::io::Error::from(e);
            PermanentError::netrc(
                format!("Failed to open '{}': {io_err}", path.display()),
                Some(Box::new(io_err)),
            )
        })?;
        let stat = fstat(&fd).map_err(|e| {
            let io_err = std::io::Error::from(e);
            PermanentError::netrc(
                format!("Failed to stat '{}': {io_err}", path.display()),
                Some(Box::new(io_err)),
            )
        })?;

        // Ensure it is a regular file (not a directory, FIFO, or device)
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(PermanentError::netrc(
                format!("'{}': netrc must be a regular file", path.display()),
                None,
            )
            .into());
        }

        // Ensure no group or world permissions are set (equivalent to checking 0077 mask)
        if (stat.st_mode & 0o077) != 0 {
            let mode = stat.st_mode & 0o777;
            return Err(PermanentError::netrc(
                format!(
                    "'{}': netrc permissions are too open ({mode:04o}; expected 0600 or 0400)",
                    path.display()
                ),
                None,
            )
            .into());
        }

        std::fs::File::from(fd)
    };

    #[cfg(not(unix))]
    let file = {
        let file = std::fs::File::open(path).map_err(|e| {
            PermanentError::netrc(
                format!("Failed to open '{}': {e}", path.display()),
                Some(Box::new(e)),
            )
        })?;
        let meta = file.metadata().map_err(|e| {
            PermanentError::netrc(
                format!("Failed to stat '{}': {e}", path.display()),
                Some(Box::new(e)),
            )
        })?;
        if !meta.is_file() {
            return Err(PermanentError::netrc(
                format!("'{}': netrc must be a regular file", path.display()),
                None,
            )
            .into());
        }
        file
    };

    let parsed = netrc::Parser::new().allow_passwd_alias(true).parse_reader(file).map_err(|e| {
        PermanentError::netrc(format!("{}: {e}", path.display()), Some(Box::new(e)))
    })?;

    if debug {
        eprintln!(
            "[DEBUG] Loaded {} netrc entry/entries from '{}'",
            parsed.entries().len(),
            path.display()
        );
    }

    Ok(parsed)
}

fn load_netrc(args: &Args) -> Result<Option<netrc::Netrc>> {
    let path = if let Some(ref p) = args.netrc_file {
        PathBuf::from(p)
    } else if args.netrc {
        default_netrc_path()?
    } else {
        return Ok(None);
    };
    Ok(Some(load_netrc_from_path(&path, args.debug)?))
}

fn resolve_request_auth<'a>(
    args: &'a Args,
    url: &Url,
    netrc: Option<&'a netrc::Netrc>,
) -> Option<(&'a str, Option<&'a str>)> {
    if let Some(ref u) = args.user {
        return Some((u.as_str(), args.password.as_deref()));
    }
    let netrc = netrc?;
    let host = normalize_host(url.host_str()?);
    let userinfo = url.username();
    let decoded_user;
    let creds = if userinfo.is_empty() {
        netrc.lookup(&host)
    } else {
        decoded_user =
            percent_encoding::percent_decode(userinfo.as_bytes()).decode_utf8().ok()?.into_owned();
        netrc.lookup_for_login(&host, &decoded_user)
    }?;
    Some((creds.login, Some(creds.password)))
}

/// Attach Basic Auth (`--user`/`--password` or `--netrc`/`--netrc-file`) and
/// credential-bearing `--header` values (`Authorization`, `Cookie`,
/// `Proxy-Authorization`) to one request, only when `allowed` (see
/// `CredentialScope`).
fn apply_request_auth(
    mut request: reqwest::RequestBuilder,
    args: &Args,
    url: &Url,
    netrc: Option<&netrc::Netrc>,
    allowed: bool,
    log_denied: bool,
) -> reqwest::RequestBuilder {
    let auth = resolve_request_auth(args, url, netrc);
    if let Some((user, pass)) = auth {
        if allowed {
            request = request.basic_auth(user, pass);
        } else if log_denied && args.verbose {
            eprintln!(
                "   Not sending credentials to '{}' (not the host of the URL you supplied, or scheme downgraded from https)",
                url.host_str().unwrap_or("<none>")
            );
        }
    }
    with_sensitive_headers(request, args, allowed, auth.is_some())
}

/// Attach the user's credential-bearing --header values (Authorization, Cookie,
/// Proxy-Authorization) to one request, but only when `allowed` (the target is
/// the host the user named, see `CredentialScope`).
fn with_sensitive_headers(
    request: reqwest::RequestBuilder,
    args: &Args,
    allowed: bool,
    has_basic_auth: bool,
) -> reqwest::RequestBuilder {
    if !allowed {
        return request;
    }
    let (_, mut sensitive) = parse_custom_headers(args, false);
    if has_basic_auth {
        // Basic auth (--user or --netrc) takes precedence over a --header Authorization
        sensitive.remove(AUTHORIZATION);
    }
    if sensitive.is_empty() { request } else { request.headers(sensitive) }
}

/// Where HTTP credentials (--user/--password and credential-bearing --header
/// values) may be sent. It is derived from the URL the *user* supplied: only
/// that host is trusted (never one named in server-supplied JSON or reached
/// through a redirect), and when that URL was https the credentials are never
/// sent over plain http (e.g. a same-host https -> http redirect under
/// --insecure).
#[derive(Debug, Clone)]
struct CredentialScope {
    host: String,
    port: Option<u16>,
    require_https: bool,
}

impl CredentialScope {
    fn from_url(url: &Url) -> Option<Self> {
        url.host_str().map(|h| Self {
            host: normalize_host(h),
            port: url.port_or_known_default(),
            require_https: url.scheme() == "https",
        })
    }

    /// Ratchet an HTTP scope up to HTTPS once any hop upgrades to `https://`
    /// (via HSTS or a `3xx` redirect) so subsequent hops cannot downgrade back to `http://`.
    fn ratchet_https(&mut self, url: &Url) {
        if url.scheme() == "https" {
            if !self.require_https && self.port == Some(80) {
                self.port = url.port_or_known_default();
            }
            self.require_https = true;
        }
    }

    fn allows(&self, url: &Url) -> bool {
        let Some(target_host) = url.host_str() else {
            return false;
        };
        if normalize_host(target_host) != self.host {
            return false;
        }
        if self.require_https && url.scheme() != "https" {
            return false;
        }
        let target_port = url.port_or_known_default();
        target_port == self.port
            || (!self.require_https
                && self.port == Some(80)
                && url.scheme() == "https"
                && target_port == Some(443))
    }
}

/// Make an untrusted string safe to print to a terminal: control characters
/// (including ESC, which starts terminal escape sequences, and the C1 range) and
/// Unicode bidi override/isolate characters are shown as \u{..} escapes instead
/// of being interpreted. Borrows without allocation when the input is already clean.
fn terminal_safe(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || is_bidi_control(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Redact sensitive URL components (embedded userinfo passwords and query strings)
/// as `[Redacted]` unless `show_secrets` (`--debug-secrets`) is enabled.
fn redact_url(url: &Url, show_secrets: bool) -> Cow<'_, str> {
    if show_secrets
        || (url.password().is_none() && url.query().is_none() && url.fragment().is_none())
    {
        return Cow::Borrowed(url.as_str());
    }

    let mut out = String::with_capacity(url.as_str().len());
    out.push_str(url.scheme());
    out.push(':');
    if url.has_authority() {
        out.push_str("//");
        let user = url.username();
        if !user.is_empty() || url.password().is_some() {
            out.push_str(user);
            if url.password().is_some() {
                out.push_str(":[Redacted]");
            }
            out.push('@');
        }
        if let Some(host) = url.host_str() {
            out.push_str(host);
        }
        if let Some(port) = url.port() {
            let _ = write!(out, ":{port}");
        }
    }
    out.push_str(url.path());
    if url.query().is_some() {
        out.push_str("?[Redacted]");
    }
    if url.fragment().is_some() {
        out.push_str("#[Redacted]");
    }
    Cow::Owned(out)
}

/// Redact a raw (possibly unparseable) URL string for stderr/error output unless
/// `show_secrets` (`--debug-secrets`) is enabled.
fn redact_url_str(raw: &str, show_secrets: bool) -> Cow<'_, str> {
    if show_secrets {
        return Cow::Borrowed(raw);
    }
    if let Ok(parsed) = Url::parse(raw) {
        return match redact_url(&parsed, false) {
            Cow::Borrowed(_) => Cow::Borrowed(raw),
            Cow::Owned(redacted) => Cow::Owned(redacted),
        };
    }

    // Fail closed for unparseable strings lacking `://` that may contain credentials/tokens.
    let Some(scheme_end) = raw.find("://") else {
        if raw.contains(['@', '?', '#']) {
            return Cow::Borrowed("[Redacted]");
        }
        return Cow::Borrowed(raw);
    };

    // Best-effort string redaction for malformed URLs with `://`: redact userinfo, query, fragment.
    let mut s = raw.to_string();
    let auth_start = scheme_end + 3;
    let auth_end = s[auth_start..].find(['/', '?', '#']).map_or(s.len(), |off| auth_start + off);
    if let Some(at_rel) = s[auth_start..auth_end].rfind('@') {
        let at_pos = auth_start + at_rel;
        if let Some(colon_rel) = s[auth_start..at_pos].find(':') {
            let colon_pos = auth_start + colon_rel;
            s.replace_range(colon_pos + 1..at_pos, "[Redacted]");
        }
    }
    if let Some(q_pos) = s.find('?') {
        let frag_pos = s[q_pos..].find('#').map_or(s.len(), |off| q_pos + off);
        s.replace_range(q_pos + 1..frag_pos, "[Redacted]");
    }
    if let Some(frag_pos) = s.find('#') {
        s.replace_range(frag_pos + 1.., "[Redacted]");
    }
    Cow::Owned(s)
}

/// Header names whose values may carry secrets in incoming HTTP responses.
fn is_sensitive_response_header(name: &HeaderName) -> bool {
    let lower = name.as_str();
    matches!(
        lower,
        "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "cookie"
            | "www-authenticate"
            | "proxy-authenticate"
    ) || lower.ends_with("-token")
        || lower.ends_with("-key")
        || lower.ends_with("-secret")
        || lower.ends_with("-cookie")
        || lower.ends_with("-signature")
}

/// Format an HTTP response header value for `--debug` output, redacting secrets
/// as `[Redacted]` unless `--debug-secrets` is enabled.
fn format_header_for_debug(name: &HeaderName, value: &HeaderValue, show_secrets: bool) -> String {
    if show_secrets {
        return format!("{value:?}");
    }
    if is_sensitive_response_header(name) {
        return "[Redacted]".to_string();
    }
    if *name == LOCATION {
        return match value.to_str() {
            Ok(loc) => format!("{:?}", terminal_safe(&redact_url_str(loc, false))),
            Err(_) => "[Redacted]".to_string(),
        };
    }
    format!("{value:?}")
}

/// Unicode bidirectional embedding/override/isolate characters. They can make
/// a name display differently from what it really is ("evil\u{202E}txt.exe").
/// LRM/RLM (U+200E/U+200F) are deliberately excluded: they occur in legitimate
/// RTL filenames.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn load_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::pem_file_iter(path)
        .map_err(|e| anyhow::anyhow!("Failed to open cert file '{path}': {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("Invalid certificate in '{path}': {e}"))
}

fn load_key(path: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::PrivateKeyDer::from_pem_file(path)
        .map_err(|e| anyhow::anyhow!("Invalid or missing private key in '{path}': {e}"))
}

/// Returns true when `etag` is a strong entity tag (RFC 9110 §8.8.3.2).
fn is_strong_etag(etag: &str) -> bool {
    let trimmed = etag.trim();
    !trimmed.is_empty() && !trimmed.starts_with("W/")
}

/// Returns true when both entity tags are present and differ.
fn etag_changed(previous: Option<&str>, current: Option<&str>) -> bool {
    match (previous.map(str::trim), current.map(str::trim)) {
        (Some(prev), Some(curr)) => !prev.is_empty() && !curr.is_empty() && prev != curr,
        _ => false,
    }
}

fn validate_redirect(
    args: &Args,
    status: u16,
    current_url: &Url,
    next_url: &Url,
    redirect_scope: Option<&CredentialScope>,
    redirect_count: usize,
) -> Result<()> {
    if args.no_redirect {
        return Err(PermanentError::RedirectDisallowed {
            status,
            location: redact_url(next_url, args.debug_secrets).into_owned(),
        }
        .into());
    }
    if redirect_count >= args.max_redirects {
        return Err(PermanentError::TooManyRedirects(args.max_redirects).into());
    }
    if args.same_host_redirect && !redirect_scope.is_some_and(|scope| scope.allows(next_url)) {
        return Err(PermanentError::CrossHostRedirect {
            status,
            from: redact_url(current_url, args.debug_secrets).into_owned(),
            to: redact_url(next_url, args.debug_secrets).into_owned(),
        }
        .into());
    }
    Ok(())
}

/// Bounded cache of `reqwest::Client` instances with FIFO eviction so redirect
/// chains or large manifests across many distinct hosts cannot leak unbounded
/// connection pools and file descriptors.
struct ClientCache {
    map: HashMap<String, Client>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl Default for ClientCache {
    fn default() -> Self {
        Self::with_capacity(MAX_CLIENT_CACHE_ENTRIES)
    }
}

impl ClientCache {
    fn with_capacity(max_entries: usize) -> Self {
        Self { map: HashMap::new(), order: VecDeque::new(), max_entries: max_entries.max(1) }
    }

    fn get(&self, key: &str) -> Option<&Client> {
        self.map.get(key)
    }

    fn insert(&mut self, key: String, client: Client) {
        if let Some(slot) = self.map.get_mut(&key) {
            *slot = client;
            return;
        }
        while self.map.len() >= self.max_entries {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, client);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    #[cfg(test)]
    fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Shared runtime state threaded through download requests and parallel tasks.
/// Mutexes are locked only for brief in-memory map operations and never held across `.await`.
struct DownloadContext {
    client_cache: Arc<std::sync::Mutex<ClientCache>>,
    hsts_db: Arc<std::sync::Mutex<HstsMap>>,
    used_filenames: Arc<std::sync::Mutex<HashMap<PathBuf, u32>>>,
    dir_cache: DirCache,
    tls_config: Option<Arc<ClientConfig>>,
    netrc: Option<Arc<netrc::Netrc>>,
    rl_tracker: RateLimitTracker,
}

impl DownloadContext {
    fn new(
        hsts_db: Arc<std::sync::Mutex<HstsMap>>,
        tls_config: Option<Arc<ClientConfig>>,
        netrc: Option<Arc<netrc::Netrc>>,
    ) -> Self {
        Self {
            client_cache: Arc::new(std::sync::Mutex::new(ClientCache::default())),
            hsts_db,
            used_filenames: Arc::new(std::sync::Mutex::new(HashMap::new())),
            dir_cache: DirCache::default(),
            tls_config,
            netrc,
            rl_tracker: RateLimitTracker::new(),
        }
    }

    /// Create an O(1) per-task view sharing all concurrent caches/trackers with an
    /// independent `DirCache`.
    fn fork_for_task(&self) -> Self {
        Self {
            client_cache: Arc::clone(&self.client_cache),
            hsts_db: Arc::clone(&self.hsts_db),
            used_filenames: Arc::clone(&self.used_filenames),
            dir_cache: DirCache::default(),
            tls_config: self.tls_config.as_ref().map(Arc::clone),
            netrc: self.netrc.as_ref().map(Arc::clone),
            rl_tracker: self.rl_tracker.clone(),
        }
    }

    fn clear_clients(&self) {
        self.client_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    fn try_hsts_upgrade(&self, url: &mut Url, args: &Args) -> Result<bool> {
        let hsts = self.hsts_db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        try_hsts_upgrade(url, &hsts, args)
    }

    fn enforce_hsts_tls_policy(&self, url: &Url, args: &Args) -> Result<()> {
        if !args.insecure || args.disable_hsts || url.scheme() != "https" {
            return Ok(());
        }
        let Some(host) = url.host_str() else {
            return Ok(());
        };
        let hsts = self.hsts_db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if check_hsts(&hsts, host) {
            return Err(PermanentError::InvalidArguments(format!(
                "Refusing --insecure TLS verification bypass for known HSTS host '{}' (RFC 6797 §8.4). Pass --disable-hsts to override.",
                terminal_safe(host)
            ))
            .into());
        }
        Ok(())
    }

    fn update_hsts(&self, url: &Url, headers: &HeaderMap, args: &Args) {
        if !args.disable_hsts && !args.no_hsts_update && !args.insecure && url.scheme() == "https" {
            let mut hsts = self.hsts_db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            update_hsts(&mut hsts, url, headers, args.debug);
        }
    }
}

/// Per-attempt lightweight overrides so retries and JSON manifest entries do not
/// deep-clone the full `Args` struct.
#[derive(Debug, Clone, Copy, Default)]
struct DownloadOverrides<'a> {
    output_override: Option<&'a str>,
    force_resume: bool,
    expected_size_override: Option<u64>,
    expected_sha256: Option<&'a str>,
}

/// State persisted across retry attempts of a single download job.
#[derive(Debug, Default)]
struct DownloadAttemptState {
    expected_etag: Option<String>,
    resolved_output: Option<PinnedOutput>,
    dest_touched: bool,
}

/// Drain at most `max_bytes` from a small HTTP body (redirects, 405, 206 probe)
/// within a short bounded wall-clock timeout so HTTP/1.1 keep-alive connections
/// can be reused without risking OOM or slow-drip stalls.
async fn drain_small_body(response: Response, max_bytes: u64, timeout_secs: u64) {
    if response.content_length().is_some_and(|n| n > max_bytes) {
        return;
    }
    let drain_timeout = Duration::from_secs(timeout_secs.clamp(1, 5));
    let _ = tokio::time::timeout(drain_timeout, async {
        let mut stream = response.bytes_stream();
        let mut total: u64 = 0;
        while let Some(Ok(chunk)) = stream.next().await {
            total = total.saturating_add(chunk.len() as u64);
            if total > max_bytes {
                break;
            }
        }
    })
    .await;
}

/// Send an HTTP request with an overall response-header phase timeout so slow-drip
/// headers, repeated 1xx responses, or HTTP/2 PING frames cannot stall indefinitely.
async fn send_with_timeout(
    request: reqwest::RequestBuilder,
    timeout_secs: u64,
    via_proxy: bool,
    context: &'static str,
) -> Result<Response> {
    let dur = Duration::from_secs(timeout_secs);
    match tokio::time::timeout(dur, request.send()).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(wrap_send_err(via_proxy, e, context)),
        Err(_) => Err(ReadTimeout::Stalled { secs: timeout_secs }.into()),
    }
}

/// Compute a future `Instant` deadline without panicking on OS timer overflow.
fn checked_deadline(now: Instant, dur: Duration) -> Instant {
    now.checked_add(dur)
        .unwrap_or_else(|| now.checked_add(Duration::from_secs(MAX_TIMEOUT_SECS)).unwrap_or(now))
}

/// Obtain (or construct and cache) a `Client` for `current_url`.
/// Direct connections resolve and pin the exact host string via `resolve_safe_ips` +
/// `resolve_to_addrs` and disable reqwest's implicit proxy matcher; proxy connections
/// enforce IP/HTTP3 policy checks and attach the exact matched proxy URL.
async fn get_or_build_client_for_url(
    current_url: &Url,
    args: &Args,
    client_cache: &std::sync::Mutex<ClientCache>,
    tls_config: Option<&ClientConfig>,
) -> Result<Client> {
    if let Some(proxy_url) = resolve_env_proxy_url(current_url, args) {
        if args.http3 {
            return Err(PermanentError::InvalidArguments(
                "--http3 cannot be used with an HTTP proxy".to_string(),
            )
            .into());
        }
        if args.no_private_ips || args.ipv4_only || args.ipv6_only {
            let mut flags: Vec<&str> = Vec::new();
            if args.no_private_ips {
                flags.push("--no-private-ips");
            }
            if args.ipv4_only {
                flags.push("-4");
            }
            if args.ipv6_only {
                flags.push("-6");
            }
            return Err(PermanentError::ProxyIpPolicyConflict(flags.join(", ")).into());
        }

        let cache_key = format!("__proxy_{proxy_url}__");
        {
            let cache = client_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached_client) = cache.get(&cache_key) {
                if args.verbose {
                    eprintln!("   Reusing connection via proxy");
                }
                return Ok(cached_client.clone());
            }
        }
        let new_client = build_client_with_proxy(args, None, Some(&proxy_url), tls_config)?;
        client_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cache_key, new_client.clone());
        Ok(new_client)
    } else {
        let host_raw = current_url.host_str().ok_or_else(|| anyhow::anyhow!("No host in URL"))?;
        // Key by exact lowercased host (preserving any trailing dot) so `example.com` and
        // `example.com.` never share a cache entry whose `resolve_to_addrs` override only
        // matches the other spelling.
        let host_exact = host_raw.to_ascii_lowercase();
        let port = current_url.port_or_known_default().unwrap_or(443);
        let cache_key = format!("{}://{}:{}", current_url.scheme(), host_exact, port);

        {
            let cache = client_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached_client) = cache.get(&cache_key) {
                if args.verbose {
                    eprintln!("   Reusing connection for {host_raw}");
                }
                return Ok(cached_client.clone());
            }
        }
        let safe_ips = resolve_safe_ips(current_url, args).await?;
        if !args.quiet {
            eprintln!("Connecting to {} ({})", host_raw, safe_ips[0].ip());
        }
        let new_client =
            build_client_with_proxy(args, Some((host_raw, &safe_ips)), None, tls_config)?;
        client_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cache_key, new_client.clone());
        Ok(new_client)
    }
}

async fn resolve_final_url_and_client(
    initial_url: Url,
    args: &Args,
    ctx: &mut DownloadContext,
    cred_scope: Option<&CredentialScope>,
    known_etag: Option<&str>,
) -> Result<ResolvedTarget> {
    let mut redirect_scope = CredentialScope::from_url(&initial_url);
    let mut current_url = initial_url;
    let mut redirect_count = 0;

    loop {
        ctx.try_hsts_upgrade(&mut current_url, args)?;

        validate_url(&current_url, args.allow_http, args.debug_secrets)?;
        ctx.enforce_hsts_tls_policy(&current_url, args)?;
        if args.http3 && current_url.scheme() != "https" {
            return Err(PermanentError::InvalidArguments(
                "--http3 requires an https:// URL".to_string(),
            )
            .into());
        }
        if let Some(ref mut scope) = redirect_scope {
            scope.ratchet_https(&current_url);
        }

        ctx.rl_tracker.wait_before_request(&current_url, &Method::HEAD, args).await;

        if args.verbose {
            eprintln!(
                "-> Requesting: {}",
                terminal_safe(&redact_url(&current_url, args.debug_secrets))
            );
        }

        let client = get_or_build_client_for_url(
            &current_url,
            args,
            &ctx.client_cache,
            ctx.tls_config.as_deref(),
        )
        .await?;
        let via_proxy = is_env_proxy_configured(&current_url, args);

        let same_host = cred_scope.is_some_and(|scope| scope.allows(&current_url));

        let mut head_req = apply_http_version(client.head(current_url.clone()), args);
        if let Some(etag) = known_etag {
            head_req = head_req.header(IF_NONE_MATCH, etag);
        }
        let request =
            apply_request_auth(head_req, args, &current_url, ctx.netrc.as_deref(), same_host, true);

        let mut used_range_probe = false;
        let mut response =
            send_with_timeout(request, args.timeout, via_proxy, "Failed to send HEAD request")
                .await?;
        ctx.rl_tracker.record_response(
            &current_url,
            &Method::HEAD,
            response.status(),
            response.headers(),
            args,
        );

        if response.status() == StatusCode::METHOD_NOT_ALLOWED {
            // Drain any small 405 body so the connection stays reusable for the GET probe
            drain_small_body(response, 16 * 1024, args.timeout).await;
            if args.debug {
                eprintln!(
                    "[DEBUG] HEAD status: 405 Method Not Allowed. Probing with GET (Range: bytes=0-0)..."
                );
            }
            ctx.rl_tracker.wait_before_request(&current_url, &Method::GET, args).await;
            let mut get_probe = client.get(current_url.clone()).header(RANGE, "bytes=0-0");
            // Use If-Range (strong tags only) on the Range probe so an unchanged resource
            // returns 206 instead of 304 (RFC 9110 §13.2.2).
            if let Some(etag) = known_etag
                && is_strong_etag(etag)
            {
                get_probe = get_probe.header(IF_RANGE, etag);
            }
            let get_request = apply_request_auth(
                apply_http_version(get_probe, args),
                args,
                &current_url,
                ctx.netrc.as_deref(),
                same_host,
                false,
            );
            response = send_with_timeout(
                get_request,
                args.timeout,
                via_proxy,
                "Failed to send GET request",
            )
            .await?;
            ctx.rl_tracker.record_response(
                &current_url,
                &Method::GET,
                response.status(),
                response.headers(),
                args,
            );
            used_range_probe = true;
        }

        ctx.update_hsts(&current_url, response.headers(), args);

        if args.debug {
            eprintln!("[DEBUG] HTTP version: {:#?} {}", response.version(), response.status());
            eprintln!("[DEBUG] All headers:");
            for (name, value) in response.headers() {
                let formatted = format_header_for_debug(name, value, args.debug_secrets);
                eprintln!("[DEBUG]   {name}: {formatted}");
            }
            if response.headers().contains_key("transfer-encoding") {
                eprintln!(
                    "[DEBUG]   WARNING: Transfer-Encoding detected. Content-Length might be missing."
                );
            }
        }

        let status = response.status();
        let headers = response.headers().clone();

        let is_head_not_modified =
            !used_range_probe && known_etag.is_some() && status == StatusCode::NOT_MODIFIED;
        if is_head_not_modified {
            if args.debug {
                eprintln!(
                    "[DEBUG] HEAD returned 304 Not Modified for in-memory ETag; remote file unchanged."
                );
            }
            let etag = headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string)
                .or_else(|| known_etag.map(std::string::ToString::to_string));
            return Ok(ResolvedTarget {
                client,
                final_url: current_url,
                content_length: None,
                content_disposition: None,
                last_modified: None,
                etag,
                same_host,
                head_failed: false,
                redirect_scope,
                redirect_count,
                prefetched_get: None,
            });
        }

        if status.is_redirection() {
            // Drain tiny redirect body if present so keep-alive can reuse the connection
            if used_range_probe {
                drain_small_body(response, 16 * 1024, args.timeout).await;
            }
            let Some(location) = headers.get(LOCATION) else {
                return Err(PermanentError::RedirectWithoutLocation(status.as_u16()).into());
            };
            let location_str = location.to_str().context("Invalid Location header")?;
            let next_url =
                current_url.join(location_str).context("Failed to resolve redirect URL")?;
            validate_redirect(
                args,
                status.as_u16(),
                &current_url,
                &next_url,
                redirect_scope.as_ref(),
                redirect_count,
            )?;
            if args.verbose {
                eprintln!(
                    "   Redirecting to: {}",
                    terminal_safe(&redact_url(&next_url, args.debug_secrets))
                );
            }
            current_url = next_url;
            redirect_count += 1;
            continue;
        }

        let is_zero_byte_range_probe = used_range_probe
            && status == StatusCode::RANGE_NOT_SATISFIABLE
            && headers
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_unsatisfied_content_range)
                == Some(0);

        if (status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE)
            && !args.content_on_error
        {
            let req_method = if used_range_probe { &Method::GET } else { &Method::HEAD };
            return Err(handle_error_response(
                response,
                &current_url,
                req_method,
                args,
                &mut ctx.rl_tracker,
            )
            .await);
        }

        let mut prefetched_get = None;

        let (content_length, content_disposition, last_modified, etag) = if is_zero_byte_range_probe
        {
            drain_small_body(response, 16 * 1024, args.timeout).await;
            let cd = headers.get(CONTENT_DISPOSITION).map(|v| header_bytes_to_string(v.as_bytes()));
            let lm = headers
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string);
            let et = headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string);
            (Some(0), cd, lm, et)
        } else if status.is_success() {
            let cl = if status == StatusCode::PARTIAL_CONTENT {
                // Bounded drain of the 1-byte probe body so HTTP/1.1 keep-alive stays reusable
                // without risking OOM or slow-drip stalls on a misbehaving server.
                if used_range_probe {
                    drain_small_body(response, 16 * 1024, args.timeout).await;
                }
                headers
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_resp)
                    .and_then(|r| r.complete_length)
            } else {
                let len = headers
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok());
                // Server ignored Range: bytes=0-0 and returned 200 OK with full stream:
                // keep the open Response so download_file/fetch_json_body can consume it
                // directly without dropping the connection!
                if used_range_probe {
                    prefetched_get = Some(response);
                }
                len
            };
            let cd = headers.get(CONTENT_DISPOSITION).map(|v| header_bytes_to_string(v.as_bytes()));
            let lm = headers
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string);
            let et = headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(std::string::ToString::to_string);
            (cl, cd, lm, et)
        } else {
            if used_range_probe {
                drain_small_body(response, 16 * 1024, args.timeout).await;
            }
            (None, None, None, None)
        };

        if status.is_success() || status.is_client_error() || status.is_server_error() {
            let head_failed = !is_zero_byte_range_probe && !status.is_success();
            return Ok(ResolvedTarget {
                client,
                final_url: current_url,
                content_length,
                content_disposition,
                last_modified,
                etag,
                same_host,
                head_failed,
                redirect_scope,
                redirect_count,
                prefetched_get,
            });
        }

        bail!("Unexpected status code: {status}");
    }
}

/// Extract the normalized domain key for per-domain concurrency limiting,
/// ignoring URL scheme (`http`/`https`) and port.
fn domain_key(url: &Url) -> String {
    url.host_str().map(normalize_host).unwrap_or_default()
}

#[cfg(test)]
#[must_use = "dropping ConcurrencyPermit immediately releases the concurrency semaphore slots"]
struct ConcurrencyPermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    domain_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    domain: String,
    per_domain: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>>,
}

#[cfg(test)]
impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        drop(self.domain_permit.take());
        let mut map = self.per_domain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sem) = map.get(&self.domain)
            && Arc::strong_count(sem) == 1
        {
            map.remove(&self.domain);
        }
    }
}

#[cfg(test)]
struct ConcurrencyLimiter {
    global: Arc<tokio::sync::Semaphore>,
    per_domain_limit: usize,
    per_domain: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>>,
}

#[cfg(test)]
impl ConcurrencyLimiter {
    fn new(max_concurrent: usize, max_concurrent_per_domain: usize) -> Self {
        Self {
            global: Arc::new(tokio::sync::Semaphore::new(max_concurrent.max(1))),
            per_domain_limit: max_concurrent_per_domain.max(1),
            per_domain: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    async fn acquire(&self, url: &Url) -> ConcurrencyPermit {
        let domain = domain_key(url);
        let domain_sem = {
            let mut map = self.per_domain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                map.entry(domain.clone()).or_insert_with(|| {
                    Arc::new(tokio::sync::Semaphore::new(self.per_domain_limit))
                }),
            )
        };
        // Acquire per-domain FIRST so a saturated domain never holds a global slot
        // and starves downloads targeting other domains.
        let domain_permit =
            domain_sem.acquire_owned().await.expect("per-domain semaphore is never closed");
        let global_permit = Arc::clone(&self.global)
            .acquire_owned()
            .await
            .expect("global semaphore is never closed");
        ConcurrencyPermit {
            _global: global_permit,
            domain_permit: Some(domain_permit),
            domain,
            per_domain: Arc::clone(&self.per_domain),
        }
    }
}

struct DownloadJob {
    url: Url,
    args: Arc<Args>,
    output_override: Option<String>,
    expected_size_override: Option<u64>,
    expected_sha256: Option<String>,
    cred_scope: Option<CredentialScope>,
}

async fn download_one_with_retries(job: &DownloadJob, ctx: &mut DownloadContext) -> Result<()> {
    let base_args = &job.args;
    let max_retries = if base_args.retries == 0 { u64::MAX } else { base_args.retries };
    let mut attempt: u64 = 0;
    let mut state = DownloadAttemptState::default();

    loop {
        let overrides = DownloadOverrides {
            output_override: job.output_override.as_deref(),
            force_resume: attempt > 0 && state.dest_touched,
            expected_size_override: job.expected_size_override,
            expected_sha256: job.expected_sha256.as_deref(),
        };
        let known_etag =
            if attempt > 0 && state.dest_touched { state.expected_etag.clone() } else { None };

        let result = async {
            let resolved = resolve_final_url_and_client(
                job.url.clone(),
                base_args,
                ctx,
                job.cred_scope.as_ref(),
                known_etag.as_deref(),
            )
            .await?;

            if base_args.verbose && resolved.final_url != job.url {
                eprintln!(
                    "Final URL: {}",
                    terminal_safe(&redact_url(&resolved.final_url, base_args.debug_secrets))
                );
            }

            let effective_content_length =
                resolved.content_length.or(overrides.expected_size_override);

            if let (Some(max), Some(size)) = (base_args.max_size, effective_content_length)
                && size > max
            {
                return Err(PermanentError::FileSizeExceedsLimit {
                    size,
                    max,
                    url: redact_url(&resolved.final_url, base_args.debug_secrets).into_owned(),
                }
                .into());
            }

            download_file(resolved, base_args, overrides, &mut state, ctx, job.cred_scope.as_ref())
                .await
        }
        .await;

        match result {
            Ok(()) => return Ok(()),
            Err(e) => {
                if is_permanent_error(&e) || attempt >= max_retries {
                    return Err(e);
                }
                ctx.clear_clients();
                eprintln!(
                    "Error: {}. Retrying (attempt {}/{})...",
                    e,
                    attempt + 1,
                    if base_args.retries == 0 {
                        "\u{221e}".to_string()
                    } else {
                        base_args.retries.to_string()
                    }
                );
                attempt += 1;
                if extract_ratelimit_wait(&e).is_none() {
                    let delay = 1u64 << attempt.clamp(0, 6);
                    sleep(Duration::from_secs(delay)).await;
                }
            },
        }
    }
}

/// Execute multiple downloads concurrently respecting `--max-concurrent` and
/// `--max-concurrent-per-domain` (ignoring scheme and port) while bounding live
/// spawned tasks to at most `max_concurrent` (zero upfront task storm, zero
/// per-domain head-of-line blocking, zero full-map cloning).
async fn run_batch_parallel(
    jobs: Vec<DownloadJob>,
    max_concurrent: usize,
    max_concurrent_per_domain: usize,
    ctx: &mut DownloadContext,
) -> (usize, Option<u8>) {
    let global_cap = max_concurrent.max(1);
    let domain_cap = max_concurrent_per_domain.max(1);
    let mut pending: VecDeque<DownloadJob> = VecDeque::from(jobs);
    let mut active_per_domain: HashMap<String, usize> = HashMap::new();
    let mut join_set = tokio::task::JoinSet::new();

    let mut failed_count: usize = 0;
    let mut first_exit_code: Option<u8> = None;

    while !pending.is_empty() || !join_set.is_empty() {
        while join_set.len() < global_cap {
            let next_idx = pending.iter().position(|job| {
                let dom = domain_key(&job.url);
                active_per_domain.get(&dom).copied().unwrap_or(0) < domain_cap
            });
            let Some(idx) = next_idx else {
                break;
            };
            let Some(job) = pending.remove(idx) else {
                break;
            };
            let domain = domain_key(&job.url);
            *active_per_domain.entry(domain.clone()).or_insert(0) += 1;
            let mut task_ctx = ctx.fork_for_task();
            let debug_secrets = job.args.debug_secrets;

            join_set.spawn(async move {
                if !job.args.quiet {
                    eprintln!(
                        "Starting download: {}",
                        terminal_safe(&redact_url(&job.url, debug_secrets))
                    );
                }
                let result = download_one_with_retries(&job, &mut task_ctx).await;
                (domain, job.url, debug_secrets, result)
            });
        }

        let Some(joined) = join_set.join_next().await else {
            break;
        };
        match joined {
            Ok((domain, url, debug_secrets, result)) => {
                if let Some(count) = active_per_domain.get_mut(&domain) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        active_per_domain.remove(&domain);
                    }
                }
                if let Err(e) = result {
                    let _ = first_exit_code.get_or_insert_with(|| classify_exit_code(&e));
                    eprintln!(
                        "Failed to download {}: {e:#}",
                        terminal_safe(&redact_url(&url, debug_secrets))
                    );
                    failed_count += 1;
                }
            },
            Err(join_err) => {
                let _ = first_exit_code.get_or_insert(1);
                eprintln!("Download task failed: {join_err}");
                failed_count += 1;
            },
        }
    }

    (failed_count, first_exit_code)
}

#[cfg(test)]
async fn run_with_args(args: Args, hsts_db: &mut HstsMap) -> Result<()> {
    let shared_hsts = Arc::new(std::sync::Mutex::new(std::mem::take(hsts_db)));
    let res = run_with_args_shared(args, Arc::clone(&shared_hsts)).await;
    *hsts_db =
        std::mem::take(&mut *shared_hsts.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    res
}

async fn run_with_args_shared(
    mut args: Args,
    hsts_db: Arc<std::sync::Mutex<HstsMap>>,
) -> Result<()> {
    let mut all_urls = std::mem::take(&mut args.urls);

    let mut log_builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("off"));
    if args.debug {
        log_builder.filter_level(log::LevelFilter::Debug);
    }
    let _ = log_builder.try_init();

    if let Some(ref input_path) = args.input_file {
        if input_path == "-" {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Some(line) = lines.next_line().await.map_err(|e| {
                with_exit_code(
                    EXIT_FILE_READ,
                    anyhow::Error::from(e).context("Failed to read input from stdin"),
                )
            })? {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    all_urls.push(trimmed.to_string());
                }
            }
        } else {
            let file = tokio::fs::File::open(input_path).await.map_err(|e| {
                with_exit_code(
                    EXIT_FILE_READ,
                    anyhow::Error::from(e).context("Failed to open input file"),
                )
            })?;
            let mut lines = tokio::io::BufReader::new(file).lines();
            while let Some(line) = lines.next_line().await.map_err(|e| {
                with_exit_code(
                    EXIT_FILE_READ,
                    anyhow::Error::from(e).context("Failed to read input file"),
                )
            })? {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    all_urls.push(trimmed.to_string());
                }
            }
        }
    }

    let urls: Vec<String> = if args.output.is_none() {
        let mut seen = HashSet::new();
        all_urls.into_iter().filter(|url| seen.insert(url.clone())).collect()
    } else {
        all_urls
    };

    if args.output.is_some() && urls.len() > 1 && !args.json_parse {
        return Err(PermanentError::InvalidArguments(
            "--output cannot be used with multiple URLs".to_string(),
        )
        .into());
    }

    if args.no_if_modified_since && !args.newer {
        return Err(PermanentError::NoIfModifiedSinceWithoutNewer.into());
    }

    if args.keep_extension && !args.multiple_copies {
        return Err(PermanentError::KeepExtensionWithoutMultipleCopies.into());
    }

    if let Some(m) = args.filemode
        && m > 0o7777
    {
        return Err(PermanentError::InvalidArguments(format!(
            "Invalid file mode: '{m:o}' (expect octal digits 0-7, value <= 7777)"
        ))
        .into());
    }

    if args.json_parse && args.json_url_field.is_none() {
        return Err(PermanentError::JsonUrlFieldRequired.into());
    }
    if args.json_parse && args.output.is_some() && args.json_name_field.is_none() {
        return Err(PermanentError::InvalidArguments(
            "--output (-O) with --json-parse requires --json-name-field (otherwise all entries would collide on one filename)".to_string(),
        )
        .into());
    }
    if args.json_verify_hash && args.json_hash_field.is_none() {
        return Err(PermanentError::JsonVerifyHashWithoutHashField.into());
    }
    if (args.json_url_field.is_some()
        || args.json_hash_field.is_some()
        || args.json_name_field.is_some()
        || args.json_size_field.is_some()
        || args.json_filter.is_some()
        || args.json_verify_hash)
        && !args.json_parse
    {
        return Err(PermanentError::InvalidArguments(
            "--json-url-field, --json-hash-field, --json-name-field, --json-size-field, --json-filter, and --json-verify-hash require --json-parse".to_string()
        ).into());
    }

    if let Some(ref dir_str) = args.output_dir {
        let dir_path = Path::new(dir_str);
        match fs::metadata(dir_path) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(
                        PermanentError::OutputDirNotADirectory(dir_path.to_path_buf()).into()
                    );
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(PermanentError::OutputDirNotFound(dir_path.to_path_buf()).into());
            },
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "Cannot access output directory '{}': {}",
                    dir_path.display(),
                    e
                ));
            },
        }
    }

    if args.output_dir.is_some() && args.output.is_some() {
        return Err(PermanentError::InvalidArguments(
            "--output-dir cannot be used with --output (-O already specifies the full path)"
                .to_string(),
        )
        .into());
    }

    let tls_config = build_tls_config(&args)?.map(Arc::new);
    let netrc = load_netrc(&args)?.map(Arc::new);
    let mut ctx = DownloadContext::new(hsts_db, tls_config, netrc);

    if let Some(ref dir_str) = args.output_dir {
        let dir_path = Path::new(dir_str);
        let dir_handle = Dir::open_ambient_dir(dir_path, ambient_authority()).map_err(|e| {
            anyhow::anyhow!("Failed to open output directory '{}': {}", dir_path.display(), e)
        })?;
        ctx.dir_cache.insert(normalize_path_lexically(dir_path), dir_handle);
    }

    let args = Arc::new(args);
    let mut overall_success = true;
    let mut first_exit_code: Option<u8> = None;
    let max_retries = if args.retries == 0 { u64::MAX } else { args.retries };

    if !args.json_parse && args.max_concurrent > 1 && urls.len() > 1 {
        let mut jobs = Vec::with_capacity(urls.len());
        for url_str in &urls {
            match Url::parse(url_str) {
                Ok(url) => {
                    let cred_scope = CredentialScope::from_url(&url);
                    jobs.push(DownloadJob {
                        url,
                        args: Arc::clone(&args),
                        output_override: None,
                        expected_size_override: None,
                        expected_sha256: None,
                        cred_scope,
                    });
                },
                Err(e) => {
                    let _ = first_exit_code.get_or_insert(EXIT_CLI_OR_CONFIG);
                    eprintln!(
                        "Error parsing URL '{}': {e}",
                        terminal_safe(&redact_url_str(url_str, args.debug_secrets))
                    );
                    overall_success = false;
                },
            }
        }
        let (failed, batch_code) =
            run_batch_parallel(jobs, args.max_concurrent, args.max_concurrent_per_domain, &mut ctx)
                .await;
        if failed > 0 {
            if let Some(code) = batch_code {
                let _ = first_exit_code.get_or_insert(code);
            }
            overall_success = false;
        }
        return if overall_success {
            Ok(())
        } else {
            Err(with_exit_code(
                first_exit_code.unwrap_or(1),
                anyhow::anyhow!("One or more downloads failed"),
            ))
        };
    }

    for url_str in &urls {
        let url = match Url::parse(url_str) {
            Ok(u) => u,
            Err(e) => {
                let _ = first_exit_code.get_or_insert(EXIT_CLI_OR_CONFIG);
                eprintln!(
                    "Error parsing URL '{}': {e}",
                    terminal_safe(&redact_url_str(url_str, args.debug_secrets))
                );
                overall_success = false;
                continue;
            },
        };

        let cred_scope = CredentialScope::from_url(&url);

        if !args.quiet {
            eprintln!(
                "Starting download: {}",
                terminal_safe(&redact_url(&url, args.debug_secrets))
            );
        }

        if args.json_parse {
            let mut attempt = 0;
            loop {
                let result = async {
                    let resolved = resolve_final_url_and_client(
                        url.clone(),
                        &args,
                        &mut ctx,
                        cred_scope.as_ref(),
                        None,
                    )
                    .await?;
                    if args.verbose && resolved.final_url != url {
                        eprintln!(
                            "Final URL: {}",
                            terminal_safe(&redact_url(&resolved.final_url, args.debug_secrets))
                        );
                    }
                    process_json_downloads(resolved, &args, &mut ctx, cred_scope.as_ref()).await
                }
                .await;

                match result {
                    Ok(()) => break,
                    Err(e) => {
                        if is_permanent_error(&e) || attempt >= max_retries {
                            let _ = first_exit_code.get_or_insert_with(|| classify_exit_code(&e));
                            eprintln!("Failed: {e:#}");
                            overall_success = false;
                            break;
                        }
                        ctx.clear_clients();
                        eprintln!(
                            "Error: {}. Retrying (attempt {}/{})...",
                            e,
                            attempt + 1,
                            if args.retries == 0 {
                                "\u{221e}".to_string()
                            } else {
                                args.retries.to_string()
                            }
                        );
                        attempt += 1;
                        if let Some(rl_wait) = extract_ratelimit_wait(&e) {
                            sleep(rl_wait).await;
                        } else {
                            let delay = 1u64 << attempt.clamp(0, 6);
                            sleep(Duration::from_secs(delay)).await;
                        }
                    },
                }
            }
            if !args.quiet && urls.len() > 1 {
                eprintln!();
            }
            continue;
        }

        let job = DownloadJob {
            url: url.clone(),
            args: Arc::clone(&args),
            output_override: None,
            expected_size_override: None,
            expected_sha256: None,
            cred_scope,
        };
        if let Err(e) = download_one_with_retries(&job, &mut ctx).await {
            let _ = first_exit_code.get_or_insert_with(|| classify_exit_code(&e));
            eprintln!(
                "Failed to download {}: {e:#}",
                terminal_safe(&redact_url(&url, args.debug_secrets))
            );
            overall_success = false;
        }
        if !args.quiet && urls.len() > 1 {
            eprintln!();
        }
    }

    if overall_success {
        Ok(())
    } else {
        Err(with_exit_code(
            first_exit_code.unwrap_or(1),
            anyhow::anyhow!("One or more downloads failed"),
        ))
    }
}

/// Truncate a string to fit within a maximum byte limit, respecting UTF-8 boundaries.
/// Returns a slice of the original string.
fn truncate_str_to_byte_limit(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }

    // Find the longest prefix that fits within max_bytes
    let mut end = 0;
    for (idx, c) in s.char_indices() {
        let next_end = idx + c.len_utf8();
        if next_end <= max_bytes {
            end = next_end;
        } else {
            break;
        }
    }

    &s[..end]
}

/// Split a filename into (base, extension) for shortening purposes.
/// The returned extension includes the leading dot and always satisfies
/// `format!("{}{}", base, ext) == filename`.
/// Only treat as extension if it's reasonable (not at start, not too long).
fn split_filename_ext(filename: &str) -> (&str, &str) {
    if let Some(dot_pos) = filename.rfind('.')
        && dot_pos > 0
        && filename.len() - dot_pos <= MAX_EXTENSION_BYTES
    {
        (&filename[..dot_pos], &filename[dot_pos..])
    } else {
        (filename, "")
    }
}

/// Re-apply Windows filename sanitization after byte-length truncation or numbering so
/// shortening a name can never expose a trailing dot/space or reserved device stem.
#[cfg(windows)]
fn resanitize_after_truncation(name: String) -> String {
    let resanitized = sanitize_filename(&name);
    if resanitized.len() > MAX_FILENAME_BYTES {
        truncate_str_to_byte_limit(&resanitized, MAX_FILENAME_BYTES).to_string()
    } else {
        resanitized
    }
}

#[cfg(not(windows))]
fn resanitize_after_truncation(name: String) -> String {
    name
}

/// Truncate a filename to fit within `MAX_FILENAME_BYTES`, preserving extension if possible.
fn truncate_filename_to_limit(filename: &str) -> String {
    if filename.len() <= MAX_FILENAME_BYTES {
        return filename.to_string();
    }

    let (base, ext) = split_filename_ext(filename);

    let ext_bytes = ext.len();
    let max_base_bytes = MAX_FILENAME_BYTES.saturating_sub(ext_bytes);

    let truncated = if max_base_bytes == 0 {
        // Extension alone is too long or equal to limit, just truncate the whole thing
        truncate_str_to_byte_limit(filename, MAX_FILENAME_BYTES).to_string()
    } else {
        let truncated_base = truncate_str_to_byte_limit(base, max_base_bytes);
        format!("{truncated_base}{ext}")
    };

    resanitize_after_truncation(truncated)
}

fn resolve_output_path(original_path: &Path) -> Result<PathBuf> {
    let filename = original_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("Invalid filename in path"))?;

    if filename.len() <= MAX_FILENAME_BYTES {
        return Ok(original_path.to_path_buf());
    }

    let truncated = truncate_filename_to_limit(filename);
    let parent = original_path.parent().unwrap_or(Path::new("."));
    Ok(parent.join(&truncated))
}

fn is_private_ip(ip: &IpAddr) -> bool {
    let extract_tail_ipv4 = |ipv6: &Ipv6Addr| -> Ipv4Addr {
        let s = ipv6.segments();
        Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xFF) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xFF) as u8,
        )
    };

    match ip {
        IpAddr::V4(ipv4) => {
            ipv4.is_loopback()
                || ipv4.is_private()
                || ipv4.is_link_local()
                || ipv4.is_broadcast()
                || ipv4.is_unspecified()
                || ipv4.is_documentation()
                || ipv4.is_multicast()
                || BLOCKED_IPV4_NETS.iter().any(|net| net.contains(ipv4))
        },
        IpAddr::V6(ipv6) => {
            ipv6.is_loopback()
                || ipv6.is_unspecified()
                || ipv6.is_multicast()
                || BLOCKED_IPV6_NETS.iter().any(|net| net.contains(ipv6))
                // 6to4: 2002::/16 - embeds IPv4 in bits 16..48
                || is_6to4_private(ipv6)
                // NAT64: 64:ff9b::/96 (RFC 6052) and 64:ff9b:1::/48 (RFC 8215)
                || is_nat64_private(ipv6)
                // IPv4-mapped IPv6 (RFC 4291 §2.5.5.2): ::ffff:a.b.c.d
                || ipv6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private_ip(&IpAddr::V4(v4)))
                // IPv4-translated IPv6 (RFC 2765 SIIT): ::ffff:0:a.b.c.d (::ffff:0:0/96)
                || (IPV4_TRANSLATED_IPV6_NET.contains(ipv6)
                    && is_private_ip(&IpAddr::V4(extract_tail_ipv4(ipv6))))
                // IPv4-compatible IPv6 (deprecated RFC 4291 §2.5.5.1): ::a.b.c.d (::/96)
                || (IPV4_COMPAT_IPV6_NET.contains(ipv6)
                    && !ipv6.is_unspecified()
                    && !ipv6.is_loopback()
                    && is_private_ip(&IpAddr::V4(extract_tail_ipv4(ipv6))))
                // ISATAP (RFC 5214): interface identifier 0000:5efe:a.b.c.d or 0200:5efe:a.b.c.d
                || ((ipv6.segments()[4] & 0xfdff) == 0x0000
                    && ipv6.segments()[5] == 0x5efe
                    && is_private_ip(&IpAddr::V4(extract_tail_ipv4(ipv6))))
        },
    }
}

/// Resolve DNS via Hickory DNS (pure Rust, works on Linux/macOS/Windows)
/// to enforce SSRF protection, DNS rebinding protection, and IP family rules.
async fn resolve_safe_ips(url: &Url, args: &Args) -> Result<Vec<SocketAddr>> {
    let port = url.port_or_known_default().unwrap_or(443);

    let make_error = |host_str: &str| {
        if args.ipv4_only {
            PermanentError::NoSafeIpv4(host_str.to_string()).into()
        } else if args.ipv6_only {
            PermanentError::NoSafeIpv6(host_str.to_string()).into()
        } else {
            PermanentError::NoSafePublicIp(host_str.to_string()).into()
        }
    };

    match url.host() {
        Some(url::Host::Domain(host_str)) => {
            let resolver = if args.doh {
                if args.debug {
                    eprintln!("[DEBUG] DNS: Resolving '{host_str}' via DoH (Quad9)");
                }
                get_doh_resolver(args)
            } else {
                if args.debug {
                    eprintln!("[DEBUG] DNS: Resolving '{host_str}' via standard DNS");
                }
                &DNS_RESOLVER
            };

            let lookup = resolver.lookup_ip(host_str).await.map_err(|e| {
                with_exit_code(
                    EXIT_HOST_DNS,
                    anyhow::Error::from(e)
                        .context(format!("Failed to resolve hostname '{host_str}'")),
                )
            })?;

            let safe_addrs: Vec<SocketAddr> = lookup
                .iter()
                .map(|ip| SocketAddr::new(ip, port))
                .filter(|sa| is_ip_allowed(sa, args))
                .collect();

            if safe_addrs.is_empty() { Err(make_error(host_str)) } else { Ok(safe_addrs) }
        },
        Some(url::Host::Ipv4(addr)) => {
            let sa = SocketAddr::new(IpAddr::V4(addr), port);
            if is_ip_allowed(&sa, args) { Ok(vec![sa]) } else { Err(make_error(&addr.to_string())) }
        },
        Some(url::Host::Ipv6(addr)) => {
            let sa = SocketAddr::new(IpAddr::V6(addr), port);
            if is_ip_allowed(&sa, args) { Ok(vec![sa]) } else { Err(make_error(&addr.to_string())) }
        },
        None => Err(anyhow::anyhow!("URL has no host")),
    }
}

/// Check if a 6to4 address (`2002::/16`) embeds a private IPv4 address
fn is_6to4_private(ipv6: &Ipv6Addr) -> bool {
    if !IPV6_6TO4_NET.contains(ipv6) {
        return false;
    }
    // 6to4 embeds IPv4 in segments 1-2: 2002:AABB:CCDD::
    // where IPv4 is AA.BB.CC.DD
    let seg1 = ipv6.segments()[1];
    let seg2 = ipv6.segments()[2];
    let ipv4 = Ipv4Addr::new(
        (seg1 >> 8) as u8,
        (seg1 & 0xFF) as u8,
        (seg2 >> 8) as u8,
        (seg2 & 0xFF) as u8,
    );
    is_private_ip(&IpAddr::V4(ipv4))
}

/// Check if a NAT64 address maps to private address space.
/// Covers the well-known prefix `64:ff9b::/96` (RFC 6052), which embeds an IPv4
/// address in the last 32 bits, and the local-use prefix `64:ff9b:1::/48`
/// (RFC 8215), which is reserved for operator-internal translation.
fn is_nat64_private(ipv6: &Ipv6Addr) -> bool {
    // 64:ff9b:1::/48 is local-use; treat the whole prefix as private.
    if NAT64_LOCAL_NET.contains(ipv6) {
        return true;
    }
    // Well-known prefix 64:ff9b::/96: IPv4 is embedded in segments 6-7.
    if NAT64_WELL_KNOWN_NET.contains(ipv6) {
        let s = ipv6.segments();
        let ipv4 = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xFF) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xFF) as u8,
        );
        return is_private_ip(&IpAddr::V4(ipv4));
    }
    false
}

/// Helper function to validate an IP against the CLI arguments
/// Extracted for easier unit testing of the security logic
fn is_ip_allowed(addr: &SocketAddr, args: &Args) -> bool {
    // IP Version Filtering
    if args.ipv4_only && !addr.is_ipv4() {
        return false;
    }
    if args.ipv6_only && !addr.is_ipv6() {
        return false;
    }

    // SSRF Protection
    if args.no_private_ips && is_private_ip(&addr.ip()) {
        return false;
    }

    true
}

/// Parse Content-Disposition header and extract filename if valid.
/// Returns None for invalid headers (per RFC 6266, invalid headers should be ignored).
/// The `content_disposition` crate handles RFC 6266 and RFC 5987 properly, including:
/// - Validating disposition type exists and is valid
/// - Prioritizing filename* over filename
/// - Proper charset decoding for extended parameters
/// - Treating valid RFC 6266 §4.2 extension disposition tokens as attachment
fn parse_content_disposition_header(header_value: &str) -> Option<String> {
    let data = parse_content_disposition(header_value);

    // 1. Validate disposition type per RFC 6266 §4.2: inline, attachment, or a valid
    // RFC 7230 extension token (form-data and syntactically invalid tokens are ignored).
    match &data.disposition {
        DispositionType::Attachment | DispositionType::Inline => {},
        DispositionType::Extension(token) if is_http_token(token) => {},
        _ => return None,
    }

    // 2. Extract 'filename'
    // Empty values return None so callers fall back to URL-derived filenames and
    // do not synthesize "download".
    if let Some(name) = data.params.get("filename") {
        let stripped = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if stripped.trim().is_empty() {
            return None;
        }
        return Some(sanitize_filename(name));
    }

    None
}

fn sanitize_filename(filename: &str) -> String {
    // 1. Manually handle both / and \ as separators for cross-platform robustness
    let filename = filename.rsplit(['/', '\\']).next().unwrap_or(filename);

    // 2. Basic Character Sanitization (control characters and Unicode bidi
    // override/isolate characters, which can disguise a name's real extension)
    let mut sanitized: String = filename
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() || is_bidi_control(c) => '_',
            c => c,
        })
        .collect();

    // Remove leading dots
    sanitized = sanitized.trim_start_matches('.').to_string();

    // 3. Windows Reserved Name Check and trailing dot/space stripping (Windows Only)
    #[cfg(windows)]
    {
        // Windows silently strips trailing dots and spaces, which both breaks
        // round-tripping and can resurrect reserved names ("CON." -> "CON"),
        // so strip them ourselves before the reserved-name check.
        sanitized = sanitized.trim_end_matches(['.', ' ']).to_string();

        // Windows reserves device names based on the part before the FIRST dot
        // ("CON.tar.gz" is still the CON device), so split there instead of
        // using file_stem(), which only strips the last extension. Trailing
        // spaces in the stem ("CON .txt") are also ignored by Windows.
        let stem = sanitized.split('.').next().unwrap_or("").trim_end().to_uppercase();

        let reserved_names = [
            "CON",
            "PRN",
            "AUX",
            "NUL",
            "CONIN$",
            "CONOUT$",
            "COM0",
            "COM1",
            "COM2",
            "COM3",
            "COM4",
            "COM5",
            "COM6",
            "COM7",
            "COM8",
            "COM9",
            "COM\u{00B9}",
            "COM\u{00B2}",
            "COM\u{00B3}",
            "LPT0",
            "LPT1",
            "LPT2",
            "LPT3",
            "LPT4",
            "LPT5",
            "LPT6",
            "LPT7",
            "LPT8",
            "LPT9",
            "LPT\u{00B9}",
            "LPT\u{00B2}",
            "LPT\u{00B3}",
        ];

        if reserved_names.contains(&stem.as_str()) {
            // Replace ONLY the reserved word with '_', preserving everything
            // after the first dot
            sanitized = match sanitized.split_once('.') {
                Some((_, rest)) => format!("_.{}", rest),
                None => "_".to_string(),
            };
        }
    }

    // A filename of "-" must never flip downstream handling into stdout mode
    // (--output reserves "-" for stdout), so map it to "_" like the other
    // shell-hostile names.
    let sanitized = if sanitized == "-" { "_".to_string() } else { sanitized };

    if sanitized.is_empty() { "download".to_string() } else { sanitized }
}

fn filename_from_url(url: &Url) -> String {
    // Pick the last raw path segment BEFORE percent-decoding: decoding first
    // would let an encoded '/' (%2F) change which segment is chosen. Note that
    // url.path() never contains the query or fragment, so there is nothing to
    // split off at '?' or '#'. Strict UTF-8 decoding prevents distinct invalid
    // byte sequences from collapsing onto identical U+FFFD filenames; non-UTF-8
    // segments fall back to the raw ASCII percent-encoded segment.
    let raw_segment =
        url.path().rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("index.html");
    match percent_encoding::percent_decode(raw_segment.as_bytes()).decode_utf8() {
        Ok(decoded) => sanitize_filename(&decoded),
        Err(_) => sanitize_filename(raw_segment),
    }
}

/// Read the personalization key from config file
/// Returns the key content or default if file doesn't exist
///
/// Config file location:
/// - Linux: ~/.config/rget/resumekey.conf
/// - macOS: ~/Library/Application Support/rget/resumekey.conf
/// - Windows: C:\Users\<User>\AppData\Roaming\rget\resumekey.conf
fn read_personalization_key() -> String {
    let config_path =
        dirs::config_dir().map(|d| d.join(env!("CARGO_PKG_NAME")).join(RESUME_KEY_FILENAME));

    let Some(path) = config_path else {
        return DEFAULT_PERSONALIZATION.to_string();
    };

    match fs::read_to_string(&path) {
        Ok(content) => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                DEFAULT_PERSONALIZATION.to_string()
            } else {
                trimmed.to_string()
            }
        },
        Err(_) => DEFAULT_PERSONALIZATION.to_string(),
    }
}

/// Canonicalize URL path in-place by collapsing consecutive slashes into a single slash.
/// Preserves scheme, host, port, query parameters, and fragments intact.
fn canonicalize_url_path(url: &mut Url) {
    let path = url.path();
    if !path.contains("//") {
        return;
    }

    let mut collapsed = String::with_capacity(path.len());
    let mut prev_slash = false;
    for c in path.chars() {
        if c == '/' {
            if !prev_slash {
                collapsed.push(c);
                prev_slash = true;
            }
        } else {
            collapsed.push(c);
            prev_slash = false;
        }
    }

    url.set_path(&collapsed);
}

/// Generate a deterministic temporary filename using SHAKE256
///
/// The filename is derived from:
/// - User's personalization key (from config file)
/// - The URL
/// - Optional content-disposition header
///
/// This allows `--temp --continue` to work by generating the same temp filename
/// for the same download across multiple runs.
///
/// Format: .{`base32hash}.{pkg_name}.tmp` (e.g., .oibepluzpwwjsyvf.rget.tmp)
fn generate_deterministic_temp_filename(
    url: &Url,
    actual_filename: &str,
    parent_dir: &Path,
    temp_name_len: usize,
    debug: bool,
    debug_secrets: bool,
) -> PathBuf {
    let personalization_key = read_personalization_key();
    let domain_version = "temp-filename-v2";

    let mut cloned_url;
    let canonical_url = if url.path().contains("//") {
        cloned_url = url.clone();
        canonicalize_url_path(&mut cloned_url);
        &cloned_url
    } else {
        url
    };

    if debug {
        eprintln!("[DEBUG] SHAKE256 inputs for temp filename:");
        eprintln!(
            "[DEBUG]   [domain separation]: {:?} {:?}",
            env!("CARGO_PKG_NAME"),
            domain_version
        );
        if debug_secrets {
            eprintln!("[DEBUG]   personalization_key: {personalization_key:?}");
        } else {
            eprintln!("[DEBUG]   personalization_key: [Redacted]");
        }
        eprintln!("[DEBUG]   target length: {temp_name_len}");
        let display_url = redact_url(canonical_url, debug_secrets);
        eprintln!("[DEBUG]   url: {:?}", terminal_safe(&display_url));
        eprintln!("[DEBUG]   filename: {actual_filename:?}");
    }

    let mut hasher = Shake256::default();
    hasher.update(env!("CARGO_PKG_NAME").as_bytes());
    hasher.update(b"\x00");
    hasher.update(domain_version.as_bytes());
    hasher.update(b"\x00");
    hasher.update(personalization_key.as_bytes());
    hasher.update(b"\x00");
    hasher.update(&(temp_name_len as u64).to_be_bytes());
    hasher.update(b"\x00");
    hasher.update(canonical_url.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(actual_filename.as_bytes());

    let bytes_needed = (temp_name_len * 5).div_ceil(8);
    let mut output = vec![0u8; bytes_needed];
    let mut reader = hasher.finalize_xof();
    XofReader::read(&mut reader, &mut output);

    // Encode as lowercase base32 (no padding)
    let encoded = BASE32_NOPAD.encode(&output).to_lowercase();
    // Truncate to the exact requested length
    // (since byte alignment might produce slightly more chars than requested)
    let final_hash =
        if encoded.len() > temp_name_len { &encoded[..temp_name_len] } else { &encoded };

    let filename = format!(".{}.{}.tmp", final_hash, env!("CARGO_PKG_NAME"));

    if debug {
        use std::fmt::Write as _;
        let hex_hash = output.iter().fold(String::with_capacity(output.len() * 2), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
        eprintln!("[DEBUG]   output hash (hex): {hex_hash}");
        eprintln!("[DEBUG]   temp filename: {filename}");
    }
    parent_dir.join(filename)
}

/// Check if a Content-Type indicates textual content that is safe to write to a terminal.
/// Matches text/* and common textual application types like application/json, application/xml, etc.
fn is_text_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };

    // Extract the media type (before any parameters like charset)
    let media_type = ct.split(';').next().unwrap_or("").trim().to_lowercase();

    if media_type.starts_with("text/") {
        return true;
    }

    // Common textual application types
    matches!(
        media_type.as_str(),
        "application/json"
            | "application/xml"
            | "application/xhtml+xml"
            | "application/javascript"
            | "application/ecmascript"
            | "application/x-javascript"
            | "application/ld+json"
            | "application/manifest+json"
            | "application/schema+json"
            | "application/vnd.api+json"
            | "application/graphql"
            | "application/x-www-form-urlencoded"
            | "application/x-ndjson"
            | "application/x-yaml"
            | "application/yaml"
            | "application/toml"
            | "application/sql"
            | "application/atom+xml"
            | "application/rss+xml"
            | "application/soap+xml"
            | "application/svg+xml"
            | "application/mathml+xml"
    ) || media_type.ends_with("+json")
        || media_type.ends_with("+xml")
}

fn validate_url(url: &Url, allow_http: bool, debug_secrets: bool) -> Result<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            if allow_http {
                Ok(())
            } else {
                Err(PermanentError::InsecureUrl(redact_url(url, debug_secrets).into_owned()).into())
            }
        },
        scheme => Err(PermanentError::UnsupportedScheme(scheme.to_string()).into()),
    }
}

fn determine_filename(
    args: &Args,
    output_override: Option<&str>,
    url: &Url,
    content_disposition: Option<&str>,
) -> String {
    if let Some(output) = output_override.or(args.output.as_deref()) {
        if args.debug {
            eprintln!("[DEBUG] Filename source: --output argument");
        }
        return output.to_string();
    }
    if let Some(cd) = content_disposition
        && let Some(filename) = parse_content_disposition_header(cd)
    {
        if args.debug {
            eprintln!("[DEBUG] Filename source: Content-Disposition ('{filename}')");
        }
        return filename;
    }

    let url_name = filename_from_url(url);
    if args.debug {
        eprintln!("[DEBUG] Filename source: URL path ('{url_name}')");
    }
    url_name
}

/// Check if a file mode indicates a block or character device.
/// Returns Some("block") or Some("char") if it's a device, None otherwise.
/// Pipes (FIFOs) are allowed and return None.
#[cfg(unix)]
fn is_block_or_char_device(mode: u32) -> Option<&'static str> {
    use libc::{S_IFBLK, S_IFCHR, S_IFMT};
    let file_type = mode & S_IFMT;
    if file_type == S_IFBLK {
        Some("block")
    } else if file_type == S_IFCHR {
        Some("char")
    } else {
        None
    }
}

/// Post-open check: `fstat()` the open file descriptor for TOCTOU protection.
/// Verifies the file is not a block/char device after opening.
/// When `check_owner` is true (all preexisting opens), also verifies the file
/// owner matches the current process UID (unless `insecure_owner` is true).
#[cfg(unix)]
fn check_file_after_open(
    file: &File,
    path: &Path,
    check_owner: bool,
    insecure_owner: bool,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;

    if let Some(device_type) = is_block_or_char_device(metadata.mode()) {
        return if device_type == "block" {
            Err(PermanentError::BlockDeviceNotAllowed(path.to_path_buf()).into())
        } else {
            Err(PermanentError::CharDeviceNotAllowed(path.to_path_buf()).into())
        };
    }

    // Check owner when appending (unless --insecure-owner)
    if check_owner && !insecure_owner {
        let file_uid = metadata.uid();
        let process_uid = rustix::process::getuid().as_raw();

        if file_uid != process_uid {
            return Err(PermanentError::FileOwnerMismatch {
                path: path.to_path_buf(),
                expected_uid: process_uid,
                actual_uid: file_uid,
            }
            .into());
        }
    }

    Ok(())
}

/// Verify that a preexisting temp file is owned by the current process UID before
/// finalizing it into `output_path` without opening it for append.
#[cfg(unix)]
fn verify_temp_file_owner(path: &Path, info: &FileInfo, insecure_owner: bool) -> Result<()> {
    if !insecure_owner {
        let process_uid = rustix::process::getuid().as_raw();
        if info.uid != process_uid {
            return Err(PermanentError::FileOwnerMismatch {
                path: path.to_path_buf(),
                expected_uid: process_uid,
                actual_uid: info.uid,
            }
            .into());
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_temp_file_owner(_path: &Path, _info: &FileInfo, _insecure_owner: bool) -> Result<()> {
    Ok(())
}

/// File metadata obtained through the `DirCache` (avoids `AT_FDCWD` stat calls).
struct FileInfo {
    size: u64,
    modified: Option<SystemTime>,
    is_regular: bool,
    #[cfg(unix)]
    uid: u32,
}

/// Output path and `used_filenames` bookkeeping pinned by the first attempt of a
/// download so retries reuse the exact same destination and counter state.
#[derive(Debug, Clone)]
struct PinnedOutput {
    output_path: PathBuf,
    canonical_key: PathBuf,
    next_counter: u32,
}

/// Decision returned by `evaluate_local_target` after inspecting `output_info`
/// and `temp_info`.
#[derive(Debug)]
enum LocalTargetAction {
    /// Target file (or finalized temp file) is already complete; skip download.
    AlreadyComplete,
    /// Proceed with the download using the returned `start_byte` and `force_truncate`.
    Proceed { start_byte: u64, force_truncate: bool },
}

#[expect(clippy::cast_precision_loss, reason = "52-bit mantissa is plenty for display percentage")]
fn percent_f64(part: u64, total: u64) -> f64 {
    (part as f64 / total as f64) * 100.0
}

/// Remote metadata and attempt flags passed to `evaluate_local_target`.
#[derive(Debug, Clone, Copy, Default)]
struct TargetEvalMeta<'a> {
    expected_length: Option<u64>,
    last_modified: Option<&'a str>,
    expected_sha256: Option<&'a str>,
    force_resume: bool,
}

/// Inspect existing `output_info` (checked first) and `temp_info` (checked second)
/// to decide whether the download is already complete, prohibited by conflict rules,
/// or should proceed from `start_byte` (with or without `force_truncate`).
///
/// Precedence rules when `--overwrite` is combined with `-N` (`--newer`):
/// - `-N` takes precedence over `--overwrite`: timestamp checks (`If-Modified-Since`
///   or `HEAD` `Last-Modified`) are still performed, and if the remote file is not
///   newer (and local size matches `Content-Length`), the download is skipped.
/// - When `-N` and `-c` (`--continue`) are both active alongside `--overwrite`,
///   partial downloads (direct or `--temp`) are resumed rather than truncated, and
///   completed files are checked against the server's `Last-Modified` timestamp.
fn evaluate_local_target(
    output_path: &Path,
    temp_path: Option<&Path>,
    output_info: Option<&FileInfo>,
    temp_info: Option<&FileInfo>,
    args: &Args,
    meta: TargetEvalMeta<'_>,
    dir_cache: &mut DirCache,
) -> Result<LocalTargetAction> {
    let expected_length = meta.expected_length;
    let last_modified = meta.last_modified;
    let expected_sha256 = meta.expected_sha256;
    let resume = args.resume || meta.force_resume;
    // When -N (--newer) is active, it takes precedence over --overwrite so that
    // `rget --overwrite -N` and `rget --overwrite -c -N` still honor timestamp
    // checks and partial resume rather than forcing an unconditional re-download.
    let force_overwrite = args.overwrite && !args.newer;

    let mut newer_forces_restart = false;
    if args.newer
        && let Some(out_info) = output_info
    {
        // Check HEAD Last-Modified whenever it is available (both with --no-if-modified-since
        // and in standard -N mode when HEAD provided Last-Modified + Content-Length).
        // If HEAD did not provide Last-Modified (or Content-Length when needed), standard -N
        // mode falls through to send If-Modified-Since on the GET request.
        if let Some(lm_str) = last_modified
            && let Some(server_time) = parse_http_date(lm_str)
            && let Some(local_mtime) = out_info.modified
        {
            if server_time <= local_mtime {
                if let Some(total) = expected_length {
                    if out_info.is_regular && out_info.size == total {
                        if !args.quiet {
                            eprintln!(
                                "Server file is not newer than local file '{}', skipping.",
                                output_path.display()
                            );
                        }
                        if let Some(expected) = expected_sha256 {
                            verify_sha256_file(output_path, expected, args.quiet, dir_cache)?;
                        }
                        return Ok(LocalTargetAction::AlreadyComplete);
                    }
                    // If --continue is also set and local file is smaller, let resume
                    // logic below pick up from out_info.size instead of restarting at 0!
                    if !(resume && out_info.is_regular && out_info.size < total) {
                        if args.verbose {
                            eprintln!(
                                "Local file size ({}) differs from server ({}), downloading entire file.",
                                HumanBytes(out_info.size),
                                HumanBytes(total)
                            );
                        }
                        newer_forces_restart = true;
                    }
                } else if args.no_if_modified_since {
                    // Without Content-Length from HEAD, --no-if-modified-since trusts mtime alone;
                    // standard -N mode falls through to send If-Modified-Since on GET.
                    if !args.quiet {
                        eprintln!(
                            "Server file is not newer than local file '{}', skipping.",
                            output_path.display()
                        );
                    }
                    return Ok(LocalTargetAction::AlreadyComplete);
                } else if !resume {
                    newer_forces_restart = true;
                }
            } else {
                if args.verbose {
                    eprintln!("Server file is newer than local file, proceeding with download.");
                }
                if !(resume
                    && out_info.is_regular
                    && expected_length.is_some_and(|total| out_info.size < total))
                {
                    newer_forces_restart = true;
                }
            }
        } else if args.no_if_modified_since {
            if args.debug {
                eprintln!(
                    "[DEBUG] -N --no-if-modified-since: No Last-Modified from HEAD, proceeding with download"
                );
            }
            if !resume {
                newer_forces_restart = true;
            }
        } else if !resume {
            // Wget behavior: force byte-0 If-Modified-Since check on GET when HEAD lacked
            // Last-Modified or local file has no mtime, and we are not resuming (--continue).
            newer_forces_restart = true;
        }
    }

    // Whether a valid partial temp file is available to resume in --temp --continue mode.
    let has_resumable_temp = temp_path.is_some()
        && resume
        && !force_overwrite
        && temp_info.as_ref().is_some_and(|t| {
            t.is_regular && t.size > 0 && expected_length.is_none_or(|total| t.size < total)
        });

    if let Some(out_info) = output_info {
        let existing_size = out_info.size;

        if out_info.is_regular
            && resume
            && !newer_forces_restart
            && !force_overwrite
            && !has_resumable_temp
            && let Some(total) = expected_length
            && existing_size > total
        {
            if !args.quiet {
                eprintln!(
                    "Local file ({}) is larger than server file ({}), skipping.",
                    HumanBytes(existing_size),
                    HumanBytes(total)
                );
            }
            return Ok(LocalTargetAction::AlreadyComplete);
        }

        if out_info.is_regular
            && let Some(total) = expected_length
            && existing_size >= total
            && !args.newer
            && !force_overwrite
        {
            if !args.quiet {
                eprintln!("File already fully downloaded.");
            }
            if let Some(expected) = expected_sha256 {
                verify_sha256_file(output_path, expected, args.quiet, dir_cache)?;
            }
            return Ok(LocalTargetAction::AlreadyComplete);
        }

        // In -N -c mode where local file size already equals expected_length, check mtime via
        // HEAD Last-Modified if available or fall through to fresh GET if needed.
        // Note: -N takes precedence over --overwrite here, so `!force_overwrite` is always true.
        if out_info.is_regular
            && args.newer
            && resume
            && !newer_forces_restart
            && !force_overwrite
            && let Some(total) = expected_length
            && existing_size == total
        {
            if let (Some(lm_str), Some(local_mtime)) = (last_modified, out_info.modified)
                && let Some(server_time) = parse_http_date(lm_str)
                && server_time <= local_mtime
            {
                if !args.quiet {
                    eprintln!(
                        "Server file is not newer than local file '{}', skipping.",
                        output_path.display()
                    );
                }
                if let Some(expected) = expected_sha256 {
                    verify_sha256_file(output_path, expected, args.quiet, dir_cache)?;
                }
                return Ok(LocalTargetAction::AlreadyComplete);
            }
            newer_forces_restart = true;
        }

        if !resume && !args.overwrite && !args.newer {
            return Err(PermanentError::FileAlreadyExists(output_path.to_path_buf()).into());
        }
    }

    if let Some(tp) = temp_path {
        if let Some(t_info) = temp_info
            && resume
            && !force_overwrite
            && t_info.is_regular
        {
            let start_byte = t_info.size;

            if args.debug {
                eprintln!(
                    "[DEBUG] Found existing temp file. Size: {start_byte}. Resume: true. New Start Byte: {start_byte}"
                );
            }
            if let Some(total) = expected_length {
                if start_byte > total {
                    if !args.quiet {
                        eprintln!(
                            "Local temp file ({}) is larger than server file ({}), skipping.",
                            HumanBytes(start_byte),
                            HumanBytes(total)
                        );
                    }
                    return Ok(LocalTargetAction::AlreadyComplete);
                }
                if start_byte >= total {
                    verify_temp_file_owner(tp, t_info, args.insecure_owner)?;
                    if !args.quiet {
                        eprintln!(
                            "Temp file '{}' already fully downloaded, finalizing...",
                            tp.display()
                        );
                    }
                    finalize_existing_temp_file(
                        tp,
                        output_path,
                        args,
                        last_modified,
                        expected_sha256,
                        dir_cache,
                    )?;
                    return Ok(LocalTargetAction::AlreadyComplete);
                }
                if !args.quiet {
                    eprintln!(
                        "Resuming temp file '{}' from byte {} ({:.1}%)",
                        tp.display(),
                        start_byte,
                        percent_f64(start_byte, total)
                    );
                    eprintln!("Remaining to download: {}", HumanBytes(total - start_byte));
                }
            } else if !args.quiet {
                eprintln!("Resuming temp file '{}' from byte {}", tp.display(), start_byte);
            }
            return Ok(LocalTargetAction::Proceed { start_byte, force_truncate: false });
        }

        if newer_forces_restart {
            return Ok(LocalTargetAction::Proceed { start_byte: 0, force_truncate: true });
        }

        if temp_info.is_some() && !resume && !force_overwrite {
            if !args.quiet {
                eprintln!(
                    "Existing temp file '{}' found, starting fresh (use --continue to resume)",
                    tp.display()
                );
            }
        } else if args.debug {
            eprintln!(
                "[DEBUG] Temp file state: Exists={}, Resume={}, Overwrite={} (ForceOverwrite={}). Start Byte: 0",
                temp_info.is_some(),
                resume,
                args.overwrite,
                force_overwrite
            );
        }

        return Ok(LocalTargetAction::Proceed { start_byte: 0, force_truncate: false });
    }

    if let Some(out_info) = output_info {
        if newer_forces_restart {
            return Ok(LocalTargetAction::Proceed { start_byte: 0, force_truncate: true });
        }
        if resume && !force_overwrite && out_info.is_regular {
            let start_byte = out_info.size;
            if let Some(total) = expected_length {
                if !args.quiet {
                    eprintln!(
                        "Resuming from byte {start_byte} ({:.1}%)",
                        percent_f64(start_byte, total)
                    );
                    eprintln!("Remaining to download: {}", HumanBytes(total - start_byte));
                }
            } else if !args.quiet {
                eprintln!("Resuming from byte {start_byte}");
            }
            return Ok(LocalTargetAction::Proceed { start_byte, force_truncate: false });
        }
    }

    Ok(LocalTargetAction::Proceed { start_byte: 0, force_truncate: false })
}

/// Stat a file through the `DirCache`, using fstatat on the pinned directory fd.
/// Rejects symlinks, directories, and block/character devices.
/// Returns None if the file does not exist.
fn stat_file_via_cache(path: &Path, cache: &mut DirCache) -> Result<Option<FileInfo>> {
    let parent = safe_parent(path);
    let filename = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Path has no filename")
    })?;

    let dir = get_cached_dir(cache, parent)?;

    match dir.symlink_metadata(filename) {
        Ok(metadata) => {
            let ft = metadata.file_type();
            if ft.is_symlink() {
                return Err(PermanentError::IsASymlink(path.to_path_buf()).into());
            }
            if ft.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::IsADirectory,
                    format!("Refusing to write to directory: '{}'", path.display()),
                )
                .into());
            }
            #[cfg(unix)]
            let uid = {
                use cap_std::fs::MetadataExt;
                if let Some(device_type) = is_block_or_char_device(metadata.mode()) {
                    return if device_type == "block" {
                        Err(PermanentError::BlockDeviceNotAllowed(path.to_path_buf()).into())
                    } else {
                        Err(PermanentError::CharDeviceNotAllowed(path.to_path_buf()).into())
                    };
                }
                metadata.uid()
            };
            let is_regular = ft.is_file();
            let size = if is_regular { metadata.len() } else { 0 };
            let modified = if is_regular {
                metadata.modified().ok().map(cap_std::time::SystemTime::into_std)
            } else {
                None
            };
            Ok(Some(FileInfo {
                size,
                modified,
                is_regular,
                #[cfg(unix)]
                uid,
            }))
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// Windows stub for post-open checks
#[cfg(not(unix))]
fn check_file_after_open(
    _file: &File,
    _path: &Path,
    _check_owner: bool,
    _insecure_owner: bool,
) -> Result<()> {
    Ok(())
}

fn check_path_before_open(path: &Path, cache: &mut DirCache) -> Result<bool> {
    let parent = safe_parent(path);
    let filename = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Path has no filename")
    })?;
    let filename_str = filename.to_str().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Filename is not valid UTF-8")
    })?;

    // PIN DIRECTORY GLOBALLY
    let dir = get_cached_dir(cache, parent)?;

    // Check metadata universally to determine if the file exists
    match dir.symlink_metadata(filename_str) {
        Ok(metadata) => {
            let ft = metadata.file_type();
            if ft.is_symlink() {
                return Err(PermanentError::IsASymlink(path.to_path_buf()).into());
            }
            if ft.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::IsADirectory,
                    format!("Refusing to write to directory: '{}'", path.display()),
                )
                .into());
            }
            // Only check for block/char devices on Unix
            #[cfg(unix)]
            {
                use cap_std::fs::MetadataExt;
                if let Some(device_type) = is_block_or_char_device(metadata.mode()) {
                    return if device_type == "block" {
                        Err(PermanentError::BlockDeviceNotAllowed(path.to_path_buf()).into())
                    } else {
                        Err(PermanentError::CharDeviceNotAllowed(path.to_path_buf()).into())
                    };
                }
            }
            Ok(true) // File exists and is safe
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        // Propagate other errors (permission denied, EIO, etc.) instead of pretending the file
        // doesn't exist — masking them led to confusing downstream "already exists" diagnostics.
        Err(e) => Err(e.into()),
    }
}

/// Normalizes a path purely lexically (no disk I/O), using only rewrites that
/// are valid under POSIX pathname resolution:
/// - `.` components, repeated slashes and trailing slashes are dropped.
/// - `/..` resolves to `/` (the root directory is its own parent).
/// - A `..` that follows a normal component is NEVER folded away. POSIX resolves
///   `link/..` through the symlink's target, so it is not lexically equal to
///   "the parent of `link`": folding it would yield a path that opens a
///   different directory than the one the user named. Such `..` components are
///   kept verbatim and left for the OS to resolve when the directory is opened.
///
/// The result is therefore always equivalent to the input when it is used to
/// open a directory. For paths starting with `..` (no anchor), the `..` is preserved.
fn normalize_path_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();

    for component in path.components() {
        match component {
            Component::Prefix(..) | Component::RootDir | Component::Normal(..) => {
                normalized.push(component);
            },
            Component::CurDir => {}, // Ignore `.`
            Component::ParentDir => {
                // Directly after the root, `..` can only resolve to the root itself
                // ("/.." is "/"), so drop it. Anywhere else keep the `..` as is:
                // the preceding component may be a symlink (see above).
                if !matches!(normalized.components().next_back(), Some(Component::RootDir)) {
                    normalized.push(component);
                }
            },
        }
    }

    // If the path was just `.` or resolved to empty, return `.`
    if normalized.as_os_str().is_empty() { PathBuf::from(".") } else { normalized }
}

/// Clear `O_NONBLOCK` on a verified open file descriptor via safe `rustix` fcntl.
#[cfg(unix)]
fn clear_nonblock_flag(file: &std::fs::File) -> std::io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    let flags = fcntl_getfl(file).map_err(std::io::Error::from)?;
    if flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(file, flags - OFlags::NONBLOCK).map_err(std::io::Error::from)?;
    }
    Ok(())
}

#[cfg(unix)]
fn file_dev_ino(file: &std::fs::File) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_dev_ino(_file: &std::fs::File) -> std::io::Result<(u64, u64)> {
    Ok((0, 0))
}

/// Get (or open and cache) the Dir handle for `parent`, keyed by its lexical
/// normalization so "./a", "a/./" and "a//" all map to one cache entry. Paths
/// containing `..` are keyed verbatim (see `normalize_path_lexically`: `..` is not
/// folded because it must be resolved by the OS, symlinks included).
fn get_cached_dir<'a>(cache: &'a mut DirCache, parent: &Path) -> std::io::Result<&'a Dir> {
    let key = normalize_path_lexically(parent);
    match cache.entry(key) {
        std::collections::hash_map::Entry::Occupied(e) => Ok(e.into_mut()),
        std::collections::hash_map::Entry::Vacant(e) => {
            let dir = Dir::open_ambient_dir(e.key(), cap_std::ambient_authority())?;
            Ok(e.insert(dir))
        },
    }
}

#[cfg(test)]
fn open_file_securely(
    path: &Path,
    args: &Args,
    start_byte: u64,
    force_truncate: bool,
    cache: &mut DirCache,
) -> Result<(std::fs::File, bool)> {
    let parent = safe_parent(path);
    let dir = get_cached_dir(cache, parent)?.try_clone()?;
    open_file_securely_in_dir(
        &dir,
        path,
        args,
        start_byte,
        force_truncate,
        args.overwrite,
        args.resume,
    )
}

fn open_file_securely_in_dir(
    dir: &Dir,
    path: &Path,
    args: &Args,
    start_byte: u64,
    force_truncate: bool,
    allow_overwrite: bool,
    allow_resume: bool,
) -> Result<(std::fs::File, bool)> {
    const MAX_ATTEMPTS: u32 = 3;
    use std::io::{Error, ErrorKind};

    let filename = path
        .file_name()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Path has no filename"))?;

    let is_append = start_byte > 0 && !force_truncate;
    let authorized_replace = allow_overwrite || allow_resume || args.newer || force_truncate;
    #[cfg(unix)]
    let file_mode = args.filemode;

    for attempt in 1.. {
        let can_retry = attempt < MAX_ATTEMPTS;

        // -- 1. Classify whatever currently sits at the destination --
        let (file_existed, existing_is_regular, existing_uid) = match dir.symlink_metadata(filename)
        {
            Ok(metadata) => {
                let ft = metadata.file_type();
                if ft.is_symlink() {
                    return Err(PermanentError::IsASymlink(path.to_path_buf()).into());
                }
                if ft.is_dir() {
                    return Err(Error::new(
                        ErrorKind::IsADirectory,
                        format!("Refusing to write to directory: '{}'", path.display()),
                    )
                    .into());
                }
                #[cfg(unix)]
                let uid = {
                    use cap_std::fs::MetadataExt;
                    // Early, user-friendly rejection only; authoritative check is post-open.
                    match is_block_or_char_device(metadata.mode()) {
                        Some("block") => {
                            return Err(
                                PermanentError::BlockDeviceNotAllowed(path.to_path_buf()).into()
                            );
                        },
                        Some(_) => {
                            return Err(
                                PermanentError::CharDeviceNotAllowed(path.to_path_buf()).into()
                            );
                        },
                        None => {},
                    }
                    metadata.uid()
                };
                #[cfg(not(unix))]
                let uid: u32 = 0;
                (true, ft.is_file(), uid)
            },
            Err(e) if e.kind() == ErrorKind::NotFound => (false, false, 0),
            Err(e) => return Err(e.into()),
        };

        // -- 2. Pick the open strategy --
        let mut opts = OpenOptions::new();
        opts.write(true);

        // State machine returning: (opened_preexisting, used_excl)
        let (opened_preexisting, used_excl) = match (
            is_append,
            file_existed,
            existing_is_regular,
            authorized_replace,
        ) {
            // Appending to an existing file.
            (true, _, _, _) => {
                opts.append(true);
                (true, false)
            },
            // Unauthorized to clobber existing target.
            (false, true, _, false) => {
                return Err(Error::new(ErrorKind::AlreadyExists, "Destination exists").into());
            },
            // Authorized to replace an existing regular file: verify owner UID
            // (unless --insecure-owner) before unlinking and recreating via O_EXCL.
            (false, true, true, true) => {
                #[cfg(unix)]
                if !args.insecure_owner {
                    let process_uid = rustix::process::getuid().as_raw();
                    if existing_uid != process_uid {
                        return Err(PermanentError::FileOwnerMismatch {
                            path: path.to_path_buf(),
                            expected_uid: process_uid,
                            actual_uid: existing_uid,
                        }
                        .into());
                    }
                }
                #[cfg(not(unix))]
                let _ = existing_uid;
                if let Err(e) = dir.remove_file(filename)
                    && e.kind() != ErrorKind::NotFound
                {
                    return Err(e.into());
                }
                opts.create_new(true);
                (false, true)
            },
            // Pre-existing non-regular file (e.g. FIFO): reject when --filemode is set
            // (permissions cannot be enforced on an existing object) or when the filename
            // was not explicitly provided via -O/--output.
            (false, true, false, true) => {
                #[cfg(unix)]
                if file_mode.is_some() {
                    return Err(Error::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "Refusing to open pre-existing non-regular file '{}' when --filemode is set",
                                path.display()
                            ),
                        )
                        .into());
                }
                if args.output.is_none() {
                    return Err(Error::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "Refusing to write to pre-existing non-regular file '{}' without explicit --output",
                                path.display()
                            ),
                        )
                        .into());
                }
                (true, false)
            },

            // Nothing exists yet: create brand-new file safely with O_EXCL.
            (false, false, _, _) => {
                opts.create_new(true);
                (false, true)
            },
        };

        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            let mut flags = libc::O_NOCTTY | libc::O_NOFOLLOW;
            if opened_preexisting {
                // Prevent openat() from blocking indefinitely on a readerless FIFO or
                // triggering blocking device open before post-open fstat validation.
                flags |= libc::O_NONBLOCK;
            }
            opts.custom_flags(flags);
            if let Some(m) = file_mode {
                opts.mode(m);
            }
        }

        // -- 3. Open and handle creation/removal races --
        let cap_file = match dir.open_with(filename, &opts) {
            Ok(file) => file,
            Err(e) => {
                let is_recoverable_race = matches!(
                    (used_excl, is_append, e.kind()),
                    (true, _, ErrorKind::AlreadyExists) | (false, false, ErrorKind::NotFound)
                );

                if is_recoverable_race && authorized_replace && can_retry {
                    continue; // Lost a race while authorized to replace: re-classify and retry.
                }
                return Err(e.into()); // Fail closed on unauthorized races, ELOOP, ENXIO, etc.
            },
        };

        let std_file = cap_file.into_std();

        // -- 4. Post-open TOCTOU verification on the real file descriptor --
        if opened_preexisting {
            // Always verify UID ownership on any preexisting open (regular file or FIFO).
            check_file_after_open(&std_file, path, true, args.insecure_owner)?;

            let ft = std_file.metadata()?.file_type();
            if ft.is_dir() {
                return Err(Error::new(
                    ErrorKind::IsADirectory,
                    format!("Refusing to write to directory: '{}'", path.display()),
                )
                .into());
            }

            // Verify that a non-regular open (e.g., FIFO) did not race against a regular file swap.
            if !is_append && !existing_is_regular && ft.is_file() {
                if !can_retry {
                    return Err(
                        PermanentError::FileAppearedDuringDownload(path.to_path_buf()).into()
                    );
                }
                continue;
            }

            #[cfg(unix)]
            clear_nonblock_flag(&std_file)?;
        }

        return Ok((std_file, file_existed));
    }

    unreachable!()
}

/// Because cap-std does not expose Linux's renameat2 (with `RENAME_NOREPLACE`), we use a hybrid
/// approach here. We extract the raw file descriptors from our cap-std handles to pass to rustix
/// on Linux/Android. For other platforms (or filesystems without `RENAME_NOREPLACE`), we use
/// cap-std's sandboxed `.hard_link()` + `.remove_file()` (or `.rename()` when overwrite is allowed).
#[cfg(test)]
fn perform_atomic_move(
    temp_path: &Path,
    target_path: &Path,
    args: &Args,
    cache: &mut DirCache,
) -> Result<PathBuf, anyhow::Error> {
    perform_atomic_move_checked(temp_path, target_path, args.overwrite, args.quiet, None, cache)
}

fn perform_atomic_move_checked(
    temp_path: &Path,
    target_path: &Path,
    allow_overwrite: bool,
    quiet: bool,
    expected_inode: Option<(u64, u64)>,
    cache: &mut DirCache,
) -> Result<PathBuf, anyhow::Error> {
    let try_move = |src: &Path, dst: &Path, cache: &mut DirCache| -> std::io::Result<()> {
        let parent_from = safe_parent(src);
        let parent_to = safe_parent(dst);
        let file_from = src.file_name().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing source filename")
        })?;
        let file_to = dst.file_name().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing destination filename")
        })?;

        let _ = get_cached_dir(cache, parent_from)?;
        let _ = get_cached_dir(cache, parent_to)?;

        let key_from = normalize_path_lexically(parent_from);
        let key_to = normalize_path_lexically(parent_to);

        let dir_from = cache.get(&key_from).expect("parent_from cached above");
        let dir_to = cache.get(&key_to).expect("parent_to cached above");

        // Verify inode continuity when moving a hash-verified or fd-validated temp file
        // so a local attacker cannot swap `file_from` between verification and rename.
        #[cfg(unix)]
        if let Some((exp_dev, exp_ino)) = expected_inode {
            use cap_std::fs::MetadataExt;
            let meta = dir_from.symlink_metadata(file_from)?;
            if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != (exp_dev, exp_ino) {
                return Err(std::io::Error::other(format!(
                    "Temp file '{}' changed identity before atomic move (TOCTOU detected)",
                    src.display()
                )));
            }
        }
        #[cfg(not(unix))]
        let _ = expected_inode;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsFd;

            use rustix::fs::RenameFlags;

            let noreplace_result = rustix::fs::renameat_with(
                dir_from.as_fd(),
                file_from,
                dir_to.as_fd(),
                file_to,
                RenameFlags::NOREPLACE,
            );

            match noreplace_result {
                Ok(()) => return Ok(()),
                Err(rustix::io::Errno::EXIST) if allow_overwrite => {
                    match rustix::fs::renameat_with(
                        dir_from.as_fd(),
                        file_from,
                        dir_to.as_fd(),
                        file_to,
                        RenameFlags::empty(),
                    ) {
                        Ok(()) => return Ok(()),
                        Err(e) => return Err(std::io::Error::from(e)),
                    }
                },
                Err(rustix::io::Errno::EXIST) => {
                    return Err(std::io::Error::from(rustix::io::Errno::EXIST));
                },
                Err(
                    rustix::io::Errno::XDEV
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::NOTSUP
                    | rustix::io::Errno::INVAL,
                ) => {},
                Err(e) => return Err(std::io::Error::from(e)),
            }
        }

        if allow_overwrite {
            dir_from.rename(file_from, dir_to, file_to)
        } else {
            match dir_from.hard_link(file_from, dir_to, file_to) {
                Ok(()) => {
                    // Best-effort unlink of the temp link; warn explicitly on failure
                    // because a lingering hard link would alias the finalized file.
                    if let Err(e) = dir_from.remove_file(file_from)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        eprintln!(
                            "Warning: Failed to remove temporary hard link '{}' after moving to '{}': {e}",
                            src.display(),
                            dst.display()
                        );
                    }
                    Ok(())
                },
                Err(e) => Err(e),
            }
        }
    };

    match try_move(temp_path, target_path, cache) {
        Ok(()) => Ok(target_path.to_path_buf()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if allow_overwrite {
                Err(e.into())
            } else {
                Err(PermanentError::FileAppearedDuringDownload(target_path.to_path_buf()).into())
            }
        },
        Err(e) if is_name_too_long(&e) => {
            let truncated = resolve_output_path(target_path)?;
            if truncated == target_path {
                return Err(PermanentError::FilenameTooLong.into());
            }
            if !quiet {
                eprintln!("Filename too long, retrying with: {}", truncated.display());
            }
            match try_move(temp_path, &truncated, cache) {
                Ok(()) => Ok(truncated),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(PermanentError::TruncatedFilenameExists(truncated).into())
                },
                Err(e) => Err(e).context("Failed to rename to truncated path"),
            }
        },
        Err(e) => Err(e).context("Failed to rename temp file"),
    }
}

/// A fully parsed and validated `range-resp` for the `bytes` unit (§14.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContentRangeResp {
    /// Offset of the first enclosed byte (`first-pos`).
    first_pos: u64,
    /// Offset of the last enclosed byte, inclusive (`last-pos`).
    last_pos: u64,
    /// Total representation length; `None` when the sender used `*`
    /// (complete length unknown, §14.4).
    complete_length: Option<u64>,
}

/// Parse an RFC 9110 §14.4 `Content-Range` header, returning the start byte
/// (`first-pos`) of the enclosed range.
///
/// Grammar (§14.4):
///
/// ```text
/// Content-Range       = range-unit SP ( range-resp / unsatisfied-range )
/// range-resp          = incl-range "/" ( complete-length / "*" )
/// incl-range          = first-pos "-" last-pos
/// unsatisfied-range   = "*/" complete-length
/// complete-length     = 1*DIGIT
/// ```
///
/// Fully-compliant behavior for the `bytes` unit:
///
/// * Range units are case-insensitive (§14.1); any unit other than `bytes`
///   fails closed (§14.4: unknown units MUST NOT be recombined).
/// * `first-pos` / `last-pos` / `complete-length` must each be exactly
///   `1*DIGIT` — no `+`, no whitespace, no separators — and must fit in a
///   `u64` (§14.1.2 requires anticipating large numerals without overflow).
/// * Semantic validity is enforced (§14.4): `last-pos >= first-pos`, and
///   `complete-length > last-pos` when the length is known.
/// * The `unsatisfied-range` form (`bytes */1234`, sent with 416) carries no
///   start position and yields `None`.
///
/// `None` means "not a valid byte-range response". Callers treat it as
/// "cannot validate" — never as a mismatch.
fn parse_content_range(header_value: &str) -> Option<u64> {
    parse_content_range_resp(header_value).map(|r| r.first_pos)
}

fn parse_content_range_resp(header_value: &str) -> Option<ContentRangeResp> {
    // OWS (SP / HTAB) around the field value itself is tolerated; the
    // Content-Range grammar admits no other whitespace.
    let value = header_value.trim_matches(|c| c == ' ' || c == '\t');

    // range-unit SP — exactly one space separates unit from range-resp.
    let (unit, range) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }

    // incl-range = first-pos "-" last-pos. The unsatisfied-range form
    // ("*/1234") has no '-' and fails here naturally — by design, it has
    // no start position.
    let (first_pos, rest) = range.split_once('-')?;
    let first_pos = parse_decimal(first_pos)?;

    let (last_pos, complete_length) = rest.split_once('/')?;
    let last_pos = parse_decimal(last_pos)?;

    // §14.4: invalid if last-pos is less than first-pos.
    if last_pos < first_pos {
        return None;
    }

    // "*" = complete length unknown when the header was generated (§14.4);
    // the complete-length check is then impossible and skipped.
    let complete_length = if complete_length == "*" {
        None
    } else {
        let len = parse_decimal(complete_length)?;
        // §14.4: invalid if complete-length <= last-pos.
        if len <= last_pos {
            return None;
        }
        Some(len)
    };

    Some(ContentRangeResp { first_pos, last_pos, complete_length })
}

/// Parse `1*DIGIT` as `u64`: pure ASCII digits only — notably rejecting the
/// leading `+` that `u64::from_str` would wrongly accept — and fail closed
/// on overflow (§14.1.2).
fn parse_decimal(s: &str) -> Option<u64> {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) { s.parse().ok() } else { None }
}

/// Check if an error is permanent (should not be retried)
fn is_permanent_error(err: &anyhow::Error) -> bool {
    let causes = collect_error_causes(err);

    // 1. Check our custom permanent errors anywhere in the chain (wrappers such as
    // ExitCodeError or ProxyRequestError may sit above PermanentError).
    for &cause in &causes {
        if let Some(pe) = cause.downcast_ref::<PermanentError>() {
            // HttpClientError and HttpRateLimited carry HTTP error statuses.
            // 5xx server errors, 429 Too Many Requests, and any response with
            // an explicit RateLimit / Retry-After wait or rate-limit problem type
            // are transient and should be retried; other 4xx errors are permanent.
            match pe {
                PermanentError::HttpClientError(code) => return *code < 500 && *code != 429,
                PermanentError::HttpRateLimited { status, wait, problem_detail } => {
                    if *status >= 500
                        || *status == 429
                        || wait.is_some()
                        || problem_detail.is_some()
                    {
                        return false;
                    }
                    return true;
                },
                _ => return true,
            }
        }
    }

    // 2. Walk the entire error chain to catch nested errors
    for &cause in &causes {
        // --- TLS / Certificate Errors ---
        // Catch explicit rustls errors
        if cause.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }

        // Platform verifiers sometimes wrap TLS errors in opaque IO errors.
        // We catch them by sniffing the error message.
        let msg = cause.to_string().to_lowercase();
        if msg.contains("invalid peer certificate")
            || msg.contains("certificate expired")
            || msg.contains("unknown issuer")
            || msg.contains("unrecognized name") // SNI error
            || msg.contains("cert is not valid")
        {
            return true;
        }

        // --- Reqwest Errors ---
        if let Some(req_err) = cause.downcast_ref::<reqwest::Error>() {
            if req_err.is_builder() {
                return true;
            }
            if let Some(status) = req_err.status() {
                // 4xx errors are permanent (except 429 Too Many Requests)
                if status.is_client_error() && status.as_u16() != 429 {
                    return true;
                }
            }
        }

        // --- IO Errors ---
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            #[cfg(unix)]
            if let Some(os_err) = io_err.raw_os_error()
                && (os_err == libc::ELOOP
                    || os_err == libc::ENOTDIR
                    || os_err == libc::EISDIR
                    || os_err == libc::ENOSYS)
            {
                return true;
            }

            if matches!(
                io_err.kind(),
                ErrorKind::InvalidInput
                    | ErrorKind::NotFound
                    | ErrorKind::PermissionDenied
                    | ErrorKind::AlreadyExists
                    | ErrorKind::ReadOnlyFilesystem
                    | ErrorKind::FileTooLarge
                    | ErrorKind::NotSeekable
                    | ErrorKind::IsADirectory
                    | ErrorKind::StorageFull
                    | ErrorKind::BrokenPipe
                    // ENAMETOOLONG: filenames are truncated proactively in
                    // download_file, so if it still surfaces (e.g. filesystem
                    // NAME_MAX < MAX_FILENAME_BYTES) retrying cannot help
                    | ErrorKind::InvalidFilename
                    | ErrorKind::QuotaExceeded /* | ErrorKind::FilesystemLoop // https://github.com/rust-lang/rust/issues/86442 */
            ) {
                return true;
            }
        }
    }

    false
}

/// Parse an HTTP-date string into a `SystemTime`.
/// Supports the three formats listed in RFC 9110 §5.6.7:
/// - IMF-fixdate (RFC 1123): "Sun, 06 Nov 1994 08:49:37 GMT"
/// - RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
/// - `asctime()`: "Sun Nov  6 08:49:37 1994"
fn parse_http_date(s: &str) -> Option<SystemTime> {
    httpdate::parse_http_date(s.trim()).ok()
}

/// Format a `SystemTime` as an HTTP-date string (RFC 1123).
fn format_http_date(time: SystemTime) -> String {
    httpdate::fmt_http_date(time)
}

/// Apply server timestamp (Last-Modified) to a local file.
/// Silently does nothing if the header is missing or unparseable.
///
/// On Unix: uses utimensat on the pinned `DirCache` fd with `AT_SYMLINK_NOFOLLOW`.
///   No file reopen — operates directly on the directory fd + filename.
/// On Windows: reopens the file via std and uses `FileTimes`.
fn apply_server_timestamp(
    path: &Path,
    last_modified: Option<&str>,
    debug: bool,
    cache: &mut DirCache,
) {
    let Some(lm_str) = last_modified else {
        if debug {
            eprintln!("[DEBUG] No Last-Modified header, not setting file timestamp");
        }
        return;
    };

    let Some(server_time) = parse_http_date(lm_str) else {
        if debug {
            eprintln!("[DEBUG] Could not parse Last-Modified header: {lm_str:?}");
        }
        return;
    };

    match set_file_mtime(path, server_time, cache) {
        Ok(()) => {
            if debug {
                eprintln!("[DEBUG] Set file modification time to: {lm_str}");
            }
        },
        Err(e) => {
            if debug {
                eprintln!("[DEBUG] Failed to set file timestamp: {e}");
            }
        },
    }
}

/// Set file mtime via utimensat using the `DirCache` dir handle + `AT_SYMLINK_NOFOLLOW`.
/// No file descriptor is opened for the file itself — purely metadata operation.
#[cfg(unix)]
fn set_file_mtime(path: &Path, server_time: SystemTime, cache: &mut DirCache) -> Result<()> {
    use std::os::fd::AsFd;

    use rustix::fs::{AtFlags, Timespec, Timestamps};

    let dur =
        server_time.duration_since(UNIX_EPOCH).context("Server timestamp is before Unix epoch")?;
    let tv_sec = TryFrom::try_from(dur.as_secs())
        .context("Server timestamp out of platform time_t range")?;
    let times = Timestamps {
        last_access: Timespec { tv_sec: 0, tv_nsec: rustix::fs::UTIME_OMIT },
        last_modification: Timespec { tv_sec, tv_nsec: dur.subsec_nanos().into() },
    };

    let parent = safe_parent(path);
    let filename = path.file_name().ok_or_else(|| anyhow::anyhow!("Path has no filename"))?;

    let dir = get_cached_dir(cache, parent)?;

    rustix::fs::utimensat(dir.as_fd(), filename, &times, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(std::io::Error::from)?;

    Ok(())
}

/// Windows fallback: reopen the file securely via DirCache and use std FileTimes.
#[cfg(not(unix))]
fn set_file_mtime(path: &Path, server_time: SystemTime, cache: &mut DirCache) -> Result<()> {
    let parent = safe_parent(path);
    let filename = path.file_name().ok_or_else(|| anyhow::anyhow!("Path has no filename"))?;

    // 1. Ensure parent directory handle is securely in the cache
    let dir = get_cached_dir(cache, parent)?;

    // 2. Setup OpenOptions for write access
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.write(true);

    // 3. Open the file SECURELY through the pinned directory handle, avoiding symlink/junction TOCTOU
    let cap_file = dir.open_with(filename, &opts)?;
    let file = cap_file.into_std();

    // 4. Apply the modified time
    let times = std::fs::FileTimes::new().set_modified(server_time);
    file.set_times(times)?;

    Ok(())
}

/// Apply mtime directly on an open file descriptor via futimens(2).
/// Called after fsync but before close — avoids reopening the file entirely.
fn set_mtime_on_fd(file: &std::fs::File, mtime: SystemTime) -> Result<()> {
    let times = std::fs::FileTimes::new().set_modified(mtime);
    file.set_times(times).map_err(|e| -> anyhow::Error { e.into() })
}

/// Generate a numbered filename to avoid collisions.
/// With `keep_extension=false`: file.ext -> file.ext.1
/// With `keep_extension=true`: file.ext -> file.1.ext
/// The result never exceeds `MAX_FILENAME_BYTES`: when appending the number would
/// push it over (the name was already truncated to the limit), the base is
/// shortened to make room. The number itself is always preserved, otherwise the
/// numbered variants would collide with each other.
fn generate_numbered_filename(path: &Path, number: u32, keep_extension: bool) -> PathBuf {
    let parent = path.parent().unwrap_or(Path::new("."));
    let filename = path.file_name().and_then(|s| s.to_str()).unwrap_or("download");

    let new_name = if keep_extension {
        if let Some(dot_pos) = filename.rfind('.')
            && dot_pos > 0
            && filename.len() - dot_pos <= MAX_EXTENSION_BYTES
        {
            let base = &filename[..dot_pos];
            let ext = &filename[dot_pos..]; // includes the dot
            format!("{base}.{number}{ext}")
        } else {
            format!("{filename}.{number}")
        }
    } else {
        format!("{filename}.{number}")
    };

    let new_name = if new_name.len() > MAX_FILENAME_BYTES {
        truncate_numbered_filename(filename, number, keep_extension)
    } else {
        new_name
    };

    parent.join(new_name)
}

/// Shorten `filename` so that it still fits within `MAX_FILENAME_BYTES` once the
/// --multiple-copies number is appended. Only the base is shortened; the number
/// and (when it stays at the end) the extension are preserved.
fn truncate_numbered_filename(filename: &str, number: u32, keep_extension: bool) -> String {
    let (base, ext) = split_filename_ext(filename);

    // Everything that must survive: the ".N" and the extension, in whichever
    // order this mode places them.
    let suffix = if keep_extension {
        format!(".{number}{ext}") // file.1.ext
    } else {
        format!("{ext}.{number}") // file.ext.1
    };

    let truncated = if suffix.len() >= MAX_FILENAME_BYTES {
        // No room left for any of the base: drop the extension and truncate the
        // whole name, keeping only the number (which is at most 10 digits, so
        // this always fits).
        let num = format!(".{number}");
        let max_base_bytes = MAX_FILENAME_BYTES.saturating_sub(num.len());
        format!("{}{}", truncate_str_to_byte_limit(filename, max_base_bytes), num)
    } else {
        let max_base_bytes = MAX_FILENAME_BYTES - suffix.len();
        format!("{}{}", truncate_str_to_byte_limit(base, max_base_bytes), suffix)
    };

    resanitize_after_truncation(truncated)
}

/// Resolve a unique output path, handling --multiple-copies numbering.
/// Returns the path to use and whether it was renamed.
fn resolve_unique_output_path(
    output_path: &Path,
    args: &Args,
    used_filenames: &mut HashMap<PathBuf, u32>,
    dir_cache: &mut DirCache,
) -> Result<(PathBuf, bool)> {
    let canonical_key = output_path.to_path_buf();

    if args.multiple_copies {
        // Check if this filename was already used in this execution
        if let Some(counter) = used_filenames.get_mut(&canonical_key) {
            // Already used, find the next available numbered variant (numbering
            // past any existing files, directories, symlinks, or devices)
            loop {
                let numbered =
                    generate_numbered_filename(output_path, *counter, args.keep_extension);
                if !path_exists_via_cache(&numbered, dir_cache)? {
                    *counter += 1;
                    return Ok((numbered, true));
                }
                *counter += 1;
            }
        }

        // First use of this filename in this execution
        // Check if it already exists on disk (including as a directory or symlink)
        if path_exists_via_cache(output_path, dir_cache)?
            && !args.overwrite
            && !args.resume
            && !args.newer
        {
            let mut counter = 1u32;
            loop {
                let numbered =
                    generate_numbered_filename(output_path, counter, args.keep_extension);
                if !path_exists_via_cache(&numbered, dir_cache)? {
                    used_filenames.insert(canonical_key, counter + 1);
                    return Ok((numbered, true));
                }
                counter += 1;
            }
        }

        // File doesn't exist yet or overwrite/resume/newer is set, use as-is
        used_filenames.insert(canonical_key, 1);
        Ok((output_path.to_path_buf(), false))
    } else {
        // No --multiple-copies: just track usage
        if used_filenames.contains_key(&canonical_key) {
            return Err(PermanentError::FileAlreadyExists(output_path.to_path_buf()).into());
        }
        used_filenames.insert(canonical_key, 1);
        Ok((output_path.to_path_buf(), false))
    }
}

/// Check whether any filesystem entry (regular file, directory, symlink, FIFO,
/// or device node) exists at `path` through the pinned `DirCache` handle.
/// Unlike `stat_file_via_cache`, this does not error on directories, symlinks,
/// or devices so `--multiple-copies` can number past them.
fn path_exists_via_cache(path: &Path, cache: &mut DirCache) -> std::io::Result<bool> {
    let parent = safe_parent(path);
    let filename = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Path has no filename")
    })?;

    let dir = get_cached_dir(cache, parent)?;

    match dir.symlink_metadata(filename) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Evaluate a simplified jq-like path expression against a `serde_json::Value`.
/// Supports: `.field`, `.field[]`, `.field[].subfield`, `.field[N]`, chained paths.
/// Returns a list of matching leaf values as strings.
fn json_path_extract(value: &serde_json::Value, path: &str) -> Result<Vec<String>> {
    let path = path.trim();
    if path.is_empty() || path == "." {
        return match value {
            serde_json::Value::String(s) => Ok(vec![s.clone()]),
            other => Ok(vec![other.to_string()]),
        };
    }

    // Parse the path into segments
    let segments = parse_jq_path(path)?;
    let mut results = Vec::new();
    collect_values(value, &segments, &mut results);
    Ok(results)
}

#[derive(Debug)]
enum JqSegment {
    Field(String),
    ArrayIter,         // []
    ArrayIndex(usize), // [N]
}

fn parse_quoted_jq_string(input: &str) -> Result<(String, &str)> {
    let mut chars = input.char_indices();
    let Some((_, '"')) = chars.next() else {
        return Err(PermanentError::JsonPathError(
            "Expected '\"' at start of quoted key".to_string(),
        )
        .into());
    };

    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            let json_literal = &input[..=idx];
            let parsed: String = serde_json::from_str(json_literal).map_err(|e| {
                PermanentError::JsonPathError(format!(
                    "Invalid quoted string {json_literal} in JSON path: {e}"
                ))
            })?;
            return Ok((parsed, &input[idx + 1..]));
        }
    }

    Err(PermanentError::JsonPathError(format!(
        "Unterminated quoted string in path expression: {input}"
    ))
    .into())
}

/// Parse a jq-like path into segments.
///
/// Examples:
/// ```text
/// ".assets[].browser_download_url" -> [Field("assets"), ArrayIter, Field("browser_download_url")]
/// ".digest"                        -> [Field("digest")]
/// ".data[0].url"                   -> [Field("data"), ArrayIndex(0), Field("url")]
/// ```
fn parse_jq_path(path: &str) -> Result<Vec<JqSegment>> {
    let mut s = path.trim();
    if s.is_empty() || s == "." {
        return Err(PermanentError::JsonPathError("Empty path expression".to_string()).into());
    }

    let mut segments = Vec::new();

    // Consume an optional leading '.'
    if let Some(rest) = s.strip_prefix('.') {
        s = rest;
    }

    while !s.is_empty() {
        // Allow pipe separator: ` | .foo` or ` | foo`
        let trimmed_start = s.trim_start();
        if let Some(after_pipe) = trimmed_start.strip_prefix('|') {
            s = after_pipe.trim_start();
            if let Some(after_dot) = s.strip_prefix('.') {
                s = after_dot;
            }
            if s.is_empty() {
                return Err(PermanentError::JsonPathError(
                    "Trailing '|' in path expression".to_string(),
                )
                .into());
            }
            continue;
        }

        if let Some(after_dot) = s.strip_prefix('.') {
            s = after_dot;
            if s.is_empty() {
                return Err(PermanentError::JsonPathError(
                    "Trailing '.' in path expression".to_string(),
                )
                .into());
            }
        }

        if s.starts_with('"') {
            // Quoted field name: ."field.with.dots or spaces"
            let (parsed_key, rest) = parse_quoted_jq_string(s)?;
            segments.push(JqSegment::Field(parsed_key));
            s = rest;
        } else if let Some(after_bracket) = s.strip_prefix('[') {
            let after_ws = after_bracket.trim_start();
            if let Some(rest_after_empty) = after_ws.strip_prefix(']') {
                segments.push(JqSegment::ArrayIter);
                s = rest_after_empty;
            } else if after_ws.starts_with('"') {
                // Bracket-quoted field name: ["field.with.dots or spaces"]
                let (parsed_key, rest_after_str) = parse_quoted_jq_string(after_ws)?;
                let rest_after_ws = rest_after_str.trim_start();
                let Some(after_close) = rest_after_ws.strip_prefix(']') else {
                    return Err(PermanentError::JsonPathError(
                        "Expected closing ']' after quoted key".to_string(),
                    )
                    .into());
                };
                segments.push(JqSegment::Field(parsed_key));
                s = after_close;
            } else {
                // Array index: [N] (no internal spaces inside digits)
                let Some(close_pos) = after_bracket.find(']') else {
                    return Err(PermanentError::JsonPathError(format!(
                        "Unclosed bracket in path expression: [{after_bracket}"
                    ))
                    .into());
                };
                let idx_str = after_bracket[..close_pos].trim();
                if idx_str.is_empty() || !idx_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PermanentError::JsonPathError(format!(
                        "Invalid array index: [{idx_str}]"
                    ))
                    .into());
                }
                let idx = idx_str.parse::<usize>().map_err(|_| {
                    PermanentError::JsonPathError(format!("Array index overflow: [{idx_str}]"))
                })?;
                segments.push(JqSegment::ArrayIndex(idx));
                s = &after_bracket[close_pos + 1..];
            }
        } else {
            // Bare identifier up to '.', '[', '|', or whitespace
            let end = s
                .find(|c: char| c == '.' || c == '[' || c == '|' || c.is_whitespace())
                .unwrap_or(s.len());
            if end == 0 {
                return Err(
                    PermanentError::JsonPathError(format!("Unexpected token at '{s}'")).into()
                );
            }
            let ident = &s[..end];
            if ident.contains('"') || ident.contains(']') {
                return Err(PermanentError::JsonPathError(format!(
                    "Invalid character in field name '{ident}'"
                ))
                .into());
            }
            segments.push(JqSegment::Field(ident.to_string()));
            s = &s[end..];

            // Only allow whitespace if followed by '|' or end of string
            let ws_trimmed = s.trim_start();
            if ws_trimmed.len() < s.len() && !ws_trimmed.is_empty() && !ws_trimmed.starts_with('|')
            {
                return Err(PermanentError::JsonPathError(format!(
                    "Unexpected whitespace in field path before '{ws_trimmed}' (use quotes for keys with spaces)"
                ))
                .into());
            }
            s = ws_trimmed;
        }
    }

    if segments.is_empty() {
        return Err(PermanentError::JsonPathError("Empty path expression".to_string()).into());
    }

    Ok(segments)
}

/// Recursively collect string values matching the segment path.
///
/// Missing fields and JSON nulls produce an empty-string sentinel rather than being
/// silently skipped. This is required so that parallel extractions of different
/// fields from the same array (e.g. `.assets[].url`, `.assets[].digest`,
/// `.assets[].name`) stay positionally aligned — otherwise a hash extracted from
/// one entry could be verified against the bytes of another entry, which is a
/// security issue with `--json-verify-hash`.
fn collect_values(value: &serde_json::Value, segments: &[JqSegment], results: &mut Vec<String>) {
    if segments.is_empty() {
        match value {
            serde_json::Value::String(s) => results.push(s.clone()),
            serde_json::Value::Number(n) => results.push(n.to_string()),
            serde_json::Value::Bool(b) => results.push(b.to_string()),
            // Null, Object, or Array at leaf -> empty-string sentinel
            serde_json::Value::Null
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_) => results.push(String::new()),
        }
        return;
    }

    match &segments[0] {
        JqSegment::Field(name) => match value {
            serde_json::Value::Object(map) => match map.get(name) {
                Some(child) => collect_values(child, &segments[1..], results),
                None => results.push(String::new()),
            },
            // Non-object (including Null) -> sentinel to preserve positional alignment
            _ => results.push(String::new()),
        },
        JqSegment::ArrayIter => match value {
            serde_json::Value::Array(arr) => {
                for item in arr {
                    collect_values(item, &segments[1..], results);
                }
            },
            // If an expected array is null/non-array inside a parent iteration,
            // push a sentinel when further segments remain so sibling paths stay aligned.
            _ => {
                if !segments[1..].is_empty() {
                    results.push(String::new());
                }
            },
        },
        JqSegment::ArrayIndex(idx) => match value {
            serde_json::Value::Array(arr) => match arr.get(*idx) {
                Some(item) => collect_values(item, &segments[1..], results),
                None => results.push(String::new()),
            },
            // Non-array (including Null) -> sentinel to preserve positional alignment
            _ => results.push(String::new()),
        },
    }
}

/// Parse a digest field like "sha256:3f79a2a5..." into (algorithm, `hex_hash`).
fn parse_digest_field(digest: &str) -> Option<(&str, &str)> {
    let digest = digest.trim();
    if let Some(colon_pos) = digest.find(':') {
        let algo = &digest[..colon_pos];
        let hash = &digest[colon_pos + 1..];
        if !hash.is_empty() {
            return Some((algo, hash));
        }
    }
    // If no colon, treat entire string as a bare SHA256 hex hash (if it looks like one)
    if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(("sha256", digest));
    }
    None
}

/// Compute SHA256 hex digest directly from an already-open regular file descriptor.
fn sha256_fd(file: &mut std::fs::File) -> Result<String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| with_exit_code(EXIT_FILE_READ, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| with_exit_code(EXIT_FILE_READ, e))?;
        if n == 0 {
            break;
        }
        sha2::Digest::update(&mut hasher, &buf[..n]);
    }
    let hash = hasher.finalize();
    Ok(hash.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    }))
}

/// Compute SHA256 hex digest of a file.
/// Uses `DirCache` for TOCTOU-safe reopening on Linux.
fn sha256_file(path: &Path, cache: &mut DirCache) -> Result<String> {
    let mut file = open_for_read(path, cache).map_err(|e| {
        with_exit_code(
            EXIT_FILE_READ,
            anyhow::Error::from(e).context("Failed to open file for hash verification"),
        )
    })?;
    sha256_fd(&mut file)
}

/// Open a regular file read-only through a pinned `Dir` handle with `O_NOFOLLOW | O_NOCTTY | O_NONBLOCK`.
/// Rejects non-regular files (FIFOs, devices, directories, sockets) via post-open `fstat`
/// and clears `O_NONBLOCK` before returning.
fn open_for_read_in_dir(dir: &Dir, filename: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let std_file = dir.open_with(filename, &opts)?.into_std();
    if !std_file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "Refusing to read non-regular file for hash verification",
        ));
    }
    #[cfg(unix)]
    clear_nonblock_flag(&std_file)?;
    Ok(std_file)
}

/// Open a file read-only using the `DirCache` for TOCTOU safety.
/// Unified across all operating systems using cap-std.
fn open_for_read(path: &Path, cache: &mut DirCache) -> std::io::Result<std::fs::File> {
    let parent = safe_parent(path);
    let filename = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Path has no filename")
    })?;

    let dir = get_cached_dir(cache, parent)?;
    open_for_read_in_dir(dir, filename)
}

/// Verify SHA256 of an open file descriptor against an expected hex hash.
fn verify_sha256_fd(
    file: &mut std::fs::File,
    display_path: &Path,
    expected_hex: &str,
    quiet: bool,
) -> Result<()> {
    if !quiet {
        eprintln!("Verifying SHA256 for '{}'...", display_path.display());
    }
    let actual_hash = sha256_fd(file)?;
    let expected_lower = expected_hex.to_lowercase();
    if actual_hash != expected_lower {
        return Err(PermanentError::JsonHashMismatch {
            file: display_path.display().to_string(),
            expected: expected_lower,
            actual: actual_hash,
        }
        .into());
    }
    if !quiet {
        eprintln!("SHA256 OK: {} {}", actual_hash, display_path.display());
    }
    Ok(())
}

/// Offload SHA256 verification of an already-open file descriptor to `spawn_blocking`
/// so hashing large files never stalls Tokio's `current_thread` executor.
async fn verify_sha256_fd_async(
    mut file: std::fs::File,
    display_path: &Path,
    expected_hex: &str,
    quiet: bool,
) -> Result<std::fs::File> {
    let path_owned = display_path.to_path_buf();
    let expected_owned = expected_hex.to_string();
    tokio::task::spawn_blocking(move || {
        verify_sha256_fd(&mut file, &path_owned, &expected_owned, quiet)?;
        Ok(file)
    })
    .await
    .map_err(|e| anyhow::anyhow!("SHA256 verification task failed: {e}"))?
}

/// Offload SHA256 verification of a path (via pinned `Dir::try_clone`) to `spawn_blocking`.
async fn verify_sha256_file_async(
    path: &Path,
    expected_hex: &str,
    quiet: bool,
    cache: &mut DirCache,
) -> Result<()> {
    let parent = safe_parent(path);
    let filename = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "Path has no filename"))?
        .to_os_string();
    let dir = get_cached_dir(cache, parent)
        .and_then(Dir::try_clone)
        .map_err(|e| with_exit_code(EXIT_FILE_READ, e))?;
    let path_owned = path.to_path_buf();
    let expected_owned = expected_hex.to_string();
    tokio::task::spawn_blocking(move || {
        let mut file = open_for_read_in_dir(&dir, &filename).map_err(|e| {
            with_exit_code(
                EXIT_FILE_READ,
                anyhow::Error::from(e).context("Failed to open file for hash verification"),
            )
        })?;
        verify_sha256_fd(&mut file, &path_owned, &expected_owned, quiet)
    })
    .await
    .map_err(|e| anyhow::anyhow!("SHA256 verification task failed: {e}"))?
}

/// Verify SHA256 of a file against an expected hex hash.
/// Returns Ok(()) on match, `PermanentError::JsonHashMismatch` on mismatch.
fn verify_sha256_file(
    path: &Path,
    expected_hex: &str,
    quiet: bool,
    cache: &mut DirCache,
) -> Result<()> {
    if !quiet {
        eprintln!("Verifying SHA256 for '{}'...", path.display());
    }
    let actual_hash = sha256_file(path, cache)?;
    let expected_lower = expected_hex.to_lowercase();
    if actual_hash != expected_lower {
        return Err(PermanentError::JsonHashMismatch {
            file: path.display().to_string(),
            expected: expected_lower,
            actual: actual_hash,
        }
        .into());
    }
    if !quiet {
        eprintln!("SHA256 OK: {} {}", actual_hash, path.display());
    }
    Ok(())
}

/// Open an existing completed temp file safely on a single fd (`O_NOFOLLOW | O_NOCTTY | O_NONBLOCK`),
/// verify regular-file type and UID ownership on that fd, optionally verify SHA-256 and apply
/// server timestamps on the same fd, then atomically move it to `output_path` with inode
/// continuity verification.
fn finalize_existing_temp_file(
    temp_path: &Path,
    output_path: &Path,
    args: &Args,
    last_modified: Option<&str>,
    expected_sha256: Option<&str>,
    dir_cache: &mut DirCache,
) -> Result<()> {
    let parent = safe_parent(temp_path);
    let filename = temp_path
        .file_name()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "Path has no filename"))?;
    let dir = get_cached_dir(dir_cache, parent)?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(not(unix))]
    if args.server_timestamps {
        opts.write(true);
    }
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let mut std_file = dir.open_with(filename, &opts)?.into_std();
    check_file_after_open(&std_file, temp_path, true, args.insecure_owner)?;
    if !std_file.metadata()?.file_type().is_file() {
        bail!("Refusing to finalize non-regular temp file: '{}'", temp_path.display());
    }
    #[cfg(unix)]
    clear_nonblock_flag(&std_file)?;

    let dev_ino = file_dev_ino(&std_file)?;

    if let Some(expected) = expected_sha256 {
        verify_sha256_fd(&mut std_file, temp_path, expected, args.quiet)?;
    }
    if args.server_timestamps
        && let Some(lm_str) = last_modified
        && let Some(server_time) = parse_http_date(lm_str)
        && let Err(e) = set_mtime_on_fd(&std_file, server_time)
        && args.debug
    {
        eprintln!("[DEBUG] futimens on temp file failed: {e}");
    }
    drop(std_file);

    perform_atomic_move_checked(
        temp_path,
        output_path,
        args.overwrite,
        args.quiet,
        Some(dev_ino),
        dir_cache,
    )?;
    Ok(())
}

/// Async wrapper offloading fd-bound verification/finalization of a completed temp file
/// to `spawn_blocking` so hashing does not stall Tokio's `current_thread` executor.
async fn finalize_existing_temp_file_async(
    temp_path: &Path,
    output_path: &Path,
    args: &Args,
    last_modified: Option<&str>,
    expected_sha256: Option<&str>,
    dir_cache: &mut DirCache,
) -> Result<()> {
    let parent = safe_parent(temp_path);
    let filename = temp_path
        .file_name()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "Path has no filename"))?
        .to_os_string();
    let dir = get_cached_dir(dir_cache, parent)
        .and_then(Dir::try_clone)
        .map_err(|e| with_exit_code(EXIT_FILE_READ, e))?;

    let tp = temp_path.to_path_buf();
    let insecure_owner = args.insecure_owner;
    let quiet = args.quiet;
    let debug = args.debug;
    let server_timestamps = args.server_timestamps;
    let lm_owned = last_modified.map(str::to_string);
    let sha_owned = expected_sha256.map(str::to_string);

    let dev_ino = tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(not(unix))]
        if server_timestamps {
            opts.write(true);
        }
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }

        let mut std_file = dir.open_with(&filename, &opts)?.into_std();
        check_file_after_open(&std_file, &tp, true, insecure_owner)?;
        if !std_file.metadata()?.file_type().is_file() {
            bail!("Refusing to finalize non-regular temp file: '{}'", tp.display());
        }
        #[cfg(unix)]
        clear_nonblock_flag(&std_file)?;

        let dev_ino = file_dev_ino(&std_file)?;
        if let Some(ref expected) = sha_owned {
            verify_sha256_fd(&mut std_file, &tp, expected, quiet)?;
        }
        if server_timestamps
            && let Some(ref lm_str) = lm_owned
            && let Some(server_time) = parse_http_date(lm_str)
            && let Err(e) = set_mtime_on_fd(&std_file, server_time)
            && debug
        {
            eprintln!("[DEBUG] futimens on temp file failed: {e}");
        }
        Ok(dev_ino)
    })
    .await
    .map_err(|e| anyhow::anyhow!("Temp finalization task failed: {e}"))??;

    perform_atomic_move_checked(
        temp_path,
        output_path,
        args.overwrite,
        args.quiet,
        Some(dev_ino),
        dir_cache,
    )?;
    Ok(())
}

/// Represents a single download entry extracted from JSON.
#[derive(Debug)]
struct JsonDownloadEntry {
    url: String,
    name: Option<String>,
    hash: Option<String>, // raw digest field value
    size: Option<u64>,
}

/// Fetch JSON body from a URL, following any GET-stage 3xx redirects through the
/// shared redirect policy, HSTS, DNS pinning, and credential-scope checks.
async fn fetch_json_body(
    mut resolved: ResolvedTarget,
    args: &Args,
    ctx: &mut DownloadContext,
    cred_scope: Option<&CredentialScope>,
) -> Result<String> {
    let mut current_client = resolved.client;
    let mut current_url = resolved.final_url;
    let mut prefetched_get = resolved.prefetched_get.take();
    let mut redirect_scope = resolved.redirect_scope.take();
    let mut redirect_count = resolved.redirect_count;
    let mut current_send_auth = resolved.same_host;

    let response = loop {
        if let Some(resp) = prefetched_get.take() {
            break resp;
        }

        ctx.rl_tracker.wait_before_request(&current_url, &Method::GET, args).await;

        let request = apply_request_auth(
            apply_http_version(current_client.get(current_url.clone()), args),
            args,
            &current_url,
            ctx.netrc.as_deref(),
            current_send_auth,
            false,
        );

        let resp = send_with_timeout(
            request,
            args.timeout,
            is_env_proxy_configured(&current_url, args),
            "Failed to send GET request for JSON",
        )
        .await?;
        let status = resp.status();

        if status.is_redirection() {
            ctx.rl_tracker.record_response(
                &current_url,
                &Method::GET,
                status,
                resp.headers(),
                args,
            );
            ctx.update_hsts(&current_url, resp.headers(), args);
            let location_opt = resp.headers().get(LOCATION).cloned();
            drain_small_body(resp, 16 * 1024, args.timeout).await;
            let Some(location) = location_opt else {
                return Err(PermanentError::RedirectWithoutLocation(status.as_u16()).into());
            };
            let location_str = location.to_str().context("Invalid Location header")?;
            let mut next_url =
                current_url.join(location_str).context("Failed to resolve redirect URL")?;
            validate_redirect(
                args,
                status.as_u16(),
                &current_url,
                &next_url,
                redirect_scope.as_ref(),
                redirect_count,
            )?;
            redirect_count += 1;
            ctx.try_hsts_upgrade(&mut next_url, args)?;
            validate_url(&next_url, args.allow_http, args.debug_secrets)?;
            ctx.enforce_hsts_tls_policy(&next_url, args)?;
            if args.http3 && next_url.scheme() != "https" {
                return Err(PermanentError::InvalidArguments(
                    "--http3 requires an https:// URL".to_string(),
                )
                .into());
            }
            if let Some(ref mut scope) = redirect_scope {
                scope.ratchet_https(&next_url);
            }
            if args.verbose {
                eprintln!(
                    "   Redirecting GET to: {}",
                    terminal_safe(&redact_url(&next_url, args.debug_secrets))
                );
            }
            current_client = get_or_build_client_for_url(
                &next_url,
                args,
                &ctx.client_cache,
                ctx.tls_config.as_deref(),
            )
            .await?;
            current_send_auth = cred_scope.is_some_and(|scope| scope.allows(&next_url));
            current_url = next_url;
            continue;
        }

        if !status.is_success() {
            return Err(handle_error_response(
                resp,
                &current_url,
                &Method::GET,
                args,
                &mut ctx.rl_tracker,
            )
            .await);
        }

        ctx.rl_tracker.record_response(&current_url, &Method::GET, status, resp.headers(), args);
        ctx.update_hsts(&current_url, resp.headers(), args);
        break resp;
    };

    let content_type =
        response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");

    let media_type = content_type.split(';').next().unwrap_or("").trim().to_lowercase();
    if media_type != "application/json" {
        return Err(PermanentError::JsonContentTypeExpected(content_type.to_string()).into());
    }

    let limit = args.max_size.map_or(MAX_JSON_BODY_BYTES, |m| m.min(MAX_JSON_BODY_BYTES));
    if let Some(len) = response.content_length()
        && len > limit
    {
        return Err(PermanentError::FileSizeExceedsLimit {
            size: len,
            max: limit,
            url: redact_url(&current_url, args.debug_secrets).into_owned(),
        }
        .into());
    }

    let mut body_bytes: Vec<u8> = Vec::new();
    let mut stream = response.bytes_stream();
    let sleep_timer = tokio::time::sleep(Duration::from_secs(args.timeout));
    tokio::pin!(sleep_timer);
    let slow_drip_rule = args.min_speed;
    let slow_drip_timer =
        tokio::time::sleep(slow_drip_rule.map_or(Duration::from_secs(1), |r| r.window));
    tokio::pin!(slow_drip_timer);
    let mut window_bytes: u64 = 0;

    loop {
        let chunk_opt = tokio::select! {
            biased;
            () = &mut sleep_timer => {
                return Err(ReadTimeout::Stalled { secs: args.timeout }.into());
            },
            () = &mut slow_drip_timer, if slow_drip_rule.is_some() => {
                let rule = slow_drip_rule.expect("slow_drip_rule checked by select guard");
                return Err(ReadTimeout::SlowDrip {
                    received: window_bytes,
                    required: rule.min_bytes,
                    window: rule.window,
                }
                .into());
            },
            res = stream.next() => res,
        };

        match chunk_opt {
            Some(Ok(chunk)) => {
                let chunk_len = chunk.len() as u64;
                if (body_bytes.len() as u64).saturating_add(chunk_len) > limit {
                    return Err(PermanentError::DownloadExceedsLimit { max: limit }.into());
                }
                body_bytes.extend_from_slice(&chunk);

                let now = Instant::now();
                sleep_timer
                    .as_mut()
                    .reset(checked_deadline(now, Duration::from_secs(args.timeout)));
                if let Some(rule) = slow_drip_rule {
                    window_bytes = window_bytes.saturating_add(chunk_len);
                    if window_bytes >= rule.min_bytes {
                        window_bytes = 0;
                        slow_drip_timer.as_mut().reset(checked_deadline(now, rule.window));
                    }
                }
            },
            Some(Err(e)) => {
                return Err(anyhow::Error::from(e).context("Failed to read JSON response body"));
            },
            None => break,
        }
    }

    let body = String::from_utf8(body_bytes).map_err(|e| {
        PermanentError::json_parse(
            format!("Response body is not valid UTF-8 ({e})"),
            Some(Box::new(e)),
        )
    })?;
    Ok(body)
}

/// Process JSON mode: parse JSON, extract entries, download each, optionally verify hashes.
async fn process_json_downloads(
    resolved: ResolvedTarget,
    args: &Arc<Args>,
    ctx: &mut DownloadContext,
    cred_scope: Option<&CredentialScope>,
) -> Result<()> {
    let json_url_field = args.json_url_field.as_ref().expect("--json-url-field required");

    if args.verbose {
        eprintln!(
            "Fetching JSON from: {}",
            terminal_safe(&redact_url(&resolved.final_url, args.debug_secrets))
        );
    }
    let body = fetch_json_body(resolved, args, ctx, cred_scope).await?;

    if args.debug {
        eprintln!("[DEBUG] JSON response body length: {} bytes", body.len());
    }

    let json_value: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| PermanentError::json_parse(e.to_string(), Some(Box::new(e))))?;
    drop(body);

    let urls = json_path_extract(&json_value, json_url_field)?;
    if urls.len() > MAX_JSON_ENTRIES {
        return Err(PermanentError::InvalidArguments(format!(
            "JSON manifest extracted {} entries, exceeding safety limit of {MAX_JSON_ENTRIES}",
            urls.len()
        ))
        .into());
    }
    if args.debug {
        eprintln!("[DEBUG] Extracted {} URL(s) from JSON path '{}':", urls.len(), json_url_field);
        for (i, u) in urls.iter().enumerate() {
            eprintln!(
                "[DEBUG]   [{}] {}",
                i,
                terminal_safe(&redact_url_str(u, args.debug_secrets))
            );
        }
    }

    let hashes: Option<Vec<String>> = if let Some(ref hash_field) = args.json_hash_field {
        let h = json_path_extract(&json_value, hash_field)?;
        if args.debug {
            eprintln!("[DEBUG] Extracted {} hash(es) from JSON path '{}':", h.len(), hash_field);
            for (i, hv) in h.iter().enumerate() {
                eprintln!("[DEBUG]   [{}] {}", i, terminal_safe(hv));
            }
        }
        if h.len() != urls.len() {
            return Err(PermanentError::JsonUrlHashCountMismatch {
                urls: urls.len(),
                hashes: h.len(),
            }
            .into());
        }
        Some(h)
    } else {
        None
    };

    let names: Option<Vec<String>> = if let Some(ref name_field) = args.json_name_field {
        let n = json_path_extract(&json_value, name_field)?;
        if args.debug {
            eprintln!("[DEBUG] Extracted {} name(s) from JSON path '{}':", n.len(), name_field);
            for (i, nv) in n.iter().enumerate() {
                eprintln!("[DEBUG]   [{}] {}", i, terminal_safe(nv));
            }
        }
        if n.len() != urls.len() {
            return Err(PermanentError::JsonUrlNameCountMismatch {
                urls: urls.len(),
                names: n.len(),
            }
            .into());
        }
        Some(n)
    } else {
        None
    };

    let sizes: Option<Vec<Option<u64>>> = if let Some(ref size_field) = args.json_size_field {
        let s_vals = json_path_extract(&json_value, size_field)?;
        if args.debug {
            eprintln!(
                "[DEBUG] Extracted {} size(s) from JSON path '{}':",
                s_vals.len(),
                size_field
            );
            for (i, sv) in s_vals.iter().enumerate() {
                eprintln!("[DEBUG]   [{}] {}", i, terminal_safe(sv));
            }
        }
        if s_vals.len() != urls.len() {
            return Err(PermanentError::JsonUrlSizeCountMismatch {
                urls: urls.len(),
                sizes: s_vals.len(),
            }
            .into());
        }
        let parsed_sizes: Vec<Option<u64>> = s_vals
            .into_iter()
            .map(|s| {
                let trimmed = s.trim().trim_matches('"');
                trimmed.parse::<u64>().ok()
            })
            .collect();
        Some(parsed_sizes)
    } else {
        None
    };

    drop(json_value);

    let mut names_iter = names.map(IntoIterator::into_iter);
    let mut hashes_iter = hashes.map(IntoIterator::into_iter);
    let mut sizes_iter = sizes.map(IntoIterator::into_iter);
    let mut entries: Vec<JsonDownloadEntry> = Vec::with_capacity(urls.len());
    for url_str in urls {
        entries.push(JsonDownloadEntry {
            url: url_str,
            name: names_iter.as_mut().and_then(Iterator::next),
            hash: hashes_iter.as_mut().and_then(Iterator::next),
            size: sizes_iter.as_mut().and_then(Iterator::next).flatten(),
        });
    }

    if let Some(ref filter_pattern) = args.json_filter {
        let re = Regex::new(filter_pattern).map_err(|e| {
            PermanentError::InvalidArguments(format!(
                "Invalid --json-filter regex '{filter_pattern}': {e}"
            ))
        })?;

        let before_count = entries.len();
        entries.retain(|e| re.is_match(&e.url));
        if args.debug {
            eprintln!(
                "[DEBUG] --json-filter '{}': {} -> {} entries",
                filter_pattern,
                before_count,
                entries.len()
            );
        }
    }

    let before_sentinel_drop = entries.len();
    entries.retain(|e| !e.url.is_empty());
    if args.debug && entries.len() != before_sentinel_drop {
        eprintln!(
            "[DEBUG] Dropped {} entries with null/missing URL",
            before_sentinel_drop - entries.len()
        );
    }

    if entries.is_empty() {
        return Err(PermanentError::JsonNoUrlsExtracted.into());
    }

    if !args.quiet {
        eprintln!("JSON: {} file(s) to download:", entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let display_name = entry.name.as_deref().unwrap_or("(from URL)");
            eprintln!(
                "  [{}] {} ({})",
                i + 1,
                terminal_safe(display_name),
                terminal_safe(&redact_url_str(&entry.url, args.debug_secrets))
            );
            if let Some(s) = entry.size {
                eprintln!("      size: {} ({} bytes)", HumanBytes(s), s);
            }
            if let Some(ref hash) = entry.hash {
                eprintln!("      hash: {}", terminal_safe(hash));
            }
        }
    }

    let total = entries.len();
    let mut failed_count: usize = 0;
    let mut first_exit_code: Option<u8> = None;
    let mut jobs: Vec<DownloadJob> = Vec::with_capacity(total);

    for entry in &entries {
        let display_url = redact_url_str(&entry.url, args.debug_secrets);
        let url = match Url::parse(&entry.url) {
            Ok(u) => u,
            Err(e) => {
                let _ = first_exit_code.get_or_insert(EXIT_CLI_OR_CONFIG);
                eprintln!("Error parsing URL '{}': {}", terminal_safe(&display_url), e);
                failed_count += 1;
                continue;
            },
        };

        let output_override =
            entry.name.as_deref().filter(|name| !name.is_empty()).map(sanitize_filename);

        let parsed_sha256: Option<String> = if args.json_verify_hash {
            let digest_opt = entry.hash.as_deref().filter(|s| !s.is_empty());
            if let Some(digest_str) = digest_opt {
                if let Some((algo, hex_hash)) = parse_digest_field(digest_str) {
                    if !algo.eq_ignore_ascii_case("sha256") {
                        let _ = first_exit_code.get_or_insert(EXIT_CHECKSUM);
                        eprintln!(
                            "Failed: {}",
                            PermanentError::JsonHashUnsupportedAlgo(algo.to_string())
                        );
                        failed_count += 1;
                        continue;
                    }
                    if hex_hash.len() != 64 || !hex_hash.chars().all(|c| c.is_ascii_hexdigit()) {
                        let _ = first_exit_code.get_or_insert(EXIT_CHECKSUM);
                        eprintln!(
                            "Failed: {}",
                            PermanentError::JsonHashInvalidFormat {
                                url: display_url.into_owned(),
                                digest: digest_str.to_string(),
                            }
                        );
                        failed_count += 1;
                        continue;
                    }
                    Some(hex_hash.to_lowercase())
                } else {
                    let _ = first_exit_code.get_or_insert(EXIT_CHECKSUM);
                    eprintln!(
                        "Failed: {}",
                        PermanentError::JsonHashInvalidFormat {
                            url: display_url.into_owned(),
                            digest: digest_str.to_string(),
                        }
                    );
                    failed_count += 1;
                    continue;
                }
            } else {
                let _ = first_exit_code.get_or_insert(EXIT_CHECKSUM);
                eprintln!("Failed: {}", PermanentError::JsonHashMissing(display_url.into_owned()));
                failed_count += 1;
                continue;
            }
        } else {
            None
        };

        jobs.push(DownloadJob {
            url,
            args: Arc::clone(args),
            output_override,
            expected_size_override: entry.size,
            expected_sha256: parsed_sha256,
            cred_scope: cred_scope.cloned(),
        });
    }

    if args.max_concurrent > 1 && jobs.len() > 1 {
        let (failed, batch_code) =
            run_batch_parallel(jobs, args.max_concurrent, args.max_concurrent_per_domain, ctx)
                .await;
        if failed > 0 {
            if let Some(code) = batch_code {
                let _ = first_exit_code.get_or_insert(code);
            }
            failed_count += failed;
        }
    } else {
        for job in &jobs {
            if !args.quiet {
                eprintln!();
                eprintln!(
                    "Starting download: {}",
                    terminal_safe(&redact_url(&job.url, args.debug_secrets))
                );
            }
            if let Err(e) = download_one_with_retries(job, ctx).await {
                let _ = first_exit_code.get_or_insert_with(|| classify_exit_code(&e));
                eprintln!(
                    "Failed to download {}: {e:#}",
                    terminal_safe(&redact_url(&job.url, args.debug_secrets))
                );
                failed_count += 1;
            }
        }
    }

    if failed_count == 0 {
        Ok(())
    } else {
        let err: anyhow::Error =
            PermanentError::JsonDownloadsFailed { failed: failed_count, total }.into();
        Err(with_exit_code(first_exit_code.unwrap_or(1), err))
    }
}

/// Open a temp file for writing (with resume support) inside an already-opened directory handle.
/// Sandboxed across all OSes using cap-std.
fn open_temp_file_safely_in_dir(
    dir: &Dir,
    path: &Path,
    args: &Args,
    start_byte: u64,
    force_truncate: bool,
    need_read: bool,
) -> Result<std::fs::File> {
    const MAX_ATTEMPTS: u32 = 3;
    let filename = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Path has no filename")
    })?;

    let is_append = start_byte > 0 && !force_truncate;

    let mut opts = OpenOptions::new();
    opts.write(true);
    if need_read {
        opts.read(true);
    }

    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let mut custom_flags = libc::O_NOCTTY | libc::O_NOFOLLOW;
        if is_append {
            custom_flags |= libc::O_NONBLOCK;
        }
        opts.custom_flags(custom_flags);

        if let Some(m) = args.filemode {
            opts.mode(m);
        }
    }

    if is_append {
        let mut append_opts = opts;
        append_opts.append(true);
        let cap_file = dir.open_with(filename, &append_opts)?;
        let std_file = cap_file.into_std();
        // Verify on the real fd that the existing temp file is not a device, is
        // owned by us (unless --insecure-owner), and is a regular file.
        check_file_after_open(&std_file, path, true, args.insecure_owner)?;
        if !std_file.metadata()?.file_type().is_file() {
            bail!("Refusing to resume non-regular temp file: '{}'", path.display());
        }
        #[cfg(unix)]
        clear_nonblock_flag(&std_file)?;
        return Ok(std_file);
    }

    // Non-append: always create a brand-new regular temp file via O_CREAT | O_EXCL.
    // Never fall back to O_CREAT | O_TRUNC on an existing object.
    let mut excl_opts = opts;
    excl_opts.create_new(true);

    for attempt in 0..MAX_ATTEMPTS {
        match dir.open_with(filename, &excl_opts) {
            Ok(cap_file) => return Ok(cap_file.into_std()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Something already sits at the temp path. Inspect it without
                // following symlinks: only a stale regular file owned by this user
                // (unless --insecure-owner) may be unlinked.
                match dir.symlink_metadata(filename) {
                    Ok(meta) => {
                        let ft = meta.file_type();
                        if ft.is_symlink() {
                            return Err(PermanentError::IsASymlink(path.to_path_buf()).into());
                        }
                        if ft.is_dir() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::IsADirectory,
                                format!("Refusing to write to directory: '{}'", path.display()),
                            )
                            .into());
                        }
                        #[cfg(unix)]
                        {
                            use cap_std::fs::MetadataExt;
                            if let Some(device_type) = is_block_or_char_device(meta.mode()) {
                                return if device_type == "block" {
                                    Err(PermanentError::BlockDeviceNotAllowed(path.to_path_buf())
                                        .into())
                                } else {
                                    Err(PermanentError::CharDeviceNotAllowed(path.to_path_buf())
                                        .into())
                                };
                            }
                            if !args.insecure_owner {
                                let process_uid = rustix::process::getuid().as_raw();
                                if meta.uid() != process_uid {
                                    return Err(PermanentError::FileOwnerMismatch {
                                        path: path.to_path_buf(),
                                        expected_uid: process_uid,
                                        actual_uid: meta.uid(),
                                    }
                                    .into());
                                }
                            }
                        }
                        if !ft.is_file() {
                            bail!(
                                "Refusing to overwrite non-regular file at temp path: '{}'",
                                path.display()
                            );
                        }
                        match dir.remove_file(filename) {
                            Ok(()) => {},
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                            Err(e) => return Err(e.into()),
                        }
                        if attempt + 1 < MAX_ATTEMPTS {
                            continue;
                        }
                        return Ok(dir.open_with(filename, &excl_opts)?.into_std());
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if attempt + 1 < MAX_ATTEMPTS {
                            continue;
                        }
                        return Ok(dir.open_with(filename, &excl_opts)?.into_std());
                    },
                    Err(e) => return Err(e.into()),
                }
            },
            Err(e) => return Err(e.into()),
        }
    }

    unreachable!("open_temp_file_safely_in_dir: retry loop exited without returning")
}

#[cfg(test)]
fn open_temp_file_safely(
    path: &Path,
    args: &Args,
    start_byte: u64,
    force_truncate: bool,
    cache: &mut DirCache,
) -> Result<std::fs::File> {
    let parent = safe_parent(path);
    let dir = get_cached_dir(cache, parent)?.try_clone()?;
    open_temp_file_safely_in_dir(&dir, path, args, start_byte, force_truncate, false)
}

/// Remove a temp file through the pinned directory handle, surfacing non-ENOENT failures.
fn remove_temp_via_cache(path: &Path, cache: &mut DirCache) {
    let Some(name) = path.file_name() else {
        return;
    };
    match get_cached_dir(cache, safe_parent(path)) {
        Ok(dir) => match dir.remove_file(name) {
            Ok(()) => {},
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => {
                eprintln!("Warning: failed to remove temporary file '{}': {e}", path.display());
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => {
            eprintln!(
                "Warning: failed to open parent directory to remove temporary file '{}': {e}",
                path.display()
            );
        },
    }
}

/// Per-transfer file parameters passed to `download_to_temp` and `download_direct`.
struct TransferPlan<'a> {
    start_byte: u64,
    remaining_bytes: Option<u64>,
    force_truncate: bool,
    allow_overwrite: bool,
    allow_resume: bool,
    expected_sha256: Option<&'a str>,
    server_mtime: Option<SystemTime>,
}

async fn download_file(
    mut resolved: ResolvedTarget,
    args: &Arc<Args>,
    overrides: DownloadOverrides<'_>,
    state: &mut DownloadAttemptState,
    ctx: &mut DownloadContext,
    cred_scope: Option<&CredentialScope>,
) -> Result<()> {
    let output_pinned = state.resolved_output.is_some();
    let mut current_client = resolved.client;
    let mut current_url = resolved.final_url;
    let mut prefetched_get = resolved.prefetched_get.take();
    let mut expected_length = resolved.content_length.or(overrides.expected_size_override);
    let content_disposition = resolved.content_disposition.take();
    let head_last_modified = resolved.last_modified.take();
    let head_etag = resolved.etag.take();
    let head_failed = resolved.head_failed;
    let mut redirect_scope = resolved.redirect_scope.take();
    let mut redirect_count = resolved.redirect_count;
    let mut current_send_auth = resolved.same_host;

    let effective_output = overrides.output_override.or(args.output.as_deref());
    let effective_resume = args.resume || overrides.force_resume;

    let determined = determine_filename(
        args,
        overrides.output_override,
        &current_url,
        content_disposition.as_deref(),
    );
    let is_stdout = effective_output == Some("-");

    let mut output_path = if let Some(output) = effective_output {
        PathBuf::from(output)
    } else {
        PathBuf::from(&determined)
    };

    if !is_stdout
        && let Some(ref dir_str) = args.output_dir
        && output_path.is_relative()
    {
        output_path = Path::new(dir_str).join(&output_path);
    }

    // Always extract final_filename strictly from output_path.file_name()!
    let mut final_filename = if is_stdout {
        "-".to_string()
    } else {
        output_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                anyhow::anyhow!("Output path '{}' has no valid filename", output_path.display())
            })?
            .to_string()
    };
    let mut head_filename = final_filename.clone();

    if !is_stdout && final_filename.len() > MAX_FILENAME_BYTES {
        let truncated_name = truncate_filename_to_limit(&final_filename);
        let truncated_path = output_path.parent().unwrap_or(Path::new(".")).join(&truncated_name);
        if !args.quiet {
            eprintln!("Filename too long, truncating to: {}", truncated_path.display());
        }
        output_path = truncated_path;
        final_filename = truncated_name;
    }

    // When HEAD failed (non-405 4xx/5xx) and neither -O nor Content-Disposition fixed the
    // filename yet, defer pre-GET filename reservation and local target checks until GET
    // returns so GET-only Content-Disposition or metadata is honored without colliding on
    // the URL fallback across concurrent downloads.
    let mut deferred_local_eval = !is_stdout
        && head_failed
        && effective_output.is_none()
        && content_disposition.is_none()
        && !output_pinned;

    let mut initial_canonical_key: Option<PathBuf> = None;
    let mut prev_used_counter: Option<u32> = None;
    let mut pending_pin: Option<PinnedOutput> = None;
    if !is_stdout && !deferred_local_eval {
        if let Some(pinned) = state.resolved_output.as_ref() {
            output_path = pinned.output_path.clone();
            if let Some(fname) = output_path.file_name().and_then(|s| s.to_str()) {
                final_filename = fname.to_string();
            }
            ctx.used_filenames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(pinned.canonical_key.clone(), pinned.next_counter);
            initial_canonical_key = Some(pinned.canonical_key.clone());
        } else {
            let unnumbered_output_path = output_path.clone();
            let (resolved_path, was_renamed, next_counter) = {
                let mut map =
                    ctx.used_filenames.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                prev_used_counter = map.get(&unnumbered_output_path).copied();
                let (rp, wr) =
                    resolve_unique_output_path(&output_path, args, &mut map, &mut ctx.dir_cache)?;
                let nc = *map.get(&unnumbered_output_path).unwrap_or(&1);
                (rp, wr, nc)
            };
            if was_renamed && !args.quiet {
                eprintln!(
                    "Filename collision: '{}' -> '{}'",
                    output_path.display(),
                    resolved_path.display()
                );
            }
            output_path = resolved_path;
            if let Some(fname) = output_path.file_name().and_then(|s| s.to_str()) {
                final_filename = fname.to_string();
            }
            let pin = PinnedOutput {
                output_path: output_path.clone(),
                canonical_key: unnumbered_output_path.clone(),
                next_counter,
            };
            // Pin immediately only when the filename is explicitly fixed (-O/JSON name) or
            // already confirmed by HEAD Content-Disposition; otherwise hold as pending until
            // GET completes so retries honor GET-only Content-Disposition filenames.
            if effective_output.is_some() || content_disposition.is_some() {
                state.resolved_output = Some(pin);
            } else {
                pending_pin = Some(pin);
            }
            initial_canonical_key = Some(unnumbered_output_path);
        }
    }

    let force_temp_for_verify = overrides.expected_sha256.is_some();

    let mut output_info = if is_stdout || deferred_local_eval {
        None
    } else {
        check_path_before_open(&output_path, &mut ctx.dir_cache)?;
        stat_file_via_cache(&output_path, &mut ctx.dir_cache)?
    };

    let mut temp_path = if (args.temp || force_temp_for_verify) && !is_stdout {
        let parent = output_path.parent().unwrap_or(Path::new("."));
        Some(generate_deterministic_temp_filename(
            &current_url,
            &final_filename,
            parent,
            args.tempnamelen,
            args.debug,
            args.debug_secrets,
        ))
    } else {
        None
    };

    let mut temp_info = if deferred_local_eval {
        None
    } else if let Some(ref tp) = temp_path {
        stat_file_via_cache(tp, &mut ctx.dir_cache)?
    } else {
        None
    };

    let mut start_byte: u64 = 0;
    let mut force_truncate = false;
    if !is_stdout && !deferred_local_eval {
        match evaluate_local_target(
            &output_path,
            temp_path.as_deref(),
            output_info.as_ref(),
            temp_info.as_ref(),
            args,
            TargetEvalMeta {
                expected_length,
                last_modified: head_last_modified.as_deref(),
                expected_sha256: overrides.expected_sha256,
                force_resume: overrides.force_resume,
            },
            &mut ctx.dir_cache,
        )? {
            LocalTargetAction::AlreadyComplete => return Ok(()),
            LocalTargetAction::Proceed { start_byte: sb, force_truncate: ft } => {
                start_byte = sb;
                force_truncate = ft;
            },
        }
    }

    if state.dest_touched && etag_changed(state.expected_etag.as_deref(), head_etag.as_deref()) {
        if !args.quiet {
            eprintln!(
                "Remote file changed mid-download (ETag changed: '{}' -> '{}'), restarting from byte 0.",
                terminal_safe(state.expected_etag.as_deref().unwrap_or("")),
                terminal_safe(head_etag.as_deref().unwrap_or(""))
            );
        }
        start_byte = 0;
        force_truncate = true;
        state.expected_etag = head_etag;
    } else if state.expected_etag.is_none() && head_etag.is_some() {
        state.expected_etag = head_etag;
    }

    let response;
    let mut content_length;
    let mut get_last_modified;

    let mut cd_redirect_count = 0;
    let mut force_no_ims = false;

    loop {
        let range_sent = start_byte > 0;

        let size_matches = match (expected_length, output_info.as_ref()) {
            (Some(exp_len), Some(out_info)) => out_info.is_regular && out_info.size == exp_len,
            _ => true,
        };

        // Send If-Modified-Since whenever no Range header is sent (start_byte == 0),
        // including -c -N starting from byte 0. When start_byte > 0 (Range request),
        // omit If-Modified-Since so the server responds with 206 Partial Content (not 304).
        let should_send_ims = args.newer
            && !args.no_if_modified_since
            && !force_no_ims
            && !deferred_local_eval
            && start_byte == 0
            && !is_stdout
            && size_matches
            && output_info.as_ref().is_some_and(|i| i.modified.is_some());

        let mut ims_sent = false;

        // Reuse the prefetched 200 OK GET from a 405 probe ONLY when no Range or
        // If-Modified-Since header is needed on this request.
        let current_response = if !range_sent
            && !should_send_ims
            && let Some(prefetched) = prefetched_get.take()
        {
            prefetched
        } else {
            prefetched_get = None;
            ctx.rl_tracker.wait_before_request(&current_url, &Method::GET, args).await;

            let mut request = apply_http_version(current_client.get(current_url.clone()), args);
            if range_sent {
                request = request.header(RANGE, format!("bytes={start_byte}-"));
                if let Some(etag) = state.expected_etag.as_deref()
                    && is_strong_etag(etag)
                {
                    request = request.header(IF_RANGE, etag);
                }
            }

            if should_send_ims
                && let Some(ref out_info) = output_info
                && let Some(local_mtime) = out_info.modified
            {
                let http_date = format_http_date(local_mtime);
                if args.verbose {
                    eprintln!("Sending If-Modified-Since: {http_date}");
                }
                request = request.header(IF_MODIFIED_SINCE, http_date);
                ims_sent = true;
            }

            let request = apply_request_auth(
                request,
                args,
                &current_url,
                ctx.netrc.as_deref(),
                current_send_auth,
                false,
            );

            send_with_timeout(
                request,
                args.timeout,
                is_env_proxy_configured(&current_url, args),
                "Failed to send GET request",
            )
            .await?
        };

        let status = current_response.status();

        // Handle 304 Not Modified: if size mismatches, loop back with force_no_ims = true
        // so the full GET runs through the normal loop body (including Content-Disposition checks!).
        if status == StatusCode::NOT_MODIFIED {
            ctx.rl_tracker.record_response(
                &current_url,
                &Method::GET,
                status,
                current_response.headers(),
                args,
            );
            ctx.update_hsts(&current_url, current_response.headers(), args);
            let local_size = output_info.as_ref().map_or(0, |i| i.size);
            let resp_304_cl = current_response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            if let Some(exp_len) = expected_length.or(resp_304_cl)
                && local_size != exp_len
            {
                if cd_redirect_count >= MAX_REDIRECTS {
                    return Err(PermanentError::TooManyRedirects(MAX_REDIRECTS).into());
                }
                cd_redirect_count += 1;
                if !args.quiet {
                    eprintln!(
                        "Server returned 304 Not Modified but local file size ({}) differs from server ({}), downloading entire file.",
                        HumanBytes(local_size),
                        HumanBytes(exp_len)
                    );
                }
                start_byte = 0;
                force_truncate = true;
                force_no_ims = true;
                continue;
            }
            if !args.quiet {
                eprintln!(
                    "Server file is not newer than local file '{}', skipping.",
                    output_path.display()
                );
            }
            if let Some(expected) = overrides.expected_sha256 {
                verify_sha256_file_async(&output_path, expected, args.quiet, &mut ctx.dir_cache)
                    .await?;
            }
            return Ok(());
        }

        if status.is_redirection() {
            ctx.rl_tracker.record_response(
                &current_url,
                &Method::GET,
                status,
                current_response.headers(),
                args,
            );
            ctx.update_hsts(&current_url, current_response.headers(), args);
            let location_opt = current_response.headers().get(LOCATION).cloned();
            drain_small_body(current_response, 16 * 1024, args.timeout).await;
            let Some(location) = location_opt else {
                return Err(PermanentError::RedirectWithoutLocation(status.as_u16()).into());
            };
            let location_str = location.to_str().context("Invalid Location header")?;
            let mut next_url =
                current_url.join(location_str).context("Failed to resolve redirect URL")?;
            validate_redirect(
                args,
                status.as_u16(),
                &current_url,
                &next_url,
                redirect_scope.as_ref(),
                redirect_count,
            )?;
            redirect_count += 1;
            ctx.try_hsts_upgrade(&mut next_url, args)?;
            validate_url(&next_url, args.allow_http, args.debug_secrets)?;
            ctx.enforce_hsts_tls_policy(&next_url, args)?;
            if args.http3 && next_url.scheme() != "https" {
                return Err(PermanentError::InvalidArguments(
                    "--http3 requires an https:// URL".to_string(),
                )
                .into());
            }
            if let Some(ref mut scope) = redirect_scope {
                scope.ratchet_https(&next_url);
            }
            if args.verbose {
                eprintln!(
                    "   Redirecting GET to: {}",
                    terminal_safe(&redact_url(&next_url, args.debug_secrets))
                );
            }
            current_client = get_or_build_client_for_url(
                &next_url,
                args,
                &ctx.client_cache,
                ctx.tls_config.as_deref(),
            )
            .await?;
            current_send_auth = cred_scope.is_some_and(|scope| scope.allows(&next_url));
            current_url = next_url;
            continue;
        }

        if status == StatusCode::RANGE_NOT_SATISFIABLE && range_sent {
            ctx.rl_tracker.record_response(
                &current_url,
                &Method::GET,
                status,
                current_response.headers(),
                args,
            );
            ctx.update_hsts(&current_url, current_response.headers(), args);
            if !args.quiet {
                eprintln!("File already fully downloaded.");
            }
            let lm_416 = current_response
                .headers()
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .or(head_last_modified.as_deref());
            if let (Some(tp), Some(t_info)) = (temp_path.as_ref(), temp_info.as_ref()) {
                verify_temp_file_owner(tp, t_info, args.insecure_owner)?;
                finalize_existing_temp_file_async(
                    tp,
                    &output_path,
                    args,
                    lm_416,
                    overrides.expected_sha256,
                    &mut ctx.dir_cache,
                )
                .await?;
            } else {
                if let Some(expected) = overrides.expected_sha256 {
                    verify_sha256_file_async(
                        &output_path,
                        expected,
                        args.quiet,
                        &mut ctx.dir_cache,
                    )
                    .await?;
                }
                if args.server_timestamps {
                    apply_server_timestamp(&output_path, lm_416, args.debug, &mut ctx.dir_cache);
                }
            }
            return Ok(());
        }

        if status.is_client_error() || status.is_server_error() {
            if args.content_on_error && !range_sent {
                ctx.rl_tracker.record_response(
                    &current_url,
                    &Method::GET,
                    status,
                    current_response.headers(),
                    args,
                );
                if !args.quiet {
                    eprintln!(
                        "Warning: HTTP {status} returned. Saving error body to file due to --content-on-error."
                    );
                }
            } else {
                // Release reserved filename key before returning an error so retries or
                // sibling jobs are not blocked by an uncommitted URL fallback.
                if !state.dest_touched
                    && state.resolved_output.is_none()
                    && let Some(old_key) = initial_canonical_key.take()
                {
                    let mut map = ctx
                        .used_filenames
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(prev_count) = prev_used_counter {
                        map.insert(old_key, prev_count);
                    } else {
                        map.remove(&old_key);
                    }
                }
                return Err(handle_error_response(
                    current_response,
                    &current_url,
                    &Method::GET,
                    args,
                    &mut ctx.rl_tracker,
                )
                .await);
            }
        } else {
            ctx.rl_tracker.record_response(
                &current_url,
                &Method::GET,
                status,
                current_response.headers(),
                args,
            );
            ctx.update_hsts(&current_url, current_response.headers(), args);
        }

        // In -N mode without resume (or when non-206 200 OK is returned), replace from byte 0
        if args.newer
            && output_info.is_some()
            && status.is_success()
            && status != StatusCode::PARTIAL_CONTENT
        {
            start_byte = 0;
            force_truncate = true;
        }

        get_last_modified = current_response
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(std::string::ToString::to_string);

        let get_etag = current_response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(std::string::ToString::to_string);

        if range_sent
            && status == StatusCode::PARTIAL_CONTENT
            && etag_changed(state.expected_etag.as_deref(), get_etag.as_deref())
        {
            if cd_redirect_count >= MAX_REDIRECTS {
                return Err(PermanentError::RemoteFileChanged(
                    redact_url(&current_url, args.debug_secrets).into_owned(),
                )
                .into());
            }
            cd_redirect_count += 1;
            if !args.quiet {
                eprintln!(
                    "Remote file changed mid-download (ETag changed: '{}' -> '{}'), restarting from byte 0.",
                    terminal_safe(state.expected_etag.as_deref().unwrap_or("")),
                    terminal_safe(get_etag.as_deref().unwrap_or(""))
                );
            }
            state.expected_etag = get_etag;
            start_byte = 0;
            force_truncate = true;
            continue;
        }

        if status == StatusCode::OK {
            if state.dest_touched
                && etag_changed(state.expected_etag.as_deref(), get_etag.as_deref())
            {
                force_truncate = true;
            }
            if get_etag.is_some() {
                state.expected_etag = get_etag;
            }
        } else if state.expected_etag.is_none() && get_etag.is_some() {
            state.expected_etag = get_etag;
        }

        if effective_resume && start_byte > 0 {
            if status == StatusCode::PARTIAL_CONTENT {
                if let Some(content_range) = current_response.headers().get(CONTENT_RANGE)
                    && let Ok(range_str) = content_range.to_str()
                    && let Some(server_start) = parse_content_range(range_str)
                    && server_start != start_byte
                {
                    return Err(PermanentError::ContentRangeMismatch {
                        requested: start_byte,
                        received: server_start,
                    }
                    .into());
                }
            } else {
                if !args.quiet {
                    eprintln!("Server doesn't support resume, restarting from scratch.");
                }
                start_byte = 0;
                force_truncate = true;
            }
        }

        content_length = current_response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        if let (Some(max), Some(rem)) = (args.max_size, content_length)
            && start_byte.saturating_add(rem) > max
        {
            return Err(PermanentError::FileSizeExceedsLimit {
                size: start_byte.saturating_add(rem),
                max,
                url: redact_url(&current_url, args.debug_secrets).into_owned(),
            }
            .into());
        }

        let total_known = if status == StatusCode::PARTIAL_CONTENT {
            current_response
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_resp)
                .and_then(|r| r.complete_length)
                .or_else(|| content_length.map(|rem| start_byte.saturating_add(rem)))
                .or(expected_length)
        } else if status.is_success() {
            content_length.or(expected_length)
        } else {
            expected_length
        };
        let effective_lm = get_last_modified.as_deref().or(head_last_modified.as_deref());

        let mut cd_renamed = false;
        if effective_output.is_none() && !is_stdout && !output_pinned {
            let get_cd = current_response
                .headers()
                .get(CONTENT_DISPOSITION)
                .map(|v| header_bytes_to_string(v.as_bytes()))
                .as_deref()
                .and_then(parse_content_disposition_header);

            if let Some(ref new_name) = get_cd
                && *new_name != head_filename
            {
                cd_renamed = true;
                if args.debug {
                    eprintln!(
                        "[DEBUG] Content-Disposition changed on GET: '{head_filename}' -> '{new_name}'"
                    );
                }

                let old_filename = head_filename.clone();
                head_filename.clone_from(new_name);
                output_path = if let Some(ref dir_str) = args.output_dir {
                    Path::new(dir_str).join(new_name)
                } else {
                    PathBuf::from(new_name)
                };
                final_filename = output_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(new_name)
                    .to_string();

                if final_filename.len() > MAX_FILENAME_BYTES {
                    let truncated_name = truncate_filename_to_limit(&final_filename);
                    let truncated_path =
                        output_path.parent().unwrap_or(Path::new(".")).join(&truncated_name);
                    if !args.quiet {
                        eprintln!("Filename too long, truncating to: {}", truncated_path.display());
                    }
                    output_path = truncated_path;
                    final_filename = truncated_name;
                }

                let unnumbered_new_path = output_path.clone();
                let (resolved_path, was_renamed, next_counter) = {
                    let mut map = ctx
                        .used_filenames
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(old_key) = initial_canonical_key.take() {
                        if let Some(prev_count) = prev_used_counter {
                            map.insert(old_key, prev_count);
                        } else {
                            map.remove(&old_key);
                        }
                    }
                    prev_used_counter = map.get(&unnumbered_new_path).copied();
                    let (rp, wr) = resolve_unique_output_path(
                        &output_path,
                        args,
                        &mut map,
                        &mut ctx.dir_cache,
                    )?;
                    let nc = *map.get(&unnumbered_new_path).unwrap_or(&1);
                    (rp, wr, nc)
                };
                if was_renamed && !args.quiet {
                    eprintln!(
                        "Filename collision: '{}' -> '{}'",
                        output_path.display(),
                        resolved_path.display()
                    );
                }
                output_path = resolved_path;
                if let Some(fname) = output_path.file_name().and_then(|s| s.to_str()) {
                    final_filename = fname.to_string();
                }
                state.resolved_output = Some(PinnedOutput {
                    output_path: output_path.clone(),
                    canonical_key: unnumbered_new_path.clone(),
                    next_counter,
                });
                pending_pin = None;
                initial_canonical_key = Some(unnumbered_new_path);

                let old_temp = temp_path.clone();
                let old_temp_existed = temp_info.is_some();

                if args.temp || force_temp_for_verify {
                    let parent = output_path.parent().unwrap_or(Path::new("."));
                    temp_path = Some(generate_deterministic_temp_filename(
                        &current_url,
                        &final_filename,
                        parent,
                        args.tempnamelen,
                        args.debug,
                        args.debug_secrets,
                    ));
                }

                check_path_before_open(&output_path, &mut ctx.dir_cache)?;

                output_info = stat_file_via_cache(&output_path, &mut ctx.dir_cache)?;
                if let Some(ref tp) = temp_path {
                    temp_info = stat_file_via_cache(tp, &mut ctx.dir_cache)?;
                }
                deferred_local_eval = false;

                if start_byte > 0
                    && let Some(old_tp) = old_temp.as_deref()
                    && old_temp_existed
                    && temp_path.as_deref() != Some(old_tp)
                {
                    let parent = safe_parent(old_tp);
                    if let Ok(dir) = get_cached_dir(&mut ctx.dir_cache, parent)
                        && let Some(old_name) = old_tp.file_name()
                        && let Ok(meta) = dir.symlink_metadata(old_name)
                        && meta.file_type().is_file()
                    {
                        let owner_ok = {
                            #[cfg(unix)]
                            {
                                use cap_std::fs::MetadataExt;
                                args.insecure_owner
                                    || meta.uid() == rustix::process::getuid().as_raw()
                            }
                            #[cfg(not(unix))]
                            {
                                true
                            }
                        };
                        if owner_ok {
                            match dir.remove_file(old_name) {
                                Ok(()) => {
                                    if args.debug {
                                        eprintln!(
                                            "[DEBUG] Removed orphaned temp file '{}' (filename changed on resume)",
                                            old_tp.display()
                                        );
                                    }
                                },
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                                Err(e) => {
                                    if args.debug {
                                        eprintln!(
                                            "[DEBUG] Failed to remove orphaned temp file '{}': {e}",
                                            old_tp.display()
                                        );
                                    }
                                },
                            }
                        } else if args.debug {
                            eprintln!(
                                "[DEBUG] Skipping removal of orphaned temp file '{}' owned by another user",
                                old_tp.display()
                            );
                        }
                    }
                }

                let (new_start_byte, new_force_truncate) = match evaluate_local_target(
                    &output_path,
                    temp_path.as_deref(),
                    output_info.as_ref(),
                    temp_info.as_ref(),
                    args,
                    TargetEvalMeta {
                        expected_length: total_known,
                        last_modified: effective_lm,
                        expected_sha256: overrides.expected_sha256,
                        force_resume: overrides.force_resume,
                    },
                    &mut ctx.dir_cache,
                )? {
                    LocalTargetAction::AlreadyComplete => return Ok(()),
                    LocalTargetAction::Proceed { start_byte: sb, force_truncate: ft } => (sb, ft),
                };

                // Carry learned total_known into expected_length so any retry sees the true size.
                if total_known.is_some() {
                    expected_length = total_known;
                }

                let size_matches_new = match (total_known, output_info.as_ref()) {
                    (Some(exp_len), Some(out_info)) => {
                        out_info.is_regular && out_info.size == exp_len
                    },
                    _ => true,
                };
                // Retry with If-Modified-Since only when server_mtime is unknown and
                // size matches; when effective_lm is known or size mismatches, the
                // current response must be downloaded directly.
                let needs_ims_retry = args.newer
                    && !args.no_if_modified_since
                    && !force_no_ims
                    && new_start_byte == 0
                    && !ims_sent
                    && effective_lm.is_none()
                    && size_matches_new
                    && output_info.as_ref().is_some_and(|i| i.modified.is_some());

                if new_start_byte != start_byte || needs_ims_retry {
                    if cd_redirect_count >= MAX_REDIRECTS {
                        return Err(PermanentError::TooManyRedirects(MAX_REDIRECTS).into());
                    }
                    cd_redirect_count += 1;

                    if !args.quiet && new_start_byte != start_byte {
                        eprintln!(
                            "Filename changed ('{old_filename}' -> '{new_name}'), adjusting resume offset to byte {new_start_byte}."
                        );
                    }
                    start_byte = new_start_byte;
                    force_truncate = new_force_truncate;
                    continue;
                }

                force_truncate = new_force_truncate;
            }
        }

        if !cd_renamed && deferred_local_eval {
            deferred_local_eval = false;
            let unnumbered_output_path = output_path.clone();
            let (resolved_path, was_renamed, next_counter) = {
                let mut map =
                    ctx.used_filenames.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                prev_used_counter = map.get(&unnumbered_output_path).copied();
                let (rp, wr) =
                    resolve_unique_output_path(&output_path, args, &mut map, &mut ctx.dir_cache)?;
                let nc = *map.get(&unnumbered_output_path).unwrap_or(&1);
                (rp, wr, nc)
            };
            if was_renamed && !args.quiet {
                eprintln!(
                    "Filename collision: '{}' -> '{}'",
                    output_path.display(),
                    resolved_path.display()
                );
            }
            output_path = resolved_path;
            if let Some(fname) = output_path.file_name().and_then(|s| s.to_str()) {
                final_filename = fname.to_string();
            }
            pending_pin = Some(PinnedOutput {
                output_path: output_path.clone(),
                canonical_key: unnumbered_output_path.clone(),
                next_counter,
            });
            initial_canonical_key = Some(unnumbered_output_path);

            if args.temp || force_temp_for_verify {
                let parent = output_path.parent().unwrap_or(Path::new("."));
                temp_path = Some(generate_deterministic_temp_filename(
                    &current_url,
                    &final_filename,
                    parent,
                    args.tempnamelen,
                    args.debug,
                    args.debug_secrets,
                ));
            }

            check_path_before_open(&output_path, &mut ctx.dir_cache)?;
            output_info = stat_file_via_cache(&output_path, &mut ctx.dir_cache)?;
            if let Some(ref tp) = temp_path {
                temp_info = stat_file_via_cache(tp, &mut ctx.dir_cache)?;
            }

            let (new_start_byte, new_force_truncate) = match evaluate_local_target(
                &output_path,
                temp_path.as_deref(),
                output_info.as_ref(),
                temp_info.as_ref(),
                args,
                TargetEvalMeta {
                    expected_length: total_known,
                    last_modified: effective_lm,
                    expected_sha256: overrides.expected_sha256,
                    force_resume: overrides.force_resume,
                },
                &mut ctx.dir_cache,
            )? {
                LocalTargetAction::AlreadyComplete => return Ok(()),
                LocalTargetAction::Proceed { start_byte: sb, force_truncate: ft } => (sb, ft),
            };

            if total_known.is_some() {
                expected_length = total_known;
            }

            let size_matches_new = match (total_known, output_info.as_ref()) {
                (Some(exp_len), Some(out_info)) => out_info.is_regular && out_info.size == exp_len,
                _ => true,
            };
            let needs_ims_retry = args.newer
                && !args.no_if_modified_since
                && !force_no_ims
                && new_start_byte == 0
                && !ims_sent
                && effective_lm.is_none()
                && size_matches_new
                && output_info.as_ref().is_some_and(|i| i.modified.is_some());

            if new_start_byte != start_byte || needs_ims_retry {
                if cd_redirect_count >= MAX_REDIRECTS {
                    return Err(PermanentError::TooManyRedirects(MAX_REDIRECTS).into());
                }
                cd_redirect_count += 1;
                start_byte = new_start_byte;
                force_truncate = new_force_truncate;
                continue;
            }

            force_truncate = new_force_truncate;
        } else if !cd_renamed
            && args.newer
            && !is_stdout
            && status == StatusCode::OK
            && let (Some(out_info), Some(lm_str)) = (output_info.as_ref(), effective_lm)
            && let (Some(server_time), Some(local_mtime)) =
                (parse_http_date(lm_str), out_info.modified)
            && server_time <= local_mtime
            && out_info.is_regular
            && total_known.is_some_and(|t| out_info.size == t)
        {
            // HEAD omitted Last-Modified/Content-Length (or failed non-405) and server
            // replied 200 OK; skip before truncating/overwriting.
            if !args.quiet {
                eprintln!(
                    "Server file is not newer than local file '{}', skipping.",
                    output_path.display()
                );
            }
            if let Some(expected) = overrides.expected_sha256 {
                verify_sha256_file_async(&output_path, expected, args.quiet, &mut ctx.dir_cache)
                    .await?;
            }
            return Ok(());
        }

        response = current_response;
        break;
    }

    if state.resolved_output.is_none() {
        state.resolved_output = pending_pin.take();
    }

    let effective_last_modified = get_last_modified.as_deref().or(head_last_modified.as_deref());

    let server_mtime = if args.server_timestamps {
        effective_last_modified.and_then(parse_http_date)
    } else {
        None
    };

    let remaining_bytes = content_length.or_else(|| {
        if response.status().is_success() {
            expected_length.and_then(|exp| exp.checked_sub(start_byte))
        } else {
            None
        }
    });

    if is_stdout {
        if std::io::stdout().is_terminal() && !args.force_tty_write {
            let get_content_type =
                response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
            if !is_text_content_type(get_content_type) {
                return Err(PermanentError::BinaryToTerminal(
                    get_content_type.map(std::string::ToString::to_string),
                )
                .into());
            }
        }
        let mut stdout = tokio::io::stdout();
        write_response_to_file(response, &mut stdout, args, remaining_bytes, start_byte, "-")
            .await?;
        return Ok(());
    }

    let allow_overwrite = args.overwrite || (args.newer && output_info.is_some());
    // Automatically use atomic temp-file replacement when `--overwrite -N` replaces an
    // existing local file from byte 0 (preserving in-place resume when `-c` resumes at > 0).
    let auto_temp_for_overwrite_newer =
        args.overwrite && args.newer && output_info.is_some() && start_byte == 0;
    let use_temp = args.temp || force_temp_for_verify || auto_temp_for_overwrite_newer;
    if use_temp && temp_path.is_none() {
        let parent = output_path.parent().unwrap_or(Path::new("."));
        temp_path = Some(generate_deterministic_temp_filename(
            &current_url,
            &final_filename,
            parent,
            args.tempnamelen,
            args.debug,
            args.debug_secrets,
        ));
    }

    let plan = TransferPlan {
        start_byte,
        remaining_bytes,
        force_truncate,
        allow_overwrite,
        allow_resume: effective_resume,
        expected_sha256: overrides.expected_sha256,
        server_mtime,
    };

    state.dest_touched = true;

    if use_temp {
        let path_buf = temp_path.expect("Logic error: temp path missing");
        download_to_temp(response, &output_path, path_buf, args, plan, &mut ctx.dir_cache).await?;
    } else {
        download_direct(response, &output_path, args, plan, &mut ctx.dir_cache).await?;
    }

    Ok(())
}

async fn download_to_temp(
    response: Response,
    output_path: &Path,
    temp_path: PathBuf,
    args: &Arc<Args>,
    plan: TransferPlan<'_>,
    dir_cache: &mut DirCache,
) -> Result<PathBuf> {
    if !args.quiet {
        if plan.start_byte > 0 && !plan.force_truncate {
            eprintln!("Resuming with temporary file: {}", temp_path.display());
        } else {
            eprintln!("Using temporary file: {}", temp_path.display());
        }
    }

    let actual_start_byte = if plan.force_truncate {
        0
    } else if plan.start_byte > 0 {
        plan.start_byte
    } else {
        0
    };

    // Open temp file BEFORE arming the signal handler guard so an existing file is
    // never unlinked before ownership/device checks, and keep `temp_guard` alive
    // so early `?` returns always clear CURRENT_TEMP_PATHS automatically.
    let parent_dir = get_cached_dir(dir_cache, safe_parent(&temp_path))
        .and_then(Dir::try_clone)
        .map_err(|e| {
            with_exit_code(
                EXIT_FILE_WRITE,
                anyhow::Error::from(e).context("Failed to open temp file parent directory"),
            )
        })?;
    let pinned_dir = parent_dir.try_clone().ok();
    let open_path = temp_path.clone();
    let open_args = Arc::clone(args);
    let force_truncate = plan.force_truncate;
    let need_read = plan.expected_sha256.is_some();
    let std_file = tokio::task::spawn_blocking(move || {
        open_temp_file_safely_in_dir(
            &parent_dir,
            &open_path,
            &open_args,
            actual_start_byte,
            force_truncate,
            need_read,
        )
    })
    .await
    .map_err(|e| with_exit_code(EXIT_FILE_WRITE, anyhow::anyhow!("Temp open task failed: {e}")))?
    .map_err(|e| with_exit_code(EXIT_FILE_WRITE, e.context("Failed to open temp file")))?;

    let temp_guard = TempPathGuard::arm(pinned_dir, &temp_path);

    let mut async_file = tokio::fs::File::from_std(std_file);
    let bytes_written = match write_response_to_file(
        response,
        &mut async_file,
        args,
        plan.remaining_bytes,
        actual_start_byte,
        output_path.to_str().unwrap_or(""),
    )
    .await
    {
        Ok(n) => n,
        Err(e) => {
            drop(async_file);
            // If this is a permanent error (e.g. DownloadExceedsLimit) and --keep-temp
            // was not requested, clean up the partial temp file immediately.
            if is_permanent_error(&e) && !args.keep_temp {
                remove_temp_via_cache(&temp_path, dir_cache);
            }
            return Err(e);
        },
    };

    match async_file.sync_all().await {
        Ok(()) => {},
        Err(e) if is_sync_ignorable(&e) => {},
        Err(e) => return Err(with_exit_code(EXIT_FILE_WRITE, e)),
    }

    let mut std_file = async_file.into_std().await;

    if let Some(mtime) = plan.server_mtime {
        if let Err(e) = set_mtime_on_fd(&std_file, mtime) {
            if args.debug {
                eprintln!("[DEBUG] futimens on temp file failed: {e}");
            }
        } else if args.debug {
            eprintln!("[DEBUG] Set temp file mtime via futimens before rename");
        }
    }

    if let Some(expected) = plan.expected_sha256 {
        match verify_sha256_fd_async(std_file, &temp_path, expected, args.quiet).await {
            Ok(f) => std_file = f,
            Err(e) => {
                if !args.keep_temp {
                    remove_temp_via_cache(&temp_path, dir_cache);
                }
                return Err(e);
            },
        }
    }

    let dev_ino = file_dev_ino(&std_file)
        .map_err(|e| with_exit_code(EXIT_FILE_WRITE, anyhow::Error::from(e)))?;
    drop(std_file);

    let move_result = perform_atomic_move_checked(
        &temp_path,
        output_path,
        plan.allow_overwrite,
        args.quiet,
        Some(dev_ino),
        dir_cache,
    )
    .map_err(|e| with_exit_code(EXIT_FILE_WRITE, e));
    drop(temp_guard);

    match move_result {
        Ok(path) => {
            if !args.quiet {
                eprintln!(
                    "Downloaded {} to {}",
                    HumanBytes(bytes_written + actual_start_byte),
                    path.display()
                );
                if bytes_written == 0 {
                    eprintln!("(No new data written)");
                }
            }
            Ok(path)
        },
        Err(e) => {
            if !args.keep_temp {
                remove_temp_via_cache(&temp_path, dir_cache);
            }
            Err(e)
        },
    }
}

async fn download_direct(
    response: Response,
    output_path: &Path,
    args: &Arc<Args>,
    plan: TransferPlan<'_>,
    dir_cache: &mut DirCache,
) -> Result<PathBuf> {
    let parent_dir = get_cached_dir(dir_cache, safe_parent(output_path))
        .and_then(Dir::try_clone)
        .map_err(|e| with_exit_code(EXIT_FILE_WRITE, e))?;
    let open_path = output_path.to_path_buf();
    let open_args = Arc::clone(args);
    let start_byte = plan.start_byte;
    let force_truncate = plan.force_truncate;
    let allow_overwrite = plan.allow_overwrite;
    let allow_resume = plan.allow_resume;

    let open_res = tokio::task::spawn_blocking(move || {
        open_file_securely_in_dir(
            &parent_dir,
            &open_path,
            &open_args,
            start_byte,
            force_truncate,
            allow_overwrite,
            allow_resume,
        )
    })
    .await
    .map_err(|e| with_exit_code(EXIT_FILE_WRITE, anyhow::anyhow!("File open task failed: {e}")))?;

    let (std_file, actual_path) = match open_res {
        Ok((f, _existed)) => (f, output_path.to_path_buf()),
        Err(e) => {
            // Check if the root cause is ENAMETOOLONG
            let is_too_long = e
                .chain()
                .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                .any(is_name_too_long);

            if is_too_long {
                let truncated = resolve_output_path(output_path)?;
                if truncated == output_path {
                    return Err(PermanentError::FilenameTooLong.into());
                }
                if !args.quiet {
                    eprintln!("Filename too long, truncating to: {}", truncated.display());
                }

                let retry_dir = get_cached_dir(dir_cache, safe_parent(&truncated))
                    .and_then(Dir::try_clone)
                    .map_err(|err| with_exit_code(EXIT_FILE_WRITE, err))?;
                let retry_path = truncated.clone();
                let retry_args = Arc::clone(args);
                let retry_res = tokio::task::spawn_blocking(move || {
                    open_file_securely_in_dir(
                        &retry_dir,
                        &retry_path,
                        &retry_args,
                        start_byte,
                        force_truncate,
                        allow_overwrite,
                        allow_resume,
                    )
                })
                .await
                .map_err(|err| {
                    with_exit_code(EXIT_FILE_WRITE, anyhow::anyhow!("File open task failed: {err}"))
                })?;

                match retry_res {
                    Ok((f, _)) => (f, truncated),
                    Err(err) => return Err(with_exit_code(EXIT_FILE_WRITE, err)),
                }
            } else {
                return Err(with_exit_code(EXIT_FILE_WRITE, e));
            }
        },
    };

    let mut file = tokio::fs::File::from_std(std_file);
    let bytes_written = write_response_to_file(
        response,
        &mut file,
        args,
        plan.remaining_bytes,
        plan.start_byte,
        output_path.to_str().unwrap_or(""),
    )
    .await?;
    match file.sync_all().await {
        Ok(()) => {},
        Err(e) if is_sync_ignorable(&e) => {},
        Err(e) => return Err(with_exit_code(EXIT_FILE_WRITE, e)),
    }

    // Apply server timestamp via futimens on the still-open fd, after fsync.
    // This avoids reopening the file and is TOCTOU-safe.
    if let Some(mtime) = plan.server_mtime {
        let std_file = file.into_std().await;
        if let Err(e) = set_mtime_on_fd(&std_file, mtime) {
            if args.debug {
                eprintln!("[DEBUG] futimens on output file failed: {e}");
            }
        } else if args.debug {
            eprintln!("[DEBUG] Set output file mtime via futimens");
        }
        // Drop the std file handle before verifying the completed file.
        drop(std_file);
    } else {
        drop(file);
    }

    if let Some(expected) = plan.expected_sha256 {
        verify_sha256_file_async(&actual_path, expected, args.quiet, dir_cache).await?;
    }

    if !args.quiet {
        eprintln!(
            "Downloaded {} to {}",
            HumanBytes(bytes_written + plan.start_byte),
            actual_path.display()
        );
    }

    Ok(actual_path)
}

async fn write_response_to_file<W: AsyncWrite + Unpin>(
    response: Response,
    writer_dest: &mut W,
    args: &Args,
    remaining_bytes: Option<u64>,
    start_byte: u64,
    output_path_str: &str,
) -> Result<u64> {
    // Stdout ("-") is the only destination where a BrokenPipe raised by the
    // *consumer* side is a legitimate, successful end of transfer
    // (e.g. `rget -O- url | head`). For a real file it means the underlying
    // storage failed and must be reported as an error.
    let is_stdout_dest = output_path_str == "-";

    let mut bytes_written: u64 = 0;
    let buf_capacity = if is_stdout_dest { 64 * 1024 } else { BUFFER_SIZE };
    let mut writer = TokBufWriter::with_capacity(buf_capacity, writer_dest);

    // Progress Bar Setup
    // Hide progress bar for stdout or concurrent downloads to avoid garbling output
    let pb = if args.quiet || is_stdout_dest || args.max_concurrent > 1 {
        ProgressBar::hidden()
    } else if let Some(len) = remaining_bytes {
        let pb = ProgressBar::new(len);
        pb.set_style(ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})")?
            .progress_chars("#>-"));
        pb
    } else {
        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.green} [{elapsed_precise}] {bytes} ({bytes_per_sec})")?,
        );
        pb
    };

    let mut stream = response.bytes_stream();

    // Reusable inactivity timer. (The client also carries read_timeout/connect_timeout
    // derived from --timeout; this timer resets on every chunk received.)
    let sleep_timer = tokio::time::sleep(Duration::from_secs(args.timeout));
    tokio::pin!(sleep_timer);

    // Optional slow-drip window timer: requires `rule.min_bytes` bytes within each `rule.window`.
    let slow_drip_rule = args.min_speed;
    let slow_drip_timer =
        tokio::time::sleep(slow_drip_rule.map_or(Duration::from_secs(1), |r| r.window));
    tokio::pin!(slow_drip_timer);
    let mut window_bytes: u64 = 0;

    let mut accumulated_bytes: u64 = 0;
    let mut last_update = Instant::now();
    // Set when the consumer closed the pipe on us (`| head`): we stop writing
    // cleanly and skip the end-of-stream length check below, because a short
    // read is exactly what the consumer asked for.
    let mut pipe_closed = false;
    // Capture stream/timeout/limit errors so buffered bytes are always flushed before returning,
    // allowing subsequent resume retries to continue from the exact flushed byte offset.
    let mut loop_err: Option<anyhow::Error> = None;

    loop {
        let chunk_result = tokio::select! {
            biased;
            () = &mut sleep_timer => {
                loop_err = Some(ReadTimeout::Stalled { secs: args.timeout }.into());
                break;
            }
            () = &mut slow_drip_timer, if slow_drip_rule.is_some() => {
                let rule = slow_drip_rule.expect("slow_drip_rule checked by select guard");
                loop_err = Some(ReadTimeout::SlowDrip {
                    received: window_bytes,
                    required: rule.min_bytes,
                    window: rule.window,
                }.into());
                break;
            }
            res = stream.next() => res,
        };

        match chunk_result {
            Some(Ok(chunk)) => {
                let chunk_len = chunk.len() as u64;

                if let Some(max_size) = args.max_size
                    && start_byte.saturating_add(bytes_written).saturating_add(chunk_len) > max_size
                {
                    loop_err = Some(PermanentError::DownloadExceedsLimit { max: max_size }.into());
                    break;
                }

                if let Err(e) = writer.write_all(&chunk).await {
                    if e.kind() == std::io::ErrorKind::BrokenPipe && is_stdout_dest {
                        // Consumer closed the pipe (e.g. `| head`). Stop cleanly.
                        pipe_closed = true;
                        break;
                    }
                    return Err(with_exit_code(EXIT_FILE_WRITE, e));
                }

                bytes_written += chunk_len;
                accumulated_bytes += chunk_len;

                // Reset inactivity timeout on EVERY chunk received,
                // not just when the UI updates.
                let now = Instant::now();
                sleep_timer
                    .as_mut()
                    .reset(checked_deadline(now, Duration::from_secs(args.timeout)));

                if let Some(rule) = slow_drip_rule {
                    window_bytes = window_bytes.saturating_add(chunk_len);
                    if window_bytes >= rule.min_bytes {
                        window_bytes = 0;
                        slow_drip_timer.as_mut().reset(checked_deadline(now, rule.window));
                    }
                }

                // Throttled UI updates
                if last_update.elapsed().as_millis() > 25 {
                    if !args.quiet {
                        pb.inc(accumulated_bytes);
                    }
                    accumulated_bytes = 0;
                    last_update = Instant::now();
                }
            },
            Some(Err(e)) => {
                loop_err = Some(e.into());
                break;
            },
            None => break,
        }
    }

    if !args.quiet && accumulated_bytes > 0 {
        pb.inc(accumulated_bytes);
    }
    // Always flush buffered bytes before propagating any stream/timeout error so
    // resumed retries observe every byte already received from the peer.
    if let Err(e) = writer.flush().await
        && !(is_stdout_dest && e.kind() == std::io::ErrorKind::BrokenPipe)
    {
        if let Some(err) = loop_err {
            return Err(err);
        }
        return Err(with_exit_code(EXIT_FILE_WRITE, e));
    }

    if let Some(err) = loop_err {
        return Err(err);
    }

    // End-of-stream length check: a natural EOF must have delivered exactly
    // the announced Content-Length.
    if !pipe_closed
        && let Some(expected) = remaining_bytes
        && bytes_written != expected
    {
        if !args.quiet {
            pb.finish_with_message("Incomplete");
        }
        bail!(
            "Stream ended after {bytes_written} of {expected} expected bytes; download truncated"
        );
    }

    if !args.quiet {
        pb.finish_with_message("Download complete");
    }

    Ok(bytes_written)
}

//#[tokio::main]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    enum RunOutcome {
        Finished(Result<()>),
        Cancelled(Vec<(PathBuf, Dir)>),
    }

    // Install the default crypto provider (aws-lc-rs) globally
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // NOTE: rustls_platform_verifier::android::init_hosted() is NOT called here
    // because this is a CLI binary, not a JNI library loaded by a JVM.
    // If running on Android (e.g., Termux), we fallback to webpki-roots in build_client.

    // Parse args early to set keep_temp flag
    let mut args = Args::parse();

    // --debug-secrets implies --debug, and --debug implies --verbose
    if args.debug_secrets {
        args.debug = true;
    }
    if args.debug {
        args.verbose = true;
    }

    // Set global flag for signal handler
    KEEP_TEMP_ON_CANCEL.store(args.keep_temp, Ordering::SeqCst);

    // Load HSTS database once at startup (skip only if --disable-hsts;
    // --no-hsts-update still reads existing entries for upgrades, but skips
    // updating or saving the database).
    let no_hsts_update = args.no_hsts_update || args.disable_hsts;
    let hsts_path =
        if let Some(ref p) = args.hsts_file { PathBuf::from(p) } else { get_default_hsts_path() };
    let hsts_db = if args.disable_hsts { HashMap::new() } else { load_hsts_db(&hsts_path) };
    let shared_hsts = Arc::new(std::sync::Mutex::new(hsts_db));

    // Register SIGTERM handler eagerly before entering `select!` so signals arriving
    // during startup are never dropped.
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");

    let shutdown_fut = async {
        let ctrl_c = async {
            tokio::signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
        };
        #[cfg(unix)]
        let terminate = async {
            sigterm.recv().await;
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();
        tokio::select! {
            biased;
            () = ctrl_c => {},
            () = terminate => {},
        }
    };

    let outcome = tokio::select! {
        biased;
        () = shutdown_fut => {
            let temp_paths: Vec<(PathBuf, Dir)> = CURRENT_TEMP_PATHS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain()
                .collect();
            RunOutcome::Cancelled(temp_paths)
        },
        result = run_with_args_shared(args, Arc::clone(&shared_hsts)) => {
            RunOutcome::Finished(result)
        },
    };

    let exit_code = match outcome {
        RunOutcome::Finished(Ok(())) => ExitCode::SUCCESS,
        RunOutcome::Finished(Err(e)) => {
            let code = classify_exit_code(&e);
            eprintln!("Error: {e:#}");
            ExitCode::from(code)
        },
        RunOutcome::Cancelled(temp_paths) => {
            // All download futures and open file handles have been dropped once `select!`
            // finishes, so temp-file cleanup cannot race with active writers or fail on
            // open handles.
            let keep_temp = KEEP_TEMP_ON_CANCEL.load(Ordering::SeqCst);
            if temp_paths.is_empty() {
                eprintln!("\nDownload cancelled.");
            } else if keep_temp {
                for (tp, _) in temp_paths {
                    eprintln!("\nDownload cancelled. Keeping temporary file: {}", tp.display());
                }
                eprintln!("Resume with: {} --temp --continue <url>", env!("CARGO_PKG_NAME"));
            } else {
                let mut removed_any = false;
                for (tp, dir) in temp_paths {
                    if tp.file_name().is_some_and(|name| dir.remove_file(name).is_ok()) {
                        removed_any = true;
                    }
                }
                if removed_any {
                    eprintln!("\nDownload cancelled. Temporary file(s) removed.");
                } else {
                    eprintln!("\nDownload cancelled.");
                }
            }
            ExitCode::FAILURE
        },
    };

    // Save HSTS database exactly once, regardless of how we exited (skip if --no-hsts-update or --disable-hsts)
    if !no_hsts_update {
        let hsts_guard = shared_hsts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        save_hsts_db(&hsts_path, &hsts_guard);
    }

    exit_code
}

#[cfg(test)] mod tests;
#[cfg(test)] mod tests_hsts;
#[cfg(test)] mod tests_json_alignment;
