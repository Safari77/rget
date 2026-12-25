# **rget - Secure File Downloader**

**rget** is a modern, secure-by-default command-line file downloader written in Rust. Designed as a safer alternative to `wget`, it prioritizes security features like DNS rebinding protection, SSRF prevention, and strict TLS enforcement, while maintaining high performance via the Tokio async runtime.

## **Key Features**

### **🔒 Security First**

* **HTTPS Enforcement & HSTS:** Rejects insecure HTTP connections by default (can be overridden with `--insecure`). Maintains a persistent HSTS cache (`hsts.json` in the platform config directory, up to 5,000 entries) that automatically upgrades known `http://` URLs to `https://` (controllable via `--disable-hsts`, `--no-hsts-update`, and `--hsts-file`).
* **TLS Certificate Verification:** Verifies certificates using the OS platform trust store by default (or a custom bundle via `--cafile`). If platform verifier initialization fails—or on Android—`rget` falls back to bundled `webpki-roots`.
* **DNS Rebinding Protection:** On direct connections (including hosts matched by `NO_PROXY`/`no_proxy`), performs manual DNS resolution and pins the exact connection address to prevent Time-of-Check to Time-of-Use (TOCTOU) attacks. When an HTTP/HTTPS proxy applies, target DNS resolution is delegated to the proxy.
* **SSRF Protection:** Optional blocking of private/local IP ranges (localhost, 10.x, 192.168.x, etc.) via `--no-private-ips` (direct connections only; incompatible with active environment proxies unless `--no-proxy` is set).
* **Path Sanitization & Safe File Operations:** Prevents path traversal attacks and sanitizes filenames (handling Windows reserved names such as `CON`, `PRN`, `CONIN$`, `CONOUT$`, `COM0`–`9`/`COM¹`–`³`, `LPT0`–`9`/`LPT¹`–`³`, including after filename truncation and numbering, on Windows). On Unix, file opens use pinned directory handles, `O_EXCL`/`O_NOFOLLOW`/`O_NOCTTY`, device rejection, and owner UID verification (including on preexisting temp files). On Windows, post-open FD checks and `.netrc` symlink/permission checks are omitted; on Android, if the filesystem does not support `RENAME_NOREPLACE`, non-overwrite moves fall back to check-then-rename.

### **Robust File Handling**

* **Atomic Writes:** `--temp` writes data to a temporary file first and atomically renames it upon completion, preventing corrupted partial files. Replacing an existing file from byte 0 with `--overwrite -N` or verifying hashes with `--json-verify-hash` also uses a temp file and atomic rename automatically.
* **Smart Filenames:** Derives filenames from the URL or `Content-Disposition` headers (RFC 6266 / RFC 5987 charset support).
* **Resumable Downloads:** Supports `Range` headers to resume interrupted downloads (`-c`).
* **HTTP API ratelimit draft:** Retries downloads automatically according to `draft-ietf-httpapi-ratelimit-headers-12.txt`, sharing per-origin rate-limit state across sequential and parallel (`--max-concurrent > 1`) downloads.
* **Filename Truncation:** Automatically truncates filenames that exceed the filesystem's limit.

### **Networking & UX**

* **Modern Stack:** Built on `reqwest` (HTTP), `rustls` (TLS), and `tokio`.
* **Proxy Support:** Automatically honors `HTTP_PROXY`/`http_proxy`, `HTTPS_PROXY`/`https_proxy`, `ALL_PROXY`/`all_proxy`, and `NO_PROXY`/`no_proxy` (respecting `REQUEST_METHOD` CGI rules). Pass `--no-proxy` to force direct connections. Active proxies conflict with `--no-private-ips`, `-4`, `-6`, and `--http3` because the proxy performs resolution and connection independently.
* **DNS-over-HTTPS (DoH):** `--doh` resolves hostnames over HTTPS using Quad9 (`ResolverConfig::https(&QUAD9)`).
* **IP Enforcement:** Force IPv4 (`-4`) or IPv6 (`-6`) connections (direct connections only).
* **Progress Bar:** Beautiful, informative progress indicators via `indicatif`.

### **Setup**

Deterministic `--temp` filenames are keyed with SHAKE256 using `resumekey.conf`. If `resumekey.conf` is absent or empty, `rget` falls back to the built-in key `"rget-default-key-v1"`; configuring a unique `resumekey.conf` is recommended on shared systems so temp filenames are not predictable.

- Linux / Unix:
```
mkdir -p ~/.config/rget && uuidgen > ~/.config/rget/resumekey.conf
```

- macOS:
```
mkdir -p "$HOME/Library/Application Support/rget" && uuidgen > "$HOME/Library/Application Support/rget/resumekey.conf"
```

- Windows:
```
$dir = "$env:APPDATA\rget"; New-Item -ItemType Directory -Force -Path $dir | Out-Null; $b=new-object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [BitConverter]::ToString($b).Replace('-','').ToLower() | Set-Content -Path "$dir\resumekey.conf"
```

### --overwrite flag behavior

In `-N` mode, `rget` evaluates `Last-Modified` and `Content-Length` from the preliminary `HEAD` (or `405` fallback) response, sends `If-Modified-Since` when starting at byte 0 (unless `--no-if-modified-since` is set), and re-checks `Last-Modified`/`Content-Length` on `GET 200 OK` before overwriting.

| Command Flags | Local File State | Result |
|:--------------|:-----------------|:-------|
| rget --overwrite <url> | Exists (any mtime/size) | Forces fresh download and overwrites local file. |
| rget --overwrite -N <url> | Exists, `server_mtime` <= `local_mtime` and `size == Content-Length` | Skips download (Server file is not newer than local file '...', skipping.). |
| rget --overwrite -N <url> | Exists, `server_mtime` > `local_mtime` or `size != Content-Length` | Re-downloads from byte 0 via a temp file and atomically replaces local file. |
| rget --overwrite -c -N <url> | Exists, `size < Content-Length` (partial download) | Resumes from local file (or existing partial temp file in `--temp` mode) offset. |
| rget --overwrite -c -N <url> | Exists, `size == Content-Length` and `server_mtime <= local_mtime` | Skips download (Server file is not newer than local file '...', skipping.). |

### **Notes**

Tests for content-disposition:
http://test.greenbytes.de/tech/tc2231/

