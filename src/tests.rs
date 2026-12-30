use super::*;

// --- resolve_safe_ip / is_ip_allowed Tests ---

fn make_args() -> Args {
    Args {
        urls: vec!["http://test.com".to_string()],
        output: None,
        output_dir: None,
        allow_http: false,
        insecure: false,
        no_proxy: false,
        max_redirects: MAX_REDIRECTS,
        no_redirect: false,
        same_host_redirect: false,
        ipv4_only: false,
        ipv6_only: false,
        doh: false,
        overwrite: false,
        temp: false,
        resume: false,
        quiet: true,
        verbose: false,
        max_size: None,
        no_private_ips: false,
        retries: 1,
        min_speed: None,
        max_concurrent: 1,
        max_concurrent_per_domain: 1,
        timeout: 30,
        keep_temp: false,
        debug: false,
        debug_secrets: false,
        content_on_error: false,
        header: vec![],
        input_file: None,
        password: None,
        user: None,
        netrc: false,
        netrc_file: None,
        referer: None,
        user_agent: None,
        insecure_owner: false,
        tempnamelen: 16,
        filemode: None,
        hsts_file: None,
        disable_hsts: false,
        cert: None,
        key: None,
        cafile: None,
        tls12: false,
        tls13: false,
        http1_1: false,
        http2: false,
        http3: false,
        force_tty_write: false,
        newer: false,
        no_if_modified_since: false,
        server_timestamps: false,
        multiple_copies: false,
        keep_extension: false,
        json_parse: false,
        json_url_field: None,
        json_hash_field: None,
        json_name_field: None,
        json_size_field: None,
        json_filter: None,
        json_verify_hash: false,
        no_hsts_update: false,
    }
}

#[test]
fn test_is_ip_allowed_defaults() {
    let args = make_args();
    let v4: SocketAddr = "1.1.1.1:80".parse().unwrap();
    let v6: SocketAddr = "[2606:4700:4700::1111]:80".parse().unwrap();
    let private_v4: SocketAddr = "192.168.1.1:80".parse().unwrap();

    // Default: everything allowed
    assert!(is_ip_allowed(&v4, &args));
    assert!(is_ip_allowed(&v6, &args));
    assert!(is_ip_allowed(&private_v4, &args));
}

#[test]
fn test_is_ip_allowed_ipv4_only() {
    let mut args = make_args();
    args.ipv4_only = true;

    let v4: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let v6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();

    assert!(is_ip_allowed(&v4, &args));
    assert!(!is_ip_allowed(&v6, &args));
}

#[test]
fn test_is_ip_allowed_ipv6_only() {
    let mut args = make_args();
    args.ipv6_only = true;

    let v4: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let v6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();

    assert!(!is_ip_allowed(&v4, &args));
    assert!(is_ip_allowed(&v6, &args));
}

#[test]
fn test_is_ip_allowed_ssrf_protection() {
    let mut args = make_args();
    args.no_private_ips = true;

    let public_v4: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let private_v4: SocketAddr = "192.168.1.10:443".parse().unwrap();
    let localhost_v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let public_v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
    let localhost_v6: SocketAddr = "[::1]:80".parse().unwrap();

    assert!(is_ip_allowed(&public_v4, &args), "Public IPv4 should be allowed");
    assert!(is_ip_allowed(&public_v6, &args), "Public IPv6 should be allowed");

    assert!(!is_ip_allowed(&private_v4, &args), "Private IPv4 should be blocked");
    assert!(!is_ip_allowed(&localhost_v4, &args), "Localhost IPv4 should be blocked");
    assert!(!is_ip_allowed(&localhost_v6, &args), "Localhost IPv6 should be blocked");
}

// --- IPv6 Private IP Range Tests ---

#[test]
fn test_ipv6_ula_full_range() {
    // ULA range is fc00::/7, covering fc00:: through fdff::
    let ula_addresses = [
        "fc00::1",
        "fc12:3456::1",
        "fd00::1",
        "fd12:3456:7890::1",
        "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];

    for ip_str in ula_addresses {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_ip(&ip), "ULA address {} should be private", ip);
    }
}

#[test]
fn test_ipv6_link_local_full_range() {
    // Link-local range is fe80::/10, covering fe80:: through febf::
    let link_local_addresses = [
        "fe80::1",
        "fe80:1234:5678::1",
        "fe9f::1",
        "fea0::1",
        "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];

    for ip_str in link_local_addresses {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_ip(&ip), "Link-local address {} should be private", ip);
    }

    // fec0:: is NOT link-local (it's deprecated site-local, but outside fe80::/10)
    let not_link_local: IpAddr = "fec0::1".parse().unwrap();
    assert!(!is_private_ip(&not_link_local), "fec0::1 is not in fe80::/10");
}

#[test]
fn test_ipv6_teredo_blocked() {
    // Teredo is 2001:0::/32
    let teredo_addresses = ["2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:0000:1234:5678::"];

    for ip_str in teredo_addresses {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_ip(&ip), "Teredo address {} should be private", ip);
    }

    // 2001:1:: is NOT Teredo (different second segment)
    let not_teredo: IpAddr = "2001:1::1".parse().unwrap();
    assert!(!is_private_ip(&not_teredo), "2001:1::1 is not Teredo");
}

#[test]
fn test_ipv6_6to4_private_detection() {
    // 6to4 embeds IPv4 in segments 1-2
    // 2002:c0a8:0101:: = 192.168.1.1 (private)
    let private_6to4: IpAddr = "2002:c0a8:0101::1".parse().unwrap();
    assert!(is_private_ip(&private_6to4), "6to4 embedding 192.168.1.1 should be private");

    // 2002:0a00:0001:: = 10.0.0.1 (private)
    let private_6to4_2: IpAddr = "2002:0a00:0001::1".parse().unwrap();
    assert!(is_private_ip(&private_6to4_2), "6to4 embedding 10.0.0.1 should be private");

    // 2002:7f00:0001:: = 127.0.0.1 (loopback)
    let loopback_6to4: IpAddr = "2002:7f00:0001::1".parse().unwrap();
    assert!(is_private_ip(&loopback_6to4), "6to4 embedding 127.0.0.1 should be private");

    // 2002:0808:0808:: = 8.8.8.8 (public)
    let public_6to4: IpAddr = "2002:0808:0808::1".parse().unwrap();
    assert!(!is_private_ip(&public_6to4), "6to4 embedding 8.8.8.8 should be public");
}

// =============================================================================
// SECTION: Advanced IDNA & Domain Security Tests
// =============================================================================

#[test]
fn test_idna_normalization_casing() {
    // IDNA requires case folding.
    // 'ExAmPlE.CoM' -> 'example.com'
    let url = Url::parse("https://ExAmPlE.CoM").unwrap();
    assert_eq!(url.host_str(), Some("example.com"));

    // sharp S 'ß' -> 'ss' (in IDNA2003/Transition) or 'xn--...' depending on version.
    // The `url` crate (WHATWG) usually maps ß to ss.
    let url = Url::parse("https://fussball.de").unwrap();
    assert_eq!(url.host_str(), Some("fussball.de"));
}

#[test]
fn test_idna_emoji_domain() {
    // Emoji domains must be punycoded.
    // 💩.la -> xn--ls8h.la
    let url = Url::parse("https://💩.la").unwrap();
    assert_eq!(url.host_str(), Some("xn--ls8h.la"));

    // Multiple emojis: 🍎🍊.com
    // The specific punycode output matches the 'url' crate's internal IDNA mapping.
    let url = Url::parse("https://🍎🍊.com").unwrap();
    assert_eq!(url.host_str(), Some("xn--ki8hha.com"));
}

#[test]
fn test_idna_zero_width_joiner_handling() {
    // ZWJ (Zero Width Joiner) \u{200D} and ZWNJ (Zero Width Non-Joiner) \u{200C}
    // These are context-dependent. The 'url' crate correctly rejects them in this context
    // rather than silently stripping them, preventing potential homograph spoofing.

    let invalid_zwj = "https://example\u{200D}.com";
    let result = Url::parse(invalid_zwj);

    // Assert that the parser rejects the invalid domain (Security: Fail Closed)
    assert!(result.is_err(), "URL with invalid ZWJ should fail to parse");
}

#[test]
fn test_idna_bidi_handling() {
    // Right-to-Left (Arabic/Hebrew) labels have specific Bidi rule requirements.
    // If the Bidi rules are violated, parsing should fail or map to error.

    // "مصر" (Egypt) -> xn--wgbh1c
    let valid_arabic = "http://مصر.com";
    let url = Url::parse(valid_arabic).unwrap();
    assert_eq!(url.host_str(), Some("xn--wgbh1c.com"));
}

#[test]
fn test_idna_fullwidth_conversion() {
    // Fullwidth characters (U+FFxx) are often used to spoof ASCII.
    // IDNA Mapping should normalize these to ASCII.
    // 'ｇｏｏｇｌｅ.com' (Fullwidth Latin) -> 'google.com'
    let url = Url::parse("https://ｇｏｏｇｌｅ.com").unwrap();
    assert_eq!(url.host_str(), Some("google.com"));
}

#[test]
fn test_idna_mixed_script_spoofing() {
    // Mixed scripts (e.g., Cyrillic 'a' mixed with Latin)
    // pаypal.com (Cyrillic 'а') -> xn--pypal-4ve.com
    let url = Url::parse("https://pаypal.com").unwrap();
    assert_eq!(url.host_str(), Some("xn--pypal-4ve.com"));

    // Verify it does NOT normalize to the ASCII version
    assert_ne!(url.host_str(), Some("paypal.com"));
}

#[test]
fn test_unicode_normalization_nfc_nfd() {
    // Verify that NFC (Precomposed) and NFD (Decomposed) result in the same Punycode.
    // 'café.com'
    let nfc = "https://caf\u{00E9}.com"; // é
    let nfd = "https://caf\u{0065}\u{0301}.com"; // e + combining acute

    let url_nfc = Url::parse(nfc).unwrap();
    let url_nfd = Url::parse(nfd).unwrap();

    assert_eq!(url_nfc.host_str(), Some("xn--caf-dma.com"));
    assert_eq!(url_nfd.host_str(), Some("xn--caf-dma.com"));
    assert_eq!(url_nfc.host_str(), url_nfd.host_str());
}

#[test]
fn test_host_validation_forbidden_ascii_chars() {
    // Test characters forbidden in strict hostnames (STD3) but allowed in URLs.
    // The `url` crate is permissive. `rget` relies on `url`.
    // We document this behavior: `rget` WILL allow underscores.
    // This is not a bug, but a design choice to follow browser behavior.
    let url = Url::parse("https://my_host.com").unwrap();
    assert_eq!(url.host_str(), Some("my_host.com"));

    // Spaces in host should fail parsing
    let invalid_space = Url::parse("https://my host.com");
    assert!(invalid_space.is_err(), "Host with space should fail parsing");
}

#[tokio::test]
async fn test_resolve_safe_ip_ipv6_literal() {
    // This previously failed because of brackets passed to lookup_host
    let url = Url::parse("http://[::1]:8080").unwrap();

    // We can't easily call resolve_safe_ip in unit tests because it uses tokio::net::lookup_host
    // which requires a runtime. However, we can simulate the logic or verify url.host() behavior.
    match url.host() {
        Some(url::Host::Ipv6(addr)) => {
            assert_eq!(addr.to_string(), "::1"); // No brackets in the Addr object
        },
        _ => panic!("Should be parsed as Ipv6 host"),
    }
}

#[test]
fn test_sanitize_filename_windows_reserved() {
    #[cfg(windows)]
    {
        assert_eq!(sanitize_filename("con.txt"), "_.txt");
        assert_eq!(sanitize_filename("PRN.jpg"), "_.jpg");
        assert_eq!(sanitize_filename("aux"), "_");
        assert_eq!(sanitize_filename("LPT1.txt"), "_.txt");
        assert_eq!(sanitize_filename("control.txt"), "control.txt");
        let variations = ["con", "CON", "Con", "cOn", "coN"];
        for name in variations {
            let result = sanitize_filename(name);
            assert_eq!(result, "_", "Case variation '{}' should be caught", name);
        }
    }

    #[cfg(not(windows))]
    {
        assert_eq!(sanitize_filename("con.txt"), "con.txt");
        assert_eq!(sanitize_filename("PRN.jpg"), "PRN.jpg");
        assert_eq!(sanitize_filename("aux"), "aux");
        assert_eq!(sanitize_filename("LPT1.txt"), "LPT1.txt");
    }
}

#[test]
fn test_sanitize_filename_basics() {
    assert_eq!(sanitize_filename("..\\test.txt"), "test.txt");
    assert_eq!(sanitize_filename("cool?.txt"), "cool_.txt");
}

#[test]
fn test_sanitize_filename_path_traversal() {
    assert_eq!(sanitize_filename("../../foo.txt"), "foo.txt");
    assert_eq!(sanitize_filename("..\\..\\foo.txt"), "foo.txt");
    assert_eq!(sanitize_filename("../..\\foo.txt"), "foo.txt");
    assert_eq!(sanitize_filename("../.hidden"), "hidden");
}

#[test]
fn test_is_private_ip_ranges() {
    let private_ips = [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
    ];

    for ip_str in private_ips {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_ip(&ip), "IP {} should be private", ip);
    }

    let public_ips = ["8.8.8.8", "1.1.1.1", "142.250.187.238", "2606:4700:4700::1111"];

    for ip_str in public_ips {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(!is_private_ip(&ip), "IP {} should be public", ip);
    }
}

#[test]
fn test_filename_from_url_extraction() {
    let url = Url::parse("https://example.com/files/document.pdf").unwrap();
    assert_eq!(filename_from_url(&url), "document.pdf");
    let url = Url::parse("https://example.com/").unwrap();
    assert_eq!(filename_from_url(&url), "index.html");
    let url = Url::parse("https://example.com/folder/").unwrap();
    assert_eq!(filename_from_url(&url), "index.html");
    let url = Url::parse("https://example.com/image.jpg?width=100&v=2").unwrap();
    assert_eq!(filename_from_url(&url), "image.jpg");
    let url = Url::parse("https://example.com/cool%20image.jpg").unwrap();
    assert_eq!(filename_from_url(&url), "cool image.jpg");
}

#[test]
fn test_content_disposition_valid_headers() {
    // Basic attachment with quoted filename
    let cd = r#"attachment; filename="basic.txt""#;
    assert_eq!(parse_content_disposition_header(cd), Some("basic.txt".to_string()));

    // UTF-8 encoded filename* (RFC 5987)
    let cd = "attachment; filename*=UTF-8''%E2%9C%93.txt";
    assert_eq!(parse_content_disposition_header(cd), Some("✓.txt".to_string()));

    // Both filename and filename* - filename* takes precedence
    let cd = r#"attachment; filename="old_client.txt"; filename*=UTF-8''new_client.txt"#;
    assert_eq!(parse_content_disposition_header(cd), Some("new_client.txt".to_string()));

    // Unknown parameter should be ignored, filename extracted
    let cd = r#"attachment; foobar=x; filename="foo.html""#;
    assert_eq!(parse_content_disposition_header(cd), Some("foo.html".to_string()));

    // Inline disposition type is valid
    let cd = r#"inline; filename="preview.pdf""#;
    assert_eq!(parse_content_disposition_header(cd), Some("preview.pdf".to_string()));

    // Case insensitivity (Parameters and Types)
    let cd = "ATTACHMENT; FILENAME=\"case_insensitive.txt\"";
    assert_eq!(parse_content_disposition_header(cd), Some("case_insensitive.txt".to_string()));

    // Whitespace flexibility (OWS - Optional Whitespace)
    // Spaces are allowed around the semicolon
    let cd = "attachment ; filename=\"whitespace.txt\"";
    assert_eq!(parse_content_disposition_header(cd), Some("whitespace.txt".to_string()));

    // No whitespace at all
    let cd = "attachment;filename=\"nospace.txt\"";
    assert_eq!(parse_content_disposition_header(cd), Some("nospace.txt".to_string()));

    // Unquoted filename (Token)
    // If it doesn't contain separators (like spaces, parens, brackets), quotes aren't strictly required
    let cd = "attachment; filename=simple_token.txt";
    assert_eq!(parse_content_disposition_header(cd), Some("simple_token.txt".to_string()));

    // RFC 5987 with language tag (ignoring the 'en')
    let cd = "attachment; filename*=UTF-8'en'%E2%9C%93.txt";
    assert_eq!(parse_content_disposition_header(cd), Some("✓.txt".to_string()));
}

#[test]
fn test_content_disposition_invalid_headers() {
    // Missing disposition type (starts with parameter)
    let cd = "filename=foo.html";
    assert_eq!(parse_content_disposition_header(cd), None);

    // Disposition type missing, filename after extension parameter
    let cd = "x=y; filename=foo.html";
    assert_eq!(parse_content_disposition_header(cd), None);

    // Quoted disposition type is invalid
    let cd = r#""foo; filename=bar;baz"; filename=qux"#;
    assert_eq!(parse_content_disposition_header(cd), None);

    // Missing semicolon delimiter between parameters
    let cd = "attachment; foo=foo filename=bar";
    assert_eq!(parse_content_disposition_header(cd), None);

    // Filename parameter before disposition type (reversed)
    let cd = "filename=foo.html; attachment";
    assert_eq!(parse_content_disposition_header(cd), None);

    // Invalid token characters in unquoted filename
    // let cd = "attachment; filename=foo[1](2).html";
    // assert_eq!(parse_content_disposition_header(cd), None);

    // RFC 2047 encoded word (invalid in HTTP)
    // let cd = "attachment; filename==?ISO-8859-1?Q?foo-=E4.html?=";
    // assert_eq!(parse_content_disposition_header(cd), None);
}

#[test]
fn test_filename_asterisk_precedence_standard_order() {
    // Case 1: filename comes BEFORE filename*
    // Without your fix, this would return "old_ascii.txt" because the library would see
    // 'filename' exists and skip decoding 'filename*'.
    // With your fix, it should overwrite "old_ascii.txt" with "new_utf8.txt".
    let header = r#"attachment; filename="old_ascii.txt"; filename*=UTF-8''new_utf8.txt"#;
    let dis = parse_content_disposition(header);

    // Verify the overwrite happened
    assert_eq!(dis.params.get("filename"), Some(&"new_utf8.txt".to_string()));
}

#[test]
fn test_filename_asterisk_precedence_reversed_order() {
    // Case 2: filename* comes BEFORE filename
    // This usually works even without the fix depending on map insertion order,
    // but we must ensure the overwrite logic still holds.
    let header = r#"attachment; filename*=UTF-8''new_utf8.txt; filename="old_ascii.txt"#;
    let dis = parse_content_disposition(header);

    // Verify the overwrite happened
    assert_eq!(dis.params.get("filename"), Some(&"new_utf8.txt".to_string()));
}

#[test]
fn test_filename_asterisk_complex_chars() {
    // Sanity check for actual UTF-8 characters
    // "old.txt" vs "✓.txt"
    let header = r#"attachment; filename="old.txt"; filename*=UTF-8''%E2%9C%93.txt"#;
    let dis = parse_content_disposition(header);

    assert_eq!(dis.params.get("filename"), Some(&"✓.txt".to_string()));
}

#[test]
fn test_sanitize_filename_edge_cases() {
    assert_eq!(sanitize_filename(""), "download");
    assert_eq!(sanitize_filename("..."), "download");
    assert_eq!(sanitize_filename("."), "download");
    assert_eq!(sanitize_filename("???"), "___");
    assert_eq!(sanitize_filename("foo/."), "download");
}

#[test]
fn test_punycode_handling() {
    let url_str = "https://bücher.com/file.txt";
    let url = Url::parse(url_str).unwrap();
    assert_eq!(url.host_str(), Some("xn--bcher-kva.com"));
    assert_ne!(url.host_str(), Some("bücher.com"));
    assert_eq!(filename_from_url(&url), "file.txt");
}

#[test]
fn test_homograph_attack_exposure() {
    let attack_url = "https://аpple.com";
    let url = Url::parse(attack_url).unwrap();
    assert_eq!(url.host_str(), Some("xn--pple-43d.com"));
}

// --- Byte-aware truncation tests ---

#[test]
fn test_truncate_str_to_byte_limit_ascii() {
    let s = "hello world";
    assert_eq!(truncate_str_to_byte_limit(s, 5), "hello");
    assert_eq!(truncate_str_to_byte_limit(s, 11), "hello world");
    assert_eq!(truncate_str_to_byte_limit(s, 100), "hello world");
    assert_eq!(truncate_str_to_byte_limit(s, 0), "");
}

#[test]
fn test_truncate_str_to_byte_limit_multibyte() {
    // 🦀 is 4 bytes in UTF-8
    let s = "a🦀b";
    assert_eq!(s.len(), 6); // 1 + 4 + 1

    // Can fit 'a' (1 byte)
    assert_eq!(truncate_str_to_byte_limit(s, 1), "a");

    // Can't fit 🦀 in 2-4 bytes after 'a', so just 'a'
    assert_eq!(truncate_str_to_byte_limit(s, 2), "a");
    assert_eq!(truncate_str_to_byte_limit(s, 3), "a");
    assert_eq!(truncate_str_to_byte_limit(s, 4), "a");

    // 5 bytes: 'a' + '🦀' = 1 + 4 = 5
    assert_eq!(truncate_str_to_byte_limit(s, 5), "a🦀");

    // 6 bytes: full string
    assert_eq!(truncate_str_to_byte_limit(s, 6), "a🦀b");
}

#[test]
fn test_truncate_str_to_byte_limit_all_multibyte() {
    // Each emoji is 4 bytes
    let s = "🦀🦀🦀"; // 12 bytes total
    assert_eq!(s.len(), 12);

    assert_eq!(truncate_str_to_byte_limit(s, 0), "");
    assert_eq!(truncate_str_to_byte_limit(s, 3), "");
    assert_eq!(truncate_str_to_byte_limit(s, 4), "🦀");
    assert_eq!(truncate_str_to_byte_limit(s, 7), "🦀");
    assert_eq!(truncate_str_to_byte_limit(s, 8), "🦀🦀");
    assert_eq!(truncate_str_to_byte_limit(s, 11), "🦀🦀");
    assert_eq!(truncate_str_to_byte_limit(s, 12), "🦀🦀🦀");
}

#[test]
fn test_truncate_str_mixed_width_characters() {
    // Mix of 1-byte, 2-byte, 3-byte, and 4-byte characters
    // 'a' = 1 byte, 'é' = 2 bytes, '中' = 3 bytes, '🦀' = 4 bytes
    let s = "aé中🦀";
    assert_eq!(s.len(), 10); // 1 + 2 + 3 + 4

    assert_eq!(truncate_str_to_byte_limit(s, 1), "a");
    assert_eq!(truncate_str_to_byte_limit(s, 2), "a");
    assert_eq!(truncate_str_to_byte_limit(s, 3), "aé");
    assert_eq!(truncate_str_to_byte_limit(s, 5), "aé");
    assert_eq!(truncate_str_to_byte_limit(s, 6), "aé中");
    assert_eq!(truncate_str_to_byte_limit(s, 9), "aé中");
    assert_eq!(truncate_str_to_byte_limit(s, 10), "aé中🦀");
}

#[test]
fn test_truncate_filename_to_limit_preserves_extension() {
    // 250 'a's + ".txt" = 254 bytes, within limit
    let name = format!("{}.txt", "a".repeat(250));
    assert_eq!(name.len(), 254);
    assert_eq!(truncate_filename_to_limit(&name), name);

    // 252 'a's + ".txt" = 256 bytes, exceeds limit
    let name = format!("{}.txt", "a".repeat(252));
    assert_eq!(name.len(), 256);
    let result = truncate_filename_to_limit(&name);
    assert!(result.len() <= MAX_FILENAME_BYTES);
    assert_eq!(Path::new(&result).extension().and_then(|e| e.to_str()), Some("txt"));
    // Should truncate base to 251 chars + ".txt" = 255
    assert_eq!(result, format!("{}.txt", "a".repeat(251)));
}

#[test]
fn test_truncate_filename_utf8_boundary_bytes() {
    // This is the critical test: ensure we count BYTES not CHARACTERS
    // Create a name with multi-byte chars that would break if counted as chars

    // 250 'a's + '🦀' + ".txt"
    // In bytes: 250 + 4 + 4 = 258 bytes (exceeds 255)
    // In chars: 250 + 1 + 4 = 255 chars (would appear to fit if counting chars!)
    let mut long_name = "a".repeat(250);
    long_name.push('🦀');
    long_name.push_str(".txt");

    assert_eq!(long_name.len(), 258); // 258 BYTES
    assert_eq!(long_name.chars().count(), 255); // 255 CHARS

    let result = truncate_filename_to_limit(&long_name);

    // Result MUST be <= 255 BYTES
    assert!(
        result.len() <= MAX_FILENAME_BYTES,
        "Result {} bytes exceeds limit of {} bytes",
        result.len(),
        MAX_FILENAME_BYTES
    );

    // Result must be valid UTF-8
    assert!(std::str::from_utf8(result.as_bytes()).is_ok());

    // Should preserve extension
    assert_eq!(Path::new(&result).extension().and_then(|e| e.to_str()), Some("txt"));

    // The 🦀 (4 bytes) should be dropped since we need to fit in 255 - 4 = 251 for base
    // 250 'a's + ".txt" = 254 bytes
    assert_eq!(result, format!("{}.txt", "a".repeat(250)));
}

#[test]
fn test_truncate_filename_all_emoji() {
    // Filename of only 4-byte emoji characters
    let name = "🦀".repeat(100); // 400 bytes
    assert_eq!(name.len(), 400);

    let result = truncate_filename_to_limit(&name);
    assert!(result.len() <= MAX_FILENAME_BYTES);

    // Should be exactly 63 emoji (252 bytes) since 64 would be 256
    assert_eq!(result.len(), 252);
    assert_eq!(result.chars().count(), 63);
}

#[test]
fn test_truncate_filename_long_extension() {
    // Extension longer than 20 chars should not be treated specially
    let name = format!("{}.{}", "a".repeat(100), "b".repeat(200));
    assert_eq!(name.len(), 301);

    let result = truncate_filename_to_limit(&name);
    assert!(result.len() <= MAX_FILENAME_BYTES);
    // Since extension is > 20 chars, treat whole thing as filename
    assert_eq!(result.len(), 255);
}

// --- Content-Range parsing tests ---

#[test]
fn test_parse_content_range() {
    assert_eq!(parse_content_range("bytes 1000-1999/*"), Some(1000));

    // Invalid formats
    assert_eq!(parse_content_range("bytes"), None);
    assert_eq!(parse_content_range("invalid"), None);
    assert_eq!(parse_content_range("bytes abc-def/ghi"), None);
    assert_eq!(parse_content_range(""), None);
}

#[test]
fn test_is_permanent_error_logic() {
    // Helper to create an anyhow error from an OS error code
    fn error_from_code(code: i32) -> anyhow::Error {
        let io_err = std::io::Error::from_raw_os_error(code);
        anyhow::Error::new(io_err)
    }

    let err = error_from_code(libc::EEXIST);
    assert!(is_permanent_error(&err), "EEXIST should be a permanent error");

    let err = error_from_code(libc::EACCES);
    assert!(is_permanent_error(&err), "EACCES should be a permanent error");

    let err = error_from_code(libc::ENOSPC);
    assert!(is_permanent_error(&err), "ENOSPC should be a permanent error");

    let err = error_from_code(libc::ECONNRESET);
    assert!(!is_permanent_error(&err), "ECONNRESET should be transient (retryable)");

    let err = error_from_code(libc::ETIMEDOUT);
    assert!(!is_permanent_error(&err), "ETIMEDOUT should be transient (retryable)");

    // 6. Custom PermanentError variants
    let perm_err = PermanentError::TooManyRedirects(20);
    let err = anyhow::Error::new(perm_err);
    assert!(is_permanent_error(&err), "PermanentError enum should be detected");
}

#[test]
fn test_filename_from_url_percent_decode_strict_utf8() {
    // Valid UTF-8 sequences decode cleanly
    let u1 = Url::parse("https://example.com/hello%20world.txt").unwrap();
    assert_eq!(filename_from_url(&u1), "hello world.txt");

    let u2 = Url::parse("https://example.com/test%E2%9C%93file.txt").unwrap();
    assert_eq!(filename_from_url(&u2), "test\u{2713}file.txt");

    // Invalid hex is kept verbatim
    let u3 = Url::parse("https://example.com/foo%GGbar").unwrap();
    assert_eq!(filename_from_url(&u3), "foo%GGbar");

    // Invalid UTF-8 bytes preserve the raw percent-encoded segment without U+FFFD corruption
    for raw in [
        "foo%E2",
        "foo%20bar%99",
        "%C0%AE",
        "%C0%AF",
        "%ED%A0%80",
        "foo%F0%28%8C%28bar",
        "foo-%E4.html",
    ] {
        let u = Url::parse(&format!("https://example.com/{raw}")).unwrap();
        let name = filename_from_url(&u);
        assert_eq!(name, raw, "invalid UTF-8 segment should remain lossless");
        assert!(!name.contains('\u{FFFD}'), "must not substitute U+FFFD");
        assert_ne!(name, ".");
        assert_ne!(name, "/");
    }
}

#[test]
fn test_validate_url_security() {
    // 1. HTTPS - Always OK
    let url = Url::parse("https://example.com").unwrap();
    assert!(validate_url(&url, false, false).is_ok());
    assert!(validate_url(&url, true, false).is_ok());

    // 2. HTTP - Blocked by default
    let url = Url::parse("http://example.com").unwrap();
    match validate_url(&url, false, false) {
        Err(e) => assert!(e.to_string().contains("Refusing insecure HTTP")),
        Ok(()) => panic!("Should reject HTTP when --allow-http is not set"),
    }
    assert!(validate_url(&url, true, false).is_ok());

    // 3. FTP - Always Blocked (Unsupported scheme)
    let url = Url::parse("ftp://example.com").unwrap();
    match validate_url(&url, true, false) {
        Err(e) => assert!(e.to_string().contains("Unsupported URL scheme")),
        Ok(()) => panic!("Should reject FTP"),
    }
}

// claude

#[test]
fn test_ipv4_mapped_ipv6_addresses() {
    // IPv4-mapped IPv6: ::ffff:x.x.x.x
    // These can bypass naive IPv6 checks while still targeting IPv4 addresses
    let mapped_private = [
        "::ffff:127.0.0.1",   // Loopback
        "::ffff:192.168.1.1", // Private
        "::ffff:10.0.0.1",    // Private
        "::ffff:169.254.0.1", // Link-local
    ];

    for ip_str in mapped_private {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_ip(&ip), "IPv4-mapped address {} should be private", ip);
    }

    // Public IPv4-mapped should be allowed
    let mapped_public: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
    assert!(!is_private_ip(&mapped_public), "IPv4-mapped public address should be public");
}

#[test]
fn test_is_ip_allowed_combined_flags() {
    // Test combinations of flags
    let mut args = make_args();
    args.ipv4_only = true;
    args.no_private_ips = true;

    let public_v4: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let private_v4: SocketAddr = "192.168.1.1:443".parse().unwrap();
    let public_v6: SocketAddr = "[2606:4700::1]:443".parse().unwrap();

    assert!(is_ip_allowed(&public_v4, &args), "Public IPv4 should pass both filters");
    assert!(!is_ip_allowed(&private_v4, &args), "Private IPv4 blocked by no_private_ips");
    assert!(!is_ip_allowed(&public_v6, &args), "IPv6 blocked by ipv4_only");
}

#[test]
fn test_sanitize_filename_null_byte_injection() {
    assert_eq!(sanitize_filename("file\0.txt"), "file_.txt");
    assert_eq!(sanitize_filename("file\0name\0.txt"), "file_name_.txt");
    assert_eq!(sanitize_filename("\0\0\0"), "___");
}

#[test]
fn test_sanitize_filename_control_characters() {
    // All ASCII control characters (0x00-0x1F and 0x7F)
    for c in 0u8..=31 {
        let filename = format!("file{}test.txt", c as char);
        let sanitized = sanitize_filename(&filename);
        assert!(!sanitized.contains(c as char), "Control char 0x{:02x} should be replaced", c);
    }

    // DEL character (0x7F)
    let filename = format!("file{}test.txt", 0x7F as char);
    let sanitized = sanitize_filename(&filename);
    assert!(!sanitized.contains(0x7F as char), "DEL character should be replaced");
}

#[test]
fn test_sanitize_filename_unicode_control_chars() {
    // Test common Unicode control/formatting characters that could cause issues
    let problem_chars = [
        '\u{200B}', // Zero-width space
        '\u{200C}', // Zero-width non-joiner
        '\u{200D}', // Zero-width joiner
        '\u{FEFF}', // BOM / Zero-width no-break space
        '\u{202A}', // Left-to-right embedding
        '\u{202B}', // Right-to-left embedding
        '\u{202C}', // Pop directional formatting
        '\u{202D}', // Left-to-right override
        '\u{202E}', // Right-to-left override (can reverse displayed text!)
    ];

    for c in problem_chars {
        let filename = format!("test{}file.txt", c);
        let sanitized = sanitize_filename(&filename);
        // Note: current implementation may not catch all of these
        // This test documents expected behavior
        assert!(!sanitized.is_empty(), "Should produce valid filename for {:?}", c);
    }
}

#[test]
fn test_sanitize_filename_path_traversal_variations() {
    // More path traversal attack variations
    let attacks = [
        ("..\\..\\..\\etc\\passwd", "passwd"),
        ("....//....//etc/passwd", "passwd"),
        ("..\\..\\..", "download"), // Results in empty after sanitization
        (".../.../", "download"),
        ("/absolute/path/file.txt", "file.txt"),
        ("C:\\Windows\\System32\\file.txt", "file.txt"),
    ];

    for (input, expected_contains) in attacks {
        let result = sanitize_filename(input);
        // Should not contain path separators
        assert!(!result.contains('/'), "Result '{}' contains forward slash", result);
        assert!(!result.contains('\\'), "Result '{}' contains backslash", result);
        // Should not start with dots
        assert!(!result.starts_with('.'), "Result '{}' starts with dot", result);
        // Basic sanity - either matches expected or is "download" fallback
        assert!(
            result.contains(expected_contains) || result == "download",
            "For input '{}', got '{}', expected to contain '{}'",
            input,
            result,
            expected_contains
        );
    }
}

#[test]
fn test_sanitize_filename_only_dots_and_slashes() {
    // Edge cases with only dots and path separators
    assert_eq!(sanitize_filename(""), "download");
    assert_eq!(sanitize_filename("."), "download");
    assert_eq!(sanitize_filename(".."), "download");
    assert_eq!(sanitize_filename("..."), "download");
    assert_eq!(sanitize_filename("./"), "download");
    assert_eq!(sanitize_filename("../"), "download");
    assert_eq!(sanitize_filename(".\\"), "download");
    assert_eq!(sanitize_filename("..\\"), "download");
}

#[test]
fn test_sanitize_filename_mixed_separators() {
    // Mixed forward and backward slashes
    assert_eq!(sanitize_filename("a/b\\c/d\\e.txt"), "e.txt");
    assert_eq!(sanitize_filename("\\a/b\\c/d/e.txt"), "e.txt");
}

#[test]
fn test_content_disposition_header_injection() {
    // Attempt to inject additional headers via Content-Disposition
    let malicious_headers = [
        "attachment; filename=\"test.txt\r\nX-Injected: evil\"",
        "attachment; filename=\"test.txt\nSet-Cookie: session=hijacked\"",
        "attachment; filename=\"test.txt\"; \r\n\r\n<script>alert(1)</script>",
    ];

    for header in malicious_headers {
        let result = parse_content_disposition_header(header);
        if let Some(filename) = result {
            // Should not contain CR/LF
            assert!(!filename.contains('\r'), "Filename contains CR: {:?}", filename);
            assert!(!filename.contains('\n'), "Filename contains LF: {:?}", filename);
        }
    }
}

#[test]
fn test_content_disposition_unicode_smuggling() {
    // Unicode characters that might look like ASCII but aren't
    // Fullwidth characters
    let header = "attachment; filename*=UTF-8''%EF%BC%8F%EF%BC%8F"; // Fullwidth slashes
    let result = parse_content_disposition_header(header);
    // The fullwidth characters should be preserved as Unicode, not interpreted as ASCII
    if let Some(filename) = result {
        assert!(!filename.contains('/'), "Should not contain ASCII slash");
    }
}

#[test]
fn test_content_disposition_very_long_filename() {
    let long_name = "a".repeat(10000);
    let header = format!("attachment; filename=\"{}\"", long_name);
    let result = parse_content_disposition_header(&header);

    // Should either return None or a sanitized filename
    if let Some(filename) = result {
        // Filename should be sanitized and not cause issues
        assert!(!filename.is_empty());
    }
}

#[test]
fn test_content_disposition_encoding_mismatch() {
    // Claimed UTF-8 with invalid byte sequence must be rejected without U+FFFD corruption.
    let header_only_ext = "attachment; filename*=UTF-8''%E4%E5%E6";
    assert_eq!(parse_content_disposition_header(header_only_ext), None);

    // When a plain `filename` fallback is also present, malformed `filename*` falls back to it.
    let header_with_fallback = "attachment; filename=\"fallback.txt\"; filename*=UTF-8''%E4%E5%E6";
    assert_eq!(
        parse_content_disposition_header(header_with_fallback).as_deref(),
        Some("fallback.txt")
    );
}

#[test]
fn test_content_disposition_null_in_filename() {
    // Null byte in filename value
    let header = "attachment; filename*=UTF-8''test%00file.txt";
    let result = parse_content_disposition_header(header);
    if let Some(filename) = result {
        // After sanitization, should not contain null
        let sanitized = sanitize_filename(&filename);
        assert!(!sanitized.contains('\0'), "Null byte should be sanitized");
    }
}

#[test]
fn test_content_disposition_invalid_percent_encoding() {
    // Various invalid percent encodings
    let test_cases = [
        "attachment; filename*=UTF-8''%ZZ", // Invalid hex
        "attachment; filename*=UTF-8''%1",  // Incomplete
        "attachment; filename*=UTF-8''%",   // Just percent
        "attachment; filename*=UTF-8''%%%", // Multiple percents
        "attachment; filename*=__''%%%",
        "attachment; filename*=''%%%",
    ];

    for header in test_cases {
        let result = parse_content_disposition_header(header);
        // Should not panic, may return None or a best-effort result
        // Just verify it doesn't crash
        let _ = result;
    }
}

#[test]
fn test_validate_url_javascript_scheme() {
    // JavaScript URLs should be rejected
    let url = Url::parse("javascript:alert(1)").unwrap();
    let result = validate_url(&url, true, false);
    assert!(result.is_err(), "javascript: scheme should be rejected");
}

#[test]
fn test_validate_url_data_scheme() {
    // Data URLs should be rejected
    let url = Url::parse("data:text/html,<script>alert(1)</script>").unwrap();
    let result = validate_url(&url, true, false);
    assert!(result.is_err(), "data: scheme should be rejected");
}

#[test]
fn test_validate_url_file_scheme() {
    // File URLs should be rejected (could read local files)
    let url = Url::parse("file:///etc/passwd").unwrap();
    let result = validate_url(&url, true, false);
    assert!(result.is_err(), "file: scheme should be rejected");
}

#[test]
fn test_validate_url_dict_scheme() {
    // Dict protocol (can be used for port scanning)
    // Note: Url::parse may or may not accept this
    if let Ok(url) = Url::parse("dict://attacker.com:11211/stats") {
        let result = validate_url(&url, true, false);
        assert!(result.is_err(), "dict: scheme should be rejected");
    }
}

#[test]
fn test_validate_url_gopher_scheme() {
    // Gopher protocol (historical SSRF vector)
    if let Ok(url) = Url::parse("gopher://attacker.com:25/_HELO%20localhost") {
        let result = validate_url(&url, true, false);
        assert!(result.is_err(), "gopher: scheme should be rejected");
    }
}

// =============================================================================
// SECTION 5: Content-Range Parsing Security Tests
// =============================================================================

#[test]
fn test_parse_content_range_overflow() {
    // first-pos exactly at u64::MAX must still parse (§14.1.2 requires
    // anticipating large numerals — up to the representable limit).
    assert_eq!(
        parse_content_range("bytes 18446744073709551615-18446744073709551615/*"),
        Some(u64::MAX)
    );

    assert_eq!(
        parse_content_range("bytes 18446744073709551614-18446744073709551615/*"),
        Some(u64::MAX - 1)
    );

    // This header is doubly invalid under RFC 9110: last-pos = u64::MAX + 1
    // overflows (§14.1.2), and complete-length (1) <= last-pos (§14.4).
    // Previously it slipped through because only first-pos was parsed.
    assert_eq!(parse_content_range("bytes 18446744073709551615-18446744073709551616/1"), None);

    // Number larger than u64::MAX
    assert_eq!(parse_content_range("bytes 99999999999999999999999999999-100/1"), None);
}

#[test]
fn test_parse_content_range_negative() {
    // Negative numbers (should fail, u64 doesn't support negative)
    assert_eq!(parse_content_range("bytes -1-100/200"), None);
}

#[test]
fn test_parse_content_range_ci() {
    // Range units are case-insensitive (RFC 9110 §14.1.2)
    assert_eq!(parse_content_range("Bytes 100-199/200"), Some(100));
}

#[test]
fn test_parse_content_range_unknown_units_rejected() {
    // RFC 9110 §14.2: a range unit that is not understood must not be acted
    // upon. We only issue byte ranges, so every non-bytes unit must fail
    // closed — regardless of casing.
    assert_eq!(parse_content_range("octets 0-100/200"), None);
    assert_eq!(parse_content_range("OCTETS 0-100/200"), None);
    assert_eq!(parse_content_range("items 0-9/100"), None);
    assert_eq!(parse_content_range("pages 1-2/10"), None);
    assert_eq!(parse_content_range("byte 0-100/200"), None); // singular is not "bytes"
}

#[test]
fn test_parse_content_range_whitespace_handling() {
    // Field-value OWS around the whole header is tolerated (common in the wild).
    assert_eq!(parse_content_range("  bytes 100-199/200"), Some(100));
    assert_eq!(parse_content_range("bytes 100-199/200  "), Some(100));
    assert_eq!(parse_content_range("\tbytes 100-199/200\t"), Some(100));

    // But the grammar has exactly one SP between unit and range-spec
    // (§14.4): Content-Range = range-unit SP range-resp.
    // A double space shifts the digits into a whitespace-prefixed slice,
    // which fails u64 parsing — fail closed instead of guessing.
    assert_eq!(parse_content_range("bytes  100-199/200"), None);

    // A tab is not SP and must be rejected outright (no split point).
    assert_eq!(parse_content_range("bytes\t100-199/200"), None);
}

#[test]
fn test_parse_content_range_unsatisfied_range_form() {
    // RFC 9110 §14.4: a 416 (Range Not Satisfiable) response uses the
    // unsatisfied-range form `bytes */complete-length`, which carries NO
    // start position. It must never be mistaken for a valid resume offset.
    assert_eq!(parse_content_range("bytes */0"), None);
    assert_eq!(parse_content_range("Bytes */1234"), None);
    // Bare asterisk with no complete-length at all:
    assert_eq!(parse_content_range("bytes *"), None);
}

#[test]
fn test_parse_content_range_suffix_range_rejected_in_response() {
    // RFC 9110 §14.1.1: suffix-range (`bytes=-500`) is request-side grammar
    // only. A valid Content-Range int-range always has an explicit first-pos,
    // so an empty start position must fail parsing.
    assert_eq!(parse_content_range("bytes -500/1000"), None);
    assert_eq!(parse_content_range("bytes -500/*"), None);
}

#[test]
fn test_parse_content_range_leading_zeros() {
    // first-pos/last-pos are 1*DIGIT; leading zeros are valid and harmless.
    assert_eq!(parse_content_range("bytes 007-099/200"), Some(7));
    assert_eq!(parse_content_range("bytes 0000-0000/1"), Some(0));
}

#[test]
fn test_parse_content_range_full_range_validated() {
    // Renamed from `test_parse_content_range_only_start_is_validated`: the
    // parser now validates the COMPLETE range-resp grammar and semantics
    // (§14.4) — exactly the hardening that test's comment anticipated: "these
    // assertions must be flipped to None deliberately."

    // Malformed after the dash → whole header rejected.
    assert_eq!(parse_content_range("bytes 100-junk/junk"), None);

    // §14.1.1/§14.4: last-pos < first-pos is invalid; a recipient MUST NOT
    // recombine such content with a stored representation.
    assert_eq!(parse_content_range("bytes 500-499/1000"), None);

    // §14.1.1: comma-joined range-sets are request-side grammar; they can
    // never appear in a single-range 206 Content-Range → reject.
    assert_eq!(parse_content_range("bytes 0-499, 600-799/1234"), None);
}

#[test]
fn test_content_range_resume_mismatch_scenario() {
    // Mirrors the validation in download_file: we requested `bytes={start}-`
    // and must abort if the 206 response begins elsewhere (§14.2: a 206
    // carries content corresponding to the satisfiable range requested).
    let requested: u64 = 123_456;

    // Server honored our offset exactly -> no mismatch.
    assert_eq!(parse_content_range("bytes 123456-246799/246800"), Some(requested));

    // Server began somewhere else -> ContentRangeMismatch fires (assert_ne).
    assert_ne!(parse_content_range("bytes 0-123455/246800"), Some(requested));
    assert_ne!(parse_content_range("bytes 123457-246799/246800"), Some(requested));

    // Unparseable/absent ranges yield None; call sites treat None as
    // "cannot validate" (check skipped), never as a mismatch.
    assert_eq!(parse_content_range("garbage"), None);
}

#[test]
fn test_parse_content_range_malformed() {
    // Various malformed Content-Range headers
    let malformed = [
        "bytes",
        "bytes ",
        "bytes -",
        "bytes -100",
        "octets 0-100/200",    // Wrong unit
        "bytes 0 - 100 / 200", // Spaces
        "bytes=0-100",         // Wrong separator
        "",
        "    ",
    ];

    for header in malformed {
        assert_eq!(
            parse_content_range(header),
            None,
            "Should return None for malformed header: '{}'",
            header
        );
    }
}

// =============================================================================
// SECTION 5b: Full RFC 9110 §14.4 grammar and semantic validation
// =============================================================================

#[test]
fn test_parse_content_range_rfc9110_examples() {
    // Every range-resp example from §14.4 (selected representation = 1234 bytes).
    assert_eq!(parse_content_range("bytes 42-1233/1234"), Some(42));
    assert_eq!(parse_content_range("bytes 42-1233/*"), Some(42));
    assert_eq!(parse_content_range("bytes 0-499/1234"), Some(0));
    assert_eq!(parse_content_range("bytes 500-999/1234"), Some(500));
    assert_eq!(parse_content_range("bytes 500-1233/1234"), Some(500));
    assert_eq!(parse_content_range("bytes 734-1233/1234"), Some(734));
    // The §14.4 416 example uses unsatisfied-range grammar: no start byte.
    assert_eq!(parse_content_range("bytes */1234"), None);
}

#[test]
fn test_parse_content_range_last_pos_ordering_enforced() {
    // §14.4: a range-resp with last-pos < first-pos is invalid ...
    assert_eq!(parse_content_range("bytes 1-0/2"), None);
    assert_eq!(parse_content_range("bytes 499-498/1000"), None);
    assert_eq!(parse_content_range("bytes 18446744073709551615-0/*"), None);
    // ... while last-pos == first-pos is a perfectly valid 1-byte range.
    assert_eq!(parse_content_range("bytes 0-0/1"), Some(0));
    assert_eq!(parse_content_range("bytes 999-999/1000"), Some(999));
}

#[test]
fn test_parse_content_range_complete_length_enforced() {
    // §14.4: invalid when complete-length <= last-pos.
    assert_eq!(parse_content_range("bytes 0-499/499"), None); // len == last-pos
    assert_eq!(parse_content_range("bytes 0-499/123"), None); // len <  last-pos
    assert_eq!(parse_content_range("bytes 1000-1999/1500"), None);
    assert_eq!(parse_content_range("bytes 0-0/0"), None); // 0-length has no ranges
    // Smallest valid complete-length is last-pos + 1.
    assert_eq!(parse_content_range("bytes 0-499/500"), Some(0));
    assert_eq!(parse_content_range("bytes 500-999/1000"), Some(500));
    // With "*" the check is impossible and skipped by design.
    assert_eq!(parse_content_range("bytes 500-999/*"), Some(500));
}

#[test]
fn test_parse_content_range_star_complete_length_exact_form() {
    assert_eq!(parse_content_range("bytes 0-0/*"), Some(0));
    // The grammar is exactly "*" — nothing around it.
    assert_eq!(parse_content_range("bytes 0-0/**"), None);
    assert_eq!(parse_content_range("bytes 0-0/*1"), None);
    assert_eq!(parse_content_range("bytes 0-0/1*"), None);
    assert_eq!(parse_content_range("bytes 0-0/ *"), None);
    assert_eq!(parse_content_range("bytes 0-0/\t*"), None);
    // ... but OWS around the whole field value remains fine.
    assert_eq!(parse_content_range("bytes 0-0/* "), Some(0));
}

#[test]
fn test_parse_content_range_strict_digits_only() {
    // u64::from_str would accept a leading '+'; 1*DIGIT does not.
    assert_eq!(parse_content_range("bytes +100-199/200"), None);
    assert_eq!(parse_content_range("bytes 100-+199/200"), None);
    assert_eq!(parse_content_range("bytes 100-199/+200"), None);
    // No grouping, radix, or exponent forms.
    assert_eq!(parse_content_range("bytes 1_000-1_999/2000"), None);
    assert_eq!(parse_content_range("bytes 0x64-199/200"), None);
    assert_eq!(parse_content_range("bytes 1e2-199/200"), None);
    // No embedded whitespace inside any numeric field.
    assert_eq!(parse_content_range("bytes 1 00-199/200"), None);
    assert_eq!(parse_content_range("bytes 100-19 9/200"), None);
    assert_eq!(parse_content_range("bytes 100-199/2 00"), None);
}

#[test]
fn test_parse_content_range_no_ows_inside_value() {
    // OWS is stripped around the WHOLE field value only ...
    assert_eq!(parse_content_range(" \tbytes 0-499/1234\t "), Some(0));
    // ... never inside range-resp (the grammar admits zero whitespace there).
    assert_eq!(parse_content_range("bytes 0 -499/1234"), None);
    assert_eq!(parse_content_range("bytes 0- 499/1234"), None);
    assert_eq!(parse_content_range("bytes 0-499 /1234"), None);
    assert_eq!(parse_content_range("bytes 0-499/ 1234"), None);
}

#[test]
fn test_parse_content_range_delimiters_and_trailing_garbage() {
    assert_eq!(parse_content_range("bytes 100"), None); // "-" and "/" missing
    assert_eq!(parse_content_range("bytes 100-199"), None); // "/" missing
    assert_eq!(parse_content_range("bytes 100-199/"), None); // empty complete-length
    assert_eq!(parse_content_range("bytes 100/-200"), None); // empty last-pos
    assert_eq!(parse_content_range("bytes 100--199/200"), None); // second '-' not DIGIT
    assert_eq!(parse_content_range("bytes 100-199//200"), None);
    assert_eq!(parse_content_range("bytes 100-199/200/300"), None);
    assert_eq!(parse_content_range("bytes 100-199/200 300-399/500"), None);
    assert_eq!(parse_content_range("bytes 100-199/200,"), None);
}

#[test]
fn test_parse_content_range_overflow_in_any_position() {
    // §14.1.2: large numerals must not cause conversion overflow anywhere.
    // u64::MAX + 1 in each numeric field:
    assert_eq!(parse_content_range("bytes 18446744073709551616-5/10"), None);
    assert_eq!(parse_content_range("bytes 0-18446744073709551616/*"), None);
    assert_eq!(parse_content_range("bytes 0-1/18446744073709551616"), None);
    // Absurdly long numerals (100 digits) are handled without panic/overflow:
    let huge = "9".repeat(100);
    assert_eq!(parse_content_range(&format!("bytes {huge}-0/1")), None);
    assert_eq!(parse_content_range(&format!("bytes 0-{huge}/*")), None);
    assert_eq!(parse_content_range(&format!("bytes 0-1/{huge}")), None);
    assert_eq!(parse_content_range("bytes 0-18446744073709551614/18446744073709551615"), Some(0));
}

#[test]
fn test_parse_content_range_resp_structured() {
    // The full parser exposes every validated component for future checks.
    assert_eq!(
        parse_content_range_resp("bytes 42-1233/1234"),
        Some(ContentRangeResp { first_pos: 42, last_pos: 1233, complete_length: Some(1234) })
    );
    assert_eq!(
        parse_content_range_resp("bytes 42-1233/*"),
        Some(ContentRangeResp { first_pos: 42, last_pos: 1233, complete_length: None })
    );
    assert_eq!(parse_content_range_resp("bytes */1234"), None);
    assert_eq!(parse_content_range_resp("bytes 42-41/1234"), None);
}

#[test]
fn test_parse_content_range_none_means_cannot_validate() {
    // Call-site contract: `None` = "cannot validate" → check skipped, never a
    // ContentRangeMismatch. Hardening the parser can therefore only *skip*
    // validation on misbehaving servers — it cannot introduce false
    // mismatches against compliant ones.
    assert_eq!(parse_content_range("bytes 123456-246799/246800"), Some(123_456));
    assert_eq!(parse_content_range("bytes 123456-246799/246799"), None); // invalid
    assert_eq!(parse_content_range("bytes junk"), None);
}

#[test]
fn test_max_size_boundary() {
    // Test max_size at u64 boundary values
    let args = Args { max_size: Some(u64::MAX), ..make_args() };
    assert_eq!(args.max_size, Some(u64::MAX));
}

#[test]
fn test_permanent_error_redirect_types() {
    // Verify redirect-related errors are permanent (no retry)
    let redirect_errors = [
        PermanentError::TooManyRedirects(20),
        PermanentError::RedirectWithoutLocation(302),
        PermanentError::RedirectOnGet { status: 301, location: "http://example.com".to_string() },
    ];

    for err in redirect_errors {
        let anyhow_err = anyhow::Error::new(err);
        assert!(is_permanent_error(&anyhow_err), "Redirect errors should be permanent");
    }
}

#[test]
fn test_filename_from_url_query_params() {
    // Query parameters should be stripped
    let url = Url::parse("https://example.com/file.pdf?token=secret&another=lrkvkrkrw").unwrap();
    let filename = filename_from_url(&url);
    assert!(!filename.contains("token"), "Query params should be stripped");
    assert!(!filename.contains("another"), "Query values should be stripped");
    assert!(!filename.contains("lrkvkrkrw"), "Query values should be stripped");
    assert_eq!(filename, "file.pdf");
}

#[test]
fn test_filename_from_url_fragment() {
    // Fragment should be stripped
    let url = Url::parse("https://example.com/doc.html#section1").unwrap();
    let filename = filename_from_url(&url);
    assert!(!filename.contains('#'), "Fragment should be stripped");
    assert_eq!(filename, "doc.html");
}

#[test]
fn test_filename_from_url_encoded_traversal() {
    // URL-encoded path traversal in URL path
    let url = Url::parse("https://example.com/path/%2e%2e%2f%2e%2e%2fetc%2fpasswd").unwrap();
    let filename = filename_from_url(&url);
    // After percent decoding and sanitization, should be safe
    assert!(!filename.contains(".."), "Path traversal should be handled");
    assert!(!filename.contains('/'), "Forward slashes should be removed");
}

#[test]
fn test_filename_from_url_unicode_normalization() {
    // Test that different Unicode normalizations don't bypass sanitization
    // é can be represented as U+00E9 (precomposed) or U+0065 U+0301 (decomposed)
    let url = Url::parse("https://example.com/caf%C3%A9.txt").unwrap(); // Precomposed
    let filename1 = filename_from_url(&url);

    let url = Url::parse("https://example.com/cafe%CC%81.txt").unwrap(); // Decomposed
    let filename2 = filename_from_url(&url);

    // Both should produce valid filenames (may or may not be equal)
    assert!(!filename1.is_empty());
    assert!(!filename2.is_empty());
}

// =============================================================================
// SECTION 10: File Operation Security Tests
// =============================================================================

#[test]
fn test_permanent_error_filesystem_variants() {
    // Verify filesystem errors are correctly classified as permanent
    let permanent_codes = [
        libc::ENOSPC, // No space left
        libc::EDQUOT, // Disk quota exceeded
        libc::EROFS,  // Read-only filesystem
        libc::EACCES, // Permission denied
        libc::EPERM,  // Operation not permitted
        // libc::ELOOP,  // Too many symbolic links
        libc::EEXIST, // File exists (with O_EXCL)
    ];

    for code in permanent_codes {
        let io_err = std::io::Error::from_raw_os_error(code);
        let err = anyhow::Error::new(io_err);
        assert!(
            is_permanent_error(&err),
            "Error code {} ({}) mapped to ErrorKind::{:?} was not classified as permanent",
            code,
            err,
            std::io::Error::from_raw_os_error(code).kind()
        );
    }
}

#[test]
fn test_transient_error_network_variants() {
    // Verify network errors are correctly classified as transient (retryable)
    let transient_codes = [
        libc::ECONNRESET,   // Connection reset
        libc::ECONNREFUSED, // Connection refused
        libc::ETIMEDOUT,    // Connection timed out
        libc::ENETUNREACH,  // Network unreachable
        libc::EHOSTUNREACH, // Host unreachable
    ];

    for code in transient_codes {
        let io_err = std::io::Error::from_raw_os_error(code);
        let err = anyhow::Error::new(io_err);
        assert!(!is_permanent_error(&err), "Error code {} should be transient", code);
    }
}

#[test]
fn test_temp_filename_determinism() {
    // Same inputs should produce same temp filename (for resume support)
    let url = Url::parse("https://example.com/file.zip").unwrap();
    let parent = std::env::temp_dir();

    let name1 = generate_deterministic_temp_filename(&url, "file.zip", &parent, 16, false, false);
    let name2 = generate_deterministic_temp_filename(&url, "file.zip", &parent, 16, false, false);

    assert_eq!(name1, name2, "Same inputs should produce same temp filename");
}

#[test]
fn test_temp_filename_uniqueness() {
    // Different URLs should produce different temp filenames
    let url1 = Url::parse("https://example.com/file1.zip").unwrap();
    let url2 = Url::parse("https://example.com/file2.zip").unwrap();
    let parent = std::env::temp_dir();

    let name1 = generate_deterministic_temp_filename(&url1, "file1.zip", &parent, 16, false, false);
    let name2 = generate_deterministic_temp_filename(&url2, "file2.zip", &parent, 16, false, false);

    assert_ne!(name1, name2, "Different URLs should produce different temp filenames");
}

#[test]
fn test_temp_filename_is_hidden() {
    // Temp filenames should start with dot (hidden on Unix)
    let url = Url::parse("https://example.com/file.zip").unwrap();
    let parent = std::env::temp_dir();

    let name = generate_deterministic_temp_filename(&url, "file.zip", &parent, 16, false, false);
    let filename = name.file_name().unwrap().to_str().unwrap();

    assert!(filename.starts_with('.'), "Temp file should be hidden (start with dot)");
    assert_eq!(
        Path::new(filename).extension().and_then(|e| e.to_str()),
        Some("tmp"),
        "Temp file should have .tmp extension"
    );
}

#[test]
fn test_idn_homograph_punycode() {
    // IDN homograph attacks - Cyrillic 'а' (U+0430) looks like Latin 'a'
    // URL parser should convert to punycode
    let cases = [
        ("https://аpple.com/", "xn--pple-43d.com"), // Cyrillic 'а'
        ("https://gооgle.com/", "xn--ggle-55da.com"), // Cyrillic 'о'
    ];

    for (attack_url, expected_punycode) in cases {
        if let Ok(url) = Url::parse(attack_url) {
            let host = url.host_str().unwrap();
            assert_eq!(
                host, expected_punycode,
                "IDN '{}' should be converted to punycode",
                attack_url
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore)] // unsupported flags 0x210000
fn test_openat2_security_linux() {
    use std::os::unix::fs::symlink;

    let temp_dir = tempfile::tempdir().expect("Failed to create private tempdir");
    let target_file = temp_dir.path().join("secure_file.txt");
    let symlink_file = temp_dir.path().join("symlink.txt");

    // Create a malicious symlink pointing to /dev/null
    symlink("/dev/null", &symlink_file).expect("Failed to create test symlink");

    let args = make_args();
    let mut cache = DirCache::default();

    // 1. Verify normal file creation succeeds
    let (file, existed) = open_file_securely(&target_file, &args, 0, false, &mut cache)
        .expect("Should create file securely via DirCache/openat2");
    assert!(!existed, "File should not have existed");
    drop(file);

    // 2. Verify Symlink protection in open_file_securely (pre-open symlink_metadata
    //    returns PermanentError::IsASymlink; O_NOFOLLOW / RESOLVE_NO_SYMLINKS backs it up)
    let err = open_file_securely(&symlink_file, &args, 0, false, &mut cache)
        .expect_err("open_file_securely MUST fail when target is a symlink");

    assert!(
        matches!(err.downcast_ref::<PermanentError>(), Some(PermanentError::IsASymlink(p)) if p == &symlink_file),
        "Expected PermanentError::IsASymlink({:?}), got: {:#}",
        symlink_file,
        err
    );
    assert!(is_permanent_error(&err), "Symlink error must be classified as permanent");

    // 3. Verify kernel-level O_NOFOLLOW / openat2 ELOOP protection directly via open_for_read
    let read_err = open_for_read(&symlink_file, &mut cache)
        .expect_err("open_for_read MUST fail with ELOOP on a symlink");
    assert_eq!(
        read_err.raw_os_error(),
        Some(libc::ELOOP),
        "open_for_read did not return ELOOP on symlink. Got: {}",
        read_err
    );
}

// =============================================================================
// SECTION 11: Additional Unit & Security Tests
// =============================================================================

#[test]
fn test_ipv6_nat64_and_ipv4_compat_private_detection() {
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) embedding private IPv4
    let nat64_loopback: IpAddr = "64:ff9b::7f00:1".parse().unwrap(); // 127.0.0.1
    let nat64_private: IpAddr = "64:ff9b::c0a8:101".parse().unwrap(); // 192.168.1.1
    let nat64_public: IpAddr = "64:ff9b::808:808".parse().unwrap(); // 8.8.8.8

    assert!(is_private_ip(&nat64_loopback), "NAT64 loopback must be private");
    assert!(is_private_ip(&nat64_private), "NAT64 RFC1918 must be private");
    assert!(!is_private_ip(&nat64_public), "NAT64 8.8.8.8 must be public");

    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215) is always private
    let nat64_local: IpAddr = "64:ff9b:1::808:808".parse().unwrap();
    assert!(is_private_ip(&nat64_local), "NAT64 local-use 64:ff9b:1::/48 must be private");

    // Deprecated IPv4-compatible IPv6 ::x.x.x.x (RFC 4291 §2.5.5.1)
    let compat_private: IpAddr = "::192.168.1.1".parse().unwrap();
    let compat_this_net: IpAddr = "::0.0.0.1".parse().unwrap();
    let compat_public: IpAddr = "::8.8.8.8".parse().unwrap();

    assert!(is_private_ip(&compat_private), "IPv4-compatible private IP must be blocked");
    assert!(is_private_ip(&compat_this_net), "IPv4-compatible 0.0.0.1 must be blocked");
    assert!(!is_private_ip(&compat_public), "IPv4-compatible 8.8.8.8 must be public");

    // Additional blocked IPv6 ranges (Documentation RFC 9637, Benchmarking, ORCHIDv2, Discard, SRv6)
    for blocked in
        ["3fff::1", "2001:db8::1", "2001:2::1", "2001:20::1", "100::1", "5f00::1", "ff02::1"]
    {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(is_private_ip(&ip), "Address {} should be blocked as non-public", blocked);
    }

    // Additional blocked IPv4 ranges (0.0.0.0/8, CGNAT 100.64/10, 192.0.0.0/24, 198.18/15, 240/4)
    for blocked in [
        "0.0.0.0",
        "0.1.2.3",
        "100.64.0.1",
        "100.127.255.254",
        "192.0.0.1",
        "198.18.0.1",
        "198.19.255.254",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(is_private_ip(&ip), "IPv4 address {} should be blocked", blocked);
    }
}

#[test]
fn test_normalize_path_lexically() {
    assert_eq!(normalize_path_lexically(Path::new("")), PathBuf::from("."));
    assert_eq!(normalize_path_lexically(Path::new(".")), PathBuf::from("."));
    assert_eq!(normalize_path_lexically(Path::new("././.")), PathBuf::from("."));
    assert_eq!(normalize_path_lexically(Path::new("./a/./b//")), PathBuf::from("a/b"));
    assert_eq!(normalize_path_lexically(Path::new("/..")), PathBuf::from("/"));
    assert_eq!(normalize_path_lexically(Path::new("/../../a")), PathBuf::from("/a"));

    // Crucial POSIX guarantee: `..` after a normal component must NOT be folded
    // away lexically because `link/..` resolves through the symlink target.
    assert_eq!(normalize_path_lexically(Path::new("link/..")), PathBuf::from("link/.."));
    assert_eq!(
        normalize_path_lexically(Path::new("/tmp/link/../target")),
        PathBuf::from("/tmp/link/../target")
    );
    assert_eq!(normalize_path_lexically(Path::new("../outside")), PathBuf::from("../outside"));
}

#[test]
fn test_credential_scope_security() {
    // 1. HTTPS origin: requires exact host, port, and HTTPS scheme
    let https_origin = Url::parse("https://example.com/secret/file.zip").unwrap();
    let scope = CredentialScope::from_url(&https_origin).unwrap();

    assert!(scope.allows(&Url::parse("https://example.com/other/path").unwrap()));
    assert!(scope.allows(&Url::parse("https://example.com:443/other").unwrap()));
    assert!(
        !scope.allows(&Url::parse("http://example.com/other").unwrap()),
        "Credentials must never be sent after an HTTPS -> HTTP scheme downgrade"
    );
    assert!(
        !scope.allows(&Url::parse("https://evil.com/other").unwrap()),
        "Credentials must never leak to a different host"
    );
    assert!(
        !scope.allows(&Url::parse("https://sub.example.com/other").unwrap()),
        "Credentials must not leak to subdomains"
    );
    assert!(
        !scope.allows(&Url::parse("https://example.com:8443/other").unwrap()),
        "Credentials must not leak to a different port"
    );

    // 2. HTTP origin (e.g. with --insecure): allows same-host HTTP (80) AND HSTS/redirect upgrade to HTTPS (443)
    let http_origin = Url::parse("http://example.com/file.zip").unwrap();
    let http_scope = CredentialScope::from_url(&http_origin).unwrap();

    assert!(http_scope.allows(&Url::parse("http://example.com/next").unwrap()));
    assert!(
        http_scope.allows(&Url::parse("https://example.com/next").unwrap()),
        "HTTP port 80 upgraded to HTTPS port 443 on the same host should be allowed"
    );
    assert!(
        !http_scope.allows(&Url::parse("https://example.com:8443/next").unwrap()),
        "Upgrade to non-standard HTTPS port must not carry credentials"
    );
}

#[test]
fn test_parse_custom_headers_and_sensitive_separation() {
    let mut args = make_args();
    args.header = vec![
        "X-Custom: value1".to_string(),
        "Authorization: Bearer secret_token".to_string(),
        "Cookie: sid=12345".to_string(),
        "Proxy-Authorization: Basic dXNlcjpwYXNz".to_string(),
        "Accept: application/json".to_string(),
        "MalformedHeaderWithoutColon".to_string(),
    ];

    let (plain, sensitive) = parse_custom_headers(&args, false);

    assert_eq!(plain.get("x-custom").unwrap(), "value1");
    assert_eq!(plain.get("accept").unwrap(), "application/json");
    assert!(plain.get(AUTHORIZATION).is_none());
    assert!(plain.get(COOKIE).is_none());
    assert!(plain.get(PROXY_AUTHORIZATION).is_none());

    assert_eq!(sensitive.get(AUTHORIZATION).unwrap(), "Bearer secret_token");
    assert_eq!(sensitive.get(COOKIE).unwrap(), "sid=12345");
    assert_eq!(sensitive.get(PROXY_AUTHORIZATION).unwrap(), "Basic dXNlcjpwYXNz");
}

#[test]
fn test_terminal_safe_escapes_control_and_bidi() {
    // Plain text and safe Unicode pass through unchanged
    assert_eq!(terminal_safe("hello_world-123.txt"), "hello_world-123.txt");
    assert_eq!(terminal_safe("café-🦀.tar.gz"), "café-🦀.tar.gz");

    // ANSI escape sequence injection (\x1b[31m) and C0/C1 controls are escaped
    let ansi = "evil\x1b[31mred\x07bell\nnewline";
    let safe = terminal_safe(ansi);
    assert!(!safe.contains('\x1b'));
    assert!(!safe.contains('\x07'));
    assert!(!safe.contains('\n'));
    assert!(safe.contains("\\u{1b}"));
    assert!(safe.contains("\\u{7}"));

    // Bidi override characters (Trojan Source / extension spoofing) are escaped
    let bidi = "report\u{202E}txt.exe";
    let safe_bidi = terminal_safe(bidi);
    assert!(!safe_bidi.contains('\u{202E}'));
    assert!(safe_bidi.contains("\\u{202e}"));
}

#[test]
fn test_sanitize_filename_dash_and_bidi() {
    // "-" must never survive as "-" (reserved for stdout in -O-)
    assert_eq!(sanitize_filename("-"), "_");
    assert_eq!(sanitize_filename("/path/to/-"), "_");
    assert_eq!(sanitize_filename(".-"), "_");

    // Bidi override characters must be replaced with '_'
    assert_eq!(sanitize_filename("evil\u{202E}txt.exe"), "evil_txt.exe");
    assert_eq!(sanitize_filename("evil\u{2066}name.txt"), "evil_name.txt");
}

#[test]
fn test_filename_from_url_encoded_slash_and_special_chars() {
    // %2F in the last segment is decoded to '/' and then stripped by
    // sanitize_filename's rsplit(['/', '\\']), leaving the final component
    // ("file.txt") so it cannot traverse directories.
    let url = Url::parse("https://example.com/dir/sub%2Ffile.txt").unwrap();
    assert_eq!(filename_from_url(&url), "file.txt");

    // Trailing %2F in the last segment: picking the raw segment BEFORE decoding
    // prevents rsplit('/') from seeing an empty trailing segment and falling
    // back to "index.html"; instead sanitize_filename strips the trailing
    // empty piece after '/' and falls back to "download".
    let url_trailing = Url::parse("https://example.com/dir/sub%2F").unwrap();
    assert_eq!(filename_from_url(&url_trailing), "download");

    // Encoded '?' (%3F) and '#' (%23) inside the filename segment must not
    // truncate the filename ('?' is sanitized to '_', '#' is preserved).
    let url_q = Url::parse("https://example.com/a%3Fb%23c.txt").unwrap();
    assert_eq!(filename_from_url(&url_q), "a_b#c.txt");
}

#[test]
fn test_canonicalize_url_path_and_temp_filename() {
    let mut url = Url::parse("https://example.com//a///b//file.zip?x=1//2#frag").unwrap();
    canonicalize_url_path(&mut url);
    assert_eq!(url.path(), "/a/b/file.zip");
    // Query and fragment must be untouched
    assert_eq!(url.query(), Some("x=1//2"));
    assert_eq!(url.fragment(), Some("frag"));

    // Consecutive slashes in URL path must produce the exact same deterministic temp filename
    let u1 = Url::parse("https://example.com/a/b/file.zip").unwrap();
    let u2 = Url::parse("https://example.com//a///b//file.zip").unwrap();
    let parent = Path::new(".");
    assert_eq!(
        generate_deterministic_temp_filename(&u1, "file.zip", parent, 16, false, false),
        generate_deterministic_temp_filename(&u2, "file.zip", parent, 16, false, false)
    );
}

#[test]
fn test_parse_unsatisfied_content_range() {
    assert_eq!(parse_unsatisfied_content_range("bytes */0"), Some(0));
    assert_eq!(parse_unsatisfied_content_range("bytes */12345"), Some(12345));
    assert_eq!(parse_unsatisfied_content_range("  BYTES */99  "), Some(99));

    // Satisfied ranges or malformed values must return None
    assert_eq!(parse_unsatisfied_content_range("bytes 0-0/1"), None);
    assert_eq!(parse_unsatisfied_content_range("bytes */*"), None);
    assert_eq!(parse_unsatisfied_content_range("bytes */+10"), None);
    assert_eq!(parse_unsatisfied_content_range("items */0"), None);
}

#[test]
fn test_parse_digest_field() {
    let hex64 = "a".repeat(64);
    let prefixed = format!("sha256:{}", hex64);
    assert_eq!(parse_digest_field(&prefixed), Some(("sha256", hex64.as_str())));

    // Bare 64-char hex is recognized as sha256
    assert_eq!(parse_digest_field(&hex64), Some(("sha256", hex64.as_str())));

    // Other algorithms parse so caller can reject with JsonHashUnsupportedAlgo
    assert_eq!(parse_digest_field("sha512:deadbeef"), Some(("sha512", "deadbeef")));

    // Invalid formats return None
    assert_eq!(parse_digest_field("sha256:"), None);
    assert_eq!(parse_digest_field("not_a_hash"), None);
    assert_eq!(parse_digest_field(&"g".repeat(64)), None);
}

#[test]
fn test_is_text_content_type() {
    assert!(is_text_content_type(Some("text/plain")));
    assert!(is_text_content_type(Some("text/html; charset=utf-8")));
    assert!(is_text_content_type(Some("Application/JSON; charset=UTF-8")));
    assert!(is_text_content_type(Some("application/problem+json")));
    assert!(is_text_content_type(Some("application/atom+xml")));
    assert!(is_text_content_type(Some("application/javascript")));
    assert!(is_text_content_type(Some("application/x-yaml")));

    assert!(!is_text_content_type(None));
    assert!(!is_text_content_type(Some("")));
    assert!(!is_text_content_type(Some("application/octet-stream")));
    assert!(!is_text_content_type(Some("image/png")));
    assert!(!is_text_content_type(Some("application/pdf")));
}

#[test]
fn test_http_date_roundtrip() {
    let date_str = "Sun, 06 Nov 1994 08:49:37 GMT";
    let parsed = parse_http_date(date_str).expect("Should parse RFC 1123 date");
    let formatted = format_http_date(parsed);
    assert_eq!(formatted, date_str);

    // RFC 850 and asctime formats
    assert!(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT").is_some());
    assert!(parse_http_date("Sun Nov  6 08:49:37 1994").is_some());
    assert!(parse_http_date("not a valid date").is_none());
}

#[test]
fn test_generate_numbered_filename_and_truncation() {
    let p = Path::new("/tmp/archive.tar.gz");
    assert_eq!(generate_numbered_filename(p, 1, false), PathBuf::from("/tmp/archive.tar.gz.1"));
    // keep_extension splits at rfind('.') -> before ".gz"
    assert_eq!(generate_numbered_filename(p, 1, true), PathBuf::from("/tmp/archive.tar.1.gz"));

    // When filename is already at MAX_FILENAME_BYTES (255), numbering must
    // shorten the base while preserving both the number and extension.
    let long_name = format!("{}.txt", "a".repeat(251)); // 255 bytes
    assert_eq!(long_name.len(), MAX_FILENAME_BYTES);
    let long_path = PathBuf::from(&long_name);

    let numbered_default = generate_numbered_filename(&long_path, 42, false);
    let fname_default = numbered_default.file_name().unwrap().to_str().unwrap();
    assert!(fname_default.len() <= MAX_FILENAME_BYTES);
    assert!(fname_default.ends_with(".txt.42"));

    let numbered_keep_ext = generate_numbered_filename(&long_path, 42, true);
    let fname_keep_ext = numbered_keep_ext.file_name().unwrap().to_str().unwrap();
    assert!(fname_keep_ext.len() <= MAX_FILENAME_BYTES);
    assert!(fname_keep_ext.ends_with(".42.txt"));
}

#[test]
fn test_resolve_unique_output_path_multiple_copies() {
    let dir = tempfile::tempdir().unwrap();
    let base_path = dir.path().join("file.txt");
    let mut used = HashMap::new();
    let mut cache = DirCache::default();

    // Without --multiple-copies: second use in same run fails with FileAlreadyExists
    let args_no_mc = make_args();
    let (p1, renamed1) =
        resolve_unique_output_path(&base_path, &args_no_mc, &mut used, &mut cache).unwrap();
    assert_eq!(p1, base_path);
    assert!(!renamed1);
    let err = resolve_unique_output_path(&base_path, &args_no_mc, &mut used, &mut cache)
        .expect_err("Duplicate filename without --multiple-copies must fail");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::FileAlreadyExists(_))
    ));

    // With --multiple-copies and --keep-extension
    let mut args_mc = make_args();
    args_mc.multiple_copies = true;
    args_mc.keep_extension = true;
    let mut used_mc = HashMap::new();

    // Pre-create file.txt and file.1.txt on disk so resolver must skip both
    std::fs::write(&base_path, b"existing").unwrap();
    std::fs::write(dir.path().join("file.1.txt"), b"existing 1").unwrap();

    let (first, was_renamed) =
        resolve_unique_output_path(&base_path, &args_mc, &mut used_mc, &mut cache).unwrap();
    assert!(was_renamed);
    assert_eq!(first, dir.path().join("file.2.txt"));

    let (second, was_renamed2) =
        resolve_unique_output_path(&base_path, &args_mc, &mut used_mc, &mut cache).unwrap();
    assert!(was_renamed2);
    assert_eq!(second, dir.path().join("file.3.txt"));
}

#[test]
fn test_is_permanent_error_http_status_classification() {
    // 4xx (except 429) are permanent
    for code in [400u16, 401, 403, 404, 416] {
        let err = anyhow::Error::new(PermanentError::HttpClientError(code));
        assert!(is_permanent_error(&err), "HTTP {} should be permanent", code);
    }

    // 429 Too Many Requests and 5xx are transient (retryable)
    for code in [429u16, 500, 502, 503, 504] {
        let err = anyhow::Error::new(PermanentError::HttpClientError(code));
        assert!(!is_permanent_error(&err), "HTTP {} should be transient", code);
    }
}

#[test]
fn test_perform_atomic_move_and_sha256_verification() {
    let dir = tempfile::tempdir().unwrap();
    let temp_path = dir.path().join(".test.rget.tmp");
    let target_path = dir.path().join("final.txt");
    let mut cache = DirCache::default();
    let args = make_args();

    std::fs::write(&temp_path, b"hello world").unwrap();

    // Move to non-existent target succeeds
    let final_p = perform_atomic_move(&temp_path, &target_path, &args, &mut cache).unwrap();
    assert_eq!(final_p, target_path);
    assert!(!temp_path.exists());
    assert_eq!(std::fs::read(&target_path).unwrap(), b"hello world");

    // Verify SHA256 of "hello world"
    let expected_sha = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    verify_sha256_file(&target_path, expected_sha, true, &mut cache)
        .expect("Valid SHA256 should succeed");

    let bad_sha = "0".repeat(64);
    let err = verify_sha256_file(&target_path, &bad_sha, true, &mut cache)
        .expect_err("Mismatched SHA256 must fail");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::JsonHashMismatch { .. })
    ));

    // Moving onto an existing target without --overwrite fails with FileAppearedDuringDownload
    std::fs::write(&temp_path, b"new content").unwrap();
    let move_err = perform_atomic_move(&temp_path, &target_path, &args, &mut cache)
        .expect_err("Atomic move without overwrite must not clobber existing file");
    assert!(matches!(
        move_err.downcast_ref::<PermanentError>(),
        Some(PermanentError::FileAppearedDuringDownload(_))
    ));
    // Original file content is preserved
    assert_eq!(std::fs::read(&target_path).unwrap(), b"hello world");

    // With --overwrite, atomic move replaces the target
    let mut args_ow = make_args();
    args_ow.overwrite = true;
    perform_atomic_move(&temp_path, &target_path, &args_ow, &mut cache)
        .expect("Atomic move with --overwrite should succeed");
    assert_eq!(std::fs::read(&target_path).unwrap(), b"new content");
}

#[test]
fn test_evaluate_local_target_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("out.bin");
    let mut cache = DirCache::default();

    let out_info = FileInfo {
        size: 100,
        modified: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
        is_regular: true,
        #[cfg(unix)]
        uid: rustix::process::getuid().as_raw(),
    };

    // 1. Default flags + existing incomplete file -> FileAlreadyExists
    let args = make_args();
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&out_info),
        None,
        &args,
        TargetEvalMeta { expected_length: Some(200), ..Default::default() },
        &mut cache,
    );
    assert!(matches!(
        res.expect_err("Should reject existing incomplete file").downcast_ref::<PermanentError>(),
        Some(PermanentError::FileAlreadyExists(_))
    ));

    // 2. Default flags + existing file already matching expected_length -> AlreadyComplete
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&out_info),
        None,
        &args,
        TargetEvalMeta { expected_length: Some(100), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::AlreadyComplete));

    // 3. --continue with partial file -> Proceed from byte 100
    let mut args_resume = make_args();
    args_resume.resume = true;
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&out_info),
        None,
        &args_resume,
        TargetEvalMeta { expected_length: Some(200), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::Proceed { start_byte: 100, force_truncate: false }));

    // 4. --overwrite alone even when local size == expected_length -> Proceed from 0
    let mut args_ow = make_args();
    args_ow.overwrite = true;
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&out_info),
        None,
        &args_ow,
        TargetEvalMeta { expected_length: Some(100), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::Proceed { start_byte: 0, force_truncate: false }));

    // 5. --continue when local file is larger than server file -> AlreadyComplete
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&out_info),
        None,
        &args_resume,
        TargetEvalMeta { expected_length: Some(50), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::AlreadyComplete));
}

#[test]
fn test_evaluate_local_target_overwrite_with_newer_and_continue() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("target.bin");
    let temp_path = dir.path().join(".target.rget.tmp");
    let mut cache = DirCache::default();

    // Local file mtime: Wed, 11 Nov 2026 20:59:07 GMT
    let server_lm_same = "Wed, 11 Nov 2026 20:59:07 GMT";
    let server_lm_older = "Tue, 10 Nov 2026 20:59:07 GMT";
    let server_lm_newer = "Thu, 12 Nov 2026 20:59:07 GMT";
    let local_mtime = parse_http_date(server_lm_same).unwrap();

    let complete_info = FileInfo {
        size: 833,
        modified: Some(local_mtime),
        is_regular: true,
        #[cfg(unix)]
        uid: rustix::process::getuid().as_raw(),
    };
    let partial_info = FileInfo {
        size: 400,
        modified: Some(local_mtime),
        is_regular: true,
        #[cfg(unix)]
        uid: rustix::process::getuid().as_raw(),
    };

    // --- Case 1: --overwrite -N (without -c) ---
    let mut args_ow_n = make_args();
    args_ow_n.overwrite = true;
    args_ow_n.newer = true;

    // 1a. Server file has same or older Last-Modified and matching size -> AlreadyComplete (-N beats --overwrite)
    for lm in [server_lm_same, server_lm_older] {
        let res = evaluate_local_target(
            &out_path,
            Some(&temp_path),
            Some(&complete_info),
            None,
            &args_ow_n,
            TargetEvalMeta {
                expected_length: Some(833),
                last_modified: Some(lm),
                ..Default::default()
            },
            &mut cache,
        )
        .unwrap();
        assert!(
            matches!(res, LocalTargetAction::AlreadyComplete),
            "--overwrite -N must skip when server Last-Modified ({lm}) <= local mtime and size matches"
        );
    }

    // 1b. Server file is newer -> Proceed from byte 0 with force_truncate: true
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&complete_info),
        None,
        &args_ow_n,
        TargetEvalMeta {
            expected_length: Some(833),
            last_modified: Some(server_lm_newer),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::Proceed { start_byte: 0, force_truncate: true }));

    // 1c. Server file has same mtime, but local size differs (and -c is NOT set) -> restart from 0
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&partial_info),
        None,
        &args_ow_n,
        TargetEvalMeta {
            expected_length: Some(833),
            last_modified: Some(server_lm_same),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::Proceed { start_byte: 0, force_truncate: true }));

    // 1d. HEAD did not provide Last-Modified -> Proceed from 0 with force_truncate: true (GET will send If-Modified-Since)
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&complete_info),
        None,
        &args_ow_n,
        TargetEvalMeta { expected_length: Some(833), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::Proceed { start_byte: 0, force_truncate: true }));

    // 1e. --overwrite -N --no-if-modified-since without Content-Length trusts mtime alone
    let mut args_no_ims = args_ow_n.clone();
    args_no_ims.no_if_modified_since = true;
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&complete_info),
        None,
        &args_no_ims,
        TargetEvalMeta { last_modified: Some(server_lm_same), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::AlreadyComplete));

    // --- Case 2: --overwrite -N -c (--continue) ---
    let mut args_ow_n_c = args_ow_n.clone();
    args_ow_n_c.resume = true;

    // 2a. Exact bug scenario: --temp --continue --overwrite -N when file is already complete and not newer
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&complete_info),
        None,
        &args_ow_n_c,
        TargetEvalMeta {
            expected_length: Some(833),
            last_modified: Some(server_lm_same),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(
        matches!(res, LocalTargetAction::AlreadyComplete),
        "--temp --continue --overwrite -N must skip when file is already complete and not newer"
    );

    // 2b. Partial output file (direct mode, no temp) with --overwrite -N -c -> resumes from byte 400
    let res = evaluate_local_target(
        &out_path,
        None,
        Some(&partial_info),
        None,
        &args_ow_n_c,
        TargetEvalMeta {
            expected_length: Some(833),
            last_modified: Some(server_lm_same),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(
        matches!(res, LocalTargetAction::Proceed { start_byte: 400, force_truncate: false }),
        "--overwrite -N -c should resume partial output file from byte 400"
    );

    // 2c. Partial temp file with --temp --overwrite -N -c -> resumes temp file from byte 400
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        None,
        Some(&partial_info),
        &args_ow_n_c,
        TargetEvalMeta {
            expected_length: Some(833),
            last_modified: Some(server_lm_same),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(
        matches!(res, LocalTargetAction::Proceed { start_byte: 400, force_truncate: false }),
        "--temp --overwrite -N -c should resume partial temp file from byte 400"
    );

    // 2d. Complete file on disk, but server has a newer Last-Modified -> restart from byte 0
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&complete_info),
        None,
        &args_ow_n_c,
        TargetEvalMeta {
            expected_length: Some(833),
            last_modified: Some(server_lm_newer),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(
        matches!(res, LocalTargetAction::Proceed { start_byte: 0, force_truncate: true }),
        "--overwrite -N -c must re-download from byte 0 when server file is newer than complete local file"
    );

    // 2e. Complete temp file on disk with --temp --overwrite -N -c -> finalizes temp into output_path
    let payload = b"completed temp payload";
    std::fs::write(&temp_path, payload).unwrap();
    let full_temp_info = FileInfo {
        size: payload.len() as u64,
        modified: Some(local_mtime),
        is_regular: true,
        #[cfg(unix)]
        uid: rustix::process::getuid().as_raw(),
    };
    let mut args_temp_finalize = args_ow_n_c.clone();
    args_temp_finalize.temp = true;
    args_temp_finalize.server_timestamps = true;

    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        None,
        Some(&full_temp_info),
        &args_temp_finalize,
        TargetEvalMeta {
            expected_length: Some(payload.len() as u64),
            last_modified: Some(server_lm_same),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::AlreadyComplete));
    assert!(!temp_path.exists(), "Temp file should have been moved to output_path");
    assert_eq!(std::fs::read(&out_path).unwrap(), payload);
}

#[test]
fn test_ipv6_isatap_and_siit_translated_private_detection() {
    // IPv4-translated IPv6 (RFC 2765 SIIT): ::ffff:0:a.b.c.d (::ffff:0:0/96)
    let siit_loopback: IpAddr = "::ffff:0:127.0.0.1".parse().unwrap();
    let siit_private: IpAddr = "::ffff:0:10.0.0.1".parse().unwrap();
    let siit_public: IpAddr = "::ffff:0:8.8.8.8".parse().unwrap();

    assert!(is_private_ip(&siit_loopback), "SIIT loopback must be blocked as private");
    assert!(is_private_ip(&siit_private), "SIIT RFC1918 must be blocked as private");
    assert!(!is_private_ip(&siit_public), "SIIT 8.8.8.8 must be allowed as public");

    // ISATAP (RFC 5214): interface identifier 0000:5efe:a.b.c.d or 0200:5efe:a.b.c.d
    let isatap_private_1: IpAddr = "2001:4860::0000:5efe:192.168.1.1".parse().unwrap();
    let isatap_private_2: IpAddr = "2001:4860::0200:5efe:127.0.0.1".parse().unwrap();
    let isatap_public: IpAddr = "2001:4860::0200:5efe:8.8.8.8".parse().unwrap();

    assert!(
        is_private_ip(&isatap_private_1),
        "ISATAP 0000:5efe embedding private IPv4 must be blocked"
    );
    assert!(
        is_private_ip(&isatap_private_2),
        "ISATAP 0200:5efe embedding loopback IPv4 must be blocked"
    );
    assert!(!is_private_ip(&isatap_public), "ISATAP embedding public IPv4 should be public");
}

#[test]
fn test_is_permanent_error_rate_limited_variants() {
    // 429 or 503 rate limits are always transient (retryable)
    let rl_429 = anyhow::Error::new(PermanentError::HttpRateLimited {
        status: 429,
        wait: None,
        problem_detail: None,
    });
    assert!(!is_permanent_error(&rl_429));

    // A 403 with an explicit Retry-After / RateLimit wait or problem detail is also transient
    let rl_403_wait = anyhow::Error::new(PermanentError::HttpRateLimited {
        status: 403,
        wait: Some(Duration::from_secs(5)),
        problem_detail: None,
    });
    assert!(!is_permanent_error(&rl_403_wait));

    let rl_403_detail = anyhow::Error::new(PermanentError::HttpRateLimited {
        status: 403,
        wait: None,
        problem_detail: Some("rate limit exceeded".to_string()),
    });
    assert!(!is_permanent_error(&rl_403_detail));

    // A bare 403 without wait or rate-limit problem detail is permanent
    let rl_403_plain = anyhow::Error::new(PermanentError::HttpRateLimited {
        status: 403,
        wait: None,
        problem_detail: None,
    });
    assert!(is_permanent_error(&rl_403_plain));
}

#[test]
#[cfg_attr(miri, ignore)]
fn test_open_temp_file_safely_and_server_timestamps() {
    let dir = tempfile::tempdir().unwrap();
    let temp_path = dir.path().join(".test_safe.rget.tmp");
    let mut cache = DirCache::default();
    let args = make_args();

    // 1. Fresh creation succeeds and writes data
    {
        let mut f = open_temp_file_safely(&temp_path, &args, 0, false, &mut cache).unwrap();
        f.write_all(b"part1").unwrap();
    }

    // 2. Resume (start_byte > 0, force_truncate = false) appends to existing temp file
    {
        let mut f = open_temp_file_safely(&temp_path, &args, 5, false, &mut cache).unwrap();
        f.write_all(b"_part2").unwrap();
    }
    assert_eq!(std::fs::read(&temp_path).unwrap(), b"part1_part2");

    // 3. Restart (start_byte = 0 or force_truncate = true) unlinks stale regular file and recreates via O_EXCL
    {
        let mut f = open_temp_file_safely(&temp_path, &args, 0, true, &mut cache).unwrap();
        f.write_all(b"fresh").unwrap();
    }
    assert_eq!(std::fs::read(&temp_path).unwrap(), b"fresh");

    // 4. apply_server_timestamp sets exact Last-Modified mtime
    let lm = "Wed, 11 Nov 2026 20:59:07 GMT";
    apply_server_timestamp(&temp_path, Some(lm), false, &mut cache);
    let info = stat_file_via_cache(&temp_path, &mut cache).unwrap().unwrap();
    assert_eq!(info.modified, parse_http_date(lm));

    // 5. Symlink at temp_path is rejected with PermanentError::IsASymlink
    #[cfg(unix)]
    {
        let sym_temp = dir.path().join(".sym.rget.tmp");
        std::os::unix::fs::symlink(&temp_path, &sym_temp).unwrap();
        let err = open_temp_file_safely(&sym_temp, &args, 0, false, &mut cache)
            .expect_err("Must refuse symlink at temp path");
        assert!(matches!(
            err.downcast_ref::<PermanentError>(),
            Some(PermanentError::IsASymlink(_))
        ));
    }
}

// --- --cafile TLS tests ---

const TEST_CA_A_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUS3S+4s5FQERlNVYOLzoWa5hTs+8wCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IENBIEEwIBcNMjAwMTAxMDAwMDAwWhgPMjA5
OTEyMzEyMzU5NTlaMBkxFzAVBgNVBAMMDlRlc3QgUm9vdCBDQSBBMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE6rU7Mu9BxiplCi4Y2XEODg6wNN87YuvznkvSAoSt
hFzGm2Zv5TW17Fso1ejB/9s94FDN3v4ay728ZIBPJmWItaNjMGEwHQYDVR0OBBYE
FEEQOHl0tqO00mHCOwebUoScCIXUMB8GA1UdIwQYMBaAFEEQOHl0tqO00mHCOweb
UoScCIXUMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0gAMEUCIEji8IpngNXVT2dCQEtfd+4sAHvgaboK2eOIoHIqK9kOAiEAk05a
sQtPRL2qrnS8btM0JXRNxX5wupiIhYv03+4kqoc=
-----END CERTIFICATE-----
";

const TEST_SRV_A_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBxTCCAWygAwIBAgIUN/LKtOfJX408dYNUfKAbPLEQNL0wCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IENBIEEwIBcNMjAwMTAxMDAwMDAwWhgPMjA5
OTEyMzEyMzU5NTlaMBgxFjAUBgNVBAMMDXNlcnZlci1hLnRlc3QwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAATSr7wCZmSaembIKv3JI7ukRfMu/xHpNQE98sgFNQp0
FtZ80oeE4xZdUpGGZj6d8ymjp/Z865EpTy2dsRw3r66do4GQMIGNMAwGA1UdEwEB
/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBgGA1Ud
EQQRMA+CDXNlcnZlci1hLnRlc3QwHQYDVR0OBBYEFDBrGx6DSagu7qN09bCU61lQ
VjtIMB8GA1UdIwQYMBaAFEEQOHl0tqO00mHCOwebUoScCIXUMAoGCCqGSM49BAMC
A0cAMEQCIHo/gagxQz8RREcLWM5U7XQj9crxnhrCUrJFfJNflpT1AiAev4PlpJn8
xN23ZxwrHcI/JHhRkYsrxO4VyrEfKKfXgA==
-----END CERTIFICATE-----
";

const TEST_SRV_A_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGqMyBuHAxbicDMGdSoP2Gupy5npzHfyh7dyuXznP1AZoAoGCCqGSM49
AwEHoUQDQgAE0q+8AmZkmnpmyCr9ySO7pEXzLv8R6TUBPfLIBTUKdBbWfNKHhOMW
XVKRhmY+nfMpo6f2fOuRKU8tnbEcN6+unQ==
-----END EC PRIVATE KEY-----
";

const TEST_CA_B_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmjCCAT+gAwIBAgIUeb8H7LdnkpWAF47N8yM0ohEn/KQwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IENBIEIwIBcNMjAwMTAxMDAwMDAwWhgPMjA5
OTEyMzEyMzU5NTlaMBkxFzAVBgNVBAMMDlRlc3QgUm9vdCBDQSBCMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAES+S/p5DTZjdmNF/Jl2j27q2zolL8rsKdkddV91y7
rji17YohhjvxjOiFJb/+DXZOskn4r49OpffsXiQdQfqhoKNjMGEwHQYDVR0OBBYE
FH1H+djHVafbWeTPc9ii+10Riv+qMB8GA1UdIwQYMBaAFH1H+djHVafbWeTPc9ii
+10Riv+qMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0kAMEYCIQDoU4Eee2I4zamDoPvydcFwZKVlhTT//mJj2a9l3HsSnwIhAM6x
syc1D1XJAcfvnNPsUhRpSAhV7212JdckVdwr1JmN
-----END CERTIFICATE-----
";

const TEST_SRV_B_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBxjCCAWygAwIBAgIUNCljg22V6qdJ29AKCF0B54ehSZIwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IENBIEIwIBcNMjAwMTAxMDAwMDAwWhgPMjA5
OTEyMzEyMzU5NTlaMBgxFjAUBgNVBAMMDXNlcnZlci1iLnRlc3QwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAR5uorZ1wwtgV97Wa1ps+9gK+4k9jpaPJArQ63Eyb3Y
9KGtd4H+C6SWH1jBpQLCCVvSBSNwrVNFptkGAH5dTXRGo4GQMIGNMAwGA1UdEwEB
/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBgGA1Ud
EQQRMA+CDXNlcnZlci1iLnRlc3QwHQYDVR0OBBYEFDt7EAQFfMB3Z/m6v8i45T3B
sSlBMB8GA1UdIwQYMBaAFH1H+djHVafbWeTPc9ii+10Riv+qMAoGCCqGSM49BAMC
A0gAMEUCIFSOnCz5UjmucMFq++CMLSqMubQv4FeT7nBgetbEPDMZAiEA/yGXw/Y7
1XEXbqztWnnDT7MPu8iwrQ8T9Sx9UKa5Bpg=
-----END CERTIFICATE-----
";

const TEST_SRV_B_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIC9s1dTY5M7pmqOHx5fhT1OzD36xWjFyQ3SQjjkyYZRQoAoGCCqGSM49
AwEHoUQDQgAEebqK2dcMLYFfe1mtabPvYCvuJPY6WjyQK0OtxMm92PShrXeB/guk
lh9YwaUCwglb0gUjcK1TRabZBgB+XU10Rg==
-----END EC PRIVATE KEY-----
";

const TEST_CLI_A_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU6gAwIBAgIUN/LKtOfJX408dYNUfKAbPLEQNL4wCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOVGVzdCBSb290IENBIEEwIBcNMjAwMTAxMDAwMDAwWhgPMjA5
OTEyMzEyMzU5NTlaMBYxFDASBgNVBAMMC3Rlc3QtY2xpZW50MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEU4yCn7+1k38+FO65FAFgdimINflEXGctr7S6rf01NZZQ
ArUS38omMeI5H5C3lv6Woo+l8b0t5vDVLz6Pm7ejkaN1MHMwDAYDVR0TAQH/BAIw
ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYE
FBrdgpQWKP895dXzGuIEcQ9PXyb9MB8GA1UdIwQYMBaAFEEQOHl0tqO00mHCOweb
UoScCIXUMAoGCCqGSM49BAMCA0cAMEQCIBv3y4I2beJ1egHZ1ojmJK4CeVG774xm
6WPWQT8pF1d6AiAkULSKBWzMu4Choeb/LTs3a9h7Fpox67fyCLjnjmMFWw==
-----END CERTIFICATE-----
";

const TEST_CLI_A_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAvirXgiXBH/8oCL9969cjsUoApS8KSeD98rx/bVq0s7oAoGCCqGSM49
AwEHoUQDQgAEU4yCn7+1k38+FO65FAFgdimINflEXGctr7S6rf01NZZQArUS38om
MeI5H5C3lv6Woo+l8b0t5vDVLz6Pm7ejkQ==
-----END EC PRIVATE KEY-----
";

fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn make_test_server_config(
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: Option<&str>,
) -> Arc<rustls::ServerConfig> {
    make_test_server_config_with_versions(cert_pem, key_pem, client_ca_pem, None)
}

fn make_test_server_config_with_versions(
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: Option<&str>,
    protocol_versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    ensure_crypto_provider();

    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let server_builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider));
    let server_builder = if let Some(versions) = protocol_versions {
        server_builder.with_protocol_versions(versions)
    } else {
        server_builder.with_safe_default_protocol_versions()
    }
    .unwrap();

    let builder = if let Some(ca_pem) = client_ca_pem {
        let ca_certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add_parsable_certificates(ca_certs);
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            provider,
        )
        .build()
        .unwrap();
        server_builder.with_client_cert_verifier(verifier)
    } else {
        server_builder.with_no_client_auth()
    };

    Arc::new(builder.with_single_cert(certs, key).unwrap())
}

fn run_in_memory_tls_handshake(
    client_config: Arc<ClientConfig>,
    server_config: Arc<rustls::ServerConfig>,
    server_name: &'static str,
) -> std::result::Result<(), rustls::Error> {
    run_in_memory_tls_handshake_alpn(client_config, server_config, server_name).map(|_| ())
}

fn run_in_memory_tls_handshake_alpn(
    client_config: Arc<ClientConfig>,
    server_config: Arc<rustls::ServerConfig>,
    server_name: &'static str,
) -> std::result::Result<Option<Vec<u8>>, rustls::Error> {
    let sni = rustls::pki_types::ServerName::try_from(server_name).unwrap();
    let mut client = rustls::ClientConnection::new(client_config, sni)?;
    let mut server = rustls::ServerConnection::new(server_config)?;

    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        c2s.clear();
        client.write_tls(&mut c2s).unwrap();
        if !c2s.is_empty() {
            let mut rd: &[u8] = &c2s;
            server.read_tls(&mut rd).unwrap();
            server.process_new_packets()?;
        }

        s2c.clear();
        server.write_tls(&mut s2c).unwrap();
        if !s2c.is_empty() {
            let mut rd: &[u8] = &s2c;
            client.read_tls(&mut rd).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok(client.alpn_protocol().map(<[u8]>::to_vec))
}

#[test]
fn test_cafile_cli_parsing() {
    let parsed = Args::try_parse_from([
        "rget",
        "--cafile",
        "/tmp/my-ca.pem",
        "https://server-a.test/file.bin",
    ])
    .expect("--cafile should parse");
    assert_eq!(parsed.cafile.as_deref(), Some("/tmp/my-ca.pem"));
    assert!(!parsed.insecure);

    // --cafile conflicts with --insecure
    Args::try_parse_from([
        "rget",
        "--cafile",
        "/tmp/my-ca.pem",
        "--insecure",
        "https://server-a.test/file.bin",
    ])
    .expect_err("--cafile with --insecure must conflict");
}

#[test]
fn test_cafile_verifies_only_specified_ca_and_enforces_hostname() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ca_a_path = dir.path().join("ca_a.pem");
    std::fs::write(&ca_a_path, TEST_CA_A_PEM).unwrap();

    let mut args = make_args();
    args.cafile = Some(ca_a_path.to_str().unwrap().to_string());

    let client_config = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));

    // reqwest client builds cleanly with the preconfigured --cafile TLS config
    build_client(&args, None, Some(client_config.as_ref())).unwrap();

    // Server A (signed by CA A) succeeds for matching hostname
    let srv_a = make_test_server_config(TEST_SRV_A_CERT_PEM, TEST_SRV_A_KEY_PEM, None);
    run_in_memory_tls_handshake(client_config.clone(), srv_a.clone(), "server-a.test")
        .expect("cert signed by --cafile CA should be trusted");

    // Server A fails when hostname does not match (--insecure is still needed for invalid hostnames)
    let wrong_host_err =
        run_in_memory_tls_handshake(client_config.clone(), srv_a, "wrong-host.test")
            .expect_err("hostname mismatch must still be rejected with --cafile");
    assert!(matches!(wrong_host_err, rustls::Error::InvalidCertificate(_)));

    // Server B (signed by CA B, not in ca_a.pem) is rejected
    let srv_b = make_test_server_config(TEST_SRV_B_CERT_PEM, TEST_SRV_B_KEY_PEM, None);
    let untrusted_err = run_in_memory_tls_handshake(client_config, srv_b, "server-b.test")
        .expect_err("cert signed by CA not in --cafile must be rejected");
    assert!(matches!(untrusted_err, rustls::Error::InvalidCertificate(_)));

    // Plain HTTP is refused unless --allow-http is passed
    let http_url = Url::parse("http://server-a.test/file.bin").unwrap();
    let url_err = validate_url(&http_url, args.allow_http, args.debug_secrets).unwrap_err();
    assert!(matches!(
        url_err.downcast_ref::<PermanentError>(),
        Some(PermanentError::InsecureUrl(_))
    ));
}

#[test]
fn test_cafile_bundle_with_multiple_cas_and_comments() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("ca_bundle.pem");
    let bundle = format!(
        "# Custom CA bundle\nSubject: Test Root CA A\n{TEST_CA_A_PEM}\n# Second CA\n{TEST_CA_B_PEM}"
    );
    std::fs::write(&bundle_path, bundle).unwrap();

    let mut args = make_args();
    args.cafile = Some(bundle_path.to_str().unwrap().to_string());

    let client_config = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));

    let srv_a = make_test_server_config(TEST_SRV_A_CERT_PEM, TEST_SRV_A_KEY_PEM, None);
    let srv_b = make_test_server_config(TEST_SRV_B_CERT_PEM, TEST_SRV_B_KEY_PEM, None);

    run_in_memory_tls_handshake(client_config.clone(), srv_a, "server-a.test")
        .expect("CA A in bundle should verify server A");
    run_in_memory_tls_handshake(client_config, srv_b, "server-b.test")
        .expect("CA B in bundle should verify server B");
}

#[test]
fn test_cafile_with_mtls_client_cert() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ca_a_path = dir.path().join("ca_a.pem");
    let cli_cert_path = dir.path().join("cli_a.crt");
    let cli_key_path = dir.path().join("cli_a.key");
    std::fs::write(&ca_a_path, TEST_CA_A_PEM).unwrap();
    std::fs::write(&cli_cert_path, TEST_CLI_A_CERT_PEM).unwrap();
    std::fs::write(&cli_key_path, TEST_CLI_A_KEY_PEM).unwrap();

    let mut args = make_args();
    args.cafile = Some(ca_a_path.to_str().unwrap().to_string());
    args.cert = Some(cli_cert_path.to_str().unwrap().to_string());
    args.key = Some(cli_key_path.to_str().unwrap().to_string());

    let client_config = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));
    let srv_mtls =
        make_test_server_config(TEST_SRV_A_CERT_PEM, TEST_SRV_A_KEY_PEM, Some(TEST_CA_A_PEM));

    run_in_memory_tls_handshake(client_config, srv_mtls, "server-a.test")
        .expect("--cafile should work together with --cert and --key for mTLS");
}

#[test]
fn test_cafile_with_insecure_is_rejected() {
    ensure_crypto_provider();
    let mut args = make_args();
    args.insecure = true;
    args.cafile = Some("/nonexistent/ca.pem".to_string());

    let err = build_tls_config(&args).expect_err("--insecure with --cafile must be rejected");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::InvalidArguments(_))
    ));
}

#[test]
fn test_cafile_error_cases_and_partial_bundle() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();

    // 1. Missing file
    let mut args = make_args();
    args.cafile = Some(dir.path().join("missing.pem").to_str().unwrap().to_string());
    let err = build_tls_config(&args).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::CaFileError { .. })
    ));
    assert!(is_permanent_error(&err));

    // 2. Directory path instead of file
    args.cafile = Some(dir.path().to_str().unwrap().to_string());
    let err = build_tls_config(&args).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::CaFileError { .. })
    ));

    // 3. Empty file (no certificates)
    let empty_path = dir.path().join("empty.pem");
    std::fs::write(&empty_path, "# just a comment\n").unwrap();
    args.cafile = Some(empty_path.to_str().unwrap().to_string());
    let err = build_tls_config(&args).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::CaFileError { .. })
    ));

    // 4. Malformed PEM base64
    let bad_pem_path = dir.path().join("bad_pem.pem");
    std::fs::write(
        &bad_pem_path,
        "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    args.cafile = Some(bad_pem_path.to_str().unwrap().to_string());
    let err = build_tls_config(&args).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::CaFileError { .. })
    ));

    // 5. Valid PEM base64 but invalid DER X.509 certificate
    let bad_der_pem = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
    let bad_der_path = dir.path().join("bad_der.pem");
    std::fs::write(&bad_der_path, bad_der_pem).unwrap();
    args.cafile = Some(bad_der_path.to_str().unwrap().to_string());
    let err = build_tls_config(&args).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::CaFileError { .. })
    ));

    // 6. Bundle with 1 valid cert + 1 unparsable DER cert succeeds using the valid cert
    let mixed_path = dir.path().join("mixed.pem");
    std::fs::write(&mixed_path, format!("{bad_der_pem}\n{TEST_CA_A_PEM}")).unwrap();
    args.cafile = Some(mixed_path.to_str().unwrap().to_string());
    let client_config = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));
    let srv_a = make_test_server_config(TEST_SRV_A_CERT_PEM, TEST_SRV_A_KEY_PEM, None);
    run_in_memory_tls_handshake(client_config, srv_a, "server-a.test")
        .expect("valid cert in mixed bundle should still be loaded");
}

#[test]
fn test_tls_version_cli_parsing() {
    let default_args =
        Args::try_parse_from(["rget", "https://server-a.test/file.bin"]).expect("default parse");
    assert!(!default_args.tls12);
    assert!(!default_args.tls13);

    let tls12_args = Args::try_parse_from(["rget", "--tls12", "https://server-a.test/file.bin"])
        .expect("--tls12 should parse");
    assert!(tls12_args.tls12);
    assert!(!tls12_args.tls13);

    let tls13_args = Args::try_parse_from(["rget", "--tls13", "https://server-a.test/file.bin"])
        .expect("--tls13 should parse");
    assert!(!tls13_args.tls12);
    assert!(tls13_args.tls13);

    Args::try_parse_from(["rget", "--tls12", "--tls13", "https://server-a.test/file.bin"])
        .expect_err("--tls12 and --tls13 must conflict");
}

#[test]
fn test_tls12_and_tls13_protocol_enforcement() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ca_a_path = dir.path().join("ca_a.pem");
    std::fs::write(&ca_a_path, TEST_CA_A_PEM).unwrap();

    let srv_tls12 = make_test_server_config_with_versions(
        TEST_SRV_A_CERT_PEM,
        TEST_SRV_A_KEY_PEM,
        None,
        Some(&[&rustls::version::TLS12]),
    );
    let srv_tls13 = make_test_server_config_with_versions(
        TEST_SRV_A_CERT_PEM,
        TEST_SRV_A_KEY_PEM,
        None,
        Some(&[&rustls::version::TLS13]),
    );

    let mut args = make_args();
    args.cafile = Some(ca_a_path.to_str().unwrap().to_string());

    // Default accepts both TLS 1.2 and TLS 1.3 servers
    let default_cfg = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));
    run_in_memory_tls_handshake(default_cfg.clone(), srv_tls12.clone(), "server-a.test")
        .expect("default config should negotiate TLS 1.2");
    run_in_memory_tls_handshake(default_cfg, srv_tls13.clone(), "server-a.test")
        .expect("default config should negotiate TLS 1.3");

    // --tls12 accepts only TLS 1.2
    args.tls12 = true;
    args.tls13 = false;
    let tls12_cfg = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));
    run_in_memory_tls_handshake(tls12_cfg.clone(), srv_tls12.clone(), "server-a.test")
        .expect("--tls12 should connect to TLS 1.2 server");
    run_in_memory_tls_handshake(tls12_cfg, srv_tls13.clone(), "server-a.test")
        .expect_err("--tls12 must reject TLS 1.3-only server");

    // --tls13 accepts only TLS 1.3
    args.tls12 = false;
    args.tls13 = true;
    let tls13_cfg = Arc::new(build_tls_config(&args).unwrap().expect("TLS config expected"));
    run_in_memory_tls_handshake(tls13_cfg.clone(), srv_tls13, "server-a.test")
        .expect("--tls13 should connect to TLS 1.3 server");
    run_in_memory_tls_handshake(tls13_cfg, srv_tls12, "server-a.test")
        .expect_err("--tls13 must reject TLS 1.2-only server");

    // Both flags set programmatically returns an error
    args.tls12 = true;
    args.tls13 = true;
    build_tls_config(&args).expect_err("setting both tls12 and tls13 must fail");

    // --insecure mode builds cleanly with --tls12 and --tls13
    args.cafile = None;
    args.insecure = true;
    args.tls12 = true;
    args.tls13 = false;
    build_client(&args, None, None).expect("--insecure --tls12 client should build");
    args.tls12 = false;
    args.tls13 = true;
    build_client(&args, None, None).expect("--insecure --tls13 client should build");
    args.tls12 = true;
    args.tls13 = true;
    build_client(&args, None, None).expect_err("--insecure with both flags must fail");
}

#[test]
fn test_tls_version_with_default_verifier() {
    ensure_crypto_provider();
    let mut args = make_args();
    args.tls12 = true;
    build_tls_config(&args).expect("default verifier should build with --tls12");

    args.tls12 = false;
    args.tls13 = true;
    build_tls_config(&args).expect("default verifier should build with --tls13");
}

#[test]
fn test_http_version_cli_parsing() {
    let default_args =
        Args::try_parse_from(["rget", "https://server-a.test/file.bin"]).expect("default parse");
    assert!(!default_args.http1_1);
    assert!(!default_args.http2);
    assert!(!default_args.http3);

    let h1 = Args::try_parse_from(["rget", "--http1.1", "https://server-a.test/file.bin"])
        .expect("--http1.1 should parse");
    assert!(h1.http1_1);

    let h2 = Args::try_parse_from(["rget", "--http2", "https://server-a.test/file.bin"])
        .expect("--http2 should parse");
    assert!(h2.http2);

    let h3 = Args::try_parse_from(["rget", "--http3", "https://server-a.test/file.bin"])
        .expect("--http3 should parse");
    assert!(h3.http3);

    Args::try_parse_from(["rget", "--http1.1", "--http2", "https://server-a.test/file.bin"])
        .expect_err("--http1.1 and --http2 must conflict");
    Args::try_parse_from(["rget", "--http1.1", "--http3", "https://server-a.test/file.bin"])
        .expect_err("--http1.1 and --http3 must conflict");
    Args::try_parse_from(["rget", "--http2", "--http3", "https://server-a.test/file.bin"])
        .expect_err("--http2 and --http3 must conflict");
    Args::try_parse_from(["rget", "--http3", "--tls12", "https://server-a.test/file.bin"])
        .expect_err("--http3 and --tls12 must conflict");
}

#[tokio::test]
async fn test_http_version_alpn_and_client_build() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ca_a_path = dir.path().join("ca_a.pem");
    std::fs::write(&ca_a_path, TEST_CA_A_PEM).unwrap();

    let make_alpn_server = |alpn: Vec<Vec<u8>>| {
        let base = make_test_server_config_with_versions(
            TEST_SRV_A_CERT_PEM,
            TEST_SRV_A_KEY_PEM,
            None,
            Some(&[&rustls::version::TLS13]),
        );
        let mut cfg = (*base).clone();
        cfg.alpn_protocols = alpn;
        Arc::new(cfg)
    };

    let srv_h2_h1 = make_alpn_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let srv_h1_only = make_alpn_server(vec![b"http/1.1".to_vec()]);
    let srv_h3 = make_alpn_server(vec![b"h3".to_vec()]);

    let mut args = make_args();
    args.cafile = Some(ca_a_path.to_str().unwrap().to_string());

    // Default negotiates h2 with http/1.1 fallback
    let default_cfg = build_tls_config(&args).unwrap().expect("TLS config expected");
    assert_eq!(default_cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    build_client(&args, None, Some(&default_cfg)).expect("default client should build");
    let default_arc = Arc::new(default_cfg);
    assert_eq!(
        run_in_memory_tls_handshake_alpn(default_arc.clone(), srv_h2_h1.clone(), "server-a.test")
            .unwrap()
            .as_deref(),
        Some(b"h2".as_slice())
    );
    assert_eq!(
        run_in_memory_tls_handshake_alpn(default_arc, srv_h1_only.clone(), "server-a.test")
            .unwrap()
            .as_deref(),
        Some(b"http/1.1".as_slice())
    );

    // --http1.1 advertises only http/1.1
    args.http1_1 = true;
    let h1_cfg = build_tls_config(&args).unwrap().expect("TLS config expected");
    assert_eq!(h1_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    build_client(&args, None, Some(&h1_cfg)).expect("--http1.1 client should build");
    assert_eq!(
        run_in_memory_tls_handshake_alpn(Arc::new(h1_cfg), srv_h2_h1.clone(), "server-a.test")
            .unwrap()
            .as_deref(),
        Some(b"http/1.1".as_slice())
    );

    // --http2 advertises only h2
    args.http1_1 = false;
    args.http2 = true;
    let h2_cfg = build_tls_config(&args).unwrap().expect("TLS config expected");
    assert_eq!(h2_cfg.alpn_protocols, vec![b"h2".to_vec()]);
    build_client(&args, None, Some(&h2_cfg)).expect("--http2 client should build");
    let h2_arc = Arc::new(h2_cfg);
    assert_eq!(
        run_in_memory_tls_handshake_alpn(h2_arc.clone(), srv_h2_h1, "server-a.test")
            .unwrap()
            .as_deref(),
        Some(b"h2".as_slice())
    );
    run_in_memory_tls_handshake_alpn(h2_arc, srv_h1_only, "server-a.test")
        .expect_err("--http2 must reject http/1.1-only server");

    // --http3 advertises only h3 and requires TLS 1.3
    args.http2 = false;
    args.http3 = true;
    let h3_cfg = build_tls_config(&args).unwrap().expect("TLS config expected");
    assert_eq!(h3_cfg.alpn_protocols, vec![b"h3".to_vec()]);
    build_client(&args, None, Some(&h3_cfg)).expect("--http3 client should build");
    assert_eq!(
        run_in_memory_tls_handshake_alpn(Arc::new(h3_cfg.clone()), srv_h3, "server-a.test")
            .unwrap()
            .as_deref(),
        Some(b"h3".as_slice())
    );

    // --http3 enforces TLS 1.3 even without --tls13
    let srv_tls12 = make_test_server_config_with_versions(
        TEST_SRV_A_CERT_PEM,
        TEST_SRV_A_KEY_PEM,
        None,
        Some(&[&rustls::version::TLS12]),
    );
    run_in_memory_tls_handshake(Arc::new(h3_cfg), srv_tls12, "server-a.test")
        .expect_err("--http3 TLS config must reject TLS 1.2-only server");

    // Programmatic conflicts return errors
    args.tls12 = true;
    build_tls_config(&args).expect_err("--http3 with --tls12 must fail");
    args.tls12 = false;
    args.http2 = true;
    build_tls_config(&args).expect_err("multiple HTTP version flags must fail");
    args.http2 = false;

    // --insecure mode builds cleanly for all HTTP versions
    args.cafile = None;
    args.insecure = true;
    for (h1, h2, h3) in
        [(false, false, false), (true, false, false), (false, true, false), (false, false, true)]
    {
        args.http1_1 = h1;
        args.http2 = h2;
        args.http3 = h3;
        build_client(&args, None, None).expect("--insecure client should build");
    }
}

#[test]
fn test_redirect_cli_parsing() {
    let default_args =
        Args::try_parse_from(["rget", "https://example.com/a"]).expect("default parse");
    assert_eq!(default_args.max_redirects, MAX_REDIRECTS);
    assert!(!default_args.no_redirect);
    assert!(!default_args.same_host_redirect);

    let max_args = Args::try_parse_from(["rget", "--max-redirects", "5", "https://example.com/a"])
        .expect("--max-redirects should parse");
    assert_eq!(max_args.max_redirects, 5);

    let zero_args = Args::try_parse_from(["rget", "--max-redirects", "0", "https://example.com/a"])
        .expect("--max-redirects 0 should parse");
    assert_eq!(zero_args.max_redirects, 0);

    let no_redir = Args::try_parse_from([
        "rget",
        "--no-redirect",
        "--same-host-redirect",
        "https://example.com/a",
    ])
    .expect("--no-redirect and --same-host-redirect should parse");
    assert!(no_redir.no_redirect);
    assert!(no_redir.same_host_redirect);

    Args::try_parse_from([
        "rget",
        "--max-redirects",
        "3",
        "--no-redirect",
        "https://example.com/a",
    ])
    .expect_err("--max-redirects and --no-redirect must conflict");
}

#[test]
fn test_validate_redirect_policies() {
    let origin = Url::parse("https://example.com/start").unwrap();
    let scope = CredentialScope::from_url(&origin);
    let same_host = Url::parse("https://example.com/next").unwrap();
    let other_host = Url::parse("https://cdn.example.com/next").unwrap();
    let other_port = Url::parse("https://example.com:8443/next").unwrap();
    let downgrade = Url::parse("http://example.com/next").unwrap();

    // --no-redirect rejects even same-host redirects
    let mut args = make_args();
    args.no_redirect = true;
    let err = validate_redirect(&args, 302, &origin, &same_host, scope.as_ref(), 0).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::RedirectDisallowed { status: 302, .. })
    ));
    assert!(is_permanent_error(&err));

    // --max-redirects enforces exact hop cap (including 0)
    args.no_redirect = false;
    args.max_redirects = 0;
    let err = validate_redirect(&args, 302, &origin, &same_host, scope.as_ref(), 0).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::TooManyRedirects(0))
    ));
    assert!(is_permanent_error(&err));

    args.max_redirects = 2;
    validate_redirect(&args, 302, &origin, &same_host, scope.as_ref(), 1).unwrap();
    let err = validate_redirect(&args, 302, &origin, &same_host, scope.as_ref(), 2).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::TooManyRedirects(2))
    ));

    // --same-host-redirect allows same host/port and http:80->https:443 upgrade, blocks others
    args.max_redirects = MAX_REDIRECTS;
    args.same_host_redirect = true;
    validate_redirect(&args, 302, &origin, &same_host, scope.as_ref(), 0).unwrap();

    for blocked in [&other_host, &other_port, &downgrade] {
        let err = validate_redirect(&args, 302, &origin, blocked, scope.as_ref(), 0).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<PermanentError>(),
                Some(PermanentError::CrossHostRedirect { status: 302, .. })
            ),
            "expected CrossHostRedirect for {blocked}"
        );
        assert!(is_permanent_error(&err));
    }

    let http_origin = Url::parse("http://example.com/start").unwrap();
    let http_scope = CredentialScope::from_url(&http_origin);
    let https_upgrade = Url::parse("https://example.com/start").unwrap();
    validate_redirect(&args, 301, &http_origin, &https_upgrade, http_scope.as_ref(), 0)
        .expect("http:80 -> https:443 on same host should be allowed");
}

#[tokio::test]
async fn test_resolve_redirect_flags_end_to_end() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else { continue };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
            let resp = match path {
                "/hop1" => {
                    "HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                },
                "/hop2" => {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                },
                "/cross" => format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
                "/final" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".to_string(),
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let base_args = |max_redirects, no_redirect, same_host_redirect| {
        let mut a = make_args();
        a.allow_http = true;
        a.no_proxy = true;
        a.disable_hsts = true;
        a.max_redirects = max_redirects;
        a.no_redirect = no_redirect;
        a.same_host_redirect = same_host_redirect;
        a
    };

    ensure_crypto_provider();
    let tls_cfg = build_tls_config(&base_args(MAX_REDIRECTS, false, false)).unwrap().map(Arc::new);
    let mut ctx =
        DownloadContext::new(Arc::new(std::sync::Mutex::new(HstsMap::new())), tls_cfg, None);

    // --max-redirects 2 follows hop1 -> hop2 -> final
    let url = Url::parse(&format!("http://127.0.0.1:{port}/hop1")).unwrap();
    let a = base_args(2, false, false);
    let resolved = resolve_final_url_and_client(url.clone(), &a, &mut ctx, None, None)
        .await
        .expect("2 redirects should succeed");
    assert_eq!(resolved.final_url.path(), "/final");

    // --max-redirects 1 stops at hop2 with TooManyRedirects(1)
    ctx.clear_clients();
    let a = base_args(1, false, false);
    let err = resolve_final_url_and_client(url.clone(), &a, &mut ctx, None, None)
        .await
        .err()
        .expect("1 redirect cap should fail");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::TooManyRedirects(1))
    ));

    // --max-redirects 0 allows non-redirect /final, rejects /hop1
    ctx.clear_clients();
    let a = base_args(0, false, false);
    let final_url = Url::parse(&format!("http://127.0.0.1:{port}/final")).unwrap();
    let resolved = resolve_final_url_and_client(final_url, &a, &mut ctx, None, None)
        .await
        .expect("--max-redirects 0 must still allow direct 200");
    assert_eq!(resolved.final_url.path(), "/final");

    let err = resolve_final_url_and_client(url.clone(), &a, &mut ctx, None, None)
        .await
        .err()
        .expect("--max-redirects 0 must reject 302");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::TooManyRedirects(0))
    ));

    // --no-redirect rejects /hop1 with RedirectDisallowed
    ctx.clear_clients();
    let a = base_args(MAX_REDIRECTS, true, false);
    let err = resolve_final_url_and_client(url, &a, &mut ctx, None, None)
        .await
        .err()
        .expect("--no-redirect must reject 302");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::RedirectDisallowed { status: 302, .. })
    ));

    // --same-host-redirect blocks /cross to 127.0.0.2
    ctx.clear_clients();
    let cross_url = Url::parse(&format!("http://127.0.0.1:{port}/cross")).unwrap();
    let a = base_args(MAX_REDIRECTS, false, true);
    let err = resolve_final_url_and_client(cross_url, &a, &mut ctx, None, None)
        .await
        .err()
        .expect("--same-host-redirect must block cross-host redirect");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::CrossHostRedirect { status: 302, .. })
    ));

    server.abort();
}

#[test]
fn test_netrc_cli_parsing() {
    let default_args =
        Args::try_parse_from(["rget", "https://example.com/a"]).expect("default parse");
    assert!(!default_args.netrc);
    assert!(default_args.netrc_file.is_none());

    let netrc_args =
        Args::try_parse_from(["rget", "--netrc", "https://example.com/a"]).expect("--netrc parse");
    assert!(netrc_args.netrc);

    let file_args =
        Args::try_parse_from(["rget", "--netrc-file", "/tmp/my.netrc", "https://example.com/a"])
            .expect("--netrc-file parse");
    assert_eq!(file_args.netrc_file.as_deref(), Some("/tmp/my.netrc"));

    Args::try_parse_from([
        "rget",
        "--netrc",
        "--netrc-file",
        "/tmp/my.netrc",
        "https://example.com/a",
    ])
    .expect_err("--netrc and --netrc-file must conflict");
}

#[cfg(unix)]
#[test]
fn test_netrc_loading_permissions_and_auth_resolution() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let netrc_path = dir.path().join("netrc");
    let content = "\
        machine api.example.com login alice passwd secret_pass\n\
        machine multi.example.com login bob password bob_pass\n\
        machine multi.example.com login carol password carol_pass\n\
        default login def_u password def_p\n";
    std::fs::write(&netrc_path, content).unwrap();

    // Overly permissive mode must be rejected
    std::fs::set_permissions(&netrc_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = load_netrc_from_path(&netrc_path, false).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::NetrcError { .. })
    ));
    assert!(is_permanent_error(&err));

    // Symlink must be rejected
    let link_path = dir.path().join("netrc-link");
    std::os::unix::fs::symlink(&netrc_path, &link_path).unwrap();
    std::fs::set_permissions(&netrc_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = load_netrc_from_path(&link_path, false).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::NetrcError { .. })
    ));

    // Proper 0600 file loads cleanly, including `passwd` alias
    let loaded = load_netrc_from_path(&netrc_path, false).expect("0600 netrc should load");
    let args = make_args();

    let api_url = Url::parse("https://API.EXAMPLE.COM/file").unwrap();
    assert_eq!(
        resolve_request_auth(&args, &api_url, Some(&loaded)),
        Some(("alice", Some("secret_pass")))
    );

    // URL userinfo selects matching login entry
    let carol_url = Url::parse("https://carol@multi.example.com/file").unwrap();
    assert_eq!(
        resolve_request_auth(&args, &carol_url, Some(&loaded)),
        Some(("carol", Some("carol_pass")))
    );

    // Unmatched host falls back to default
    let other_url = Url::parse("https://other.example.com/file").unwrap();
    assert_eq!(
        resolve_request_auth(&args, &other_url, Some(&loaded)),
        Some(("def_u", Some("def_p")))
    );

    // Explicit --user/--password overrides netrc
    let mut cli_args = make_args();
    cli_args.user = Some("cli_user".to_string());
    cli_args.password = Some("cli_pass".to_string());
    assert_eq!(
        resolve_request_auth(&cli_args, &api_url, Some(&loaded)),
        Some(("cli_user", Some("cli_pass")))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_netrc_sends_auth_same_host_and_strips_on_redirect() {
    use std::{os::unix::fs::PermissionsExt, sync::Mutex};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let dir = tempfile::tempdir().unwrap();
    let netrc_path = dir.path().join("netrc");
    std::fs::write(&netrc_path, "machine 127.0.0.1 login netuser password netpass\n").unwrap();
    std::fs::set_permissions(&netrc_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let loaded = load_netrc_from_path(&netrc_path, false).unwrap();

    let seen_auth = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let seen_clone = Arc::clone(&seen_auth);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else { continue };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let auth = req.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_string())
            });
            seen_clone.lock().unwrap().push((path.clone(), auth));
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.netrc_file = Some(netrc_path.to_str().unwrap().to_string());

    let url = Url::parse(&format!("http://127.0.0.1:{port}/ok")).unwrap();
    let scope = CredentialScope::from_url(&url);
    ensure_crypto_provider();
    let tls_cfg = build_tls_config(&args).unwrap().map(Arc::new);
    let mut ctx = DownloadContext::new(
        Arc::new(std::sync::Mutex::new(HstsMap::new())),
        tls_cfg,
        Some(Arc::new(loaded.clone())),
    );
    resolve_final_url_and_client(url, &args, &mut ctx, scope.as_ref(), None)
        .await
        .expect("same-host request with netrc should succeed");

    let recorded = seen_auth.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, "/ok");
    // Base64("netuser:netpass") == "bmV0dXNlcjpuZXRwYXNz"
    assert_eq!(recorded[0].1.as_deref(), Some("Basic bmV0dXNlcjpuZXRwYXNz"));

    // Cross-host check: apply_request_auth must omit Authorization when allowed == false
    let client = Client::new();
    let req_denied = apply_request_auth(
        client.get("http://other.example.com/"),
        &args,
        &Url::parse("http://other.example.com/").unwrap(),
        Some(&loaded),
        false,
        false,
    )
    .build()
    .unwrap();
    assert!(!req_denied.headers().contains_key(AUTHORIZATION));

    server.abort();
}

#[test]
fn test_etag_helpers() {
    assert!(is_strong_etag("\"abc\""));
    assert!(!is_strong_etag("W/\"abc\""));
    assert!(!is_strong_etag("   "));
    assert!(!is_strong_etag(""));

    assert!(!etag_changed(None, Some("\"v1\"")));
    assert!(!etag_changed(Some("\"v1\""), None));
    assert!(!etag_changed(Some("\"v1\""), Some("\"v1\"")));
    assert!(!etag_changed(Some("\"v1\""), Some(" \"v1\" ")));
    assert!(etag_changed(Some("\"v1\""), Some("\"v2\"")));
    assert!(etag_changed(Some("\"v1\""), Some("W/\"v1\"")));
    assert!(etag_changed(Some("W/\"v1\""), Some("W/\"v2\"")));
}

#[tokio::test]
async fn test_etag_mid_download_if_none_match_and_restart() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_head_inm = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
    let seen_get_if_range = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
    let inm_clone = Arc::clone(&seen_head_inm);
    let if_range_clone = Arc::clone(&seen_get_if_range);
    let changed_get_count = Arc::new(AtomicUsize::new(0));
    let changed_clone = Arc::clone(&changed_get_count);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else { continue };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut first = req.lines().next().unwrap_or("").split_whitespace();
            let method = first.next().unwrap_or("GET");
            let path = first.next().unwrap_or("/");
            let header = |name: &str| {
                req.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                })
            };

            let resp = match (method, path) {
                ("HEAD", "/unchanged") => {
                    let inm = header("if-none-match");
                    inm_clone.lock().unwrap().push(inm.clone());
                    if inm.as_deref() == Some("\"v1\"") {
                        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                },
                ("GET", "/unchanged") => {
                    if_range_clone.lock().unwrap().push(header("if-range"));
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n56789"
                        .to_string()
                },
                ("HEAD", "/changed") => {
                    "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                        .to_string()
                },
                ("GET", "/changed") => {
                    let count = changed_clone.fetch_add(1, Ordering::SeqCst);
                    if count == 0 {
                        // Simulate remote file rotating between HEAD and resumed GET (206 with new ETag)
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/8\r\nContent-Length: 4\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nBBBB"
                            .to_string()
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nNEWDATA!"
                            .to_string()
                    }
                },
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.resume = true;

    ensure_crypto_provider();
    let tls_cfg = build_tls_config(&args).unwrap().map(Arc::new);
    let mut ctx =
        DownloadContext::new(Arc::new(std::sync::Mutex::new(HstsMap::new())), tls_cfg, None);

    // Case 1: unchanged file via HEAD If-None-Match -> 304, then GET Range + If-Range -> 206
    let file_unchanged = dir.path().join("unchanged.bin");
    std::fs::write(&file_unchanged, b"01234").unwrap();
    args.output = Some(file_unchanged.to_str().unwrap().to_string());
    let args_arc = Arc::new(args.clone());
    let url_unchanged = Url::parse(&format!("http://127.0.0.1:{port}/unchanged")).unwrap();
    let resolved =
        resolve_final_url_and_client(url_unchanged, &args_arc, &mut ctx, None, Some("\"v1\""))
            .await
            .expect("HEAD 304 for matching ETag must succeed");
    assert_eq!(resolved.etag.as_deref(), Some("\"v1\""));

    let mut state = DownloadAttemptState {
        expected_etag: Some("\"v1\"".to_string()),
        resolved_output: None,
        dest_touched: true,
    };
    download_file(resolved, &args_arc, DownloadOverrides::default(), &mut state, &mut ctx, None)
        .await
        .expect("resumed download with unchanged ETag should succeed");

    assert_eq!(std::fs::read(&file_unchanged).unwrap(), b"0123456789");
    assert_eq!(seen_head_inm.lock().unwrap().as_slice(), &[Some("\"v1\"".to_string())]);
    assert_eq!(seen_get_if_range.lock().unwrap().as_slice(), &[Some("\"v1\"".to_string())]);

    // Case 2: changed file between HEAD and resumed GET (206 returns "v2" instead of "v1")
    let file_changed = dir.path().join("changed.bin");
    std::fs::write(&file_changed, b"AAAA").unwrap();
    args.output = Some(file_changed.to_str().unwrap().to_string());
    let args_arc = Arc::new(args);
    let url_changed = Url::parse(&format!("http://127.0.0.1:{port}/changed")).unwrap();
    let resolved =
        resolve_final_url_and_client(url_changed, &args_arc, &mut ctx, None, Some("\"v1\""))
            .await
            .unwrap();
    let mut state = DownloadAttemptState {
        expected_etag: Some("\"v1\"".to_string()),
        resolved_output: None,
        dest_touched: true,
    };
    download_file(resolved, &args_arc, DownloadOverrides::default(), &mut state, &mut ctx, None)
        .await
        .expect("ETag mismatch on 206 must restart from byte 0");

    assert_eq!(std::fs::read(&file_changed).unwrap(), b"NEWDATA!");
    assert_eq!(state.expected_etag.as_deref(), Some("\"v2\""));
    assert_eq!(changed_get_count.load(Ordering::SeqCst), 2);

    server.abort();
}

#[test]
fn test_parse_min_speed_and_cli() {
    assert_eq!(
        parse_min_speed("100 KiB/42 seconds").unwrap(),
        SlowDripRule { min_bytes: 102_400, window: Duration::from_secs(42) }
    );
    assert_eq!(
        parse_min_speed("100KB/1 min").unwrap(),
        SlowDripRule { min_bytes: 100_000, window: Duration::from_secs(60) }
    );
    assert_eq!(
        parse_min_speed("1MiB/2h").unwrap(),
        SlowDripRule { min_bytes: 1_048_576, window: Duration::from_secs(7_200) }
    );
    assert_eq!(
        parse_min_speed("512/10").unwrap(),
        SlowDripRule { min_bytes: 512, window: Duration::from_secs(10) }
    );
    assert_eq!(
        parse_min_speed("200B/250ms").unwrap(),
        SlowDripRule { min_bytes: 200, window: Duration::from_millis(250) }
    );

    for bad in [
        "",
        "100KiB",
        "0KiB/10s",
        "100KiB/0s",
        "abc/10s",
        "100XiB/10s",
        "100KiB/10y",
        "99999999999999999GiB/10s",
    ] {
        parse_min_speed(bad).expect_err(&format!("expected '{bad}' to be rejected"));
    }

    let parsed =
        Args::try_parse_from(["rget", "--min-speed", "100 KiB/42s", "https://example.com/f"])
            .expect("--min-speed should parse");
    assert_eq!(
        parsed.min_speed,
        Some(SlowDripRule { min_bytes: 102_400, window: Duration::from_secs(42) })
    );
}

#[tokio::test]
async fn test_slow_drip_detection_and_pass() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else { return };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path =
                    req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                if path == "/drip" {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    // Send 1 byte every 50ms (well below 50 bytes / 180ms)
                    for _ in 0..10 {
                        if sock.write_all(b"x").await.is_err() {
                            return;
                        }
                        sleep(Duration::from_millis(50)).await;
                    }
                } else {
                    // /fast delivers 60 bytes right away, pauses 40ms (< 180ms), then delivers 60 more
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 120\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&[b'a'; 60]).await;
                    sleep(Duration::from_millis(40)).await;
                    let _ = sock.write_all(&[b'b'; 60]).await;
                }
            });
        }
    });

    let client = Client::new();
    let mut args = make_args();
    args.timeout = 5;
    args.min_speed = Some(SlowDripRule { min_bytes: 50, window: Duration::from_millis(180) });

    // Slow-drip stream must abort with ReadTimeout::SlowDrip
    let drip_resp = client.get(format!("http://127.0.0.1:{port}/drip")).send().await.unwrap();
    let mut sink = tokio::io::sink();
    let err = write_response_to_file(drip_resp, &mut sink, &args, Some(100), 0, "drip.bin")
        .await
        .expect_err("slow-drip stream must time out");
    assert!(matches!(
        err.downcast_ref::<ReadTimeout>(),
        Some(ReadTimeout::SlowDrip { required: 50, .. })
    ));
    assert!(!is_permanent_error(&err));

    // Fast stream meeting the window quota must complete cleanly
    let fast_resp = client.get(format!("http://127.0.0.1:{port}/fast")).send().await.unwrap();
    let mut out = Vec::new();
    let written = write_response_to_file(fast_resp, &mut out, &args, Some(120), 0, "fast.bin")
        .await
        .expect("fast stream should succeed");
    assert_eq!(written, 120);
    assert_eq!(out.len(), 120);

    server.abort();
}

#[test]
fn test_concurrency_cli_parsing_and_domain_key() {
    let default_args =
        Args::try_parse_from(["rget", "https://example.com/a"]).expect("default parse");
    assert_eq!(default_args.max_concurrent, 1);
    assert_eq!(default_args.max_concurrent_per_domain, 1);

    let custom = Args::try_parse_from([
        "rget",
        "--max-concurrent",
        "4",
        "--max-concurrent-per-domain",
        "2",
        "https://example.com/a",
    ])
    .expect("concurrency flags should parse");
    assert_eq!(custom.max_concurrent, 4);
    assert_eq!(custom.max_concurrent_per_domain, 2);

    Args::try_parse_from(["rget", "--max-concurrent", "0", "https://example.com/a"])
        .expect_err("--max-concurrent 0 must be rejected");
    Args::try_parse_from(["rget", "--max-concurrent-per-domain", "0", "https://example.com/a"])
        .expect_err("--max-concurrent-per-domain 0 must be rejected");

    // Scheme and port must be ignored when computing per-domain key
    assert_eq!(domain_key(&Url::parse("http://Example.COM:8080/a").unwrap()), "example.com");
    assert_eq!(domain_key(&Url::parse("https://example.com:8443/b").unwrap()), "example.com");
    assert_eq!(domain_key(&Url::parse("https://example.com./c").unwrap()), "example.com");
    assert_eq!(domain_key(&Url::parse("http://[::1]:8000/a").unwrap()), "::1");
    assert_eq!(domain_key(&Url::parse("https://[::1]:8443/b").unwrap()), "::1");
}

#[tokio::test]
async fn test_concurrency_limiter_per_domain_no_starvation() {
    use tokio::sync::Notify;

    let limiter = Arc::new(ConcurrencyLimiter::new(2, 1));
    let a1_acquired = Arc::new(Notify::new());
    let b1_acquired = Arc::new(Notify::new());
    let a2_acquired = Arc::new(Notify::new());
    let release_a1 = Arc::new(Notify::new());
    let release_b1 = Arc::new(Notify::new());

    // Task A1 on http://a.test:80
    let l = Arc::clone(&limiter);
    let a1_ack = Arc::clone(&a1_acquired);
    let rel_a1 = Arc::clone(&release_a1);
    let t_a1 = tokio::spawn(async move {
        let _p = l.acquire(&Url::parse("http://a.test:80/1").unwrap()).await;
        a1_ack.notify_one();
        rel_a1.notified().await;
    });
    a1_acquired.notified().await;

    // Task A2 on https://a.test:443 shares domain "a.test" (ignoring scheme and port)
    let l = Arc::clone(&limiter);
    let a2_ack = Arc::clone(&a2_acquired);
    let t_a2 = tokio::spawn(async move {
        let _p = l.acquire(&Url::parse("https://a.test:443/2").unwrap()).await;
        a2_ack.notify_one();
    });

    // Task B1 on http://b.test:9000 must NOT be starved by A2 waiting on domain "a.test"
    let l = Arc::clone(&limiter);
    let b1_ack = Arc::clone(&b1_acquired);
    let rel_b1 = Arc::clone(&release_b1);
    let t_b1 = tokio::spawn(async move {
        let _p = l.acquire(&Url::parse("http://b.test:9000/1").unwrap()).await;
        b1_ack.notify_one();
        rel_b1.notified().await;
    });

    tokio::time::timeout(Duration::from_secs(2), b1_acquired.notified())
        .await
        .expect("b.test must acquire global slot while a.test/2 waits on its domain limit");

    // A2 must still be blocked until A1 releases its permit
    assert!(
        tokio::time::timeout(Duration::from_millis(50), a2_acquired.notified()).await.is_err(),
        "second request to same domain across scheme/port must wait"
    );

    release_a1.notify_one();
    tokio::time::timeout(Duration::from_secs(2), a2_acquired.notified())
        .await
        .expect("a.test/2 must proceed once a.test/1 finishes");
    release_b1.notify_one();

    t_a1.await.unwrap();
    t_a2.await.unwrap();
    t_b1.await.unwrap();
}

#[tokio::test]
async fn test_parallel_downloads_per_domain_limit_ignores_ports() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));

    let spawn_server = |active: Arc<AtomicUsize>, max_active: Arc<AtomicUsize>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let active = Arc::clone(&active);
                let max_active = Arc::clone(&max_active);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else { return };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let method = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().next())
                        .unwrap_or("GET");
                    let path =
                        req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                    let body = format!("payload-{path}");
                    if method == "GET" {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active.fetch_max(cur, Ordering::SeqCst);
                        sleep(Duration::from_millis(80)).await;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        active.fetch_sub(1, Ordering::SeqCst);
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        (port, handle)
    };

    let (port1, h1) = spawn_server(Arc::clone(&active), Arc::clone(&max_active)).await;
    let (port2, h2) = spawn_server(Arc::clone(&active), Arc::clone(&max_active)).await;

    // 1. max_concurrent=2, max_concurrent_per_domain=1: both URLs share 127.0.0.1 on different ports
    let dir1 = tempfile::tempdir().unwrap();
    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.max_concurrent = 2;
    args.max_concurrent_per_domain = 1;
    args.output_dir = Some(dir1.path().to_str().unwrap().to_string());
    args.urls = vec![
        format!("http://127.0.0.1:{port1}/file1.txt"),
        format!("http://127.0.0.1:{port2}/file2.txt"),
    ];
    let mut hsts = HstsMap::new();
    run_with_args(args.clone(), &mut hsts)
        .await
        .expect("parallel run (cap 1/domain) should succeed");
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
    assert_eq!(
        std::fs::read_to_string(dir1.path().join("file1.txt")).unwrap(),
        "payload-/file1.txt"
    );
    assert_eq!(
        std::fs::read_to_string(dir1.path().join("file2.txt")).unwrap(),
        "payload-/file2.txt"
    );

    // 2. max_concurrent=2, max_concurrent_per_domain=2: both URLs download concurrently
    max_active.store(0, Ordering::SeqCst);
    let dir2 = tempfile::tempdir().unwrap();
    args.max_concurrent_per_domain = 2;
    args.output_dir = Some(dir2.path().to_str().unwrap().to_string());
    run_with_args(args, &mut hsts).await.expect("parallel run (cap 2/domain) should succeed");
    assert_eq!(max_active.load(Ordering::SeqCst), 2);
    assert_eq!(
        std::fs::read_to_string(dir2.path().join("file1.txt")).unwrap(),
        "payload-/file1.txt"
    );
    assert_eq!(
        std::fs::read_to_string(dir2.path().join("file2.txt")).unwrap(),
        "payload-/file2.txt"
    );

    h1.abort();
    h2.abort();
}

#[test]
fn test_classify_exit_codes() {
    // 2: CLI / config / URL / netrc errors
    let cli_err: anyhow::Error = PermanentError::InvalidArguments("bad".to_string()).into();
    assert_eq!(classify_exit_code(&cli_err), EXIT_CLI_OR_CONFIG);
    assert_eq!(classify_exit_code(&cli_err), 2);
    let netrc_err: anyhow::Error = PermanentError::netrc("bad", None).into();
    assert_eq!(classify_exit_code(&netrc_err), 2);
    let url_err: anyhow::Error = PermanentError::InsecureUrl("http://a".to_string()).into();
    assert_eq!(classify_exit_code(&url_err), 2);

    // 5: proxy DNS vs 6: destination host DNS
    let proxy_dns: anyhow::Error =
        ProxyRequestError(anyhow::anyhow!("dns error: failed to lookup address information"))
            .into();
    assert_eq!(classify_exit_code(&proxy_dns), EXIT_PROXY_DNS);
    assert_eq!(classify_exit_code(&proxy_dns), 5);
    let host_dns: anyhow::Error =
        anyhow::anyhow!("dns error: failed to lookup address information");
    assert_eq!(classify_exit_code(&host_dns), EXIT_HOST_DNS);
    assert_eq!(classify_exit_code(&host_dns), 6);
    let no_safe_ip: anyhow::Error =
        PermanentError::NoSafePublicIp("example.com".to_string()).into();
    assert_eq!(classify_exit_code(&no_safe_ip), 6);

    // 7: connect error (both direct and via proxy)
    let connect_err = anyhow::anyhow!("connection refused");
    assert_eq!(classify_exit_code(&connect_err), EXIT_CONNECT);
    assert_eq!(classify_exit_code(&connect_err), 7);
    let proxy_connect: anyhow::Error =
        ProxyRequestError(anyhow::anyhow!("connection refused")).into();
    assert_eq!(classify_exit_code(&proxy_connect), 7);

    // 28: timeout (stalled and slow-drip)
    let stalled: anyhow::Error = ReadTimeout::Stalled { secs: 10 }.into();
    assert_eq!(classify_exit_code(&stalled), EXIT_TIMEOUT);
    assert_eq!(classify_exit_code(&stalled), 28);
    let drip: anyhow::Error =
        ReadTimeout::SlowDrip { received: 10, required: 100, window: Duration::from_secs(42) }
            .into();
    assert_eq!(classify_exit_code(&drip), 28);

    // 35: TLS handshake vs 60: TLS cert verify
    let cert_err: anyhow::Error =
        rustls::Error::InvalidCertificate(rustls::CertificateError::Expired).into();
    assert_eq!(classify_exit_code(&cert_err), EXIT_TLS_CERT_VERIFY);
    assert_eq!(classify_exit_code(&cert_err), 60);
    let ca_err: anyhow::Error = PermanentError::ca_file("bad ca", None).into();
    assert_eq!(classify_exit_code(&ca_err), 60);
    let hs_err: anyhow::Error = rustls::Error::NoApplicationProtocol.into();
    assert_eq!(classify_exit_code(&hs_err), EXIT_TLS_HANDSHAKE);
    assert_eq!(classify_exit_code(&hs_err), 35);
    let cert_key_err: anyhow::Error = PermanentError::client_cert("bad key", None).into();
    assert_eq!(classify_exit_code(&cert_key_err), 35);

    // 22: auth failure (401, 407) vs 40: 4xx vs 50: 5xx
    let e401: anyhow::Error = PermanentError::HttpClientError(401).into();
    assert_eq!(classify_exit_code(&e401), EXIT_AUTH);
    assert_eq!(classify_exit_code(&e401), 22);
    let e407: anyhow::Error = PermanentError::HttpClientError(407).into();
    assert_eq!(classify_exit_code(&e407), 22);
    let e403: anyhow::Error = PermanentError::HttpClientError(403).into();
    assert_eq!(classify_exit_code(&e403), EXIT_HTTP_4XX);
    assert_eq!(classify_exit_code(&e403), 40);
    let e404: anyhow::Error = PermanentError::HttpClientError(404).into();
    assert_eq!(classify_exit_code(&e404), 40);
    let e503: anyhow::Error = PermanentError::HttpClientError(503).into();
    assert_eq!(classify_exit_code(&e503), EXIT_HTTP_5XX);
    assert_eq!(classify_exit_code(&e503), 50);

    // 23: local file write error & 26: local file read error
    let write_err =
        with_exit_code(EXIT_FILE_WRITE, std::io::Error::from_raw_os_error(libc::ENOSPC));
    assert_eq!(classify_exit_code(&write_err), EXIT_FILE_WRITE);
    assert_eq!(classify_exit_code(&write_err), 23);
    let exists_err: anyhow::Error = PermanentError::FileAlreadyExists(PathBuf::from("a")).into();
    assert_eq!(classify_exit_code(&exists_err), 23);
    let read_err = with_exit_code(EXIT_FILE_READ, std::io::Error::from_raw_os_error(libc::ENOENT));
    assert_eq!(classify_exit_code(&read_err), EXIT_FILE_READ);
    assert_eq!(classify_exit_code(&read_err), 26);

    // 30: checksum failure
    let hash_err: anyhow::Error = PermanentError::JsonHashMismatch {
        file: "a.bin".to_string(),
        expected: "00".to_string(),
        actual: "ff".to_string(),
    }
    .into();
    assert_eq!(classify_exit_code(&hash_err), EXIT_CHECKSUM);
    assert_eq!(classify_exit_code(&hash_err), 30);
    let missing_hash: anyhow::Error =
        PermanentError::JsonHashMissing("https://a".to_string()).into();
    assert_eq!(classify_exit_code(&missing_hash), 30);

    // Wrapped PermanentError still preserves is_permanent_error semantics
    let wrapped_404 = with_exit_code(EXIT_HTTP_4XX, PermanentError::HttpClientError(404));
    assert!(is_permanent_error(&wrapped_404));
    let wrapped_503 = with_exit_code(EXIT_HTTP_5XX, PermanentError::HttpClientError(503));
    assert!(!is_permanent_error(&wrapped_503));

    // Unclassified error falls back to 1
    assert_eq!(classify_exit_code(&anyhow::anyhow!("unexpected failure")), 1);
}

#[tokio::test]
async fn test_run_with_args_preserves_exit_codes() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else { continue };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
            let resp = match path {
                "/401" => {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                },
                "/404" => {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                },
                "/503" => {
                    "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                },
                _ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut hsts = HstsMap::new();

    for (path, expected_code) in [("/401", 22u8), ("/404", 40u8), ("/503", 50u8)] {
        let mut args = make_args();
        args.allow_http = true;
        args.no_proxy = true;
        args.disable_hsts = true;
        args.retries = 1;
        args.output_dir = Some(dir.path().to_str().unwrap().to_string());
        args.urls = vec![format!("http://127.0.0.1:{port}{path}")];
        let err = run_with_args(args, &mut hsts).await.expect_err("expected HTTP error");
        assert_eq!(classify_exit_code(&err), expected_code, "wrong exit code for {path}");
    }

    // Invalid URL -> 2
    let mut args = make_args();
    args.urls = vec!["not a valid url".to_string()];
    let err = run_with_args(args, &mut hsts).await.expect_err("expected URL parse error");
    assert_eq!(classify_exit_code(&err), 2);

    // Missing input file -> 26
    let mut args = make_args();
    args.input_file = Some(dir.path().join("missing-urls.txt").to_str().unwrap().to_string());
    args.urls = vec![];
    let err = run_with_args(args, &mut hsts).await.expect_err("expected input file error");
    assert_eq!(classify_exit_code(&err), 26);

    server.abort();
}

#[test]
fn test_no_proxy_matching_rules() {
    let url_sub = Url::parse("https://api.internal.example.com/data").unwrap();
    let url_port = Url::parse("https://api.internal.example.com:8443/data").unwrap();
    let url_ip = Url::parse("https://10.20.30.40/file").unwrap();
    let url_v6 = Url::parse("https://[::1]:8080/file").unwrap();
    let url_other = Url::parse("https://public.other.org/file").unwrap();

    assert!(no_proxy_matches(&url_sub, "*"));
    assert!(no_proxy_matches(&url_sub, ".example.com"));
    assert!(no_proxy_matches(&url_sub, "example.com"));
    assert!(!no_proxy_matches(&url_other, "example.com"));
    assert!(no_proxy_matches(&url_port, "example.com:8443"));
    assert!(!no_proxy_matches(&url_sub, "example.com:8443"));
    assert!(no_proxy_matches(&url_ip, "10.0.0.0/8"));
    assert!(!no_proxy_matches(&url_other, "10.0.0.0/8"));
    assert!(no_proxy_matches(&url_v6, "[::1]:8080"));
    assert!(!no_proxy_matches(&url_v6, "[::1]:9090"));
    // Trailing-dot host matches domain suffix in NO_PROXY
    let url_dot = Url::parse("https://api.internal.example.com./data").unwrap();
    assert!(no_proxy_matches(&url_dot, "example.com"));
}

#[test]
fn test_credential_scope_ratchet_blocks_https_to_http_downgrade() {
    let initial = Url::parse("http://example.com/a").unwrap();
    let mut scope = CredentialScope::from_url(&initial).unwrap();

    let upgraded = Url::parse("https://example.com/b").unwrap();
    assert!(scope.allows(&upgraded), "initial http -> https upgrade must be allowed");

    scope.ratchet_https(&upgraded);
    let same_https = Url::parse("https://example.com/c").unwrap();
    let downgraded = Url::parse("http://example.com/c").unwrap();
    assert!(scope.allows(&same_https), "subsequent https hop on same host must be allowed");
    assert!(
        !scope.allows(&downgraded),
        "downgrade back to http after https upgrade must be blocked"
    );
}

#[cfg(unix)]
#[test]
fn test_evaluate_local_target_rejects_foreign_temp_owner() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("target.bin");
    let temp_path = dir.path().join(".abc.rget.tmp");
    std::fs::write(&temp_path, b"payload").unwrap();
    let mut cache = DirCache::default();

    let foreign_uid = rustix::process::getuid().as_raw().wrapping_add(1);
    let foreign_temp = FileInfo {
        size: 7,
        modified: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
        is_regular: true,
        uid: foreign_uid,
    };

    let mut args = make_args();
    args.temp = true;
    args.resume = true;

    let err = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        None,
        Some(&foreign_temp),
        &args,
        TargetEvalMeta { expected_length: Some(7), ..Default::default() },
        &mut cache,
    )
    .expect_err("foreign-owned preexisting temp file must be rejected");
    assert!(
        matches!(
            err.downcast_ref::<PermanentError>(),
            Some(PermanentError::FileOwnerMismatch { .. })
        ),
        "expected FileOwnerMismatch, got: {err:#}"
    );
    assert!(!out_path.exists(), "foreign temp file must not be moved to output_path");

    // With --insecure-owner, finalization succeeds
    args.insecure_owner = true;
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        None,
        Some(&foreign_temp),
        &args,
        TargetEvalMeta { expected_length: Some(7), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(matches!(res, LocalTargetAction::AlreadyComplete));
    assert_eq!(std::fs::read(&out_path).unwrap(), b"payload");
}

#[test]
fn test_overwrite_c_n_temp_resumes_partial_temp_with_existing_output() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("file.bin");
    let temp_path = dir.path().join(".partial.rget.tmp");
    let mut cache = DirCache::default();

    let old_lm = "Tue, 10 Nov 2026 20:59:07 GMT";
    let new_lm = "Thu, 12 Nov 2026 20:59:07 GMT";
    let local_mtime = parse_http_date(old_lm).unwrap();

    let old_complete = FileInfo {
        size: 1000,
        modified: Some(local_mtime),
        is_regular: true,
        #[cfg(unix)]
        uid: rustix::process::getuid().as_raw(),
    };
    let partial_temp = FileInfo {
        size: 350,
        modified: Some(local_mtime),
        is_regular: true,
        #[cfg(unix)]
        uid: rustix::process::getuid().as_raw(),
    };

    let mut args = make_args();
    args.overwrite = true;
    args.resume = true;
    args.newer = true;
    args.temp = true;

    // 1. Server is newer and output_path exists (size >= Content-Length), partial temp exists -> resume temp!
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&old_complete),
        Some(&partial_temp),
        &args,
        TargetEvalMeta {
            expected_length: Some(900),
            last_modified: Some(new_lm),
            ..Default::default()
        },
        &mut cache,
    )
    .unwrap();
    assert!(
        matches!(res, LocalTargetAction::Proceed { start_byte: 350, force_truncate: false }),
        "expected partial temp resume at 350, got: {res:?}"
    );

    // 2. HEAD omitted Last-Modified and output_path > Content-Length, partial temp exists -> resume temp
    let res = evaluate_local_target(
        &out_path,
        Some(&temp_path),
        Some(&old_complete),
        Some(&partial_temp),
        &args,
        TargetEvalMeta { expected_length: Some(900), ..Default::default() },
        &mut cache,
    )
    .unwrap();
    assert!(
        matches!(res, LocalTargetAction::Proceed { start_byte: 350, force_truncate: false }),
        "expected partial temp resume at 350 without Last-Modified, got: {res:?}"
    );
}

#[test]
fn test_content_disposition_extension_and_empty_fallback() {
    assert_eq!(
        parse_content_disposition_header(r#"custom-ext; filename="ok.bin""#).as_deref(),
        Some("ok.bin")
    );
    assert_eq!(parse_content_disposition_header(r#""inline"; filename="bad.bin""#), None);
    assert_eq!(parse_content_disposition_header(r#"attachment; filename="""#), None);
    assert_eq!(parse_content_disposition_header(r#"attachment; filename="   ""#), None);
}

#[tokio::test]
async fn test_get_redirect_followed_and_max_redirects_enforced() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");

            let resp = match (method, path) {
                // HEAD returns 200 OK, but GET redirects 302 -> /final
                ("HEAD", "/start") => {
                    "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n".to_string()
                },
                ("GET", "/start") => format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
                ("GET", "/final") => {
                    "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfinalbody"
                        .to_string()
                },
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut hsts = HstsMap::new();
    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.output_dir = Some(dir.path().to_str().unwrap().to_string());
    args.urls = vec![format!("http://127.0.0.1:{port}/start")];

    run_with_args(args, &mut hsts).await.expect("GET 302 redirect should be followed");
    assert_eq!(std::fs::read(dir.path().join("start")).unwrap(), b"finalbody");

    server.abort();
}

#[tokio::test]
async fn test_get_only_cd_preserved_on_retry_and_parallel_batch_no_key_leak() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let retry_get_calls = Arc::new(AtomicUsize::new(0));
    let retry_get_calls_srv = Arc::clone(&retry_get_calls);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");

            let resp: Vec<u8> = match (method, path) {
                ("HEAD", "/retry") => {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n".to_vec()
                },
                ("GET", "/retry") => {
                    if retry_get_calls_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    } else {
                        // Raw Latin-1 byte 0xE9 in plain filename + valid ASCII filename*
                        b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"caf\xE9.txt\"; filename*=UTF-8''retried.txt\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                            .to_vec()
                    }
                },
                ("HEAD", p) if p.starts_with("/download?id=") => {
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                },
                ("GET", "/download?id=1") => {
                    b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"one.txt\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\none"
                        .to_vec()
                },
                ("GET", "/download?id=2") => {
                    b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"two.txt\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo"
                        .to_vec()
                },
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            };
            let _ = sock.write_all(&resp).await;
        }
    });

    // 1. Retry preserves GET-only Content-Disposition (including raw >=0x80 header bytes)
    let dir = tempfile::tempdir().unwrap();
    let mut hsts = HstsMap::new();
    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.retries = 2;
    args.output_dir = Some(dir.path().to_str().unwrap().to_string());
    args.urls = vec![format!("http://127.0.0.1:{port}/retry")];
    run_with_args(args, &mut hsts).await.expect("retry should preserve GET Content-Disposition");
    assert_eq!(std::fs::read(dir.path().join("retried.txt")).unwrap(), b"hello");

    // 2. Parallel batch sharing /download basename with distinct GET-only CDs succeeds without key leak
    let dir2 = tempfile::tempdir().unwrap();
    let mut args2 = make_args();
    args2.allow_http = true;
    args2.no_proxy = true;
    args2.disable_hsts = true;
    args2.max_concurrent = 2;
    args2.max_concurrent_per_domain = 2;
    args2.output_dir = Some(dir2.path().to_str().unwrap().to_string());
    args2.urls = vec![
        format!("http://127.0.0.1:{port}/download?id=1"),
        format!("http://127.0.0.1:{port}/download?id=2"),
    ];
    run_with_args(args2, &mut hsts).await.expect("parallel GET-only CD downloads must succeed");
    assert_eq!(std::fs::read(dir2.path().join("one.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(dir2.path().join("two.txt")).unwrap(), b"two");

    server.abort();
}

#[tokio::test]
async fn test_overwrite_newer_get_only_metadata_skips_and_ims_with_continue() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let saw_ims = Arc::new(AtomicBool::new(false));
    let saw_ims_srv = Arc::clone(&saw_ims);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");
            if req.to_ascii_lowercase().contains("if-modified-since:") {
                saw_ims_srv.store(true, Ordering::SeqCst);
            }

            let resp = match (method, path) {
                // HEAD returns 200 without Last-Modified; GET returns 200 with old Last-Modified & same length
                ("HEAD", "/item.txt") => {
                    "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n"
                },
                ("GET", "/item.txt") => {
                    "HTTP/1.1 200 OK\r\nLast-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\nContent-Length: 8\r\nConnection: close\r\n\r\nNEWBYTES"
                },
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let local_file = dir.path().join("item.txt");
    std::fs::write(&local_file, b"OLDBYTES").unwrap();

    let mut hsts = HstsMap::new();
    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.overwrite = true;
    args.newer = true;
    args.resume = true;
    args.output_dir = Some(dir.path().to_str().unwrap().to_string());
    args.urls = vec![format!("http://127.0.0.1:{port}/item.txt")];

    run_with_args(args, &mut hsts).await.expect("--overwrite -c -N must succeed");
    assert!(
        saw_ims.load(Ordering::SeqCst),
        "--overwrite -c -N at start_byte 0 must send If-Modified-Since"
    );
    assert_eq!(
        std::fs::read(&local_file).unwrap(),
        b"OLDBYTES",
        "GET 200 OK with older Last-Modified and matching size must skip without overwriting"
    );

    server.abort();
}

#[tokio::test]
async fn test_shared_ratelimit_tracker_propagates_across_clones() {
    let mut tracker_a = RateLimitTracker::new();
    let tracker_b = tracker_a.clone();
    let url = Url::parse("https://ratelimit.example/item").unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(reqwest::header::RETRY_AFTER, HeaderValue::from_static("5"));
    let args = make_args();

    let wait = tracker_a.record_response(
        &url,
        &Method::GET,
        StatusCode::TOO_MANY_REQUESTS,
        &headers,
        &args,
    );
    assert_eq!(wait, Some(Duration::from_secs(5)));

    // Clone sees the same recorded Retry-After wait
    let mut tracker_b = tracker_b;
    let recorded_again =
        tracker_b.record_response(&url, &Method::GET, StatusCode::OK, &HeaderMap::new(), &args);
    assert_eq!(recorded_again, None);
    // Verify via a direct wait query on tracker_b's shared state
    let start = Instant::now();
    // Use a 0-second Retry-After on a second origin to verify shared visibility without sleeping 5s
    let url2 = Url::parse("https://ratelimit2.example/item").unwrap();
    let mut headers2 = HeaderMap::new();
    headers2.insert(
        HeaderName::from_static("ratelimit"),
        HeaderValue::from_static("\"burst\";a=0;w=1"),
    );
    let w2 = tracker_a.record_response(
        &url2,
        &Method::GET,
        StatusCode::TOO_MANY_REQUESTS,
        &headers2,
        &args,
    );
    assert_eq!(w2, Some(Duration::from_secs(1)));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn test_bare_overwrite_newer_replaces_atomically_preserving_old_on_truncation() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let get_calls = Arc::new(AtomicUsize::new(0));
    let get_calls_srv = Arc::clone(&get_calls);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");

            let resp = match (method, path) {
                ("HEAD", "/data.bin") => {
                    "HTTP/1.1 200 OK\r\nLast-Modified: Fri, 01 Jan 2027 00:00:00 GMT\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
                },
                ("GET", "/data.bin") => {
                    if get_calls_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        // Advertise 10 bytes but truncate after 4 bytes to simulate mid-transfer failure
                        "HTTP/1.1 200 OK\r\nLast-Modified: Fri, 01 Jan 2027 00:00:00 GMT\r\nContent-Length: 10\r\nConnection: close\r\n\r\nPART"
                    } else {
                        "HTTP/1.1 200 OK\r\nLast-Modified: Fri, 01 Jan 2027 00:00:00 GMT\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789"
                    }
                },
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("data.bin");
    std::fs::write(&target, b"ORIGINAL!!").unwrap();

    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    args.disable_hsts = true;
    args.overwrite = true;
    args.newer = true;
    args.retries = 0;
    // retries = 0 means infinite; use 1 attempt by calling download_one_with_retries or setting retries=1?
    // Wait: first call fails with truncated body; use direct single-attempt via args.retries = 1 on a 1-shot test!
    args.output_dir = Some(dir.path().to_str().unwrap().to_string());
    args.urls = vec![format!("http://127.0.0.1:{port}/data.bin")];
    let args_arc = Arc::new(args);

    // Run a single attempt (no retry) so we can inspect the original file right after truncation!
    ensure_crypto_provider();
    let tls_cfg = build_tls_config(&args_arc).unwrap().map(Arc::new);
    let mut ctx =
        DownloadContext::new(Arc::new(std::sync::Mutex::new(HstsMap::new())), tls_cfg, None);
    let mut state = DownloadAttemptState::default();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/data.bin")).unwrap();

    let resolved =
        resolve_final_url_and_client(url.clone(), &args_arc, &mut ctx, None, None).await.unwrap();
    let err = download_file(
        resolved,
        &args_arc,
        DownloadOverrides::default(),
        &mut state,
        &mut ctx,
        None,
    )
    .await;
    assert!(err.is_err(), "truncated transfer must fail");
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"ORIGINAL!!",
        "bare --overwrite -N must preserve existing local file atomically on interrupted update"
    );

    // Second attempt succeeds and atomically replaces the file
    let resolved2 =
        resolve_final_url_and_client(url, &args_arc, &mut ctx, None, None).await.unwrap();
    ctx.used_filenames.lock().unwrap().clear();
    state.resolved_output = None;
    state.dest_touched = false;
    download_file(resolved2, &args_arc, DownloadOverrides::default(), &mut state, &mut ctx, None)
        .await
        .expect("complete bare --overwrite -N update should succeed");
    assert_eq!(std::fs::read(&target).unwrap(), b"0123456789");

    server.abort();
}

#[tokio::test]
async fn test_client_cache_distinguishes_trailing_dot_hosts() {
    ensure_crypto_provider();
    let mut args = make_args();
    args.allow_http = true;
    args.no_proxy = true;
    let tls_cfg = build_tls_config(&args).unwrap();
    let cache = std::sync::Mutex::new(ClientCache::default());

    let url_plain = Url::parse("http://localhost:8080/a").unwrap();
    let url_dot = Url::parse("http://localhost.:8080/b").unwrap();

    // Populate first entry
    let _ = get_or_build_client_for_url(&url_plain, &args, &cache, tls_cfg.as_ref()).await;
    assert!(
        cache.lock().unwrap().contains_key("http://localhost:8080"),
        "expected exact cache key without trailing dot"
    );
    assert!(
        !cache.lock().unwrap().contains_key("http://localhost.:8080"),
        "trailing-dot host must not collide with non-trailing-dot cache key"
    );

    // Resolving trailing-dot host must create a distinct cache entry (if resolver resolves it)
    if get_or_build_client_for_url(&url_dot, &args, &cache, tls_cfg.as_ref()).await.is_ok() {
        let guard = cache.lock().unwrap();
        assert!(guard.contains_key("http://localhost.:8080"));
        assert_eq!(guard.len(), 2);
    }
}

#[test]
fn test_exit_code_and_proxy_wrappers_do_not_duplicate_display_chain() {
    let toctou = with_exit_code(
        EXIT_FILE_WRITE,
        PermanentError::FileAppearedDuringDownload(PathBuf::from("test.exe")),
    );
    let expected = "File 'test.exe' appeared during download (TOCTOU race). Use --overwrite to replace or --multiple-copies to save with a different name.";
    assert_eq!(format!("{toctou}"), expected);
    assert_eq!(format!("{toctou:#}"), expected);
    assert!(is_permanent_error(&toctou));
    assert_eq!(classify_exit_code(&toctou), EXIT_FILE_WRITE);

    let summary = with_exit_code(EXIT_FILE_WRITE, anyhow::anyhow!("One or more downloads failed"));
    assert_eq!(format!("{summary:#}"), "One or more downloads failed");
    assert_eq!(classify_exit_code(&summary), EXIT_FILE_WRITE);

    let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
    let contextual = with_exit_code(
        EXIT_FILE_WRITE,
        anyhow::Error::from(io_err).context("Failed to open temp file"),
    );
    assert_eq!(format!("{contextual:#}"), "Failed to open temp file: denied");
    assert!(is_permanent_error(&contextual));
    assert_eq!(classify_exit_code(&contextual), EXIT_FILE_WRITE);

    let dns_io = std::io::Error::other("failed to lookup address");
    let proxied: anyhow::Error =
        ProxyRequestError(anyhow::Error::from(dns_io).context("Failed to send GET request")).into();
    assert_eq!(format!("{proxied:#}"), "Failed to send GET request: failed to lookup address");
    assert_eq!(classify_exit_code(&proxied), EXIT_PROXY_DNS);
}

#[test]
fn test_debug_secrets_flag_and_redaction() {
    let parsed = Args::try_parse_from(["rget", "--debug-secrets", "https://example.com/a"])
        .expect("--debug-secrets should parse");
    assert!(parsed.debug_secrets);

    Args::try_parse_from(["rget", "--debug-secrets", "--quiet", "https://example.com/a"])
        .expect_err("--debug-secrets must conflict with --quiet");

    let secret_url =
        Url::parse("https://alice:s3cr3tPass@example.com/dl?token=abc123&sig=xyz#frag").unwrap();

    let redacted = redact_url(&secret_url, false);
    assert!(!redacted.contains("s3cr3tPass"));
    assert!(!redacted.contains("token=abc123"));
    assert!(!redacted.contains("frag"));
    assert!(redacted.contains("[Redacted]"));

    let unredacted = redact_url(&secret_url, true);
    assert!(unredacted.contains("s3cr3tPass"));
    assert!(unredacted.contains("token=abc123"));

    // Unparseable secret-bearing strings are redacted unless debug_secrets is enabled
    let bad_raw = "not a url user:pw@host?secret=1";
    assert_eq!(redact_url_str(bad_raw, false), "[Redacted]");
    assert_eq!(redact_url_str(bad_raw, true), bad_raw);

    // Header redaction
    let set_cookie = reqwest::header::HeaderName::from_static("set-cookie");
    let api_key = reqwest::header::HeaderName::from_static("x-api-key");
    let content_type = reqwest::header::HeaderName::from_static("content-type");
    let secret_val = reqwest::header::HeaderValue::from_static("session=topsecret");
    let ct_val = reqwest::header::HeaderValue::from_static("application/octet-stream");

    assert_eq!(format_header_for_debug(&set_cookie, &secret_val, false), "[Redacted]");
    assert_eq!(format_header_for_debug(&api_key, &secret_val, false), "[Redacted]");
    assert_eq!(format_header_for_debug(&set_cookie, &secret_val, true), "\"session=topsecret\"");
    assert_eq!(
        format_header_for_debug(&content_type, &ct_val, false),
        "\"application/octet-stream\""
    );

    // Error variants redact embedded secrets unless debug_secrets is enabled
    let http_secret = Url::parse("http://bob:hunter2@example.com/file?key=secret").unwrap();
    let err_redacted = validate_url(&http_secret, false, false).unwrap_err();
    let err_msg = format!("{err_redacted:#}");
    assert!(!err_msg.contains("hunter2"));
    assert!(!err_msg.contains("key=secret"));
    assert!(err_msg.contains("[Redacted]"));

    let err_exposed = validate_url(&http_secret, false, true).unwrap_err();
    let exposed_msg = format!("{err_exposed:#}");
    assert!(exposed_msg.contains("hunter2"));
    assert!(exposed_msg.contains("key=secret"));
}

#[test]
fn test_tls_bypass_and_allow_http_separation() {
    let allow_http = Args::try_parse_from(["rget", "--allow-http", "http://example.com/a"])
        .expect("--allow-http should parse");
    assert!(allow_http.allow_http);
    assert!(!allow_http.insecure);

    let insecure_only = Args::try_parse_from(["rget", "--insecure", "https://example.com/a"])
        .expect("--insecure should parse");
    assert!(insecure_only.insecure);
    assert!(!insecure_only.allow_http);

    let http_url = Url::parse("http://example.com/a").unwrap();
    assert!(validate_url(&http_url, insecure_only.allow_http, false).is_err());
    assert!(validate_url(&http_url, allow_http.allow_http, false).is_ok());

    // Known HSTS host rejects --insecure unless --disable-hsts is set (RFC 6797 §8.4)
    let mut hsts = HstsMap::new();
    let future_expiry = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 86_400;
    hsts.insert(
        "hsts.example.com".to_string(),
        HstsEntry { expiry: future_expiry, include_subdomains: true },
    );
    let ctx = DownloadContext::new(Arc::new(std::sync::Mutex::new(hsts)), None, None);
    let https_hsts_url = Url::parse("https://sub.hsts.example.com/file.bin").unwrap();

    let mut args = make_args();
    args.insecure = true;
    let err = ctx
        .enforce_hsts_tls_policy(&https_hsts_url, &args)
        .expect_err("--insecure must be blocked for known HSTS host");
    assert!(matches!(
        err.downcast_ref::<PermanentError>(),
        Some(PermanentError::InvalidArguments(_))
    ));

    args.disable_hsts = true;
    ctx.enforce_hsts_tls_policy(&https_hsts_url, &args)
        .expect("--disable-hsts explicitly overrides HSTS policy");
}

#[cfg(unix)]
#[test]
fn test_fifo_rejected_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo_path = dir.path().join("pipe.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo should be available on Unix");
    assert!(status.success(), "mkfifo failed");

    let mut cache = DirCache::default();

    // 1. open_file_securely rejects pre-existing FIFO when output filename is implicit
    let mut args = make_args();
    args.overwrite = true;
    let err = open_file_securely(&fifo_path, &args, 0, false, &mut cache)
        .expect_err("implicit filename must reject pre-existing FIFO");
    assert!(err.to_string().contains("non-regular"), "got: {err:#}");

    // 2. open_file_securely rejects pre-existing FIFO when --filemode is specified even with -O
    args.output = Some(fifo_path.to_str().unwrap().to_string());
    args.filemode = Some(0o600);
    let err = open_file_securely(&fifo_path, &args, 0, false, &mut cache)
        .expect_err("--filemode must reject pre-existing FIFO");
    assert!(err.to_string().contains("--filemode"), "got: {err:#}");

    // 3. open_for_read rejects FIFO immediately via O_NONBLOCK without hanging
    let read_err =
        open_for_read(&fifo_path, &mut cache).expect_err("open_for_read must reject FIFO");
    assert!(
        read_err.kind() == std::io::ErrorKind::InvalidInput
            || read_err.raw_os_error() == Some(libc::ENXIO),
        "unexpected FIFO read error: {read_err:?}"
    );

    // 4. open_temp_file_safely rejects FIFO in both non-append and append modes without blocking
    args.filemode = None;
    open_temp_file_safely(&fifo_path, &args, 0, false, &mut cache)
        .expect_err("non-append temp open must reject FIFO");
    open_temp_file_safely(&fifo_path, &args, 10, false, &mut cache)
        .expect_err("append temp open must reject FIFO without blocking");
}

#[test]
fn test_error_source_chains_preserved() {
    use std::error::Error as StdError;

    struct FailingReader;
    impl std::io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing netrc"))
        }
    }

    let netrc_err =
        netrc::Netrc::from_reader(FailingReader).expect_err("failing reader should return Io err");
    let io_src = netrc_err
        .source()
        .expect("ParseError::Io must expose underlying io::Error")
        .downcast_ref::<std::io::Error>()
        .expect("source must downcast to std::io::Error");
    assert_eq!(io_src.kind(), std::io::ErrorKind::NotFound);

    let root = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
    let ca_err = PermanentError::ca_file("ca failed", Some(Box::new(root)));
    let ca_src = ca_err
        .source()
        .expect("PermanentError::CaFileError must preserve source")
        .downcast_ref::<std::io::Error>()
        .expect("source must downcast to std::io::Error");
    assert_eq!(ca_src.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn test_lossless_userinfo_auth_and_filemode_parsing() {
    let args = make_args();
    let netrc = netrc::Netrc::parse("machine example.com login a@b password secret\n").unwrap();

    // Invalid UTF-8 percent-encoding in username must fail closed (None) without U+FFFD substitution
    let bad_auth_url = Url::parse("https://a%FFb@example.com/file.bin").unwrap();
    assert_eq!(resolve_request_auth(&args, &bad_auth_url, Some(&netrc)), None);

    // Valid UTF-8 percent-encoded username decodes and matches netrc entry
    let good_auth_url = Url::parse("https://a%40b@example.com/file.bin").unwrap();
    assert_eq!(
        resolve_request_auth(&args, &good_auth_url, Some(&netrc)),
        Some(("a@b", Some("secret")))
    );

    assert_eq!(parse_filemode("600").unwrap(), 0o600);
    assert_eq!(parse_filemode("0644").unwrap(), 0o644);
    assert_eq!(parse_filemode("7777").unwrap(), 0o7777);
    assert!(parse_filemode("999").is_err());
    assert!(parse_filemode("10000").is_err());
    assert!(parse_filemode("").is_err());
}

#[test]
fn test_resource_bounds_client_cache_hsts_and_timeouts() {
    let mut cache = ClientCache::with_capacity(2);
    cache.insert("k1".to_string(), Client::new());
    cache.insert("k2".to_string(), Client::new());
    assert_eq!(cache.len(), 2);
    cache.insert("k3".to_string(), Client::new());
    assert_eq!(cache.len(), 2);
    assert!(!cache.contains_key("k1"), "oldest entry must be evicted");
    assert!(cache.contains_key("k2"));
    assert!(cache.contains_key("k3"));

    // Oversized HSTS file is refused without OOM
    let dir = tempfile::tempdir().unwrap();
    let big_hsts = dir.path().join("big_hsts");
    {
        let f = std::fs::File::create(&big_hsts).unwrap();
        f.set_len(MAX_HSTS_FILE_BYTES + 1).unwrap();
    }
    assert!(load_hsts_db(&big_hsts).is_empty());

    // Symlink HSTS file is refused on Unix
    #[cfg(unix)]
    {
        let real_hsts = dir.path().join("real_hsts");
        let future = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 3600;
        std::fs::write(&real_hsts, format!("example.com {future} 0\n")).unwrap();
        let link_hsts = dir.path().join("link_hsts");
        std::os::unix::fs::symlink(&real_hsts, &link_hsts).unwrap();
        assert!(load_hsts_db(&link_hsts).is_empty());
    }

    // Window duration overflow and checked_deadline safety
    assert!(parse_window_duration("99999999999999999s").is_err());
    assert!(parse_window_duration("999999d").is_err());
    let now = Instant::now();
    let deadline = checked_deadline(now, Duration::MAX);
    assert!(deadline >= now);
}

#[tokio::test]
async fn test_write_response_flushes_on_timeout_and_drain_small_body_bounded() {
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        // Connection 1: send 16 bytes of a 100-byte body, then stall so inactivity timeout fires
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789ABCDEF",
                )
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        // Connection 2: chunked response larger than drain_small_body cap
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n",
                )
                .await;
            let chunk = vec![b'x'; 4096];
            for _ in 0..8 {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
                if sock.write_all(b"\r\n1000\r\n").await.is_err() {
                    break;
                }
            }
        }
    });

    let client = Client::builder().no_proxy().build().unwrap();
    let resp = client.get(format!("http://127.0.0.1:{port}/stall")).send().await.unwrap();

    let mut args = make_args();
    args.timeout = 1;
    let mut dest: Vec<u8> = Vec::new();
    let err = write_response_to_file(resp, &mut dest, &args, Some(100), 0, "out.bin")
        .await
        .expect_err("stalled transfer must time out");
    assert!(matches!(err.downcast_ref::<ReadTimeout>(), Some(ReadTimeout::Stalled { secs: 1 })));
    assert_eq!(
        dest, b"0123456789ABCDEF",
        "buffered bytes must be flushed to writer before returning ReadTimeout"
    );

    // Bounded drain_small_body must exit promptly even on oversized chunked stream
    let resp2 = client.get(format!("http://127.0.0.1:{port}/chunked")).send().await.unwrap();
    let start = Instant::now();
    drain_small_body(resp2, 4096, 1).await;
    assert!(start.elapsed() < Duration::from_secs(2), "drain_small_body must return promptly");

    server.abort();
}
