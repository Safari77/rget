// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sami Farin
//
// Based on 62330e3d606cbe32219300422f5922f55bedb3a2 commit
// from https://github.com/y0zong/content-disposition
//
// More tests at http://test.greenbytes.de/tech/tc2231/
//
// Adapted for local use to fix RFC 6266 precedence issues.

use std::collections::BTreeMap;

use charset::Charset;

/// Returns `true` if `s` is a non-empty RFC 7230 §3.2.6 / RFC 9110 §5.6.2 `token`.
pub fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// The possible disposition types in a Content-Disposition header.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum DispositionType {
    #[default]
    Inline,
    Attachment,
    FormData,
    Extension(String),
}

/// Convert the string represented disposition type to enum.
fn parse_disposition_type(disposition: &str) -> DispositionType {
    match &disposition.to_lowercase()[..] {
        "inline" => DispositionType::Inline,
        "attachment" => DispositionType::Attachment,
        "form-data" => DispositionType::FormData,
        extension => DispositionType::Extension(extension.to_string()),
    }
}

/// A struct to hold a more structured representation of the Content-Disposition header.
#[derive(Debug, Clone, Default)]
pub struct ParsedContentDisposition {
    pub disposition: DispositionType,
    pub params: BTreeMap<String, String>,
}

impl ParsedContentDisposition {
    #[allow(dead_code)]
    pub fn name(&self) -> Option<String> {
        self.params.get("name").cloned()
    }
    #[allow(dead_code)]
    pub fn filename_full(&self) -> Option<String> {
        self.params.get("filename").cloned()
    }
    #[allow(dead_code)]
    pub fn filename(&self) -> Option<(String, Option<String>)> {
        let clone = self.params.get("filename").cloned();
        match clone {
            Some(c) => {
                let mut arr: Vec<&str> = c.split('.').collect();
                let last = arr.pop();
                let first = arr.join(".");
                Some(match last {
                    Some(l) => (first, Some(l.to_owned())),
                    None => (first, None),
                })
            },
            None => None,
        }
    }
}

/// Process RFC 7230 §3.2.6 quoted-pair sequences inside a quoted-string body.
/// Inside a quoted-string, `\X` represents the literal character X for any X.
/// Allocates only when a backslash is present.
fn unquote(inner: &str) -> String {
    if !inner.contains('\\') {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            // \X -> X; a trailing lone '\' is kept literal
            match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Decode raw HTTP `Content-Disposition` header bytes into a [`String`].
/// Valid UTF-8 is preserved verbatim; otherwise octets are decoded as ISO-8859-1 so
/// raw bytes `>= 0x80` in plain `filename` never discard a valid ASCII `filename*`.
pub fn header_bytes_to_string(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

pub fn parse_content_disposition(header: &str) -> ParsedContentDisposition {
    let params = parse_param_content(header);
    let disposition = parse_disposition_type(&params.value);
    ParsedContentDisposition { disposition, params: params.params }
}

/// Parse a `Content-Disposition` header directly from raw wire bytes.
#[cfg(test)]
pub fn parse_content_disposition_bytes(header: &[u8]) -> ParsedContentDisposition {
    let text = header_bytes_to_string(header);
    parse_content_disposition(&text)
}

/// Used to store params for content-type and content-disposition
struct ParamContent {
    value: String,
    params: BTreeMap<String, String>,
}

/// Split on semicolons, but respect quoted strings and quoted-pair escapes.
/// RFC 6266 Section 4.1: semicolons inside quoted-string values must not split parameters.
/// RFC 7230 Section 3.2.6: inside a quoted-string, a backslash escapes the next
/// character (so `\"` does not terminate the string, and `\\` is a literal backslash).
fn split_semicolon_aware(content: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escape = false;

    for (i, ch) in content.char_indices() {
        if escape {
            // Previous char inside a quoted-string was a backslash;
            // consume this char literally regardless of what it is.
            escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escape = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(&content[start..i]);
                start = i + 1;
            },
            _ => {},
        }
    }
    // Don't forget the last segment
    parts.push(&content[start..]);
    parts
}

fn parse_param_content(content: &str) -> ParamContent {
    let mut tokens = split_semicolon_aware(content).into_iter();
    // There must be at least one token produced, even if it's empty.
    let value = tokens.next().unwrap_or("").trim();
    let raw_params: BTreeMap<String, (String, bool)> = tokens
        .filter_map(|kv| {
            kv.find('=').map(|idx| {
                let key = kv[0..idx].trim().to_lowercase();
                let raw = kv[idx + 1..].trim();
                // RFC 7230 §3.2.6: a quoted-string strips outer DQUOTE and
                // resolves quoted-pair escapes (\X -> X) inside the body.
                let is_quoted = raw.starts_with('"') && raw.ends_with('"') && raw.len() > 1;
                let value =
                    if is_quoted { unquote(&raw[1..raw.len() - 1]) } else { raw.to_string() };
                (key, (value, is_quoted))
            })
        })
        .collect();

    // Separate plain parameters from extended (`*` / RFC 2231 continuations) so malformed
    // extended parameters never clobber a valid fallback parameter such as `filename`.
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut ext_single: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let mut continuations: BTreeMap<String, BTreeMap<usize, (String, bool, bool)>> =
        BTreeMap::new();

    for (key, (val, is_quoted)) in raw_params {
        if let Some((base, rest)) = key.split_once('*') {
            if rest.is_empty() {
                ext_single.insert(base.to_string(), (val, is_quoted));
            } else if let Some(num_str) = rest.strip_suffix('*')
                && let Ok(idx) = num_str.parse::<usize>()
            {
                continuations
                    .entry(base.to_string())
                    .or_default()
                    .insert(idx, (val, true, is_quoted));
            } else if let Ok(idx) = rest.parse::<usize>() {
                continuations
                    .entry(base.to_string())
                    .or_default()
                    .insert(idx, (val, false, is_quoted));
            } else {
                map.insert(key, val);
            }
        } else {
            map.insert(key, val);
        }
    }

    // Resolve RFC 2231 parameter value continuations (`param*0`, `param*1`, ..., with
    // optional RFC 5987 encoding on `*0*` and subsequent `*N*` segments).
    // Raw bytes across all contiguous segments are concatenated BEFORE charset decoding
    // so multi-byte sequences split across segments decode cleanly.
    for (base, parts) in continuations {
        let Some((first_val, first_ext, first_quoted)) = parts.get(&0) else {
            continue;
        };

        if *first_ext {
            if *first_quoted {
                continue;
            }
            let Some((charset, first_encoded)) = split_rfc5987_ext_value(first_val) else {
                continue;
            };
            let Some(mut combined_bytes) = percent_decode_strict(first_encoded) else {
                continue;
            };

            let mut valid = true;
            let mut idx = 1usize;
            while let Some((seg_val, seg_ext, seg_quoted)) = parts.get(&idx) {
                if *seg_ext {
                    if *seg_quoted {
                        valid = false;
                        break;
                    }
                    let Some(bytes) = percent_decode_strict(seg_val) else {
                        valid = false;
                        break;
                    };
                    combined_bytes.extend_from_slice(&bytes);
                } else {
                    combined_bytes.extend_from_slice(seg_val.as_bytes());
                }
                idx += 1;
            }

            if valid {
                let decoded = charset.decode_without_bom_handling(&combined_bytes).0.into_owned();
                map.insert(base, decoded);
            }
        } else {
            let mut combined = first_val.clone();
            let mut idx = 1usize;
            let mut valid = true;
            while let Some((seg_val, seg_ext, seg_quoted)) = parts.get(&idx) {
                if *seg_ext {
                    // RFC 2231 §4.1 requires charset/language header on section 0 when using
                    // extended encoding; reject a malformed trailing `*N*` without `*0*`.
                    let _ = seg_quoted;
                    valid = false;
                    break;
                }
                combined.push_str(seg_val);
                idx += 1;
            }
            if valid {
                map.insert(base, combined);
            }
        }
    }

    // Resolve single RFC 5987 extended parameters (`param*=charset'lang'value`).
    // Valid `param*` takes precedence over plain `param` (RFC 6266 §4.3); malformed or
    // unsupported `param*` is ignored so plain `param` survives as fallback.
    for (base, (val, is_quoted)) in ext_single {
        if is_quoted {
            continue;
        }
        let Some((charset, encoded)) = split_rfc5987_ext_value(&val) else {
            continue;
        };
        let Some(decoded_bytes) = percent_decode_strict(encoded) else {
            continue;
        };
        let decoded = charset.decode_without_bom_handling(&decoded_bytes).0.into_owned();
        map.insert(base, decoded);
    }

    ParamContent { value: value.into(), params: map }
}

/// Split an RFC 5987 `ext-value` (`charset "'" [ language ] "'" value-chars`).
/// Returns `None` when either `'` delimiter is missing, `charset` is empty, or
/// `charset` is not a recognized encoding.
fn split_rfc5987_ext_value(ext_value: &str) -> Option<(Charset, &str)> {
    let (charset_name, rest) = ext_value.split_once('\'')?;
    let (_language, encoded) = rest.split_once('\'')?;
    if charset_name.is_empty() {
        return None;
    }
    let charset = Charset::for_label_no_replacement(charset_name.as_bytes())?;
    Some((charset, encoded))
}

/// Strict RFC 5987 percent-decoder: every `%` must be followed by two ASCII hex digits.
fn percent_decode_strict(encoded: &str) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            decoded.push(b);
            continue;
        }
        let top = bytes.next().filter(u8::is_ascii_hexdigit)?;
        let bottom = bytes.next().filter(u8::is_ascii_hexdigit)?;
        let decoded_byte = (hex_to_nybble(top) << 4) | hex_to_nybble(bottom);
        decoded.push(decoded_byte);
    }
    Some(decoded)
}

fn hex_to_nybble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==========================================================================
    // RFC 6266 Conformance Test Suite
    // ==========================================================================
    //
    // CONFORMANCE SUMMARY:
    //
    // ✓ PASSING (RFC 6266 Compliant):
    //   - Disposition type case insensitivity (Section 4.2)
    //   - Parameter name case insensitivity (Section 4.3)
    //   - filename* takes precedence over filename (Section 4.3)
    //   - RFC 5987 encoding (charset'language'value format)
    //   - RFC 2184 parameter continuations (filename*0, filename*1, etc.)
    //   - Whitespace handling around delimiters (Section 4.1)
    //   - Multiple charset support (UTF-8, ISO-8859-1)
    //   - Extension disposition types
    //   - Semicolons inside quoted strings (Section 4.1)
    //   - All examples from RFC 6266 Section 5
    //
    // ✗ KNOWN NON-CONFORMANCE:
    //   - Backslash escape sequences in quoted strings not handled
    //     (Note: RFC 6266 Appendix D advises avoiding backslashes anyway)
    //
    // ==========================================================================

    // --------------------------------------------------------------------------
    // Section 4.2: Disposition Type (case-insensitive)
    // --------------------------------------------------------------------------

    #[test]
    fn test_disposition_type_inline_lowercase() {
        let dis = parse_content_disposition("inline");
        assert_eq!(dis.disposition, DispositionType::Inline);
    }

    #[test]
    fn test_disposition_type_inline_uppercase() {
        // RFC 6266 Section 4.2: "inline" is case-insensitive
        let dis = parse_content_disposition("INLINE");
        assert_eq!(dis.disposition, DispositionType::Inline);
    }

    #[test]
    fn test_disposition_type_inline_mixed_case() {
        let dis = parse_content_disposition("InLiNe");
        assert_eq!(dis.disposition, DispositionType::Inline);
    }

    #[test]
    fn test_disposition_type_attachment_lowercase() {
        let dis = parse_content_disposition("attachment");
        assert_eq!(dis.disposition, DispositionType::Attachment);
    }

    #[test]
    fn test_disposition_type_attachment_uppercase() {
        // RFC 6266 Section 4.2: "attachment" is case-insensitive
        let dis = parse_content_disposition("ATTACHMENT");
        assert_eq!(dis.disposition, DispositionType::Attachment);
    }

    #[test]
    fn test_disposition_type_attachment_mixed_case() {
        let dis = parse_content_disposition("Attachment");
        assert_eq!(dis.disposition, DispositionType::Attachment);
    }

    #[test]
    fn test_disposition_type_form_data() {
        let dis = parse_content_disposition("form-data");
        assert_eq!(dis.disposition, DispositionType::FormData);
    }

    #[test]
    fn test_disposition_type_form_data_uppercase() {
        let dis = parse_content_disposition("FORM-DATA");
        assert_eq!(dis.disposition, DispositionType::FormData);
    }

    #[test]
    fn test_disposition_type_unknown_extension() {
        // RFC 6266 Section 4.2: Unknown types -> treated as extension
        let dis = parse_content_disposition("custom-type");
        assert_eq!(dis.disposition, DispositionType::Extension("custom-type".to_string()));
    }

    // --------------------------------------------------------------------------
    // Section 4.3: Filename Parameter - Case Insensitivity
    // --------------------------------------------------------------------------

    #[test]
    fn test_parameter_name_case_insensitive_filename() {
        // RFC 6266 Section 4.3: "filename" matched case-insensitively
        let dis = parse_content_disposition(r#"attachment; FILENAME="test.txt""#);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    #[test]
    fn test_parameter_name_case_insensitive_filename_mixed() {
        let dis = parse_content_disposition(r#"attachment; FileName="test.txt""#);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    #[test]
    fn test_parameter_name_case_insensitive_filename_star() {
        // RFC 6266 Section 4.3: "filename*" matched case-insensitively
        let dis = parse_content_disposition("attachment; FILENAME*=UTF-8''test.txt");
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    // --------------------------------------------------------------------------
    // Section 4.3: filename* Takes Precedence Over filename
    // "When both 'filename' and 'filename*' are present in a single header
    //  field value, recipients SHOULD pick 'filename*' and ignore 'filename'."
    // --------------------------------------------------------------------------

    #[test]
    fn test_filename_asterisk_precedence_standard_order() {
        // filename before filename* (recommended order per Appendix D)
        let header = r#"attachment; filename="fallback.txt"; filename*=UTF-8''preferred.txt"#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"preferred.txt".to_string()));
    }

    #[test]
    fn test_filename_asterisk_precedence_reversed_order() {
        // filename* before filename (less common, but must still work)
        let header = r#"attachment; filename*=UTF-8''preferred.txt; filename="fallback.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"preferred.txt".to_string()));
    }

    #[test]
    fn test_filename_only_no_asterisk() {
        // When only filename is present, use it
        let header = r#"attachment; filename="only_regular.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"only_regular.txt".to_string()));
    }

    #[test]
    fn test_filename_asterisk_only() {
        // When only filename* is present, use it
        let header = "attachment; filename*=UTF-8''only_extended.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"only_extended.txt".to_string()));
    }

    // --------------------------------------------------------------------------
    // RFC 5987 Encoding (ext-value format: charset'language'value)
    // --------------------------------------------------------------------------

    #[test]
    fn test_rfc5987_utf8_encoding() {
        // Basic UTF-8 encoding
        let header = "attachment; filename*=UTF-8''simple.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"simple.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_utf8_lowercase() {
        // Charset is case-insensitive
        let header = "attachment; filename*=utf-8''simple.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"simple.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_percent_encoded_space() {
        // %20 = space
        let header = "attachment; filename*=UTF-8''hello%20world.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"hello world.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_euro_sign() {
        // RFC 6266 Section 5 example: Euro sign U+20AC = %E2%82%AC
        let header = "attachment; filename*=UTF-8''%e2%82%ac%20rates";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"€ rates".to_string()));
    }

    #[test]
    fn test_rfc5987_checkmark() {
        // Checkmark U+2713 = %E2%9C%93
        let header = r#"attachment; filename="old.txt"; filename*=UTF-8''%E2%9C%93.txt"#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"✓.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_with_language_tag() {
        // Format: charset'language'value - language tag is optional
        let header = "attachment; filename*=UTF-8'en'document.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"document.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_iso8859_1() {
        // ISO-8859-1 encoding (Latin-1)
        // é in ISO-8859-1 is 0xE9
        let header = "attachment; filename*=ISO-8859-1''caf%E9.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"café.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_japanese_utf8() {
        // Japanese characters: 日本語 = E6 97 A5 E6 9C AC E8 AA 9E
        let header = "attachment; filename*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"日本語.txt".to_string()));
    }

    // --------------------------------------------------------------------------
    // Section 5: Examples from RFC 6266
    // --------------------------------------------------------------------------

    #[test]
    fn test_rfc6266_example_1_simple_attachment() {
        // "Content-Disposition: Attachment; filename=example.html"
        let header = "Attachment; filename=example.html";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"example.html".to_string()));
    }

    #[test]
    fn test_rfc6266_example_2_inline_quoted() {
        // "Content-Disposition: INLINE; FILENAME= "an example.html""
        let header = r#"INLINE; FILENAME= "an example.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Inline);
        assert_eq!(dis.params.get("filename"), Some(&"an example.html".to_string()));
    }

    #[test]
    fn test_rfc6266_example_3_euro_sign() {
        // "Content-Disposition: attachment; filename*= UTF-8''%e2%82%ac%20rates"
        let header = "attachment; filename*= UTF-8''%e2%82%ac%20rates";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"€ rates".to_string()));
    }

    #[test]
    fn test_rfc6266_example_4_fallback() {
        // "Content-Disposition: attachment; filename="EURO rates"; filename*=utf-8''%e2%82%ac%20rates"
        let header = r#"attachment; filename="EURO rates"; filename*=utf-8''%e2%82%ac%20rates"#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        // filename* should take precedence
        assert_eq!(dis.params.get("filename"), Some(&"€ rates".to_string()));
    }

    // --------------------------------------------------------------------------
    // Section 4.1: Quoted String Handling
    // --------------------------------------------------------------------------

    #[test]
    fn test_quoted_string_basic() {
        let header = r#"attachment; filename="test file.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"test file.txt".to_string()));
    }

    #[test]
    fn test_quoted_string_with_semicolon() {
        // RFC 6266 Section 4.1: Semicolons inside quotes should not split parameters
        let header = r#"attachment; filename="file;name.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"file;name.txt".to_string()));
    }

    #[test]
    fn test_token_value_no_quotes() {
        // Token form (no spaces, no special chars)
        let header = "attachment; filename=simple.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"simple.txt".to_string()));
    }

    #[test]
    fn test_empty_quoted_string() {
        let header = r#"attachment; filename="""#;
        let dis = parse_content_disposition(header);
        // Empty quoted string should result in empty string
        assert_eq!(dis.params.get("filename"), Some(&"".to_string()));
    }

    #[test]
    fn test_quoted_string_with_escaped_quote() {
        // RFC 2616 Section 2.2: Backslash can escape characters in quoted-string
        // Note: RFC 6266 Appendix D advises avoiding backslashes due to poor UA support
        let header = r#"attachment; filename="file\"name.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"file\"name.txt".to_string()));
    }

    #[test]
    fn test_single_quote_in_filename() {
        // Single quotes don't need escaping
        let header = r#"attachment; filename="file'name.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"file'name.txt".to_string()));
    }

    // --------------------------------------------------------------------------
    // Whitespace Handling (Section 4.1: implied LWS)
    // --------------------------------------------------------------------------

    #[test]
    fn test_whitespace_around_semicolon() {
        let header = "attachment ; filename=test.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    #[test]
    fn test_whitespace_around_equals() {
        let header = "attachment; filename = test.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    #[test]
    fn test_whitespace_before_value() {
        let header = r#"attachment; filename= "test.txt""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    #[test]
    fn test_leading_whitespace_disposition() {
        let header = "  attachment; filename=test.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
    }

    // --------------------------------------------------------------------------
    // Multiple Parameters
    // --------------------------------------------------------------------------

    #[test]
    fn test_multiple_parameters() {
        let header =
            r#"attachment; filename="test.txt"; size=1234; creation-date="Thu, 01 Jan 2024""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
        assert_eq!(dis.params.get("size"), Some(&"1234".to_string()));
        assert_eq!(dis.params.get("creation-date"), Some(&"Thu, 01 Jan 2024".to_string()));
    }

    #[test]
    fn test_form_data_with_name() {
        // Common in multipart/form-data
        let header = r#"form-data; name="file"; filename="upload.pdf""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::FormData);
        assert_eq!(dis.params.get("name"), Some(&"file".to_string()));
        assert_eq!(dis.params.get("filename"), Some(&"upload.pdf".to_string()));
    }

    // --------------------------------------------------------------------------
    // Edge Cases and Error Recovery
    // --------------------------------------------------------------------------

    #[test]
    fn test_empty_header() {
        let dis = parse_content_disposition("");
        // Empty disposition type defaults to inline per DispositionType::default()
        assert_eq!(dis.disposition, DispositionType::Extension("".to_string()));
    }

    #[test]
    fn test_disposition_type_only() {
        let dis = parse_content_disposition("inline");
        assert_eq!(dis.disposition, DispositionType::Inline);
        assert!(dis.params.is_empty());
    }

    #[test]
    fn test_trailing_semicolon() {
        let header = "attachment; filename=test.txt;";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"test.txt".to_string()));
    }

    #[test]
    fn test_percent_decoding_edge_cases() {
        // Incomplete percent sequence in filename* is rejected per RFC 5987
        let header = "attachment; filename*=UTF-8''test%2";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), None);
    }

    #[test]
    fn test_percent_decoding_invalid_hex() {
        // Invalid hex digits in filename* are rejected and fall back to filename
        let header = r#"attachment; filename="fallback.txt"; filename*=UTF-8''test%GG"#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"fallback.txt".to_string()));
    }

    // --------------------------------------------------------------------------
    // RFC 2184/2231 Parameter Value Continuations
    // --------------------------------------------------------------------------

    #[test]
    fn test_parameter_continuation() {
        // RFC 2184 Section 3: parameter value continuations
        let header =
            "attachment; filename*0=\"very\"; filename*1=\"long\"; filename*2=\"name.txt\"";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"verylongname.txt".to_string()));
    }

    #[test]
    fn test_parameter_continuation_with_encoding() {
        // Continuation with RFC 5987 encoding on first part
        let header = "attachment; filename*0*=UTF-8''%C3%A9; filename*1*=lite.txt";
        let dis = parse_content_disposition(header);
        // First part: é (UTF-8 encoded), second part: lite.txt
        assert_eq!(dis.params.get("filename"), Some(&"élite.txt".to_string()));
    }

    // --------------------------------------------------------------------------
    // Original Tests (preserved)
    // --------------------------------------------------------------------------

    #[test]
    fn test_parse_content_disposition() {
        let dis = parse_content_disposition("inline");
        assert_eq!(dis.disposition, DispositionType::Inline);
        assert_eq!(dis.params.get("name"), None);
        assert_eq!(dis.params.get("filename"), None);

        let dis = parse_content_disposition(
            " attachment; x=y; charset=\"fake\" ; x2=y2; name=\"King Joffrey.death\"",
        );
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("name"), Some(&"King Joffrey.death".to_string()));
        assert_eq!(dis.params.get("filename"), None);
    }

    // --------------------------------------------------------------------------
    // tc2231: Path / security-relevant filenames
    //
    // The parser MUST preserve these verbatim. Sanitization (path stripping,
    // Windows reserved names, etc.) is the caller's responsibility.
    // --------------------------------------------------------------------------
    #[test]
    fn test_tc2231_attabspath() {
        // attachment; filename="/foo.html"
        let header = r#"attachment; filename="/foo.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"/foo.html".to_string()));
    }

    #[test]
    fn test_tc2231_attabspathwin() {
        // attachment; filename="\\foo.html"
        // Wire bytes between the quotes are: \ \ f o o . h t m l
        let header = r#"attachment; filename="\\foo.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&r"\foo.html".to_string()));
    }

    #[test]
    fn test_tc2231_attwithfnrawpctenca() {
        // attachment; filename="foo-%41.html"
        // Plain `filename` MUST NOT be percent-decoded (only `filename*` is).
        // Decoding here would let an attacker smuggle bytes past sanitization.
        let header = r#"attachment; filename="foo-%41.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo-%41.html".to_string()));
    }

    #[test]
    fn test_tc2231_attwithfnusingpct() {
        // attachment; filename="50%.html"
        // Lone '%' must not crash anything; plain filename keeps it as-is.
        let header = r#"attachment; filename="50%.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"50%.html".to_string()));
    }

    #[test]
    fn test_tc2231_attwithnamepct() {
        // attachment; name="foo-%41.html"
        // `name` is not `filename`; never decoded.
        let header = r#"attachment; name="foo-%41.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("name"), Some(&"foo-%41.html".to_string()));
        assert_eq!(dis.params.get("filename"), None);
    }

    #[test]
    fn test_tc2231_attwithfnrawpctenclong() {
        // attachment; filename="foo-%c3%a4-%e2%82%ac.html"
        // Plain filename: percent sequences preserved, NOT decoded as UTF-8.
        let header = r#"attachment; filename="foo-%c3%a4-%e2%82%ac.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo-%c3%a4-%e2%82%ac.html".to_string()));
    }

    // --------------------------------------------------------------------------
    // tc2231: Duplicate filename parameter
    //
    // BEHAVIORAL NOTE: Your parser uses BTreeMap::collect, so when the same key
    // appears twice the LAST occurrence wins. Browsers (FF, IE, Safari, Chrome)
    // take the FIRST. tc2231 marks the "first wins" behavior as `warn`. Your
    // current behavior is also acceptable per RFC (header is invalid either way).
    // This test pins down the current choice; change it deliberately if at all.
    // --------------------------------------------------------------------------

    #[test]
    fn test_tc2231_attwith2filenames_last_wins() {
        let header = r#"attachment; filename="foo.html"; filename="bar.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"bar.html".to_string()));
    }

    // --------------------------------------------------------------------------
    // tc2231: Token-form quirks (tolerant parsing of technically-invalid input)
    // --------------------------------------------------------------------------

    #[test]
    fn test_tc2231_attwithfntokensq() {
        // attachment; filename='foo.bar'
        // Single quotes are not the same as double quotes; they stay in the value.
        let header = "attachment; filename='foo.bar'";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"'foo.bar'".to_string()));
    }

    #[test]
    fn test_tc2231_attwithtokfncommanq() {
        // attachment; filename=foo,bar.html
        // Invalid (comma not allowed in token form), but parser accepts it.
        let header = "attachment; filename=foo,bar.html";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo,bar.html".to_string()));
    }

    #[test]
    fn test_tc2231_attemptyparam() {
        // attachment; ;filename=foo
        // Empty segment between the two ; is silently skipped.
        let header = "attachment; ;filename=foo";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"foo".to_string()));
    }

    #[test]
    fn test_tc2231_attconfusedparam() {
        // attachment; xfilename=foo.html
        // 'xfilename' is not 'filename'; should NOT be treated as a filename.
        let header = "attachment; xfilename=foo.html";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), None);
        assert_eq!(dis.params.get("xfilename"), Some(&"foo.html".to_string()));
    }

    // --------------------------------------------------------------------------
    // tc2231: RFC 5987 ext-value malformed inputs
    // --------------------------------------------------------------------------

    #[test]
    fn test_tc2231_attwithfn2231noc() {
        // attachment; filename*=''foo-%c3%a4-%e2%82%ac.html
        // Missing charset violates RFC 5987 §3.2.1 and must be ignored.
        let header = "attachment; filename*=''foo-%c3%a4-%e2%82%ac.html";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), None);
    }

    #[test]
    fn test_rfc5987_malformed_falls_back_to_filename() {
        // Missing delimiters, quoted ext-value, and unknown charset must not clobber `filename`.
        let cases = [
            r#"attachment; filename="fallback.txt"; filename*=malformed"#,
            r#"attachment; filename="fallback.txt"; filename*="UTF-8''quoted.txt""#,
            r#"attachment; filename="fallback.txt"; filename*=NO-SUCH-CHARSET''foo.txt"#,
            r#"attachment; filename="fallback.txt"; filename*=UTF-8'en'bad%ZZ.txt"#,
        ];
        for header in cases {
            let dis = parse_content_disposition(header);
            assert_eq!(
                dis.params.get("filename"),
                Some(&"fallback.txt".to_string()),
                "failed for: {header}"
            );
        }
    }

    #[test]
    fn test_rfc2231_continuation_split_multibyte_utf8() {
        // 'é' is 0xC3 0xA9 split across *0* and *1*
        let header = "attachment; filename*0*=UTF-8''caf%C3; filename*1*=%A9.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"café.txt".to_string()));
    }

    #[test]
    fn test_parse_content_disposition_bytes_raw_latin1_with_filename_star() {
        let raw = b"attachment; filename=\"caf\xE9.txt\"; filename*=UTF-8''real%20name.txt";
        let dis = parse_content_disposition_bytes(raw);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"real name.txt".to_string()));
    }

    #[test]
    fn test_rfc5987_iso8859_15() {
        // ISO-8859-15 encoding (Latin-9)
        // 'é' is 0xE9.
        // The Euro sign '€' is 0xA4 (which uniquely distinguishes it from ISO-8859-1, where 0xA4 is '¤').
        let header = "attachment; filename*=ISO-8859-15''caf%E9_%A4.txt";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"café_€.txt".to_string()));
    }

    #[test]
    fn test_tc2231_attwithfn2231ws2() {
        // attachment; filename*=UTF-8''foo-a.html  (no extra whitespace, baseline)
        // Then a whitespace variant tc2231 calls "ws2": filename* =UTF-8''foo-a.html
        let header = "attachment; filename* =UTF-8''foo-a.html";
        let dis = parse_content_disposition(header);
        // Whitespace BEFORE '=' should still let the param be recognized.
        assert_eq!(dis.params.get("filename"), Some(&"foo-a.html".to_string()));
    }

    #[test]
    fn test_tc2231_attwithfn2231ws3() {
        // attachment; filename*= UTF-8''foo-a.html
        // Whitespace AFTER '=' before the value.
        let header = "attachment; filename*= UTF-8''foo-a.html";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo-a.html".to_string()));
    }

    // --------------------------------------------------------------------------
    // tc2231: Continuation edge cases (RFC 2231 Section 3)
    // --------------------------------------------------------------------------

    #[test]
    fn test_tc2231_attfncontnc() {
        // attachment; filename*0="foo"; filename*2="bar"
        // Gap in continuation indices: only the *0 part is taken; *2 is lost.
        let header = r#"attachment; filename*0="foo"; filename*2="bar""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo".to_string()));
    }

    #[test]
    fn test_tc2231_attfnconts1() {
        // attachment; filename*1="foo."; filename*2="html"
        // No filename*0 — current parser produces no `filename` key (only *0 triggers
        // unwrapping). Verifies we don't accidentally synthesize a filename here.
        let header = r#"attachment; filename*1="foo."; filename*2="html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), None);
    }

    // --------------------------------------------------------------------------
    // tc2231: Known non-conformances — track but don't fail the suite
    // --------------------------------------------------------------------------

    #[test]
    fn test_tc2231_attwithasciifnescapedchar() {
        // attachment; filename="f\oo.html"  -> tc2231 expects "foo.html"
        let header = r#"attachment; filename="f\oo.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo.html".to_string()));
    }

    #[test]
    fn test_tc2231_attwithfilenameandextparamescaped() {
        // attachment; foo="\"\\";filename="foo.html"
        // tc2231 expects filename to be "foo.html"; our splitter sees the \"
        // as an unescaped quote toggle and never reaches a clean delimiter.
        let header = r#"attachment; foo="\"\\";filename="foo.html""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"foo.html".to_string()));
    }

    #[test]
    fn test_tc2231_inlonlyquoted_should_be_ignored() {
        // "inline"  (quoted disposition type — invalid)
        // RFC says ignore the header. Our parser produces Extension("\"inline\"").
        // Current callers only act on Inline/Attachment/FormData so this is benign,
        // but if you ever switch to "if any disposition is set, use the filename"
        // semantics, this would matter.
        let dis = parse_content_disposition(r#""inline""#);
        assert_ne!(dis.disposition, DispositionType::Inline);
    }

    // --------------------------------------------------------------------------
    // tc2231: RFC 2047 encoded-words MUST NOT be decoded
    //
    // RFC 2047 encoded-words ("=?CHARSET?ENC?DATA?=") are defined for mail
    // headers (RFC 5322), not for HTTP. RFC 6266 explicitly does not adopt them;
    // the only HTTP-supported non-ASCII mechanism is RFC 5987 ext-value
    // (filename*=charset'lang'pct-encoded). A parser that decodes encoded-words
    // would violate RFC 6266 and accept input that real HTTP clients reject.
    //
    // These tests verify the parser preserves the raw bytes verbatim.
    // --------------------------------------------------------------------------

    #[test]
    fn test_tc2231_attrfc2047token() {
        // attachment; filename==?ISO-8859-1?Q?foo-=E4.html?=
        // Token form (no quotes) containing what looks like an encoded-word.
        // Expected: preserved as-is. NOT decoded to "foo-ä.html".
        //
        // Note the parser splits on the first '=': key="filename", and the
        // value starts at the second '=' which begins the encoded-word.
        let header = "attachment; filename==?ISO-8859-1?Q?foo-=E4.html?=";
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"=?ISO-8859-1?Q?foo-=E4.html?=".to_string()));
    }

    #[test]
    fn test_tc2231_attrfc2047quoted() {
        // attachment; filename="=?ISO-8859-1?Q?foo-=E4.html?="
        // Quoted-string form containing an encoded-word.
        // Expected: outer quotes stripped, inner content preserved verbatim.
        let header = r#"attachment; filename="=?ISO-8859-1?Q?foo-=E4.html?=""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.disposition, DispositionType::Attachment);
        assert_eq!(dis.params.get("filename"), Some(&"=?ISO-8859-1?Q?foo-=E4.html?=".to_string()));
    }

    #[test]
    fn test_rfc2047_utf8_qencoded_not_decoded() {
        // Extra paranoia case: =?UTF-8?Q?...?= in a properly quoted filename.
        // If some future change adds RFC 2047 decoding, this catches it.
        let header = r#"attachment; filename="=?UTF-8?Q?caf=C3=A9.txt?=""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"=?UTF-8?Q?caf=C3=A9.txt?=".to_string()));
        // And specifically NOT the decoded form:
        assert_ne!(dis.params.get("filename"), Some(&"café.txt".to_string()));
    }

    #[test]
    fn test_rfc2047_base64_not_decoded() {
        // =?CHARSET?B?base64?= form — also must not be decoded.
        // "Zm9vLmh0bWw=" is base64 for "foo.html".
        let header = r#"attachment; filename="=?UTF-8?B?Zm9vLmh0bWw=?=""#;
        let dis = parse_content_disposition(header);
        assert_eq!(dis.params.get("filename"), Some(&"=?UTF-8?B?Zm9vLmh0bWw=?=".to_string()));
        assert_ne!(dis.params.get("filename"), Some(&"foo.html".to_string()));
    }
}
