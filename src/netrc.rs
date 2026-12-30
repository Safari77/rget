//! Panic-free, single-pass `.netrc` deserializer implementing the GNU / curl
//! `.netrc` grammar.
//!
//! # Design Guarantees
//! - **Zero panics:** No `.unwrap()`, `.expect()`, slice indexing (`[i]` or `&s[a..b]`),
//!   `panic!()`, `unreachable!()`, or unchecked integer arithmetic (all position
//!   counters use `saturating_add`).
//! - **Zero `unsafe`:** Enforced at compile time via `#![forbid(unsafe_code)]`.
//! - **Secret hygiene:** `Debug` implementations for credential types redact
//!   passwords so secrets are not accidentally leaked into logs.
//! - **Bounded I/O:** Deserializing from a `std::io::Read` stream enforces a
//!   configurable byte limit to prevent unbounded memory allocation.

use std::{
    error::Error,
    fmt,
    io::{self, Read},
    iter::Peekable,
    str::{CharIndices, FromStr},
    sync::Arc,
};

/// Default maximum size (4 MiB) permitted when reading a `.netrc` stream via [`Read`].
pub const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

// ============================================================================
// Error & Span Types
// ============================================================================

/// Source location within the `.netrc` input for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// 1-based line number.
    pub line: usize,
    /// 1-based character column number.
    pub column: usize,
    /// 0-based byte offset from the start of the input.
    pub offset: usize,
}

/// Specific failure modes encountered when deserializing `.netrc` content.
#[derive(Debug, Clone)]
pub enum ParseErrorKind {
    /// A double-quoted literal reached EOF before a closing `"`.
    UnterminatedQuote,
    /// A backslash escape (`\`) inside a double-quoted literal reached EOF.
    TrailingEscape,
    /// A closing `"` was immediately followed by non-whitespace characters,
    /// violating whitespace token separation.
    UnexpectedCharAfterQuote(char),
    /// A keyword requiring a `LITERAL` operand (`machine`, `login`, `password`,
    /// or `account`) reached EOF without a following token.
    MissingOperand { keyword: &'static str },
    /// Byte input was not valid UTF-8.
    InvalidUtf8,
    /// Underlying reader returned an I/O error.
    Io(Arc<io::Error>),
    /// Stream exceeded the configured maximum byte limit.
    InputTooLarge { max_bytes: usize },
}

impl PartialEq for ParseErrorKind {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::UnterminatedQuote, Self::UnterminatedQuote)
            | (Self::TrailingEscape, Self::TrailingEscape)
            | (Self::InvalidUtf8, Self::InvalidUtf8) => true,
            (Self::UnexpectedCharAfterQuote(a), Self::UnexpectedCharAfterQuote(b)) => a == b,
            (Self::MissingOperand { keyword: a }, Self::MissingOperand { keyword: b }) => a == b,
            (Self::Io(a), Self::Io(b)) => a.kind() == b.kind() && a.to_string() == b.to_string(),
            (Self::InputTooLarge { max_bytes: a }, Self::InputTooLarge { max_bytes: b }) => a == b,
            _ => false,
        }
    }
}

impl Eq for ParseErrorKind {}

/// Error returned when deserializing a `.netrc` document fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Category of parse or I/O failure.
    pub kind: ParseErrorKind,
    /// Source span where the error was detected, if applicable.
    pub span: Option<Span>,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(span) = self.span {
            write!(
                f,
                "netrc parse error at line {}, column {} (byte {}): ",
                span.line, span.column, span.offset
            )?;
        } else {
            write!(f, "netrc error: ")?;
        }

        match &self.kind {
            ParseErrorKind::UnterminatedQuote => {
                write!(f, "unterminated double-quoted string literal")
            },
            ParseErrorKind::TrailingEscape => {
                write!(f, "unterminated escape sequence at end of input")
            },
            ParseErrorKind::UnexpectedCharAfterQuote(ch) => {
                write!(f, "expected whitespace or EOF after closing quote, found {:?}", ch)
            },
            ParseErrorKind::MissingOperand { keyword } => {
                write!(f, "expected literal value after '{}' keyword", keyword)
            },
            ParseErrorKind::InvalidUtf8 => {
                write!(f, "input contains invalid UTF-8")
            },
            ParseErrorKind::Io(err) => {
                write!(f, "I/O error while reading netrc: {}", err)
            },
            ParseErrorKind::InputTooLarge { max_bytes } => {
                write!(f, "netrc input exceeds maximum allowed size of {} bytes", max_bytes)
            },
        }
    }
}

impl Error for ParseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            ParseErrorKind::Io(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

// ============================================================================
// Domain Model
// ============================================================================

/// Credentials parsed from a `machine` or `default` entry.
///
/// An entry is considered **complete** once both `login` and `password` are
/// present (`Some`). Its `Debug` implementation redacts `password`.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// Username from `login <LITERAL>`.
    pub login: Option<String>,
    /// Secret from `password <LITERAL>` (redacted in `Debug` output).
    pub password: Option<String>,
    /// Optional account identifier from `account <LITERAL>`.
    pub account: Option<String>,
}

impl Credentials {
    /// Returns `true` once the entry has both a `LOGIN` and a `PASSWD`.
    #[inline]
    pub fn is_complete(&self) -> bool {
        self.login.is_some() && self.password.is_some()
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("login", &self.login)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("account", &self.account)
            .finish()
    }
}

/// Borrowed view of a **complete** credential pair (`login` and `password` both guaranteed).
///
/// Returned by [`Netrc::lookup`], [`Netrc::lookup_for_login`], [`Netrc::lookup_machine`],
/// and [`Netrc::lookup_default`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ResolvedCredentials<'a> {
    /// Non-optional login string.
    pub login: &'a str,
    /// Non-optional password string (redacted in `Debug` output).
    pub password: &'a str,
    /// Optional account name if recorded prior to entry completion.
    pub account: Option<&'a str>,
    /// `true` if resolved from a `default` entry rather than a `machine` entry.
    pub from_default: bool,
}

impl fmt::Debug for ResolvedCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedCredentials")
            .field("login", &self.login)
            .field("password", &"[REDACTED]")
            .field("account", &self.account)
            .field("from_default", &self.from_default)
            .finish()
    }
}

/// A parsed `.netrc` entry (`MENTRY` or `DENTRY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// `MENTRY := MACHINE LITERAL LKEY*`
    Machine {
        /// Hostname following the `machine` keyword.
        machine: String,
        /// Associated credentials for this host.
        credentials: Credentials,
    },
    /// `DENTRY := DEFAULT LKEY*`
    Default {
        /// Fallback credentials when no `machine` matches.
        credentials: Credentials,
    },
}

impl Entry {
    /// Borrows the entry's [`Credentials`].
    #[inline]
    pub fn credentials(&self) -> &Credentials {
        match self {
            Entry::Machine { credentials, .. } | Entry::Default { credentials } => credentials,
        }
    }

    /// Mutably borrows the entry's [`Credentials`].
    #[inline]
    fn credentials_mut(&mut self) -> &mut Credentials {
        match self {
            Entry::Machine { credentials, .. } | Entry::Default { credentials } => credentials,
        }
    }

    /// Converts this entry into [`ResolvedCredentials`] if it is complete
    /// (has both `login` and `password`).
    #[inline]
    fn to_resolved(&self) -> Option<ResolvedCredentials<'_>> {
        let from_default = matches!(self, Entry::Default { .. });
        let creds = self.credentials();
        match (creds.login.as_deref(), creds.password.as_deref()) {
            (Some(login), Some(password)) => Some(ResolvedCredentials {
                login,
                password,
                account: creds.account.as_deref(),
                from_default,
            }),
            _ => None,
        }
    }
}

/// A parsed `macdef` macro block (`MACRO := MACDEF ANYTHING* EMPTY_LINE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Macro {
    /// Optional macro name extracted from the remainder of the `macdef` line.
    pub name: Option<String>,
    /// Raw macro body lines up to the terminating `EMPTY_LINE` (`\r*\n\r*\n`) or EOF.
    pub body: String,
    /// Hostname of the preceding `machine` entry, if defined within one.
    pub associated_machine: Option<String>,
}

/// Deserialized representation of a `.netrc` file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Netrc {
    entries: Vec<Entry>,
    macros: Vec<Macro>,
}

impl Netrc {
    /// Deserializes a `.netrc` string using default [`ParseOptions`].
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        Parser::new().parse_str(input)
    }

    /// Deserializes a `.netrc` byte slice, validating UTF-8 without panicking.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ParseError> {
        Parser::new().parse_bytes(bytes)
    }

    /// Deserializes a `.netrc` document from any [`Read`] stream (such as a `File`
    /// opened via `rustix`), enforcing [`DEFAULT_MAX_INPUT_BYTES`].
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "library-style parser entry point retained alongside Parser::parse_reader"
        )
    )]
    pub fn from_reader<R: Read>(reader: R) -> Result<Self, ParseError> {
        Parser::new().parse_reader(reader)
    }

    /// Returns all parsed `machine` and `default` entries in file order.
    #[inline]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Returns all parsed `macdef` macro definitions in file order.
    #[cfg(test)]
    #[inline]
    pub fn macros(&self) -> &[Macro] {
        &self.macros
    }

    /// Looks up complete credentials (`login` + `password`) for `host` (case-insensitive
    /// ASCII hostname comparison), falling back to a complete `default` entry if no
    /// `machine` matches.
    pub fn lookup(&self, host: &str) -> Option<ResolvedCredentials<'_>> {
        self.lookup_machine(host).or_else(|| self.lookup_default())
    }

    /// Looks up complete credentials for `host` restricted to a specific `login`
    /// (useful when a URL already specifies `login@host`), falling back to a
    /// complete `default` entry with the same `login`.
    pub fn lookup_for_login(&self, host: &str, login: &str) -> Option<ResolvedCredentials<'_>> {
        for entry in &self.entries {
            if let Entry::Machine { machine, .. } = entry
                && machine.eq_ignore_ascii_case(host)
                && let Some(resolved) = entry.to_resolved()
                && resolved.login == login
            {
                return Some(resolved);
            }
        }

        for entry in &self.entries {
            if let Entry::Default { .. } = entry
                && let Some(resolved) = entry.to_resolved()
                && resolved.login == login
            {
                return Some(resolved);
            }
        }

        None
    }

    /// Looks up complete credentials matching an explicit `machine` entry for `host`
    /// without falling back to `default`.
    pub fn lookup_machine(&self, host: &str) -> Option<ResolvedCredentials<'_>> {
        for entry in &self.entries {
            if let Entry::Machine { machine, .. } = entry
                && machine.eq_ignore_ascii_case(host)
                && let Some(resolved) = entry.to_resolved()
            {
                return Some(resolved);
            }
        }
        None
    }

    /// Returns the first complete `default` entry, if present.
    pub fn lookup_default(&self) -> Option<ResolvedCredentials<'_>> {
        for entry in &self.entries {
            if let Entry::Default { .. } = entry
                && let Some(resolved) = entry.to_resolved()
            {
                return Some(resolved);
            }
        }
        None
    }
}

impl FromStr for Netrc {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Netrc::parse(s)
    }
}

impl TryFrom<&str> for Netrc {
    type Error = ParseError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Netrc::parse(value)
    }
}

impl TryFrom<&[u8]> for Netrc {
    type Error = ParseError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Netrc::from_bytes(value)
    }
}

// ============================================================================
// Configurable Parser Builder
// ============================================================================

/// Configuration options controlling `.netrc` deserialization behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Whether `passwd` is accepted as a case-insensitive alias for `password`
    /// (standard in GNU inetutils and `curl`; `false` restricts strictly to `password`).
    pub allow_passwd_alias: bool,
    /// Ignore subsequent `LKEY` (`login`, `password`, `account`) tokens once an
    /// entry already has both `login` and `password` (`true` per grammar spec).
    pub ignore_lkeys_after_complete: bool,
    /// Maximum byte size accepted by [`Parser::parse_reader`].
    pub max_input_bytes: usize,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            allow_passwd_alias: false,
            ignore_lkeys_after_complete: true,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }
}

/// Configurable `.netrc` parser.
#[derive(Debug, Clone, Copy, Default)]
pub struct Parser {
    options: ParseOptions,
}

impl Parser {
    /// Creates a new parser with default options matching the exact grammar specification.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a parser from explicit [`ParseOptions`].
    #[expect(dead_code, reason = "library-style constructor for custom ParseOptions")]
    #[inline]
    pub fn with_options(options: ParseOptions) -> Self {
        Self { options }
    }

    /// Enables or disables accepting `passwd` as a synonym for `password`.
    #[inline]
    pub fn allow_passwd_alias(mut self, allow: bool) -> Self {
        self.options.allow_passwd_alias = allow;
        self
    }

    /// Configures whether `LKEY` tokens following a completed entry (`login` + `password`)
    /// are ignored.
    #[expect(dead_code, reason = "library-style builder option for strict LKEY handling")]
    #[inline]
    pub fn ignore_lkeys_after_complete(mut self, ignore: bool) -> Self {
        self.options.ignore_lkeys_after_complete = ignore;
        self
    }

    /// Sets the maximum input size in bytes allowed when reading from a [`Read`] stream.
    #[cfg(test)]
    #[inline]
    pub fn max_input_bytes(mut self, max_bytes: usize) -> Self {
        self.options.max_input_bytes = max_bytes;
        self
    }

    /// Deserializes a `.netrc` byte slice.
    pub fn parse_bytes(&self, bytes: &[u8]) -> Result<Netrc, ParseError> {
        match std::str::from_utf8(bytes) {
            Ok(text) => self.parse_str(text),
            Err(utf8_err) => Err(ParseError {
                kind: ParseErrorKind::InvalidUtf8,
                span: Some(compute_span_up_to(bytes, utf8_err.valid_up_to())),
            }),
        }
    }

    /// Deserializes a `.netrc` document from a [`Read`] stream with a strict byte ceiling.
    pub fn parse_reader<R: Read>(&self, reader: R) -> Result<Netrc, ParseError> {
        let limit_u64 = u64::try_from(self.options.max_input_bytes).unwrap_or(u64::MAX);

        let mut buf = Vec::new();
        let mut limited = reader.take(limit_u64);
        limited
            .read_to_end(&mut buf)
            .map_err(|err| ParseError { kind: ParseErrorKind::Io(Arc::new(err)), span: None })?;

        // Probe 1 byte past `limit_u64` without risking `max_input_bytes + 1` overflow.
        let mut rest = limited.into_inner();
        let mut probe = [0u8; 1];
        let extra = rest
            .read(&mut probe)
            .map_err(|err| ParseError { kind: ParseErrorKind::Io(Arc::new(err)), span: None })?;

        if extra > 0 {
            return Err(ParseError {
                kind: ParseErrorKind::InputTooLarge { max_bytes: self.options.max_input_bytes },
                span: None,
            });
        }

        self.parse_bytes(&buf)
    }

    /// Deserializes a `.netrc` string slice according to the grammar:
    ///
    /// ```text
    /// LITERAL    := \S+ | QUOTED
    /// QUOTED     := "(\\[rnt\"\\]|[^"])*"
    /// ANYTHING   := .
    /// EMPTY_LINE := \r*\n\r*\n
    /// MACRO      := MACDEF ANYTHING* EMPTY_LINE
    /// JUNK       := LITERAL
    /// LKEY       := ( LOGIN | PASSWD | ACCOUNT ) LITERAL
    /// MENTRY     := MACHINE LITERAL LKEY*
    /// DENTRY     := DEFAULT LKEY*
    /// NETRC      := ( MENTRY | DENTRY | MACRO | JUNK )* EOF
    /// ```
    pub fn parse_str(&self, input: &str) -> Result<Netrc, ParseError> {
        let mut scanner = Scanner::new(input);
        let mut entries: Vec<Entry> = Vec::new();
        let mut macros: Vec<Macro> = Vec::new();
        let mut current_entry: Option<Entry> = None;

        while let Some(token) = scanner.next_token()? {
            // Quoted literals never act as keywords; at keyword position they are JUNK.
            if token.quoted {
                continue;
            }

            // MACRO := MACDEF ANYTHING* EMPTY_LINE
            if token.value.eq_ignore_ascii_case("macdef") {
                let associated_machine = match &current_entry {
                    Some(Entry::Machine { machine, .. }) => Some(machine.clone()),
                    _ => None,
                };
                let parsed_macro = scanner.consume_macro(associated_machine);
                macros.push(parsed_macro);
                continue;
            }

            // MENTRY := MACHINE LITERAL LKEY*
            if token.value.eq_ignore_ascii_case("machine") {
                if let Some(finished) = current_entry.take() {
                    entries.push(finished);
                }
                let Some(host_token) = scanner.next_token()? else {
                    return Err(ParseError {
                        kind: ParseErrorKind::MissingOperand { keyword: "machine" },
                        span: Some(token.span),
                    });
                };
                current_entry = Some(Entry::Machine {
                    machine: host_token.value,
                    credentials: Credentials::default(),
                });
                continue;
            }

            // DENTRY := DEFAULT LKEY*
            if token.value.eq_ignore_ascii_case("default") {
                if let Some(finished) = current_entry.take() {
                    entries.push(finished);
                }
                current_entry = Some(Entry::Default { credentials: Credentials::default() });
                continue;
            }

            // LKEY := ( LOGIN | PASSWD | ACCOUNT ) LITERAL
            // Only recognized when inside an active MENTRY or DENTRY.
            if let Some(entry) = current_entry.as_mut() {
                if token.value.eq_ignore_ascii_case("login") {
                    let Some(val_token) = scanner.next_token()? else {
                        return Err(ParseError {
                            kind: ParseErrorKind::MissingOperand { keyword: "login" },
                            span: Some(token.span),
                        });
                    };
                    let creds = entry.credentials_mut();
                    if !(self.options.ignore_lkeys_after_complete && creds.is_complete()) {
                        creds.login = Some(val_token.value);
                    }
                    continue;
                }

                if self.is_password_keyword(&token.value) {
                    let Some(val_token) = scanner.next_token()? else {
                        return Err(ParseError {
                            kind: ParseErrorKind::MissingOperand { keyword: "password" },
                            span: Some(token.span),
                        });
                    };
                    let creds = entry.credentials_mut();
                    if !(self.options.ignore_lkeys_after_complete && creds.is_complete()) {
                        creds.password = Some(val_token.value);
                    }
                    continue;
                }

                if token.value.eq_ignore_ascii_case("account") {
                    let Some(val_token) = scanner.next_token()? else {
                        return Err(ParseError {
                            kind: ParseErrorKind::MissingOperand { keyword: "account" },
                            span: Some(token.span),
                        });
                    };
                    let creds = entry.credentials_mut();
                    if !(self.options.ignore_lkeys_after_complete && creds.is_complete()) {
                        creds.account = Some(val_token.value);
                    }
                }
            }

            // JUNK := LITERAL (unmatched tokens are silently ignored).
        }

        if let Some(finished) = current_entry.take() {
            entries.push(finished);
        }

        Ok(Netrc { entries, macros })
    }

    #[inline]
    fn is_password_keyword(&self, value: &str) -> bool {
        value.eq_ignore_ascii_case("password")
            || (self.options.allow_passwd_alias && value.eq_ignore_ascii_case("passwd"))
    }
}

// ============================================================================
// Panic-Free Scanner & Macro Empty-Line DFA
// ============================================================================

/// POSIX / ASCII whitespace characters separating `.netrc` tokens (`\s`).
#[inline]
fn is_token_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// Computes a 1-based line/column [`Span`] for an invalid UTF-8 byte offset without indexing.
fn compute_span_up_to(bytes: &[u8], valid_up_to: usize) -> Span {
    let mut line: usize = 1;
    let mut column: usize = 1;

    if let Some(valid_prefix) = bytes.get(..valid_up_to)
        && let Ok(valid_str) = std::str::from_utf8(valid_prefix)
    {
        for ch in valid_str.chars() {
            if ch == '\n' {
                line = line.saturating_add(1);
                column = 1;
            } else {
                column = column.saturating_add(1);
            }
        }
    }

    Span { line, column, offset: valid_up_to }
}

/// Character iterator wrapper tracking 1-based line, column, and byte offset.
struct Cursor<'a> {
    chars: Peekable<CharIndices<'a>>,
    line: usize,
    column: usize,
    total_len: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a str) -> Self {
        Self { chars: input.char_indices().peekable(), line: 1, column: 1, total_len: input.len() }
    }

    #[inline]
    fn current_span(&mut self) -> Span {
        let offset = match self.chars.peek() {
            Some(&(idx, _)) => idx,
            None => self.total_len,
        };
        Span { line: self.line, column: self.column, offset }
    }

    #[inline]
    fn peek_char(&mut self) -> Option<char> {
        self.chars.peek().map(|&(_, ch)| ch)
    }

    #[inline]
    fn next_char(&mut self) -> Option<(usize, char)> {
        let (offset, ch) = self.chars.next()?;
        if ch == '\n' {
            self.line = self.line.saturating_add(1);
            self.column = 1;
        } else {
            self.column = self.column.saturating_add(1);
        }
        Some((offset, ch))
    }
}

/// A scanned lexical token.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    value: String,
    /// `true` if the token was enclosed in `"..."` (`QUOTED`), preventing keyword matching.
    quoted: bool,
    span: Span,
}

/// Deterministic finite automaton states for matching `EMPTY_LINE := \r*\n\r*\n`
/// inside a `macdef` block without backtracking or slice indexing.
enum MacroDfaState {
    /// Normal macro content outside a newline sequence.
    Normal,
    /// Seen `cr_count` consecutive `'\r'` characters that may precede the first `'\n'`.
    LeadingCr { cr_count: usize },
    /// Seen `\r^{first_cr_count}\n\r^{second_cr_count}`; one more `'\n'` completes `EMPTY_LINE`.
    AfterFirstLf { first_cr_count: usize, second_cr_count: usize },
}

/// Push `count` carriage returns onto `target` safely.
#[inline]
fn push_repeated_cr(target: &mut String, count: usize) {
    for _ in 0..count {
        target.push('\r');
    }
}

/// Lexical scanner for `.netrc` tokens and raw `macdef` blocks.
struct Scanner<'a> {
    cursor: Cursor<'a>,
}

impl<'a> Scanner<'a> {
    fn new(input: &'a str) -> Self {
        Self { cursor: Cursor::new(input) }
    }

    /// Reads the next `LITERAL` (`\S+` or `QUOTED`), skipping leading whitespace
    /// and `#` line comments. Returns `Ok(None)` at EOF.
    fn next_token(&mut self) -> Result<Option<Token>, ParseError> {
        loop {
            while let Some(ch) = self.cursor.peek_char() {
                if is_token_whitespace(ch) {
                    let _ = self.cursor.next_char();
                } else {
                    break;
                }
            }

            // A token starting with '#' is a comment; ignore through the end of its line.
            if self.cursor.peek_char() == Some('#') {
                while let Some((_, ch)) = self.cursor.next_char() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }

            break;
        }

        let start_span = self.cursor.current_span();
        let Some((_, first_ch)) = self.cursor.next_char() else {
            return Ok(None);
        };

        // QUOTED := "(\\[rnt\"\\]|[^"])*"
        if first_ch == '"' {
            return self.scan_quoted(start_span);
        }

        // Unquoted LITERAL := \S+
        let mut value = String::new();
        value.push(first_ch);
        while let Some(ch) = self.cursor.peek_char() {
            if is_token_whitespace(ch) {
                break;
            }
            let _ = self.cursor.next_char();
            value.push(ch);
        }

        Ok(Some(Token { value, quoted: false, span: start_span }))
    }

    /// Scans a double-quoted string literal after the opening `"` has been consumed.
    fn scan_quoted(&mut self, start_span: Span) -> Result<Option<Token>, ParseError> {
        let mut value = String::new();

        loop {
            let Some((_, ch)) = self.cursor.next_char() else {
                return Err(ParseError {
                    kind: ParseErrorKind::UnterminatedQuote,
                    span: Some(start_span),
                });
            };

            match ch {
                '"' => {
                    // Enforce that tokens are separated by whitespace or EOF.
                    if let Some(next_ch) = self.cursor.peek_char()
                        && !is_token_whitespace(next_ch)
                    {
                        return Err(ParseError {
                            kind: ParseErrorKind::UnexpectedCharAfterQuote(next_ch),
                            span: Some(self.cursor.current_span()),
                        });
                    }
                    return Ok(Some(Token { value, quoted: true, span: start_span }));
                },
                '\\' => {
                    let escape_span = self.cursor.current_span();
                    let Some((_, escaped)) = self.cursor.next_char() else {
                        return Err(ParseError {
                            kind: ParseErrorKind::TrailingEscape,
                            span: Some(escape_span),
                        });
                    };
                    let unescaped = match escaped {
                        'r' => '\r',
                        'n' => '\n',
                        't' => '\t',
                        '\\' => '\\',
                        '"' => '"',
                        other => other,
                    };
                    value.push(unescaped);
                },
                other => value.push(other),
            }
        }
    }

    /// Consumes `ANYTHING* EMPTY_LINE` following a `MACDEF` keyword, where
    /// `EMPTY_LINE := \r*\n\r*\n` (also terminating gracefully at EOF).
    fn consume_macro(&mut self, associated_machine: Option<String>) -> Macro {
        let mut raw = String::new();
        let mut state = MacroDfaState::Normal;

        while let Some((_, ch)) = self.cursor.next_char() {
            match state {
                MacroDfaState::Normal => match ch {
                    '\r' => state = MacroDfaState::LeadingCr { cr_count: 1 },
                    '\n' => {
                        state =
                            MacroDfaState::AfterFirstLf { first_cr_count: 0, second_cr_count: 0 }
                    },
                    other => raw.push(other),
                },
                MacroDfaState::LeadingCr { cr_count } => match ch {
                    '\r' => {
                        state = MacroDfaState::LeadingCr { cr_count: cr_count.saturating_add(1) }
                    },
                    '\n' => {
                        state = MacroDfaState::AfterFirstLf {
                            first_cr_count: cr_count,
                            second_cr_count: 0,
                        }
                    },
                    other => {
                        push_repeated_cr(&mut raw, cr_count);
                        raw.push(other);
                        state = MacroDfaState::Normal;
                    },
                },
                MacroDfaState::AfterFirstLf { first_cr_count, second_cr_count } => match ch {
                    '\r' => {
                        state = MacroDfaState::AfterFirstLf {
                            first_cr_count,
                            second_cr_count: second_cr_count.saturating_add(1),
                        }
                    },
                    '\n' => {
                        // Matched `\r*\n\r*\n` (EMPTY_LINE)! Stop immediately.
                        state = MacroDfaState::Normal;
                        break;
                    },
                    other => {
                        // Single line break inside the macro body; flush buffered `\r*\n\r*`.
                        push_repeated_cr(&mut raw, first_cr_count);
                        raw.push('\n');
                        push_repeated_cr(&mut raw, second_cr_count);
                        raw.push(other);
                        state = MacroDfaState::Normal;
                    },
                },
            }
        }

        // If EOF was reached while holding lone carriage returns (without a newline),
        // preserve them in the raw macro content.
        if let MacroDfaState::LeadingCr { cr_count } = state {
            push_repeated_cr(&mut raw, cr_count);
        }

        // Split the macro header line (macro name) from subsequent body lines without indexing.
        let (header, body_str) = match raw.split_once('\n') {
            Some((first_line, rest)) => (first_line, rest),
            None => (raw.as_str(), ""),
        };

        let trimmed_name = header.trim_matches(is_token_whitespace);
        let name = if trimmed_name.is_empty() { None } else { Some(trimmed_name.to_owned()) };

        Macro { name, body: body_str.to_owned(), associated_machine }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_multiline_and_singleline_entries() -> Result<(), ParseError> {
        let input = "\
            machine alpha.example.com login alice password secret_a\n\
            machine beta.example.com\n\
              login bob\n\
              account billing\n\
              password secret_b\n";

        let netrc: Netrc = input.parse()?;
        assert_eq!(netrc.entries().len(), 2);

        let alpha = netrc
            .lookup("ALPHA.example.com")
            .ok_or(ParseError { kind: ParseErrorKind::InvalidUtf8, span: None })?;
        assert_eq!(alpha.login, "alice");
        assert_eq!(alpha.password, "secret_a");
        assert_eq!(alpha.account, None);
        assert!(!alpha.from_default);

        let beta = netrc
            .lookup("beta.example.com")
            .ok_or(ParseError { kind: ParseErrorKind::InvalidUtf8, span: None })?;
        assert_eq!(beta.login, "bob");
        assert_eq!(beta.password, "secret_b");
        assert_eq!(beta.account, Some("billing"));

        Ok(())
    }

    #[test]
    fn handles_case_insensitive_keywords_and_quoted_escapes() -> Result<(), ParseError> {
        let input = r#"
            MaChInE "quoted.host.example"
            LoGiN ""
            PaSsWoRd "line1\nline2\r\t\"quote\"\\slash"
        "#;

        let netrc = Netrc::parse(input)?;
        let creds = netrc.lookup("quoted.host.example");
        assert!(creds.is_some());
        if let Some(c) = creds {
            assert_eq!(c.login, "");
            assert_eq!(c.password, "line1\nline2\r\t\"quote\"\\slash");
        }
        Ok(())
    }

    #[test]
    fn quoted_keywords_are_treated_as_literals_not_keywords() -> Result<(), ParseError> {
        // `"machine"` in quotes is JUNK, not the MACHINE keyword.
        // Unquoted `machine` as the password operand is a literal value, not a new entry.
        let input = r#"
            "machine" ignored_host
            machine real.example.com
            login password
            password machine
        "#;

        let netrc = Netrc::parse(input)?;
        assert_eq!(netrc.entries().len(), 1);
        let creds = netrc.lookup_machine("real.example.com");
        assert!(creds.is_some());
        if let Some(c) = creds {
            assert_eq!(c.login, "password");
            assert_eq!(c.password, "machine");
        }
        Ok(())
    }

    #[test]
    fn comments_ignore_rest_of_line_but_preserve_mid_token_and_quoted_hashes()
    -> Result<(), ParseError> {
        let input = "\
            # leading comment\n\
            machine h1.example # inline comment after host\n\
            login # comment between keyword and operand\n\
              user#1\n\
            password \"#quoted_hash_secret\" # trailing comment without newline";

        let netrc = Netrc::parse(input)?;
        let creds = netrc.lookup_machine("h1.example");
        assert!(creds.is_some());
        if let Some(c) = creds {
            assert_eq!(c.login, "user#1");
            assert_eq!(c.password, "#quoted_hash_secret");
        }
        Ok(())
    }

    #[test]
    fn entry_completion_ignores_subsequent_lkeys_including_keyword_named_operands()
    -> Result<(), ParseError> {
        let input = "\
            machine complete.example\n\
              login first_user\n\
              password first_pass\n\
              account late_account\n\
              login machine\n\
              password second_pass\n";

        let netrc = Netrc::parse(input)?;
        // `login machine` after completion must consume `machine` as its ignored operand,
        // NOT start a second MENTRY!
        assert_eq!(netrc.entries().len(), 1);

        let creds = netrc.lookup_machine("complete.example");
        assert!(creds.is_some());
        if let Some(c) = creds {
            assert_eq!(c.login, "first_user");
            assert_eq!(c.password, "first_pass");
            // `account` came AFTER both `login` and `password`, so it was ignored.
            assert_eq!(c.account, None);
        }
        Ok(())
    }

    #[test]
    fn macros_terminate_on_lf_lf_and_crlf_crlf_and_eof() -> Result<(), ParseError> {
        let input = "machine ftp.example\n\
            login u1\n\
            password p1\n\
            macdef init\r\n\
            binary\r\n\
            cd /pub\r\n\
            \r\n\
            macdef cleanup\n\
            bye\n\
            \n\
            machine after-macro.example\n\
            login u2\n\
            password p2\n\
            macdef trailing_eof\n\
            quit";

        let netrc = Netrc::parse(input)?;
        assert_eq!(netrc.macros().len(), 3);

        if let Some(m0) = netrc.macros().first() {
            assert_eq!(m0.name.as_deref(), Some("init"));
            assert_eq!(m0.body, "binary\r\ncd /pub");
            assert_eq!(m0.associated_machine.as_deref(), Some("ftp.example"));
        }
        if let Some(m1) = netrc.macros().get(1) {
            assert_eq!(m1.name.as_deref(), Some("cleanup"));
            assert_eq!(m1.body, "bye");
        }
        if let Some(m2) = netrc.macros().get(2) {
            assert_eq!(m2.name.as_deref(), Some("trailing_eof"));
            assert_eq!(m2.body, "quit");
            assert_eq!(m2.associated_machine.as_deref(), Some("after-macro.example"));
        }

        assert!(netrc.lookup_machine("after-macro.example").is_some());
        Ok(())
    }

    #[test]
    fn supports_multiple_logins_per_host_and_default_fallback() -> Result<(), ParseError> {
        let input = "\
            default login def_u password def_p\n\
            machine multi.example login alice password pass_a\n\
            machine multi.example login bob password pass_b\n";

        let netrc = Netrc::parse(input)?;

        // Specific host beats `default` even when `default` appeared earlier in the file.
        let first = netrc.lookup("multi.example");
        assert!(first.is_some());
        if let Some(c) = first {
            assert_eq!(c.login, "alice");
            assert!(!c.from_default);
        }

        // Lookup by specific (host, login) finds the second entry for the same host.
        let second = netrc.lookup_for_login("multi.example", "bob");
        assert!(second.is_some());
        if let Some(c) = second {
            assert_eq!(c.password, "pass_b");
        }

        // Unmatched host falls back to `default`.
        let fallback = netrc.lookup("other.example");
        assert!(fallback.is_some());
        if let Some(c) = fallback {
            assert_eq!(c.login, "def_u");
            assert_eq!(c.password, "def_p");
            assert!(c.from_default);
        }

        Ok(())
    }

    #[test]
    fn reports_structured_errors_without_panicking() {
        // 1. Unterminated quote
        let err = Netrc::parse("machine h login \"unclosed");
        assert_eq!(err.as_ref().map_err(|e| &e.kind), Err(&ParseErrorKind::UnterminatedQuote));

        // 2. Trailing backslash escape at EOF
        let err = Netrc::parse("machine h login \"abc\\");
        assert_eq!(err.as_ref().map_err(|e| &e.kind), Err(&ParseErrorKind::TrailingEscape));

        // 3. Adjacent character immediately after closing quote
        let err = Netrc::parse("machine h login \"abc\"def");
        assert_eq!(
            err.as_ref().map_err(|e| &e.kind),
            Err(&ParseErrorKind::UnexpectedCharAfterQuote('d'))
        );

        // 4. Missing operand at EOF
        let err = Netrc::parse("machine");
        assert_eq!(
            err.as_ref().map_err(|e| &e.kind),
            Err(&ParseErrorKind::MissingOperand { keyword: "machine" })
        );

        // 5. Invalid UTF-8 bytes
        let err = Netrc::from_bytes(b"machine host\nlogin \xff\xfe");
        assert_eq!(err.as_ref().map_err(|e| &e.kind), Err(&ParseErrorKind::InvalidUtf8));

        // 6. Stream exceeding max_input_bytes
        let data = b"machine host login user password pass";
        let err = Parser::new().max_input_bytes(10).parse_reader(&data[..]);
        assert_eq!(
            err.as_ref().map_err(|e| &e.kind),
            Err(&ParseErrorKind::InputTooLarge { max_bytes: 10 })
        );
    }

    #[test]
    fn debug_output_redacts_passwords() -> Result<(), ParseError> {
        let netrc = Netrc::parse("machine m login alice password super_secret_value")?;
        let full_debug = format!("{:?}", netrc);
        assert!(!full_debug.contains("super_secret_value"));
        assert!(full_debug.contains("[REDACTED]"));

        if let Some(resolved) = netrc.lookup("m") {
            let resolved_debug = format!("{:?}", resolved);
            assert!(!resolved_debug.contains("super_secret_value"));
            assert!(resolved_debug.contains("[REDACTED]"));
        }
        Ok(())
    }
}
