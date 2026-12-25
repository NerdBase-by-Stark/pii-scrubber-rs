//! The model client of `piiscrub-rs-llm` (spec 11, decision Q6): its settings, the
//! local-only gate, the key, and one HTTP request per piece of scrubbed text. Compiled
//! only with the cargo feature `llm`; `piiscrub-rs` holds none of it.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::cli::LlmArgs;
use crate::config::Config;
use crate::error::{Error, Result};
use crate::second_pass::{Model, SecondPass};

const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:11434";
const DEFAULT_KEY_ENV: &str = "PIISCRUB_LLM_KEY";
const DEFAULT_MAX_CHARS: u64 = 8_000;
/// Below this a piece could not hold a token and the text around it.
const MIN_MAX_CHARS: u64 = 64;
const TIMEOUT: Duration = Duration::from_secs(60);
/// The fixed limit on what the model may write back (spec 11), in its own tokens.
const MAX_OUTPUT_TOKENS: u32 = 1024;
/// Bytes of a reply read; a longer reply is a failed call.
const MAX_REPLY_BYTES: u64 = 1 << 20;
const ANTHROPIC_VERSION: &str = "2023-06-01";

const SYSTEM: &str = "You review text from which a tool has already replaced personal and \
sensitive values with tokens such as <IP_1> or <DEV0001.HOST_2>. Find any value that is \
still left in clear: names of people, user names, host or device names, account or ticket \
numbers, secrets, addresses and the like. Write each one exactly as it appears in the text, \
one per line, with nothing else: no numbering, quotes or comments. Never write a token. If \
nothing is left, write NONE.";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Provider {
    Ollama,
    OpenAi,
    Anthropic,
}

impl Provider {
    fn parse(s: &str) -> Option<Provider> {
        match s {
            "ollama" => Some(Provider::Ollama),
            "openai" => Some(Provider::OpenAi),
            "anthropic" => Some(Provider::Anthropic),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Provider::Ollama => "ollama",
            Provider::OpenAi => "openai",
            Provider::Anthropic => "anthropic",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Provider::Ollama => "/api/chat",
            Provider::OpenAi => "/v1/chat/completions",
            Provider::Anthropic => "/v1/messages",
        }
    }

    /// The hosted request formats need a key; Ollama has none (spec 11).
    fn needs_key(self) -> bool {
        self != Provider::Ollama
    }
}

/// An endpoint as checked by the gate. The request URL is rebuilt from these parts, so
/// the host that is checked is the host that is contacted.
#[derive(Debug, PartialEq)]
struct Endpoint {
    https: bool,
    /// As written in a URL: an IPv6 address in brackets.
    host: String,
    port: u16,
    /// Empty, or `/` and more, with no `/` at the end.
    path: String,
    /// `localhost` or a loopback address, written plainly.
    local: bool,
}

impl Endpoint {
    fn url(&self, provider: Provider) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!(
            "{scheme}://{}:{}{}{}",
            self.host,
            self.port,
            self.path,
            provider.path()
        )
    }
}

/// Read an endpoint strictly: `http` or `https`, a host name, an IPv4 address in plain
/// dotted form or an IPv6 address in brackets, an optional port and an optional path of
/// plain characters. Anything else (a user name or password, a query, a fragment, a
/// zone, another notation) is refused rather than guessed at.
fn parse_endpoint(s: &str) -> std::result::Result<Endpoint, String> {
    let lower = s.to_ascii_lowercase();
    let (https, rest) = if lower.starts_with("http://") {
        (false, &s[7..])
    } else if lower.starts_with("https://") {
        (true, &s[8..])
    } else {
        return Err("it must start with http:// or https://".into());
    };
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if auth.contains('@') {
        return Err("it must not hold a user name or password".into());
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
    {
        return Err("its path may hold only letters, digits and - . _ ~ /".into());
    }
    let path = path.trim_end_matches('/').to_string();
    let (host, port, local) = if let Some(inner) = auth.strip_prefix('[') {
        let close = inner
            .find(']')
            .ok_or("an IPv6 address needs its closing ]")?;
        let ip: Ipv6Addr = inner[..close]
            .parse()
            .map_err(|_| "the address in [ ] is not an IPv6 address")?;
        let port = &inner[close + 1..];
        (format!("[{ip}]"), port, ip == Ipv6Addr::LOCALHOST)
    } else {
        let (h, port) = match auth.find(':') {
            Some(i) => (&auth[..i], &auth[i..]),
            None => (auth, ""),
        };
        if h.is_empty() {
            return Err("it has no host".into());
        }
        if h.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            let ip: Ipv4Addr = h
                .parse()
                .map_err(|_| "the host is not an IPv4 address in plain dotted form")?;
            (ip.to_string(), port, ip.is_loopback())
        } else {
            let ok = h.split('.').all(|l| {
                !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
            if !ok {
                return Err("the host is not a host name".into());
            }
            let low = h.to_ascii_lowercase();
            let local = low == "localhost";
            (low, port, local)
        }
    };
    let port = match port {
        "" => {
            if https {
                443
            } else {
                80
            }
        }
        p => p
            .strip_prefix(':')
            .filter(|d| !d.is_empty() && d.len() <= 5 && d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<u16>().ok())
            .filter(|&n| n > 0)
            .ok_or("the port is not a number from 1 to 65535")?,
    };
    Ok(Endpoint {
        https,
        host,
        port,
        path,
        local,
    })
}

/// The address `localhost` names, checked to be loopback, as a URL host. The request
/// then goes to that address, so a resolver that maps the name elsewhere cannot carry
/// the text off this machine.
fn pin_localhost(port: u16) -> std::result::Result<String, String> {
    use std::net::{IpAddr, ToSocketAddrs};
    let addrs: Vec<IpAddr> = ("localhost", port)
        .to_socket_addrs()
        .map_err(|e| format!("localhost could not be resolved: {e}"))?
        .map(|a| a.ip())
        .collect();
    match addrs.first() {
        None => Err("localhost resolves to no address".into()),
        Some(_) if addrs.iter().any(|a| !a.is_loopback()) => {
            Err("localhost resolves to an address that is not loopback".into())
        }
        Some(IpAddr::V4(a)) => Ok(a.to_string()),
        Some(IpAddr::V6(a)) => Ok(format!("[{a}]")),
    }
}

/// The request body for one piece.
fn body(provider: Provider, model: &str, piece: &str) -> Value {
    let user = format!(
        "List any value left in clear in this text, one per line, or NONE.\n\n\
         ----- BEGIN TEXT -----\n{piece}\n----- END TEXT -----"
    );
    match provider {
        Provider::Ollama => json!({
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
            ],
            "stream": false,
            "options": {"temperature": 0, "num_predict": MAX_OUTPUT_TOKENS},
        }),
        Provider::OpenAi => json!({
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "max_tokens": MAX_OUTPUT_TOKENS,
        }),
        Provider::Anthropic => json!({
            "model": model,
            "system": SYSTEM,
            "messages": [{"role": "user", "content": user}],
            "temperature": 0,
            "max_tokens": MAX_OUTPUT_TOKENS,
        }),
    }
}

/// The model's text in a reply of the provider's format.
fn reply_text(provider: Provider, v: &Value) -> Option<String> {
    match provider {
        Provider::Ollama => v
            .pointer("/message/content")
            .or_else(|| v.get("response"))
            .and_then(Value::as_str)
            .map(str::to_string),
        Provider::OpenAi => v
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .map(str::to_string),
        Provider::Anthropic => {
            let parts = v.get("content")?.as_array()?;
            Some(
                parts
                    .iter()
                    .filter(|p| p.get("type").and_then(Value::as_str).unwrap_or("text") == "text")
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect(),
            )
        }
    }
}

/// The key, held only as long as the pass runs. Its bytes are overwritten when it is
/// dropped, which happens on every way out of the run.
struct Key(Vec<u8>);

impl Key {
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&self.0);
    }
}

fn read_key(provider: Provider, var: &str) -> Result<Option<Key>> {
    let named = !var.is_empty()
        && !var.starts_with(|c: char| c.is_ascii_digit())
        && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !named {
        return Err(Error::Op(format!(
            "the key variable name {var:?} is not an environment variable name"
        )));
    }
    if !provider.needs_key() {
        return Ok(None);
    }
    let missing = || {
        Error::Op(format!(
            "provider {} needs a key in the environment variable {var}, which is not set \
             (a key is never taken from an option or the config file; --llm-key-env names \
             another variable)",
            provider.name()
        ))
    };
    let v = std::env::var_os(var).ok_or_else(missing)?;
    let v = v
        .into_string()
        .map_err(|_| Error::Op(format!("the key in {var} is not valid text")))?;
    if v.is_empty() {
        return Err(missing());
    }
    if v.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::Op(format!(
            "the key in {var} holds a control character"
        )));
    }
    Ok(Some(Key(v.into_bytes())))
}

struct Http {
    agent: ureq::Agent,
    url: String,
    provider: Provider,
    model: String,
    key: Option<Key>,
}

impl Model for Http {
    fn ask(&mut self, piece: &str) -> std::result::Result<String, String> {
        let body = body(self.provider, &self.model, piece).to_string();
        let mut req = self
            .agent
            .post(&self.url)
            .header("Content-Type", "application/json");
        let key = self.key.as_ref().map(Key::as_str).unwrap_or("");
        match self.provider {
            Provider::Ollama => {}
            Provider::OpenAi => req = req.header("Authorization", format!("Bearer {key}")),
            Provider::Anthropic => {
                req = req
                    .header("x-api-key", key)
                    .header("anthropic-version", ANTHROPIC_VERSION)
            }
        }
        let resp = req
            .send(body.as_bytes())
            .map_err(|e| format!("the request failed: {e}"))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(format!(
                "the model answered with a redirect (HTTP {status}), which is never followed"
            ));
        }
        if status != 200 {
            return Err(format!("the model answered HTTP {status}"));
        }
        let text = resp
            .into_body()
            .with_config()
            .limit(MAX_REPLY_BYTES)
            .read_to_string()
            .map_err(|e| format!("the reply could not be read: {e}"))?;
        let v: Value =
            serde_json::from_str(&text).map_err(|_| "the reply is not JSON".to_string())?;
        reply_text(self.provider, &v)
            .ok_or_else(|| format!("the reply is not in the {} format", self.provider.name()))
    }
}

// rustls marks its ring provider deprecated because ring has no post-quantum key
// exchange. It still verifies certificates and speaks TLS 1.2 and 1.3; the other
// provider (aws-lc-rs) needs a much larger C build on every target, Windows included.
#[allow(deprecated)]
fn config() -> ureq::config::Config {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        // a proxy would carry the text past the local-only gate
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(TIMEOUT))
        .user_agent("piiscrub-rs-llm")
        .tls_config(tls)
        .build()
}

/// Check the pass's settings (spec 2.6 step 1) and build it. Called after the config
/// is read and before anything is created: any refusal leaves no trace.
pub fn prepare(l: &LlmArgs, cfg: &Config) -> Result<SecondPass> {
    let (http, max_chars) = build(l, cfg, config().new_agent())?;
    Ok(SecondPass::new(Box::new(http), max_chars, l.llm_strict))
}

/// The checks of [`prepare`], and the client they allow, sending through `agent`.
fn build(l: &LlmArgs, cfg: &Config, agent: ureq::Agent) -> Result<(Http, usize)> {
    let c = &cfg.llm;
    let pname = l
        .llm_provider
        .as_deref()
        .or(c.provider.as_deref())
        .unwrap_or("ollama");
    let provider = Provider::parse(pname).ok_or_else(|| {
        Error::Op(format!(
            "unknown LLM provider {pname}; valid names: ollama, openai, anthropic"
        ))
    })?;
    let raw = l
        .llm_endpoint
        .as_deref()
        .or(c.endpoint.as_deref())
        .unwrap_or(DEFAULT_ENDPOINT);
    let mut ep = parse_endpoint(raw)
        .map_err(|why| Error::Op(format!("the LLM endpoint {raw:?} is refused: {why}")))?;
    if ep.host == "localhost" {
        ep.host = pin_localhost(ep.port)
            .map_err(|why| Error::Op(format!("the LLM endpoint {raw:?} is refused: {why}")))?;
    }
    if !ep.local && !l.allow_cloud {
        return Err(Error::Op(format!(
            "the LLM endpoint {raw:?} is not this machine (only localhost or a loopback \
             address counts); pass --allow-cloud to send already-scrubbed text there. \
             Nothing was sent."
        )));
    }
    let model = l
        .llm_model
        .as_deref()
        .or(c.model.as_deref())
        .filter(|m| !m.is_empty())
        .ok_or_else(|| {
            Error::Op(
                "--llm needs a model name: give --llm-model or set model in the [llm] table".into(),
            )
        })?;
    let max_chars = c.max_chars.unwrap_or(DEFAULT_MAX_CHARS);
    if max_chars < MIN_MAX_CHARS {
        return Err(Error::Op(format!(
            "llm.max_chars must be at least {MIN_MAX_CHARS}"
        )));
    }
    let var = l
        .llm_key_env
        .as_deref()
        .or(c.key_env.as_deref())
        .unwrap_or(DEFAULT_KEY_ENV);
    let key = read_key(provider, var)?;
    if !ep.local {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "warning: --allow-cloud: already-scrubbed text will be sent to {}, which is not \
             this machine",
            ep.host
        );
    }
    let http = Http {
        agent,
        url: ep.url(provider),
        provider,
        model: model.to_string(),
        key,
    };
    Ok((http, usize::try_from(max_chars).unwrap_or(usize::MAX)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_loopback_endpoints_are_local() {
        for (ep, local) in [
            ("http://127.0.0.1:11434", true),
            ("http://127.9.8.7", true),
            ("HTTP://LOCALHOST:1/x/", true),
            ("https://[::1]:8443", true),
            ("http://[::ffff:127.0.0.1]:1", false),
            ("http://[::ffff:7f00:1]:1", false),
            ("http://localhost.example.com:1", false),
            ("http://203.0.113.10:1", false),
            ("http://10.0.0.1", false),
            ("http://127.0.0.1.nip.io", false),
        ] {
            assert_eq!(parse_endpoint(ep).unwrap().local, local, "{ep}");
        }
    }

    #[test]
    fn unclear_endpoints_are_refused() {
        for ep in [
            "http://127.0.0.1@203.0.113.10:1",
            "http://user:pw@localhost",
            "ftp://127.0.0.1",
            "127.0.0.1:11434",
            "http://0177.0.0.1",
            "http://127.1",
            "http://2130706433",
            "http://[fe80::1%25eth0]",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:1?x=1",
            "http://127.0.0.1:1/a#b",
            "http://localhost.",
            "http://",
            "http://[::1",
        ] {
            assert!(parse_endpoint(ep).is_err(), "{ep}");
        }
    }

    #[test]
    fn the_request_goes_where_the_gate_looked() {
        let ep = parse_endpoint("https://LocalHost:9/base/").unwrap();
        assert_eq!(
            ep.url(Provider::Ollama),
            "https://localhost:9/base/api/chat"
        );
        let ep = parse_endpoint("http://[::1]").unwrap();
        assert_eq!(
            ep.url(Provider::OpenAi),
            "http://[::1]:80/v1/chat/completions"
        );
    }

    #[test]
    fn localhost_is_pinned_to_a_loopback_address() {
        let h = pin_localhost(11434).unwrap();
        assert!(
            h == "127.0.0.1" || h == "[::1]" || h.starts_with("127."),
            "{h}"
        );
    }

    #[test]
    fn replies_are_read_in_each_format() {
        let o = json!({"message": {"content": "a\nb"}});
        assert_eq!(reply_text(Provider::Ollama, &o).as_deref(), Some("a\nb"));
        let g = json!({"response": "c"});
        assert_eq!(reply_text(Provider::Ollama, &g).as_deref(), Some("c"));
        let oa = json!({"choices": [{"message": {"content": "d"}}]});
        assert_eq!(reply_text(Provider::OpenAi, &oa).as_deref(), Some("d"));
        let an = json!({"content": [{"type": "text", "text": "e"}, {"type": "tool_use"}]});
        assert_eq!(reply_text(Provider::Anthropic, &an).as_deref(), Some("e"));
        assert_eq!(reply_text(Provider::OpenAi, &o), None);
    }

    #[test]
    fn requests_ask_for_temperature_zero_and_a_small_output() {
        for p in [Provider::Ollama, Provider::OpenAi, Provider::Anthropic] {
            let b = body(p, "m", "some text");
            let s = b.to_string();
            assert!(
                s.contains("some text") && s.contains("\"model\":\"m\""),
                "{s}"
            );
            assert!(s.contains("\"temperature\":0"), "{s}");
            assert!(s.contains(&MAX_OUTPUT_TOKENS.to_string()), "{s}");
        }
    }

    #[test]
    fn hosted_formats_need_a_key_from_the_named_variable() {
        assert!(
            read_key(Provider::Ollama, "PIISCRUB_TEST_NEVER_SET")
                .unwrap()
                .is_none()
        );
        assert!(read_key(Provider::OpenAi, "PIISCRUB_TEST_NEVER_SET").is_err());
        assert!(read_key(Provider::Anthropic, "PIISCRUB_TEST_NEVER_SET").is_err());
        assert!(read_key(Provider::Ollama, "BAD=NAME").is_err());
        // PATH is set in every test environment, so a hosted format finds a value there
        assert!(read_key(Provider::OpenAi, "PATH").unwrap().is_some());
    }

    // The HTTP client, driven through an in-memory transport: no socket is opened.

    use std::sync::Mutex;
    use ureq::unversioned::resolver::DefaultResolver;
    use ureq::unversioned::transport::{
        Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
    };

    /// What the client sent: the URI and the bytes of each connection it opened.
    #[derive(Debug, Default)]
    struct Wire {
        uris: Vec<String>,
        requests: Vec<Vec<u8>>,
    }

    /// Opens an in-memory connection that answers with one fixed reply.
    #[derive(Debug)]
    struct Canned {
        reply: Vec<u8>,
        wire: Arc<Mutex<Wire>>,
    }

    impl Connector for Canned {
        type Out = Conn;

        fn connect(
            &self,
            d: &ConnectionDetails,
            _: Option<()>,
        ) -> std::result::Result<Option<Conn>, ureq::Error> {
            let mut w = self.wire.lock().unwrap();
            w.uris.push(d.uri.to_string());
            w.requests.push(Vec::new());
            Ok(Some(Conn {
                buf: LazyBuffers::new(1 << 16, 1 << 16),
                reply: self.reply.clone(),
                at: 0,
                n: w.requests.len() - 1,
                wire: self.wire.clone(),
            }))
        }
    }

    #[derive(Debug)]
    struct Conn {
        buf: LazyBuffers,
        reply: Vec<u8>,
        at: usize,
        n: usize,
        wire: Arc<Mutex<Wire>>,
    }

    impl Transport for Conn {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.buf
        }

        fn transmit_output(
            &mut self,
            amount: usize,
            _: NextTimeout,
        ) -> std::result::Result<(), ureq::Error> {
            let out = self.buf.output()[..amount].to_vec();
            self.wire.lock().unwrap().requests[self.n].extend_from_slice(&out);
            Ok(())
        }

        fn await_input(&mut self, _: NextTimeout) -> std::result::Result<bool, ureq::Error> {
            let room = self.buf.input_append_buf();
            let n = room.len().min(self.reply.len() - self.at);
            if n == 0 {
                return Err(ureq::Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
            room[..n].copy_from_slice(&self.reply[self.at..self.at + n]);
            self.at += n;
            self.buf.input_appended(n);
            Ok(true)
        }

        fn is_open(&mut self) -> bool {
            self.at < self.reply.len()
        }
    }

    fn reply(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// The program's own agent settings, sending through a canned connection.
    fn canned(reply: Vec<u8>) -> (ureq::Agent, Arc<Mutex<Wire>>) {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let c = Canned {
            reply,
            wire: wire.clone(),
        };
        (
            ureq::Agent::with_parts(config(), c, DefaultResolver::default()),
            wire,
        )
    }

    fn client(provider: Provider, key: Option<&str>, reply: Vec<u8>) -> (Http, Arc<Mutex<Wire>>) {
        let (agent, wire) = canned(reply);
        let http = Http {
            agent,
            url: format!("http://127.0.0.1:9{}", provider.path()),
            provider,
            model: "m".into(),
            key: key.map(|k| Key(k.as_bytes().to_vec())),
        };
        (http, wire)
    }

    const OLLAMA_OK: &str = r#"{"message": {"content": "Anna"}}"#;

    #[test]
    fn a_good_reply_gives_the_models_text_in_one_request() {
        let (mut h, wire) = client(Provider::Ollama, None, reply("200 OK", OLLAMA_OK));
        assert_eq!(h.ask("user Anna here").as_deref(), Ok("Anna"));
        let w = wire.lock().unwrap();
        assert_eq!(w.uris, ["http://127.0.0.1:9/api/chat"]);
        let req = String::from_utf8_lossy(&w.requests[0]);
        assert!(req.starts_with("POST /api/chat HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("user Anna here"), "{req}");
    }

    #[test]
    fn the_key_goes_in_its_header_and_nowhere_else() {
        // a made-up key, put together here so no file holds a key-shaped text
        let key = format!("k{}", "Zq7".repeat(9));
        for (p, header, ok) in [
            (
                Provider::OpenAi,
                format!("authorization: bearer {}", key.to_lowercase()),
                r#"{"choices": [{"message": {"content": "NONE"}}]}"#,
            ),
            (
                Provider::Anthropic,
                format!("x-api-key: {}", key.to_lowercase()),
                r#"{"content": [{"type": "text", "text": "NONE"}]}"#,
            ),
        ] {
            let (mut h, wire) = client(p, Some(&key), reply("200 OK", ok));
            assert_eq!(h.ask("some text").as_deref(), Ok("NONE"), "{p:?}");
            let w = wire.lock().unwrap();
            let req = String::from_utf8_lossy(&w.requests[0]).into_owned();
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert_eq!(req.matches(&key).count(), 1, "{p:?}: {req}");
            assert!(!body.contains(&key), "{p:?}: the key is in the body");
            assert!(
                head.lines().any(|l| l.to_lowercase() == header),
                "{p:?}: {head}"
            );
        }
        // Ollama sends no key at all
        let (mut h, wire) = client(Provider::Ollama, None, reply("200 OK", OLLAMA_OK));
        h.ask("x").unwrap();
        let req = String::from_utf8_lossy(&wire.lock().unwrap().requests[0]).to_lowercase();
        assert!(!req.contains("authorization") && !req.contains("x-api-key"));
    }

    #[test]
    fn a_redirect_is_one_request_and_a_failed_call() {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let r = format!(
                "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:9/elsewhere\r\nContent-Length: 0\r\n\r\n"
            );
            let (mut h, wire) = client(Provider::Ollama, None, r.into_bytes());
            let e = h.ask("text").unwrap_err();
            assert!(e.contains("redirect"), "{status}: {e}");
            let w = wire.lock().unwrap();
            assert_eq!(
                w.uris.len(),
                1,
                "{status}: the redirect was followed: {:?}",
                w.uris
            );
        }
    }

    #[test]
    fn any_status_but_200_is_a_failed_call() {
        for status in [
            "201 Created",
            "204 No Content",
            "400 Bad Request",
            "401 Unauthorized",
            "404 Not Found",
            "500 Internal Server Error",
        ] {
            let body = if status.starts_with("204") {
                ""
            } else {
                OLLAMA_OK
            };
            let (mut h, wire) = client(Provider::Ollama, None, reply(status, body));
            let e = h.ask("text").unwrap_err();
            assert!(e.contains(&status[..3]), "{status}: {e}");
            assert_eq!(wire.lock().unwrap().uris.len(), 1, "{status}");
        }
    }

    #[test]
    fn an_over_long_or_unreadable_reply_is_a_failed_call() {
        let long = format!(
            r#"{{"message": {{"content": "{}"}}}}"#,
            "a".repeat(MAX_REPLY_BYTES as usize)
        );
        let short = format!(
            r#"{{"message": {{"content": "{}"}}}}"#,
            "a".repeat(MAX_REPLY_BYTES as usize - 64)
        );
        let (mut h, _) = client(Provider::Ollama, None, reply("200 OK", &short));
        assert_eq!(
            h.ask("x").map(|t| t.len()),
            Ok(MAX_REPLY_BYTES as usize - 64)
        );
        for (body, why) in [
            (long.as_str(), "could not be read"),
            ("not json", "not JSON"),
            (r#"{"choices": []}"#, "not in the ollama format"),
        ] {
            let (mut h, _) = client(Provider::Ollama, None, reply("200 OK", body));
            let e = h.ask("x").unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn the_agent_uses_no_proxy_follows_no_redirects_and_reads_every_status() {
        let c = config();
        assert!(c.proxy().is_none());
        assert_eq!(c.max_redirects(), 0);
        assert!(!c.http_status_as_error());
    }

    /// With proxy variables set (in a child run of this test, since a test may not change
    /// its own environment), the agent still uses no proxy and sends straight to the
    /// endpoint.
    #[test]
    fn proxy_variables_are_ignored() {
        const CHILD: &str = "PIISCRUB_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let proxy = "http://192.0.2.7:3128";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "llm::tests::proxy_variables_are_ignored",
                    "--exact",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env("ALL_PROXY", proxy)
                .env("HTTP_PROXY", proxy)
                .env("HTTPS_PROXY", proxy)
                .env("http_proxy", proxy)
                .env("https_proxy", proxy)
                .env_remove("NO_PROXY")
                .env_remove("no_proxy")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "{stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        // the variables do reach ureq: its own default would use the proxy
        assert!(ureq::Proxy::try_from_env().is_some());
        assert!(config().proxy().is_none());
        let (mut h, wire) = client(Provider::Ollama, None, reply("200 OK", OLLAMA_OK));
        h.ask("text").unwrap();
        assert_eq!(wire.lock().unwrap().uris, ["http://127.0.0.1:9/api/chat"]);
    }

    #[test]
    fn localhost_is_sent_to_the_loopback_address_that_was_checked() {
        let args = LlmArgs {
            llm: true,
            llm_provider: None,
            llm_endpoint: Some("http://LocalHost:9/base".into()),
            llm_model: Some("m".into()),
            llm_key_env: None,
            allow_cloud: false,
            forget_key: false,
            llm_strict: false,
        };
        let cfg = crate::config::resolve(
            crate::config::Cli {
                profile: None,
                config: None,
                layer: crate::config::Layer::default(),
            },
            None,
        )
        .unwrap();
        let (agent, wire) = canned(reply("200 OK", OLLAMA_OK));
        let (mut h, max) = build(&args, &cfg, agent).unwrap();
        assert_eq!(max, DEFAULT_MAX_CHARS as usize);
        h.ask("text").unwrap();
        let uri = wire.lock().unwrap().uris[0].clone();
        let host = uri
            .strip_prefix("http://")
            .and_then(|r| r.strip_suffix(":9/base/api/chat"))
            .unwrap_or_else(|| panic!("{uri}"));
        let ip: std::net::IpAddr = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .unwrap_or_else(|_| panic!("{uri} is not sent to an address"));
        assert!(ip.is_loopback(), "{uri}");
    }
}
