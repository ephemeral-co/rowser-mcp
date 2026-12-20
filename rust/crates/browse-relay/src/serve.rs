//! The relay process: one HTTP listener for the extension's WebSocket (/extension), the open version probe
//! (/version) and the token-protected tool API (/tools, /tools/call), plus its housekeeping.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use browse_core::secrets::{SecretRegistry, SecretResolver};
use browse_core::{Content, Tool, ToolCallRequest, ToolContext, ToolError, ToolOutput};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body as _, Incoming};
use hyper::header::{CONNECTION, EXPECT, HeaderValue, UPGRADE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::browser::RelayBrowser;
use crate::paths::Paths;
use crate::port::{self, RelayState};
use crate::protocol::{EXTENSION_PROTOCOL_VERSION, MIN_EXTENSION_PROTOCOL_VERSION, PAIRING_SCHEME};
use crate::relay::{AutoUpdateStatus, InFlight, Relay, RelayConfig};
use crate::rlog;
use crate::secrets::secrets_equal;

/// The process-wide `vault://` resolver slot. Only the generic HTTP resolver sets it, and only when
/// `OPENCODE_BROWSER_SECRET_RESOLVER_URL` is configured (installed at startup in [start]); with no URL the slot
/// stays empty and secret fills fail closed. A private deployment may also wire its own resolver once with
/// [set_secret_resolver]; the relay is a singleton per process, so one slot is the whole surface.
static SECRET_RESOLVER: Mutex<Option<Arc<dyn SecretResolver>>> = Mutex::new(None);

/// Why the env-named resolver was not installed, when the environment was set but misconfigured (for example
/// `OPENCODE_BROWSER_CAPABILITY=1` with no mint URL). Cleared whenever the slot is set or cleared, so it never
/// outlives the configuration it describes. Surfaced through `Browser::secret_resolver_error` into the fill
/// refusal, which otherwise would say no resolver was configured at all.
static SECRET_RESOLVER_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Wires the resolver `fill_secret` resolves through. Replaces any previous one.
pub fn set_secret_resolver(resolver: Arc<dyn SecretResolver>) {
    *SECRET_RESOLVER.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(resolver);
    *SECRET_RESOLVER_ERROR.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// Removes the resolver again (secret fills fail closed afterwards).
pub fn clear_secret_resolver() {
    *SECRET_RESOLVER.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    *SECRET_RESOLVER_ERROR.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// Records why the resolver could not be installed from a set-but-invalid environment.
pub(crate) fn set_secret_resolver_error(error: String) {
    *SECRET_RESOLVER_ERROR.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
}

pub(crate) fn secret_resolver_error() -> Option<String> {
    SECRET_RESOLVER_ERROR.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

pub(crate) fn current_secret_resolver() -> Option<Arc<dyn SecretResolver>> {
    SECRET_RESOLVER.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

/// The secret registry of `tab` when anything was filled into it: every tool result for that tab is scrubbed with it
/// before it reaches logs or the caller, so a filled value cannot ride out in a later snapshot, eval or error.
async fn tab_secret_registry(relay: &Arc<Relay>, tab: i64) -> Option<Arc<SecretRegistry>> {
    let context = ToolContext { browser: Arc::new(RelayBrowser(relay.clone())), file_roots: Vec::new() };
    browse_core::secrets::tab_registry(&context, tab).await.ok().filter(|registry| !registry.is_empty())
}

/// Whether `name` is a blind vault fill whose outcome belongs on the vault audit trail (P5-10 wiring).
fn is_vault_fill_tool(name: &str) -> bool {
    matches!(name, "fill_secret" | "vault_fill" | "vault_totp")
}

/// A caller-carried correlation id (`hunt_id`/`huntId`, `imprint_id`/`imprintId`) from tool arguments,
/// when present. No producer sets these on fill calls today; they are read opportunistically and only
/// ever reach the audit record through its validating setter, never invented here.
fn audit_arg_id(arguments: &Value, snake: &str, camel: &str) -> Option<String> {
    arguments.get(snake).or_else(|| arguments.get(camel)).and_then(Value::as_str).map(str::trim).filter(|text| !text.is_empty()).map(str::to_string)
}

/// Emits one closed `VaultAuditRecord` for a vault fill outcome (P5-10 wiring), through
/// `crate::log::relay_vault_outcome`. Ids come only from context this dispatch owns: the validated
/// session claim, the tab's direct Raptor driver key (`driver:cdp:<raptor_id>`) when the tab is a
/// Raptor tab, the hunt/imprint provenance recorded for that Raptor (or caller-carried arguments),
/// and the capability `jti_hash` the fill recorded in its audit sink. The raw `jti`, capability and
/// token never reach this function.
fn emit_vault_audit(
    relay: &Arc<Relay>,
    name: &str,
    tab: Option<i64>,
    session: &SessionClaim,
    ids: &crate::log::VaultAuditContext<'_>,
    event: rowser_vault::VaultAuditEvent,
    reason: Option<rowser_vault::VaultAuditReason>,
) {
    if !is_vault_fill_tool(name) && name != "execute" && event != rowser_vault::VaultAuditEvent::RegistryCleared {
        return;
    }
    let (raptor_id, provenance) = match tab {
        Some(tab) => {
            let st = relay.st();
            match st.tabs.get(&tab).and_then(crate::relay::Tab::direct) {
                Some(direct) => {
                    let raptor_id = direct.entry.key.strip_prefix("driver:cdp:").map(str::to_string);
                    let provenance = raptor_id.as_deref().and_then(|id| st.raptor_provenance.get(id).cloned()).unwrap_or_default();
                    (raptor_id, provenance)
                }
                None => (None, crate::relay::RaptorProvenance::default()),
            }
        }
        None => (None, crate::relay::RaptorProvenance::default()),
    };
    let session_id = match session {
        SessionClaim::Valid(session) => Some(session.as_str()),
        _ => None,
    };
    // Arguments that already carry a hunt/imprint id win; otherwise the Raptor's real provenance
    // names them. Never invented: an absent id stays absent.
    crate::log::relay_vault_outcome(
        event,
        tab,
        &crate::log::VaultAuditContext {
            raptor_id: raptor_id.as_deref(),
            session_id,
            hunt_id: ids.hunt_id.or(provenance.hunt_id.as_deref()),
            imprint_id: ids.imprint_id.or(provenance.imprint_id.as_deref()),
            jti_hash: ids.jti_hash,
        },
        reason,
    );
}

/// Wipes (zeroizes) and audits the secret registry of `tab`: the tab-close path for registries whose
/// `TabState` outlives the tab in the relay's gone-tab retention. `raptor_id`/`hunt_id`/`imprint_id`
/// are the scope captured before the tab closed (the live state no longer has them). Returns how many
/// values were wiped; a line is written only when something was held.
pub(crate) async fn clear_and_audit_closed_tab(
    relay: &Arc<Relay>,
    tab: i64,
    raptor_id: Option<&str>,
    hunt_id: Option<&str>,
    imprint_id: Option<&str>,
    session_id: Option<&str>,
) -> usize {
    let wiped = clear_tab_secret_registry(relay, tab).await;
    if wiped > 0 {
        crate::log::relay_vault_outcome(
            rowser_vault::VaultAuditEvent::RegistryCleared,
            Some(tab),
            &crate::log::VaultAuditContext { raptor_id, session_id, hunt_id, imprint_id, jti_hash: None },
            None,
        );
    }
    wiped
}

/// Wipes (zeroizes) and forgets the secret registry of `tab`: the tab-close path for registries whose
/// `TabState` outlives the tab in the relay's gone-tab retention. Returns how many values were wiped.
async fn clear_tab_secret_registry(relay: &Arc<Relay>, tab: i64) -> usize {
    let context = ToolContext { browser: Arc::new(RelayBrowser(relay.clone())), file_roots: Vec::new() };
    browse_core::secrets::tab_registry(&context, tab).await.map(|registry| registry.clear()).unwrap_or(0)
}

fn scrub_output(registry: &SecretRegistry, output: &mut ToolOutput) {
    for content in &mut output.content {
        if let Content::Text { text } = content {
            *text = registry.redact_text(text);
        }
    }
    if let Some(structured) = output.structured_content.as_mut() {
        registry.redact_value(structured);
    }
}

pub(crate) const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_MESSAGE: usize = 256 * 1024 * 1024;
/// How long a turned-away request may keep the relay reading its body before the connection closes instead.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct ServeOptions {
    /// Listen here, with no fallback. None: OPENCODE_BROWSER_PORT, else 19988 falling back to 19990–19997.
    pub port: Option<u16>,
    pub paths: Paths,
    pub version: String,
    pub build_id: String,
    /// Replaces the `autoUpdate` status the extension's pages show (the binary's update state).
    pub auto_update: Option<AutoUpdateStatus>,
    /// Test-only: the ports an unpinned relay tries.
    pub port_candidates: Option<Vec<u16>>,
    /// Where to look for Firefox-family apps, for `nextStep`. The default looks at this computer, except in this
    /// crate's tests and with OPENCODE_BROWSER_FIREFOX_DISCOVERY=0.
    pub firefox: Option<crate::firefox::Discovery>,
    /// The Chrome-family browsers here with browse enabled, to name a local browser that says it is Chrome (Helium
    /// does, on purpose). None: the extension's word is kept.
    pub installed: Option<crate::relay::InstalledBrowsers>,
    /// Names a local browser after its profile when the user turned on the Labs feature. None: never.
    pub profile_names: Option<crate::relay::ProfileNames>,
}

fn default_firefox() -> Option<crate::firefox::Discovery> {
    let off = matches!(std::env::var("OPENCODE_BROWSER_FIREFOX_DISCOVERY").as_deref().map(str::trim), Ok("0" | "false" | "off"));
    (!cfg!(test) && !off).then(crate::firefox::Discovery::system)
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            port: None,
            paths: Paths::from_env(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: String::new(),
            auto_update: None,
            port_candidates: None,
            firefox: default_firefox(),
            installed: None,
            profile_names: None,
        }
    }
}

/// A started relay.
pub struct RelayHandle {
    pub relay: Arc<Relay>,
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl RelayHandle {
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn browser(&self) -> RelayBrowser {
        RelayBrowser(self.relay.clone())
    }

    pub fn token(&self) -> &str {
        &self.relay.token
    }

    pub fn stop(&self) {
        self.relay.stop();
    }

    /// See `Relay::set_update_notice`: `(summary, command)`, or None once browse is current.
    pub fn update_notice(&self, notice: Option<(String, String)>) {
        self.relay.set_update_notice(notice);
    }

    /// See `Relay::idle`.
    pub fn idle(&self, quiet: Duration) -> bool {
        self.relay.idle(quiet)
    }

    /// Runs until the relay stops (`stop`, POST /shutdown).
    pub async fn wait(self) {
        let _ = self.task.await;
    }
}

impl Relay {
    /// Nothing would be interrupted by a restart (an update): no call running, no handoff waiting, and no agent
    /// activity for `quiet`. Connected client processes don't count: an agent's `browse mcp` server stays running for
    /// as long as the agent does, and its calls are what actually use the browser.
    pub fn idle(&self, quiet: Duration) -> bool {
        let st = self.st();
        !st.busy() && st.handoffs.is_empty() && st.last_activity.elapsed() >= quiet
    }
}

/// Runs the relay until it stops (SIGINT, SIGTERM, POST /shutdown). `tools` are every crate's tools;
/// the relay's own come from `browse_relay::tools()`.
pub async fn serve(options: ServeOptions, tools: Vec<Arc<dyn Tool>>) -> anyhow::Result<()> {
    serve_until(options, tools, async {
        #[cfg(unix)]
        {
            let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) else {
                return std::future::pending().await;
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

/// Runs the relay until `stop` resolves (or it stops by itself), then closes it cleanly.
pub async fn serve_until(options: ServeOptions, tools: Vec<Arc<dyn Tool>>, stop: impl std::future::Future<Output = ()> + Send + 'static) -> anyhow::Result<()> {
    let handle = start(options, tools).await?;
    let relay = handle.relay.clone();
    tokio::spawn(async move {
        stop.await;
        relay.stop();
    });
    handle.wait().await;
    Ok(())
}

fn relay_host(paths: &Paths) -> IpAddr {
    let configured = crate::paths::read_json::<Value>(&paths.relay_config()).and_then(|v| v["hostname"].as_str().map(str::to_string));
    match configured.as_deref().map(str::trim) {
        Some("0.0.0.0") => IpAddr::from([0, 0, 0, 0]),
        _ => IpAddr::from([127, 0, 0, 1]),
    }
}

/// Binds the relay and starts serving in the background.
pub async fn start(options: ServeOptions, tools: Vec<Arc<dyn Tool>>) -> anyhow::Result<RelayHandle> {
    let paths = options.paths.clone();
    crate::host::tune_allocator();
    crate::log::set_path(paths.relay_log());
    crate::secrets::remove_stored_secrets(&paths);
    let configured = options.port.unwrap_or_else(port::configured_port);
    let pinned = options.port.is_some() || port::pinned();
    let host = relay_host(&paths);
    let chosen = port::choose_port(&paths, configured, pinned, host, options.port_candidates.clone()).await?;
    let listener = TcpListener::bind((host, chosen)).await.with_context(|| format!("listen on {host}:{chosen}"))?;
    let addr = listener.local_addr()?;
    let relay = Relay::new(RelayConfig {
        paths: paths.clone(),
        configured_port: configured,
        port: addr.port(),
        host: "127.0.0.1".into(),
        version: options.version.clone(),
        build_id: options.build_id.clone(),
        auto_update: options.auto_update.clone(),
        firefox: options.firefox.clone(),
        installed: options.installed.clone(),
        profile_names: options.profile_names.clone(),
    })?;
    *relay.tools.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = tools;
    let state = RelayState {
        port: addr.port(),
        configured_port: configured,
        pid: std::process::id(),
        instance_id: relay.instance_id.clone(),
        started_at: relay.started_at.clone(),
    };
    if let Err(error) = port::write_relay_state(&paths, &state) {
        rlog!("relay.state.write_failed", error = error.to_string());
        if addr.port() != configured {
            anyhow::bail!("Write the relay port file: {error}");
        }
    }
    let _ = port::write_last_port(&paths, configured, addr.port());
    // Sessions are gone: tabs are the handle, and their registry replaces the session catalog.
    let _ = std::fs::remove_file(paths.legacy_session_catalog(configured));
    relay.st().load_restorable(crate::registry::load(&paths.tab_registry(configured)));
    // Secret fills resolve through the env-named HTTP sidecar when one is configured; unset stays fail-closed.
    crate::http_resolver::HttpSecretResolver::install_from_env();
    relay.ready.store(true, Ordering::SeqCst);
    rlog!("relay.ready", url = format!("http://127.0.0.1:{}", addr.port()), version = relay.version.clone(), pid = std::process::id(),);
    crate::watchdog::spawn(&relay);
    let task = tokio::spawn(run(relay.clone(), listener));
    // The Firefox profiles `browse firefox` connected come back by themselves while they listen.
    let attaching = relay.clone();
    tokio::spawn(async move { attaching.auto_attach_firefox().await });
    Ok(RelayHandle { relay, addr, task })
}

async fn run(relay: Arc<Relay>, listener: TcpListener) {
    let heartbeat = tokio::spawn(crate::watchdog::heartbeat(relay.clone()));
    let persister = tokio::spawn(persist_loop(relay.clone()));
    let housekeeping = tokio::spawn(housekeeping(relay.clone()));
    loop {
        let stopped = relay.stopped.notified();
        tokio::pin!(stopped);
        stopped.as_mut().enable();
        if relay.is_stopping() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue };
                let relay = relay.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let relay = relay.clone();
                        async move { Ok::<_, Infallible>(route(relay, peer, request).await) }
                    });
                    let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).with_upgrades().await;
                });
            }
            _ = &mut stopped => break,
        }
    }
    rlog!("relay.shutdown.start", tabs = relay.st().tabs.len());
    drop(listener);
    let links: Vec<_> = relay.st().links.clone();
    for link in &links {
        link.reject_all("Relay closed");
        link.close(1001, "Relay closed");
    }
    // Direct browsers' agent tabs close and their sessions end (each step capped), alongside the links' close.
    tokio::join!(tokio::time::sleep(Duration::from_millis(100)), relay.shutdown_drivers());
    persister.abort();
    housekeeping.abort();
    if let Some(delay) = test_shutdown_delay() {
        tokio::time::sleep(delay).await;
    }
    relay.persist_final();
    rlog!("relay.shutdown.closed", pid = std::process::id());
    // Last, so a client that waits for it to go (relay::stop, before uninstall deletes browse's folders) knows every
    // write is done: relay.json is the relay's "finished with my files" marker while it stops answering.
    port::remove_relay_state(&relay.paths, relay.configured_port, &relay.instance_id);
    heartbeat.abort();
    relay.finished.store(true, Ordering::SeqCst);
}

/// Test-only: holds open the window between the listener closing and the shutdown's final registry write, so the
/// uninstall test sees the writes a client that only waits for /version would miss.
#[cfg(debug_assertions)]
fn test_shutdown_delay() -> Option<Duration> {
    std::env::var("OPENCODE_BROWSER_TEST_SHUTDOWN_DELAY_MS").ok()?.trim().parse::<u64>().ok().filter(|ms| *ms > 0).map(Duration::from_millis)
}

/// Release builds never delay shutdown for tests.
#[cfg(not(debug_assertions))]
fn test_shutdown_delay() -> Option<Duration> {
    None
}

async fn persist_loop(relay: Arc<Relay>) {
    loop {
        relay.persist.notified().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let relay = relay.clone();
        let _ = tokio::task::spawn_blocking(move || relay.persist_now()).await;
    }
}

pub(crate) fn json_response(status: StatusCode, value: &Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert("content-type", HeaderValue::from_static("application/json"));
    response.headers_mut().insert("cache-control", HeaderValue::from_static("no-store"));
    response
}

fn header<'a>(request: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    request.headers().get(name).and_then(|v| v.to_str().ok())
}

/// Reads and drops what is left of a request body before the answer goes out: closing a connection with body bytes
/// still unread makes the kernel send a reset instead of a clean close, and a macOS client then loses the answer it
/// hasn't read yet. Frames are dropped as they arrive; MAX_BODY and DRAIN_TIMEOUT bound the bytes and the time one
/// request can keep the relay reading. True means the body ended within both, so the connection can be reused.
async fn discard_body(mut body: Incoming) -> bool {
    let drain = async {
        let mut left = MAX_BODY;
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else { return false };
            let Ok(data) = frame.into_data() else { continue };
            let Some(remaining) = left.checked_sub(data.len()) else { return false };
            left = remaining;
        }
        true
    };
    tokio::time::timeout(DRAIN_TIMEOUT, drain).await.unwrap_or(false)
}

/// What a route did with the request body, which decides the drain.
#[derive(Clone, Copy)]
enum Body {
    /// It read the body (a POST body), so nothing is left.
    Taken,
    /// It answered without touching the body: drain it before the answer.
    Untouched,
    /// It refused the body unread (413): polling it would read the upload it already turned away.
    Refused,
}

/// The answer to a request, and what it did with the body.
struct Answer {
    response: Response<Full<Bytes>>,
    body: Body,
}

fn untouched(response: Response<Full<Bytes>>) -> Answer {
    Answer { response, body: Body::Untouched }
}

fn too_large() -> Answer {
    let error = json!({ "error": format!("Request body exceeds {MAX_BODY} bytes"), "code": "invalid-request" });
    Answer { response: json_response(StatusCode::PAYLOAD_TOO_LARGE, &error), body: Body::Refused }
}

/// A client announcing `Expect: 100-continue` waits for it before sending the body: polling the body would send
/// `100 Continue`, inviting an upload to a request already turned away, and waiting for a body it may never send.
fn expects_continue(request: &Request<Incoming>) -> bool {
    request.headers().get_all(EXPECT).iter().any(|value| value.to_str().is_ok_and(|v| v.eq_ignore_ascii_case("100-continue")))
}

/// Tells hyper not to reuse the connection: the body was left unread, or the drain couldn't finish, so it can't carry
/// another request.
fn close(mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    response.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

/// Answers a request, settling whatever is left of its body first: every response goes through here, so an early one
/// (a turned-away request, the version probe) can't leave body bytes unread.
async fn route(relay: Arc<Relay>, peer: SocketAddr, mut request: Request<Incoming>) -> Response<Full<Bytes>> {
    let local = crate::origins::is_local_peer(&peer);
    let Answer { response, body } = answer(relay, peer, &mut request).await;
    // The extension's upgrade hands the connection over; what follows on it is WebSocket frames, not a body.
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return response;
    }
    match body {
        Body::Taken => return response,
        Body::Refused => return close(response),
        Body::Untouched => {}
    }
    // A remote peer has no route that takes a body: /extension is its only one, and that is the upgrade above.
    if !local {
        return close(response);
    }
    // Polling this body would send the 100 Continue it is waiting on; hyper closes a connection it never read instead.
    if expects_continue(&request) {
        return close(response);
    }
    if discard_body(request.into_body()).await { response } else { close(response) }
}

async fn answer(relay: Arc<Relay>, peer: SocketAddr, request: &mut Request<Incoming>) -> Answer {
    let local = crate::origins::is_local_peer(&peer);
    // The raw path answers /ui (redirect) versus /ui/ (index); every existing route keeps using the
    // trailing-slash-tolerant form.
    let raw_path = request.uri().path().to_string();
    let path = raw_path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    if !local && path != "/extension" {
        return untouched(json_response(StatusCode::NOT_FOUND, &json!({})));
    }
    if !relay.ready.load(Ordering::SeqCst) {
        return untouched(json_response(StatusCode::SERVICE_UNAVAILABLE, &json!({ "error": "browse relay is starting", "code": "relay-starting" })));
    }
    if local && let Err(error) = crate::origins::validate_host_header(header(request, "host"), &relay.host, relay.port) {
        return untouched(json_response(StatusCode::FORBIDDEN, &json!({ "error": error })));
    }
    if path == "/extension" {
        return untouched(upgrade_extension(relay, peer, request));
    }
    let probing = header(request, "x-browse-install") == Some("probe") && relay.st().install_waiting_until.is_some_and(|until| Instant::now() < until);
    // Built only for the answers that carry it (/ and /version, including /version's Fetch-Site
    // 403): a /ui/* request never allocates this JSON.
    let compatibility =
        || json!({ "extensionProtocol": { "min": MIN_EXTENSION_PROTOCOL_VERSION, "version": EXTENSION_PROTOCOL_VERSION }, "pairing": PAIRING_SCHEME });
    if let Err(error) = crate::origins::validate_fetch_site(header(request, "sec-fetch-site")) {
        let mut body = json!({ "error": error });
        if request.method() == hyper::Method::GET && path == "/version" {
            let compatibility = compatibility();
            body["extensionProtocol"] = compatibility["extensionProtocol"].clone();
            body["pairing"] = compatibility["pairing"].clone();
            if probing {
                body["installWaiting"] = true.into();
            }
        }
        return untouched(json_response(StatusCode::FORBIDDEN, &body));
    }
    // Static P0 shell at /ui/: tokenless bytes only, granting no API access, after the peer, Host
    // and Fetch-Site gates and before the Bearer check. Non-GET/HEAD methods fall through to that
    // Bearer gate like any other unknown route.
    if (raw_path == "/ui" || raw_path.starts_with("/ui/"))
        && let Some(response) = crate::ui::answer(&raw_path, request.method(), request.headers())
    {
        return untouched(response);
    }
    if path == "/" || path == "/version" {
        let mut body = json!({
            "version": relay.version,
            "buildId": relay.build_id,
            "instanceId": relay.instance_id,
            "startedAt": relay.started_at,
            "pid": std::process::id(),
            // Every relay stops on POST /shutdown; clients before this field went away check it first.
            "managed": true,
            "shutdownProtocol": 2,
            "runtime": "rust",
        });
        let compatibility = compatibility();
        body["extensionProtocol"] = compatibility["extensionProtocol"].clone();
        body["pairing"] = compatibility["pairing"].clone();
        // Metadata-only relay health (counters, never page content): the CLI's doctor reports it alongside
        // the relay state without needing the relay token.
        body["resources"] = relay.attach_resources();
        if probing {
            body["installWaiting"] = true.into();
        }
        return untouched(json_response(StatusCode::OK, &body));
    }
    // A relay that is stopping for an update must not start new work: answer before the tool would wait on a browser
    // that is already going away. The client retries this (the request never ran) once a restarted relay answers.
    if relay.is_stopping() {
        return untouched(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "browse relay is restarting; try again in a moment", "code": "relay-restarting" }),
        ));
    }
    // Header bearer only: the legacy /devtools/?opencodeBrowserToken= query fallback is removed, so a token in
    // a URL query never authorizes (query strings land in logs and proxies).
    let authorized =
        header(request, "authorization").and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))).map(str::trim).map(str::to_string);
    if !secrets_equal(&relay.token, authorized.as_deref()) {
        return untouched(json_response(StatusCode::UNAUTHORIZED, &json!({ "error": "Missing or invalid browse relay token", "code": "unauthorized" })));
    }
    let method = request.method().clone();
    let waiting = header(request, "x-browse-install") == Some("waiting");
    let client_pid = header(request, "opencode-browser-client-pid").and_then(|v| v.parse::<u32>().ok()).filter(|p| *p > 0);
    let client = header(request, &browse_core::CLIENT_HEADER.to_ascii_lowercase()).map(str::to_string);
    let requested = header(request, &browse_core::TOOLS_HEADER.to_ascii_lowercase()).map(str::to_string);
    let call_key = header(request, &browse_core::CALL_HEADER.to_ascii_lowercase()).filter(|k| !k.is_empty() && k.len() <= 128).map(str::to_string);
    // The caller's OpenCode session claim. Presence is explicit here: a present header that is not readable as
    // visible ASCII (or is not a valid session id) is `Invalid`, never collapsed to `Absent`. Never logged and
    // never echoed back: its readers are the lease tool and lease enforcement (`lease_call_refusal`), as the
    // effective owner.
    let session = SessionClaim::from_header_value(request.headers().get(browse_core::SESSION_HEADER.to_ascii_lowercase()));
    // The TypeScript client's HTTP client (Effect's) sends trace headers on every request; this build's never does.
    let typescript_client = header(request, "b3").is_some();
    // A route that reads the body takes it here, under the size limit; anything else is discarded before the answer
    // (route). Only POST carries one, and one announced over the limit is refused without reading a byte.
    let body = if method == hyper::Method::POST {
        if request.body().size_hint().lower() > MAX_BODY as u64 {
            return too_large();
        }
        match Limited::new(request.body_mut(), MAX_BODY).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => return too_large(),
        }
    } else {
        Bytes::new()
    };
    let taken = if method == hyper::Method::POST { Body::Taken } else { Body::Untouched };
    let finish = |response: Response<Full<Bytes>>| Answer { response, body: taken };
    let parsed = || -> Result<Value, Box<Response<Full<Bytes>>>> {
        if body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&body)
            .map_err(|_| Box::new(json_response(StatusCode::BAD_REQUEST, &json!({ "error": "Invalid JSON body", "code": "invalid-request" }))))
    };
    finish(match (method.as_str(), path) {
        ("GET", "/tools") => {
            let specs: Vec<_> = relay.tools.read().unwrap_or_else(|poisoned| poisoned.into_inner()).iter().map(|t| t.spec()).collect();
            let specs = crate::surface::labs(crate::surface::tools(client.as_deref(), requested.as_deref(), specs), |lab| relay.lab_on_anywhere(lab));
            json_response(StatusCode::OK, &serde_json::to_value(specs).unwrap_or_default())
        }
        ("GET", "/instructions") => {
            json_response(StatusCode::OK, &json!({ "instructions": crate::surface::instructions(client.as_deref().unwrap_or_default(), requested.as_deref()) }))
        }
        ("POST", "/tools/call") => {
            let request: ToolCallRequest = match parsed().map(serde_json::from_value) {
                Ok(Ok(request)) => request,
                Ok(Err(error)) => {
                    return finish(json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": format!("Invalid tool call: {error}"), "code": "invalid-request" }),
                    ));
                }
                Err(response) => return finish(*response),
            };
            match call_tool_with_session(&relay, request, client_pid, call_key, session).await {
                Ok(output) => json_response(StatusCode::OK, &serde_json::to_value(output).unwrap_or_default()),
                Err((status, message)) => json_response(status, &json!({ "error": message })),
            }
        }
        ("POST", "/tools/cancel") => {
            let Ok(body) = parsed() else { return finish(json_response(StatusCode::BAD_REQUEST, &json!({ "error": "Invalid JSON body" }))) };
            let Some(key) = body["call"].as_str().filter(|k| !k.is_empty()) else {
                return finish(json_response(StatusCode::BAD_REQUEST, &json!({ "error": "call is required", "code": "invalid-request" })));
            };
            let stopped = relay.cancel_call(key);
            rlog!("tool.cancel", stopped = stopped);
            json_response(StatusCode::OK, &json!({ "stopped": stopped }))
        }
        // An old MCP server checks the extension before each browser call, and this relay's answer doesn't decode there.
        ("GET", "/extension/status") if typescript_client => json_response(StatusCode::GONE, &json!({ "error": LEGACY_CLIENT })),
        ("GET", "/extension/status") => {
            if waiting {
                relay.st().install_waiting_until = Some(Instant::now() + Duration::from_secs(5));
            }
            let mut status = relay.extension_status();
            status["targets"] = Value::Array(relay.tab_summaries());
            json_response(StatusCode::OK, &status)
        }
        ("POST", "/extension/revoke") => {
            let Ok(body) = parsed() else { return finish(json_response(StatusCode::BAD_REQUEST, &json!({ "error": "Invalid JSON body" }))) };
            let Some(key) = body["key"].as_str() else {
                return finish(json_response(StatusCode::BAD_REQUEST, &json!({ "error": "key is required", "code": "invalid-request" })));
            };
            let links: Vec<_> = relay.st().links.iter().filter(|l| l.key == key).cloned().collect();
            for link in &links {
                link.close(4006, "Pairing revoked: run `pair` and enter the code to pair again");
            }
            json_response(StatusCode::OK, &json!({ "dropped": !links.is_empty() }))
        }
        ("POST", "/extension/reload") => {
            let links: Vec<_> = relay.st().links.iter().filter(|l| l.connected()).cloned().collect();
            for link in &links {
                link.send_raw(&json!({ "id": 0, "method": "runtime.reload" }));
            }
            json_response(StatusCode::OK, &json!({ "reloaded": links.len() }))
        }
        // Direct protocol drivers: never MCP tools, only the token-holding CLI.
        ("POST", "/drivers/connect") => {
            let body = match parsed() {
                Ok(body) => body,
                Err(response) => return finish(*response),
            };
            let (status, value) = crate::drivers::connect(&relay, &body).await;
            json_response(status, &value)
        }
        ("POST", "/drivers/disconnect") => {
            let body = match parsed() {
                Ok(body) => body,
                Err(response) => return finish(*response),
            };
            let (status, value) = crate::drivers::disconnect(&relay, &body).await;
            json_response(status, &value)
        }
        // `browse show`: the user brings a tab waiting on them to the front. Never an MCP tool; only a tab with a
        // handoff waiting, so it gives an agent no way to take the user's focus.
        ("POST", "/tabs/show") => {
            let body = match parsed() {
                Ok(body) => body,
                Err(response) => return finish(*response),
            };
            let tab = match body.get("tab").filter(|value| !value.is_null()).map(browse_core::tab_argument) {
                None => None,
                Some(Ok(browse_core::TabArg::Id(tab))) => Some(tab),
                Some(Ok(browse_core::TabArg::Chosen(name))) => match relay.resolve_chosen_tab(&name) {
                    Ok(tab) => Some(tab),
                    Err(error) => return finish(json_response(StatusCode::NOT_FOUND, &json!({ "error": format!("{error:#}") }))),
                },
                Some(Err(error)) => {
                    return finish(json_response(StatusCode::BAD_REQUEST, &json!({ "error": format!("{error:#}"), "code": "invalid-request" })));
                }
            };
            match relay.show_handoff_tab(tab).await {
                Ok(shown) => json_response(StatusCode::OK, &shown),
                Err((status, error)) => json_response(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST), &json!({ "error": error })),
            }
        }
        ("POST", "/shutdown") => {
            relay.stop();
            json_response(StatusCode::OK, &json!({ "stopping": true }))
        }
        // An error envelope without a code, which the TypeScript client (cli/src/relay/client.ts) passes on as the
        // tool's error text as is.
        (_, path) if legacy_route(path) => json_response(StatusCode::GONE, &json!({ "error": LEGACY_CLIENT })),
        _ => json_response(StatusCode::NOT_FOUND, &json!({ "error": "Not found", "code": "not-found" })),
    })
}

/// What a client of the TypeScript browse (0.0.17 and earlier) gets from this relay: an MCP server OpenCode started
/// before the update keeps running the old build until it is restarted.
pub const LEGACY_CLIENT: &str = "browse was updated to a new version, but this browse MCP server is the old one still running, so it can't use the browser until it restarts. If you are running in OpenCode, reconnect it yourself and retry: run `opencode api post /api/experimental/mcp/browse/disconnect`, then `opencode api post /api/experimental/mcp/browse/connect`, from this project's directory (use opencode-browser instead of browse if that is the server's name in the config); if that fails, tell the user to restart OpenCode. In any other app, tell the user browse was updated and how to restart it there: in Claude Code, run /mcp, pick browse and choose Reconnect; in Codex, quit and start codex again (it starts MCP servers with each session); in Cursor, turn browse off and on under Settings > MCP; anywhere else, restart the browse MCP server or the app. The new version's tools replace these after the restart.";

/// The TypeScript relay's HTTP API (cli/src/http-api.ts) and its CDP WebSocket (/devtools/browser/<id>), which this
/// relay doesn't serve.
fn legacy_route(path: &str) -> bool {
    ["/v1/", "/cli/", "/network/", "/recording/", "/auth/", "/devtools/", "/json/"].iter().any(|prefix| path.starts_with(prefix))
        || matches!(path, "/json" | "/tabs/cleanup" | "/settings")
}

fn upgrade_extension(relay: Arc<Relay>, peer: SocketAddr, request: &mut Request<Incoming>) -> Response<Full<Bytes>> {
    let origin = header(request, "origin").map(str::to_string);
    if let Err(error) = crate::origins::validate_extension_origin(origin.as_deref(), &relay.origins) {
        rlog!("extension.rejected", reason = error, origin = origin);
        return json_response(StatusCode::FORBIDDEN, &json!({ "error": error }));
    }
    let websocket = header(request, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(key) = header(request, "sec-websocket-key").filter(|_| websocket).map(|k| derive_accept_key(k.as_bytes())) else {
        return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "Expected a WebSocket upgrade" }));
    };
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let Ok(upgraded) = upgrade.await else { return };
        let config = WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
        let ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config)).await;
        crate::handshake::run(relay, ws, peer, origin).await;
    });
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert("connection", HeaderValue::from_static("Upgrade"));
    headers.insert("sec-websocket-accept", HeaderValue::from_str(&key).expect("base64 is a valid header"));
    response
}

/// What a call claims about its OpenCode session (OpenCode-Browser-Session). Absent and present-but-invalid are
/// different states: the MCP proxy drops an invalid `_meta` session before it reaches the relay (absent, the legacy
/// path), but a caller that sends the header directly and gets it wrong is refused by lease mutations rather than
/// silently downgraded to the explicit-`owner` path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SessionClaim {
    #[default]
    Absent,
    Valid(String),
    Invalid,
}

impl SessionClaim {
    /// Classifies a raw session argument (a direct caller's value): valid, present-but-invalid, or absent.
    pub(crate) fn from_raw(raw: Option<String>) -> Self {
        match raw {
            None => Self::Absent,
            Some(value) if browse_core::valid_session_id(&value) => Self::Valid(value),
            Some(_) => Self::Invalid,
        }
    }

    /// Classifies an HTTP header value while preserving presence. Only a missing header is `Absent`; a present
    /// value that `HeaderValue::to_str` cannot read (for example obs-text bytes such as `0xff`) is `Invalid`, so
    /// it cannot disappear into the legacy explicit-owner path.
    fn from_header_value(value: Option<&HeaderValue>) -> Self {
        match value {
            None => Self::Absent,
            Some(value) => match value.to_str() {
                Ok(value) => Self::from_raw(Some(value.to_string())),
                Err(_) => Self::Invalid,
            },
        }
    }
}

/// `text` with the calling session's id scrubbed, for log lines: a session is lease-owner data, never log data.
fn scrub_session(text: &str, claim: &SessionClaim) -> String {
    match claim {
        SessionClaim::Valid(session) => text.replace(session, "[session]"),
        _ => text.to_string(),
    }
}

tokio::task_local! {
    /// The relay running the call, for the relay's own tools.
    pub static RELAY: Arc<Relay>;
    /// The running call's id: the tabs it uses are noted under it, and it never stops itself.
    pub static CALL: u64;
    /// The running call's tool name.
    pub static TOOL: String;
    /// The process that made the running call (OpenCode-Browser-Client-Pid).
    pub static CLIENT: Option<u32>;
    /// The OpenCode session claim of the running call (OpenCode-Browser-Session). The lease tool reads it as the
    /// effective owner, like `RELAY` (dispatch reads the same claim directly for lease enforcement, before the
    /// call starts); it is not part of `ToolContext`, so a call made outside the relay (a test's own context, the
    /// CLI) simply has no session.
    pub static SESSION: SessionClaim;
}

/// Runs one tool call. The tabs it uses (named in its arguments, or opened by it) count as busy until it ends, and
/// their news comes back as warnings.
pub async fn call_tool(relay: &Arc<Relay>, request: ToolCallRequest, client_pid: Option<u32>) -> Result<ToolOutput, (StatusCode, String)> {
    call_tool_keyed(relay, request, client_pid, None).await
}

/// Rewrites `tab` (and every entry of `tabs`) from a caller-chosen id like `work-mail` to the relay's numeric id, and
/// says which chosen id `tab` named. A numeric id sent as a string (some MCP clients do that) becomes the number.
/// Arguments every tool shares pass through here once.
fn resolve_tab_arguments(relay: &Arc<Relay>, arguments: &mut Value) -> Result<Option<String>, String> {
    let Some(map) = arguments.as_object_mut() else { return Ok(None) };
    let mut chosen = None;
    if let Some(value) = map.get_mut("tab").filter(|value| !value.is_null()) {
        match browse_core::tab_argument(value).map_err(|error| format!("{error:#}"))? {
            browse_core::TabArg::Id(tab) => *value = json!(tab),
            browse_core::TabArg::Chosen(name) => {
                let tab = relay.resolve_chosen_tab(&name).map_err(|error| format!("{error:#}"))?;
                *value = json!(tab);
                chosen = Some(name);
            }
        }
    }
    if let Some(Value::Array(list)) = map.get_mut("tabs") {
        for value in list.iter_mut().filter(|value| !value.is_null()) {
            match browse_core::tab_argument(value).map_err(|error| format!("{error:#}"))? {
                browse_core::TabArg::Id(tab) => *value = json!(tab),
                browse_core::TabArg::Chosen(name) => {
                    let tab = relay.resolve_chosen_tab(&name).map_err(|error| format!("{error:#}"))?;
                    *value = json!(tab);
                }
            }
        }
    }
    Ok(chosen)
}

/// [call_tool], with the caller's key for the call (CALL_HEADER) so POST /tools/cancel can stop it.
pub async fn call_tool_keyed(
    relay: &Arc<Relay>,
    request: ToolCallRequest,
    client_pid: Option<u32>,
    key: Option<String>,
) -> Result<ToolOutput, (StatusCode, String)> {
    call_tool_with_session(relay, request, client_pid, key, SessionClaim::Absent).await
}

/// [call_tool_keyed], with the caller's OpenCode session claim (SESSION_HEADER; see the `SESSION` task-local and
/// `SessionClaim`). `Absent` is truly no session header (the CLI, `call_tool_keyed`); `Invalid` is a present but
/// unreadable/invalid header, which lease mutations refuse instead of falling back to an explicit `owner`.
pub async fn call_tool_with_session(
    relay: &Arc<Relay>,
    request: ToolCallRequest,
    client_pid: Option<u32>,
    key: Option<String>,
    session: SessionClaim,
) -> Result<ToolOutput, (StatusCode, String)> {
    let logged_session = session.clone();
    // Vault audit emitter for this call (P5-10 wiring): hunt/imprint correlation captured once from
    // the arguments (before they move into the call task); the Raptor's recorded provenance fills
    // them when the arguments don't carry them, and a fill's own audit sink adds the jti hash.
    let audit_hunt_id = audit_arg_id(&request.arguments, "hunt_id", "huntId");
    let audit_imprint_id = audit_arg_id(&request.arguments, "imprint_id", "imprintId");
    let audit_tool_name = request.name.clone();
    let emit_vault = |tab: Option<i64>, event: rowser_vault::VaultAuditEvent, reason: Option<rowser_vault::VaultAuditReason>, jti_hash: Option<&str>| {
        emit_vault_audit(
            relay,
            &audit_tool_name,
            tab,
            &logged_session,
            &crate::log::VaultAuditContext { hunt_id: audit_hunt_id.as_deref(), imprint_id: audit_imprint_id.as_deref(), jti_hash, ..Default::default() },
            event,
            reason,
        );
    };
    let tool = relay.tools.read().unwrap_or_else(|poisoned| poisoned.into_inner()).iter().find(|t| t.spec().name == request.name).cloned();
    let Some(tool) = tool else {
        emit_vault(
            request.arguments.get("tab").and_then(Value::as_i64),
            rowser_vault::VaultAuditEvent::FillRefused,
            Some(rowser_vault::VaultAuditReason::CapabilityRefused),
            None,
        );
        return Err((StatusCode::NOT_FOUND, format!("Unknown tool: {}", request.name)));
    };
    relay.note_activity();
    let context = ToolContext { browser: Arc::new(RelayBrowser(relay.clone())), file_roots: relay.file_roots.clone() };
    let id = relay.next_call.fetch_add(1, Ordering::SeqCst);
    let mut arguments = if request.arguments.is_null() { json!({}) } else { request.arguments };
    // `tab` takes a numeric id or a chosen id (`work-mail`); tools below this line see the numeric one.
    let chosen = match resolve_tab_arguments(relay, &mut arguments) {
        Ok(chosen) => chosen,
        Err(message) => {
            emit_vault(
                arguments.get("tab").and_then(Value::as_i64),
                rowser_vault::VaultAuditEvent::FillRefused,
                Some(rowser_vault::VaultAuditReason::InvalidRequest),
                None,
            );
            let error = ToolError::new("INVALID_ARGS", message).next_action("Pass a numeric tab id or a chosen id from tabs list/new.").layer("relay");
            return Ok(ToolOutput::error_typed(&error));
        }
    };
    // Opt-in lease enforcement (`OPENCODE_BROWSER_LEASE_ENFORCE`, default off): a gated write tool on a tab the
    // caller does not lease is refused here, before the call is marked busy or any page work starts. The
    // refusal may name the holder to the caller (as a lease acquire refusal does); the log line stays generic.
    if let Some(tab_id) = arguments.get("tab").and_then(Value::as_i64) {
        let explicit_owner = arguments.get("owner").and_then(Value::as_str).map(str::trim).filter(|owner| !owner.is_empty()).map(str::to_string);
        if let Some(message) = crate::tools::lease_call_refusal(relay, &request.name, tab_id, &session, explicit_owner) {
            rlog!("tool.error", tool = request.name.clone(), tabId = tab_id, ms = 0, error = "lease refused");
            emit_vault(Some(tab_id), rowser_vault::VaultAuditEvent::FillRefused, Some(rowser_vault::VaultAuditReason::CapabilityRefused), None);
            let malformed = message.contains("invalid session header") || message.contains("owner must match");
            let (code, next_action) = if malformed {
                ("INVALID_ARGS", "Pass a valid session header and an owner that matches it, then retry.")
            } else {
                ("TAB_LEASED", "Wait for the lease to expire or ask its holder to release it, then retry.")
            };
            let error = ToolError::new(code, message).next_action(next_action).tab(tab_id).layer("relay");
            return Ok(ToolOutput::error_typed(&error));
        }
        // A human lease on the tab pauses the agent: every page-driving tool is refused here,
        // before the call is marked busy or any CDP command reaches the browser. The human's
        // own stream input and the in-tab card use the ungated raw driver, not this dispatch.
        if let Some(message) = crate::human_control::agent_pause_refusal(relay, &request.name, tab_id) {
            rlog!("tool.error", tool = request.name.clone(), tabId = tab_id, ms = 0, error = "paused for human");
            emit_vault(Some(tab_id), rowser_vault::VaultAuditEvent::FillRefused, Some(rowser_vault::VaultAuditReason::CapabilityRefused), None);
            let error = ToolError::new("TAB_HUMAN_CONTROL", message)
                .next_action("Wait for the user to finish, or use handoff to ask them, then retry.")
                .tab(tab_id)
                .layer("relay");
            return Ok(ToolOutput::error_typed(&error));
        }
    }
    if let Some(chosen) = &chosen {
        let tab = arguments["tab"].as_i64().unwrap_or_default();
        // A second call on a chosen-id tab gets a clear error instead of interleaving with the one running there.
        // A capture or recording is background work, not a call, so it doesn't refuse calls by the chosen id.
        let busy = {
            let mut st = relay.st();
            let busy = st.tab_call_busy(tab) || st.chosen_reserved(chosen);
            if !busy {
                st.calls.chosen.insert(id, tab);
            }
            busy
        };
        if busy {
            emit_vault(
                arguments.get("tab").and_then(Value::as_i64),
                rowser_vault::VaultAuditEvent::FillRefused,
                Some(rowser_vault::VaultAuditReason::CapabilityRefused),
                None,
            );
            let message = format!("{chosen} is busy: another call is running in that tab. Wait for it to finish, then try again.");
            let error = ToolError::new("TAB_BUSY", message)
                .retryable(1_000)
                .next_action("Wait for the call in that tab to finish, then try again.")
                .tab(tab)
                .layer("relay");
            return Ok(ToolOutput::error_typed(&error));
        }
    }
    let tab = arguments.get("tab").and_then(Value::as_i64);
    let name = request.name.clone();
    let started = Instant::now();
    relay.inflight.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(id, InFlight { tool: name.clone(), tab, since: started });
    let declares_output = tool.spec().output_schema.is_some();
    let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
    // Facts of every fill made by this call (the fill itself, or each one an `execute` ran): the sink
    // is scoped around the tool task so inner calls in the same task report here too.
    let fill_audit = browse_core::secrets::FillAuditSink::new();
    let task = tokio::spawn(RELAY.scope(
        relay.clone(),
        CALL.scope(
            id,
            TOOL.scope(
                name.clone(),
                CLIENT.scope(
                    client_pid,
                    SESSION.scope(
                        session,
                        browse_core::secrets::FILL_AUDIT.scope(fill_audit.clone(), async move {
                            let Ok(()) = start_rx.await else { anyhow::bail!("call cancelled before start") };
                            tool.call(context, arguments).await
                        }),
                    ),
                ),
            ),
        ),
    ));
    let abort = task.abort_handle();
    relay.call_started(id, abort.clone(), client_pid, key);
    let _ = start_tx.send(());

    /// If Hyper drops this route future (e.g. client TCP disconnect) before the tool completes, abort the spawned tool
    /// task immediately and release its call/inflight entries instead of waiting for `sweep_clients`.
    struct CallAbortGuard {
        relay: Arc<Relay>,
        id: u64,
        abort: tokio::task::AbortHandle,
        armed: bool,
    }
    impl Drop for CallAbortGuard {
        fn drop(&mut self) {
            if self.armed {
                self.abort.abort();
                self.relay.st().calls.stopped.remove(&self.id);
                let _ = self.relay.call_finished(self.id);
                self.relay.inflight.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&self.id);
            }
        }
    }
    let mut call_guard = CallAbortGuard { relay: relay.clone(), id, abort, armed: true };
    let outcome = task.await;
    call_guard.armed = false;
    let stopped = relay.st().calls.stopped.remove(&id);
    let used = relay.call_finished(id);
    relay.inflight.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&id);
    let ms = started.elapsed().as_millis() as u64;
    let mut output = match outcome {
        Ok(Ok(output)) => normalize_tool_output(relay, &name, tab, output),
        Ok(Err(error)) => {
            // A Page.navigate abort and an allowlist stop race each other: give the stop a moment to be recorded so
            // the abort can be reported as the allowlist refusal it came from, instead of a bare ERR_ABORTED.
            if tab.is_some() && is_abort_error(&error) {
                tokio::time::sleep(crate::tabs::ALLOWLIST_STOP_GRACE).await;
            }
            error_output(relay, &name, tab, &error)
        }
        Err(join) if join.is_cancelled() => {
            rlog!("tool.stopped", tool = name.clone(), tabId = tab, ms = ms, reason = stopped.clone());
            let message = stopped.unwrap_or_else(|| "The call was stopped.".into());
            let code = if message.to_ascii_lowercase().contains("cancel") {
                "CALL_CANCELLED"
            } else if message.to_ascii_lowercase().contains("user took") {
                "CALL_STOPPED_BY_USER"
            } else {
                "CALL_STOPPED"
            };
            let mut error = ToolError::new(code, message)
                .next_action("Check the tab and ask the user if needed, then retry only if the work is still needed.")
                .layer("relay");
            if let Some(tab) = tab {
                error = error.tab(tab);
            }
            ToolOutput::error_typed(&error)
        }
        Err(join) => {
            rlog!("tool.panicked", tool = name.clone(), tabId = tab, ms = ms, error = scrub_session(&join.to_string(), &logged_session));
            let message = format!("The tool failed: {join}");
            let mut error = ToolError::new("TOOL_INTERNAL_ERROR", message)
                .next_action("Retry once; if it keeps happening, report the bug with the tool name and arguments.")
                .layer("relay");
            if let Some(tab) = tab {
                error = error.tab(tab);
            }
            ToolOutput::error_typed(&error)
        }
    };
    // Every fill fact the call collected (empty for tools that fill nothing).
    let fill_facts = fill_audit.take();
    // Values filled by fill_secret into this call's tab (named in its arguments, or used by it) are scrubbed from
    // the result and its log line alike: the registry is per-tab, so another tab's output is untouched.
    let mut registry_found: Option<Arc<SecretRegistry>> = None;
    for candidate in tab.into_iter().chain(used.iter().copied()) {
        if registry_found.is_some() {
            break;
        }
        registry_found = tab_secret_registry(relay, candidate).await;
    }
    if let Some(registry) = &registry_found {
        scrub_output(registry, &mut output);
    }
    // T-LEAK-01: `tabs`/`status` render every tab's URL and title, including tabs this call did not touch,
    // and only the call's own tab registry was scrubbed above. A page can write a filled value into its
    // own URL (a GET form, `history.replaceState`), so a listing is scrubbed with every tab's registry.
    // Per-tab tools keep their per-tab scope (a filled value echoed by another tab's page still shows
    // there -- the documented residual); only these whole-listing tools widen the scrub.
    if matches!(name.as_str(), "tabs" | "status") {
        // Scrubbed with each listed tab's own registry in turn (no merged copy of every value, and no
        // cross-tab quota coupling a 64-entry per-tab registry onto the whole listing).
        let listed: Vec<i64> = {
            let st = relay.st();
            let mut tabs: Vec<i64> = st.tabs.keys().copied().collect();
            tabs.sort_unstable();
            tabs
        };
        for candidate in listed {
            if let Some(registry) = tab_secret_registry(relay, candidate).await {
                scrub_output(&registry, &mut output);
            }
        }
    }
    // P5-10 wiring: one closed audit line per vault fill outcome, success or refusal alike. The
    // reason and jti hash come from the fill's own audit facts (decided at the refusal point), never
    // from the error text; an `execute` audits each inner fill it ran.
    if is_vault_fill_tool(&name) {
        let fact = fill_facts.last();
        let jti_hash = fact.and_then(|fact| fact.jti_hash.as_deref());
        if output.is_error {
            let reason = fact.and_then(|fact| fact.reason).unwrap_or(rowser_vault::VaultAuditReason::InvalidRequest);
            emit_vault(tab, rowser_vault::VaultAuditEvent::FillRefused, Some(reason), jti_hash);
        } else {
            emit_vault(tab, rowser_vault::VaultAuditEvent::FillSucceeded, None, jti_hash);
        }
    } else if name == "execute" {
        for fact in &fill_facts {
            let event = if fact.reason.is_some() { rowser_vault::VaultAuditEvent::FillRefused } else { rowser_vault::VaultAuditEvent::FillSucceeded };
            emit_vault(fact.tab.or(tab), event, fact.reason, fact.jti_hash.as_deref());
        }
    }
    if output.is_error {
        let text: String =
            output.content.iter().filter_map(|c| if let Content::Text { text } = c { Some(text.as_str()) } else { None }).collect::<Vec<_>>().join(" ");
        // A handoff the user didn't finish (timeout, closed, cancelled) is an outcome, not a failure.
        let outcome = matches!(name.as_str(), "handoff" | "demonstrate")
            .then(|| serde_json::from_str::<Value>(&text).ok())
            .flatten()
            .and_then(|v| v["outcome"].as_str().map(str::to_string));
        match outcome {
            Some(outcome) => rlog!("tool.outcome", tool = name.clone(), tabId = tab, ms = ms, outcome = outcome),
            // A lease refusal names its holder in the caller's answer (owner by design) but never in the log: the
            // holder may be a session id, and either session's id stays out of loggable text. Other tools' errors
            // are logged with the calling session scrubbed.
            None if name == "lease" => rlog!("tool.error", tool = name.clone(), tabId = tab, ms = ms, error = "lease refused"),
            None => rlog!(
                "tool.error",
                tool = name.clone(),
                tabId = tab,
                ms = ms,
                error = scrub_session(&text, &logged_session).chars().take(500).collect::<String>()
            ),
        }
    } else if ms >= 20_000 {
        rlog!("tool.slow", tool = name.clone(), tabId = tab, ms = ms);
    }
    let size: usize = output
        .content
        .iter()
        .map(|c| match c {
            Content::Text { text } => text.len(),
            Content::Image { data, .. } => data.len(),
        })
        .sum();
    if size >= LARGE_OUTPUT {
        release_memory_soon();
    }
    let warnings: Vec<String> = {
        let mut st = relay.st();
        let mut warnings = Vec::new();
        for tab in &used {
            if let Some(entry) = st.tabs.get_mut(tab) {
                warnings.append(&mut entry.warnings);
            }
        }
        warnings
    };
    let mut warnings = warnings;
    if let Some(registry) = &registry_found {
        for warning in &mut warnings {
            *warning = registry.redact_text(warning);
        }
    }
    for warning in &warnings {
        rlog!("tool.warning", tool = name.clone(), tabId = tab, warning = scrub_session(warning, &logged_session).chars().take(500).collect::<String>());
    }
    if declares_output {
        structure(&mut output);
    }
    add_warnings(&mut output, warnings);
    Ok(output)
}

/// Converts a tool's `anyhow::Error` into a structured MCP error output. A typed [`ToolError`] in the chain keeps
/// its code and metadata; anything else is classified into a fallback envelope while preserving the human text.
pub(crate) fn error_output(relay: &Relay, name: &str, tab: Option<i64>, error: &anyhow::Error) -> ToolOutput {
    let human = format!("{error:#}");
    // The allowlist stop that made the relay cancel this navigation is kept for a moment: when the CDP abort
    // reached us first, this reports the refusal the agent actually hit instead of a generic ERR_ABORTED.
    if let Some(tab_id) = tab
        && is_abort_error(error)
        && let Some(warning) = relay.take_allowlist_stop(tab_id, crate::tabs::ALLOWLIST_STOP_WINDOW)
    {
        let typed = ToolError::new("NAV_ALLOWLIST_REFUSED", warning.clone())
            .next_action("Open a new tab with allowedOrigins that includes the destination, or ask the user before going elsewhere.")
            .layer("relay")
            .tab(tab_id)
            .tool(name);
        relay.note_error_code(&typed.code);
        return ToolOutput::error_typed_with(&typed, warning);
    }
    if let Some(typed) = error.downcast_ref::<ToolError>() {
        let mut typed = typed.clone();
        if typed.tab.is_none() {
            typed.tab = tab;
        }
        if typed.tool.is_none() {
            typed.tool = Some(name.to_string());
        }
        relay.note_error_code(&typed.code);
        return if human.trim() == typed.message.trim() { ToolOutput::error_typed(&typed) } else { ToolOutput::error_typed_with(&typed, human) };
    }
    let mut typed = ToolError::classify(&human).tool(name);
    if let Some(tab) = tab {
        typed = typed.tab(tab);
    }
    relay.note_error_code(&typed.code);
    ToolOutput::error_typed_with(&typed, human)
}

/// Whether the error is a navigation that Chrome aborted (the shape an allowlist stop leaves behind).
fn is_abort_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| match cause.downcast_ref::<browse_core::DriverError>() {
        Some(browse_core::DriverError::Navigation(navigation)) => matches!(navigation.kind, browse_core::NavigationErrorKind::Aborted),
        _ => cause.to_string().to_ascii_lowercase().contains("aborted"),
    })
}

/// Ensures every plain tool error carries the parseable `{"error":{...}}` envelope while leaving handoff and
/// demonstrate outcome JSON (non-continued outcomes are structured results, not failures) untouched.
fn normalize_tool_output(relay: &Relay, name: &str, tab: Option<i64>, output: ToolOutput) -> ToolOutput {
    if !output.is_error || output.has_error_envelope() {
        return output;
    }
    let text: String = output
        .content
        .iter()
        .filter_map(|content| match content {
            Content::Text { text } => Some(text.as_str()),
            Content::Image { .. } => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let outcome =
        matches!(name, "handoff" | "demonstrate") && serde_json::from_str::<Value>(&text).ok().and_then(|value| value.get("outcome").cloned()).is_some();
    if outcome {
        return output;
    }
    let mut typed = ToolError::classify(&text).tool(name);
    if let Some(tab) = tab {
        typed = typed.tab(tab);
    }
    relay.note_error_code(&typed.code);
    ToolOutput::error_typed_with(&typed, text)
}

/// A tool with an outputSchema returns its JSON object as structured content too: clients that read it (OpenCode's
/// Code Mode) get the object itself instead of text, which a warning appended after it would make unparseable.
fn structure(output: &mut ToolOutput) {
    if output.is_error || output.structured_content.is_some() {
        return;
    }
    let Some(Content::Text { text }) = output.content.first() else { return };
    if let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(text) {
        output.structured_content = Some(value);
    }
}

/// Warnings go after the output as text, and into its structured content when it has some: clients that read that
/// would never see the text.
fn add_warnings(output: &mut ToolOutput, warnings: Vec<String>) {
    if warnings.is_empty() {
        return;
    }
    if let Some(Value::Object(structured)) = output.structured_content.as_mut() {
        structured.insert("warnings".into(), json!(warnings));
    }
    output.content.extend(warnings.into_iter().map(|warning| Content::Text { text: format!("Warning: {warning}") }));
}

/// An output this big (a large eval result, a full-page screenshot) leaves freed memory worth handing back.
const LARGE_OUTPUT: usize = 1024 * 1024;

/// Returns freed memory to the OS shortly, once at a time.
fn release_memory_soon() {
    static RELEASING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if RELEASING.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async {
        // After the response is written and its buffers are gone.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = tokio::task::spawn_blocking(crate::host::release_memory).await;
        RELEASING.store(false, Ordering::SeqCst);
    });
}

/// Calls and handoffs whose own process exited are stopped; every other client's carry on.
pub(crate) async fn sweep_clients(relay: &Arc<Relay>) {
    let dead: Vec<u32> = {
        let mut st = relay.st();
        let mut alive = HashMap::new();
        let mut alive = |pid: u32| *alive.entry(pid).or_insert_with(|| browse_core::sys::process_alive(pid));
        let mut dead: Vec<u32> =
            st.calls.running.values().filter_map(|c| c.pid).chain(st.handoffs.values().filter_map(|h| h.pid)).filter(|pid| !alive(*pid)).collect();
        dead.sort();
        dead.dedup();
        st.calls.clients.retain(|pid| alive(*pid));
        dead
    };
    for pid in dead {
        let message = format!("The client that called this (process {pid}) exited, so it was stopped.");
        let stopped = relay.stop_calls_where(&message, |call| call.pid == Some(pid));
        rlog!("client.gone", pid = pid, calls = stopped);
        relay.finish_client_handoffs(pid);
    }
}

/// The shortest idle time the extension's idleMinutes setting offers: no extension tab is reaped sooner. Keep in
/// step with the options page's list (10 min, 30 min, 1 hour, never; src/status/settings.tsx).
const SHORTEST_IDLE_SETTING: Duration = Duration::from_secs(10 * 60);

/// How long a lent extension tab may stay idle: the browser's pushed `idleMinutes` setting (None for never),
/// falling back to `settings.get` only for older extensions that don't push it in their `settings` event. A browser
/// too old for `settings.get` gets `fallback`; one that isn't connected gets None.
async fn extension_idle_ttl(relay: &Arc<Relay>, link_key: &str, fallback: Option<Duration>) -> Option<Duration> {
    let link = relay.st().link(link_key).filter(|l| l.connected())?;
    if let Some(ttl) = link.idle_ttl() {
        return ttl;
    }
    match relay.ext_link(&link, "settings.get", Value::Null).await {
        Ok(answer) => crate::settings::from_extension(&answer).ok().and_then(|s| crate::settings::idle_ttl(&s)),
        Err(error) if error.to_string().contains("Invalid extension command") => fallback,
        Err(_) => None,
    }
}

/// Tabs the relay itself owns idle cleanup for: directly driven tabs close or release past `direct_ttl`
/// (OPENCODE_BROWSER_IDLE_TAB_TTL_MS, None for never), and lent extension tabs detach back to the user past their
/// browser's `idleMinutes` setting. Agent-opened extension tabs are closed by the extension's own `TabCleanup` alarm,
/// which sees active/audible/pinned/ungrouped state in Chrome.
pub(crate) async fn reap_idle(relay: &Arc<Relay>, direct_ttl: Option<Duration>) {
    let shortest = direct_ttl.map_or(SHORTEST_IDLE_SETTING, |ttl| ttl.min(SHORTEST_IDLE_SETTING));
    let mut ttls: HashMap<String, Option<Duration>> = HashMap::new();
    let mut idle = Vec::new();
    for candidate in relay.idle_candidates().into_iter().filter(|c| c.idle >= shortest) {
        let ttl = if candidate.direct {
            direct_ttl
        } else if let Some(ttl) = ttls.get(&candidate.link_key) {
            *ttl
        } else {
            let ttl = extension_idle_ttl(relay, &candidate.link_key, direct_ttl).await;
            ttls.insert(candidate.link_key.clone(), ttl);
            ttl
        };
        if ttl.is_some_and(|ttl| candidate.idle >= ttl) {
            idle.push((candidate.tab, candidate.owner, candidate.direct));
        }
    }
    for (tab, owner, direct) in idle {
        rlog!("tab.reaped", tabId = tab, owner = owner.name());
        // The scope is captured before the tab goes, so the wipe audit still names the Raptor.
        let (raptor_id, hunt_id, imprint_id) = {
            let st = relay.st();
            let raptor_id =
                st.tabs.get(&tab).and_then(|entry| entry.direct()).and_then(|direct| direct.entry.key.strip_prefix("driver:cdp:").map(str::to_string));
            let provenance = raptor_id.as_deref().and_then(|id| st.raptor_provenance.get(id)).cloned().unwrap_or_default();
            (raptor_id, provenance.hunt_id, provenance.imprint_id)
        };
        if direct {
            let _ = relay.close_or_release_why(tab, "idle").await;
        } else {
            let _ = relay.detach_tab(tab, "idle").await;
        }
        // No session: this sweep is the relay's own, not a caller's.
        clear_and_audit_closed_tab(relay, tab, raptor_id.as_deref(), hunt_id.as_deref(), imprint_id.as_deref(), None).await;
    }
}

/// Keepalive pings, idle tabs and calls whose client exited.
async fn housekeeping(relay: Arc<Relay>) {
    let keepalive = std::env::var("OPENCODE_BROWSER_KEEPALIVE_MS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(20_000);
    let started = Instant::now();
    let (mut last_ping, mut last_reap, mut last_orphans, mut last_memory) = (started, started, started, started);
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        interval.tick().await;
        let now = Instant::now();
        if keepalive > 0 && now - last_ping >= Duration::from_millis(keepalive) {
            last_ping = now;
            let pairings = crate::pairing::read_browser_pairings(&relay.paths);
            let legacy = crate::pairing::legacy_pairing_code(&relay.paths).is_some();
            let revoked: Vec<_> = relay.st().links.iter().filter(|l| !legacy && !pairings.contains_key(&l.key)).cloned().collect();
            for link in revoked {
                rlog!("extension.revoked", browser = link.id.clone());
                link.close(4006, "Pairing revoked: run `pair` and enter the code to pair again");
            }
            let links: Vec<_> = relay.st().links.iter().filter(|l| (l.connected() || l.unresponsive()) && !l.ping_pending()).cloned().collect();
            for link in links {
                let relay = relay.clone();
                tokio::spawn(async move {
                    if link.call("ping", Value::Null, None).await.is_err() && link.unresponsive() {
                        let tabs: std::collections::HashSet<i64> = relay.st().tabs.values().filter(|t| t.link_key == link.key).map(|t| t.id).collect();
                        relay.stop_calls_where(crate::protocol::BROWSER_UNRESPONSIVE, |call| call.tabs.iter().any(|tab| tabs.contains(tab)));
                    }
                });
            }
        }
        if now - last_reap >= Duration::from_secs(60) {
            last_reap = now;
            reap_idle(&relay, relay.idle_tab_ttl).await;
        }
        if now - last_orphans >= Duration::from_secs(5) {
            last_orphans = now;
            sweep_clients(&relay).await;
        }
        // Lease expiry is lazy (every lease op checks first); this sweep is hygiene only.
        let expired = { relay.st().leases.sweep(Instant::now()) };
        if expired > 0 {
            rlog!("lease.expired", count = expired);
        }
        if now - last_memory >= Duration::from_secs(60) {
            last_memory = now;
            release_memory_soon();
            if let Some(bytes) = crate::host::resident_bytes().filter(|b| *b >= 256 * 1024 * 1024) {
                let tabs = relay.st().tabs.len();
                rlog!("relay.memory", rssMb = bytes / (1024 * 1024), tabs = tabs);
            }
        }
    }
}

#[cfg(test)]
mod warning_tests {
    use super::*;

    #[test]
    fn json_objects_become_structured_content() {
        let mut object = ToolOutput::text("{\"tab\": 3, \"url\": \"https://example.com/\"}");
        structure(&mut object);
        assert_eq!(object.structured_content, Some(json!({ "tab": 3, "url": "https://example.com/" })));
        add_warnings(&mut object, vec!["went elsewhere".into()]);
        assert_eq!(object.structured_content.as_ref().unwrap()["warnings"], json!(["went elsewhere"]));
        for text in ["- button \"Go\" [ref=e1]", "[1, 2]", "\"x\""] {
            let mut other = ToolOutput::text(text);
            structure(&mut other);
            assert!(other.structured_content.is_none(), "{text}");
        }
        let mut failed = ToolOutput::error("{\"outcome\": \"timeout\"}");
        structure(&mut failed);
        assert!(failed.structured_content.is_none());
        let mut kept = ToolOutput { structured_content: Some(json!({ "value": 1 })), ..ToolOutput::text("1") };
        structure(&mut kept);
        assert_eq!(kept.structured_content, Some(json!({ "value": 1 })));
    }

    #[test]
    fn session_header_presence_survives_unreadable_values() {
        assert_eq!(SessionClaim::from_header_value(None), SessionClaim::Absent);
        assert_eq!(SessionClaim::from_header_value(Some(&HeaderValue::from_static("ses_alpha"))), SessionClaim::Valid("ses_alpha".to_string()));
        assert_eq!(SessionClaim::from_header_value(Some(&HeaderValue::from_static("bad session"))), SessionClaim::Invalid);
        // Hyper can carry obs-text header bytes, but `HeaderValue::to_str` cannot read them as the session id.
        // Presence must still win over the legacy absent path.
        let unreadable = HeaderValue::from_bytes(&[0xff, 0xfe]).expect("obs-text is a legal header value");
        assert_eq!(SessionClaim::from_header_value(Some(&unreadable)), SessionClaim::Invalid);
    }

    #[test]
    fn warnings_reach_text_and_structured_content() {
        let mut plain = ToolOutput::text("{}");
        add_warnings(&mut plain, vec!["went elsewhere".into()]);
        assert!(matches!(&plain.content[1], Content::Text { text } if text == "Warning: went elsewhere"));
        assert!(plain.structured_content.is_none());

        let mut structured = ToolOutput { structured_content: Some(json!({ "value": 1 })), ..ToolOutput::text("1") };
        add_warnings(&mut structured, vec!["went elsewhere".into()]);
        assert_eq!(structured.structured_content, Some(json!({ "value": 1, "warnings": ["went elsewhere"] })));
        assert_eq!(structured.content.len(), 2);

        let mut quiet = ToolOutput { structured_content: Some(json!({ "value": 1 })), ..ToolOutput::text("1") };
        add_warnings(&mut quiet, Vec::new());
        assert_eq!(quiet.structured_content, Some(json!({ "value": 1 })));
    }
}
