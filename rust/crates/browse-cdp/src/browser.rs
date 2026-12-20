//! Browser-level headless Chromium driver for Rowser Raptors (phase 1 integration).
//!
//! A Raptor is one isolated headless Chromium process driven over the browser-level DevTools WebSocket; its
//! targets are attached as flat CDP sessions and wrapped in `CdpTabDriver`, so every existing tab tool works
//! on a Raptor tab.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use browse_core::{BrowserDriver, BrowserEvent, CloseReason, DriverError, DriverInfo, DriverResult, TabDriver, TabOptions, TargetId};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use zeroize::Zeroizing;

use crate::wire::StreamStats;
use crate::{Cdp, CdpError, CdpEvent, CdpTabDriver};

/// How long Chromium has to print its DevTools URL.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the browser-level WebSocket handshake may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one CDP command may wait for its answer.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest inbound DevTools WebSocket message accepted (and largest single frame). 128 MiB keeps whole-page
/// screenshots, tiled captures (capped at 16 megapixels in `raster`) and large AX trees working, at a quarter of
/// the old 512 MiB: one misbehaving page can no longer make the reader allocate half a gigabyte per message.
/// A message over the cap is a tungstenite read error: the connection finishes and in-flight commands fail typed.
pub const WS_MAX_MESSAGE_SIZE: usize = 128 << 20;
/// Capacity of the browser-level `CdpEvent` broadcast ring. Events carry a cloned `params: Value`, and screencast
/// frames ride the same ring as ~100 KiB base64 strings, so the old 8192 could retain hundreds of megabytes for a
/// lagging subscriber. 512 bounds that retention (512 small control events, or ~8 s of screencast at 60 fps) while
/// leaving every pump a wide lag margin; lagging pumps count `Lagged` in `StreamStats` and keep going.
pub const WS_EVENT_CAPACITY: usize = 512;
/// Capacity of one Raptor tab's forwarded `CdpEvent` hub (same payload reasoning as [`WS_EVENT_CAPACITY`]).
pub const TAB_EVENT_CAPACITY: usize = 512;
/// Capacity of the browser-level `BrowserEvent` broadcast (small target lifecycle events only).
pub const BROWSER_EVENT_CAPACITY: usize = 256;
/// Capacity of the DevTools WebSocket writer queue. Commands enqueue here and wait for room (backpressure, never
/// unbounded growth behind a socket Chrome stopped reading); the wait is bounded by `OUTBOUND_ENQUEUE_TIMEOUT`
/// and fails the command with a typed `Timeout` instead of dropping it silently. 64 leaves ample room for the
/// concurrent command bursts a multi-tab Raptor issues (page setup alone sends four together).
pub const OUTBOUND_QUEUE_CAPACITY: usize = 64;
/// How long a command may wait for room in the bounded writer queue before it fails typed.
const OUTBOUND_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(5);
/// The viewport a Raptor starts with when the Flank names none.
const DEFAULT_VIEWPORT: (u32, u32) = (1280, 720);
/// The test/container Chromium, checked before the common install locations.
const CONTAINER_CHROME: &str = "/tmp/opencode/chrome/chrome-linux64/chrome";
/// Executable names searched on `PATH`, in order.
const COMMON_CHROME: [&str; 4] = ["google-chrome", "chromium", "chromium-browser", "chrome"];
/// Where Chromium leaves its DevTools endpoint on stderr.
const DEVTOOLS_PREFIX: &str = "DevTools listening on ";

/// Credentials for an authenticating proxy (`407`/CONNECT auth), answered inside the Raptor driver via
/// `Fetch.continueWithAuth`. Both halves are zeroized on drop and never print: `Debug` is redacted, and the
/// values only ever leave through the CDP `Fetch` response to this Raptor's own Chrome (never argv, URLs,
/// tool output or errors). Callers resolve them from a secret resolver (see `browse-relay` `flank.proxyRef`);
/// inline credentials in tool arguments are refused there.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl ProxyAuth {
    /// Builds proxy credentials from already-resolved plaintext (the caller zeroizes its source copy).
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self { username: Zeroizing::new(username.into()), password: Zeroizing::new(password.into()) }
    }

    pub(crate) fn username(&self) -> &str {
        &self.username
    }

    pub(crate) fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyAuth([redacted])")
    }
}

/// Per-Raptor network/identity isolation (Flank). All fields are optional; defaults are the host profile.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlankConfig {
    /// `http://host:port`, `https://host:port` or `socks5://host:port` for the browser's `--proxy-server`.
    /// Must not carry userinfo: proxy credentials ride [`FlankConfig::proxy_auth`], never the URL.
    pub proxy: Option<String>,
    /// Credentials answering this proxy's `407` challenges, when it authenticates. Only meaningful with
    /// `proxy`; resolved by the relay from `flank.proxyRef`, never accepted inline.
    pub proxy_auth: Option<ProxyAuth>,
    /// Chrome `--proxy-bypass-list` (semicolon separated).
    pub proxy_bypass: Option<String>,
    /// IANA timezone id (`America/Sao_Paulo`) applied with `Emulation.setTimezoneOverride`.
    pub timezone: Option<String>,
    /// Locale (`pt-BR`) applied with `Emulation.setLocaleOverride` and `--lang`.
    pub locale: Option<String>,
    /// Viewport `(width, height)` applied with `Emulation.setDeviceMetricsOverride`.
    pub viewport: Option<(u32, u32)>,
    /// User-Agent applied with `Emulation.setUserAgentOverride`.
    pub user_agent: Option<String>,
    /// Geolocation this Raptor reports; granted inside the Raptor's own process, never the user's browser.
    pub geolocation: Option<FlankGeolocation>,
    /// Optional explicit Chromium/Chrome executable; otherwise `OPENCODE_BROWSER_CHROME`, then common paths.
    pub executable: Option<PathBuf>,
}

/// The coordinates one Raptor reports through `navigator.geolocation` (Flank).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlankGeolocation {
    /// Latitude in degrees, `-90..=90`.
    pub latitude: f64,
    /// Longitude in degrees, `-180..=180`.
    pub longitude: f64,
    /// Accuracy in meters, `>= 0`.
    pub accuracy: f64,
}

/// The stable code every Raptor launch failure carries: no real isolated browser (its own headless process and
/// profile) could be created. The Raptor tools never fall back to the user's profile or extension.
pub const ISOLATED_CONTEXT_NOT_AVAILABLE: &str = "isolated_context_not_available";

/// A Raptor launch failed before it could produce an isolated browser. Display always starts with
/// [`ISOLATED_CONTEXT_NOT_AVAILABLE`]; proxy values and URL userinfo are redacted from the detail.
#[derive(Debug)]
pub struct IsolatedContextUnavailable {
    detail: String,
}

impl IsolatedContextUnavailable {
    /// A typed launch failure with a human-readable, already redacted detail.
    pub fn new(detail: impl Into<String>) -> Self {
        Self { detail: detail.into() }
    }

    /// The stable machine-readable code (`isolated_context_not_available`).
    pub fn code(&self) -> &'static str {
        ISOLATED_CONTEXT_NOT_AVAILABLE
    }

    /// What failed, with proxy credentials redacted.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for IsolatedContextUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ISOLATED_CONTEXT_NOT_AVAILABLE}: {}", self.detail)
    }
}

impl std::error::Error for IsolatedContextUnavailable {}

/// Launch a fresh isolated headless Chromium process for one Raptor and return its browser driver.
///
/// Isolation is mandatory: every Raptor gets its own `--headless=new` process with a unique temporary
/// `--user-data-dir` (0700) on a loopback-only DevTools socket. There is deliberately no path that opens a tab in
/// the user's browser/profile or loads its extension; when any step fails the process/profile are torn down and
/// the error is a typed [`IsolatedContextUnavailable`].
pub async fn launch_raptor(flank: FlankConfig) -> Result<Arc<dyn BrowserDriver>, IsolatedContextUnavailable> {
    let driver: Arc<dyn BrowserDriver> = launch_raptor_typed(flank).await?;
    Ok(driver)
}

/// Like [`launch_raptor`], but returns the concrete driver so callers
/// (tests, supervisors) can inspect the child process, its profile
/// directory, and the browser-level target list. Additive: existing
/// `launch_raptor` callers are unaffected.
pub async fn launch_raptor_typed(flank: FlankConfig) -> Result<Arc<RaptorDriver>, IsolatedContextUnavailable> {
    let executable = resolve_executable(&flank).map_err(|error| unavailable(&flank, error))?;
    let profile = unique_profile_dir().map_err(|error| unavailable(&flank, format!("creating the Raptor profile: {error}")))?;
    let (width, height) = flank.viewport.unwrap_or(DEFAULT_VIEWPORT);
    let mut command = Command::new(&executable);
    command
        .arg("--headless=new")
        .arg("--remote-debugging-port=0")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-gpu")
        .arg("--disable-dev-shm-usage")
        .arg(format!("--window-size={width},{height}"));
    if let Some(locale) = &flank.locale {
        command.arg(format!("--lang={locale}"));
    }
    if let Some(proxy) = &flank.proxy {
        command.arg(format!("--proxy-server={proxy}"));
    }
    if let Some(bypass) = &flank.proxy_bypass {
        command.arg(format!("--proxy-bypass-list={bypass}"));
    }
    if no_sandbox() {
        command.arg("--no-sandbox");
    }
    command.arg("about:blank").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            remove_profile_blocking(&profile);
            return Err(unavailable(&flank, format!("spawning {}: {error}", executable.display())));
        }
    };
    let mut guard = RaptorGuard { child: Some(child), profile: Some(profile) };
    let stderr = guard.child.as_mut().and_then(|child| child.stderr.take()).ok_or_else(|| unavailable(&flank, "Chromium stderr was not piped"))?;
    let endpoint = read_devtools_url(stderr).await.map_err(|error| unavailable(&flank, error))?;
    if !is_loopback_devtools(&endpoint) {
        return Err(unavailable(&flank, format!("the DevTools endpoint {endpoint} is not loopback; refusing an unauthenticated remote socket")));
    }
    let ws = WsConnection::connect(&endpoint).await.map_err(|error| unavailable(&flank, error))?;
    let (child, profile) = guard.take();
    RaptorDriver::start(ws, child, profile, flank.clone()).await.map_err(|error| unavailable(&flank, error))
}

/// Builds the typed launch failure, redacting the configured proxy and any URL userinfo from `detail`.
fn unavailable(flank: &FlankConfig, detail: impl fmt::Display) -> IsolatedContextUnavailable {
    IsolatedContextUnavailable::new(redact(&detail.to_string(), flank.proxy.as_deref()))
}

/// Removes the configured proxy value and any `scheme://user:password@host` userinfo from an error detail.
fn redact(detail: &str, proxy: Option<&str>) -> String {
    let exact = match proxy.filter(|proxy| !proxy.is_empty()) {
        Some(proxy) => detail.replace(proxy, "<proxy>"),
        None => detail.to_string(),
    };
    exact
        .split_whitespace()
        .map(|token| match token.find("://") {
            Some(scheme) => {
                let start = scheme + 3;
                let authority_end = token[start..].find('/').map(|offset| start + offset).unwrap_or(token.len());
                match token[start..authority_end].rfind('@') {
                    Some(at) if at > 0 => {
                        let cut = start + at;
                        format!("{}<redacted>@{}", &token[..start], &token[cut + 1..])
                    }
                    _ => token.to_string(),
                }
            }
            None => token.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Chromium's DevTools socket has no authentication, so the driver only accepts a loopback endpoint.
fn is_loopback_devtools(endpoint: &str) -> bool {
    let Some(rest) = endpoint.strip_prefix("ws://") else { return false };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = match authority.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((host, _)) => host,
        None => authority.split(':').next().unwrap_or_default(),
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Kills the process and removes its profile unless the launch handed both to the driver.
struct RaptorGuard {
    child: Option<Child>,
    profile: Option<PathBuf>,
}

impl RaptorGuard {
    fn take(&mut self) -> (Child, PathBuf) {
        (self.child.take().expect("child is still guarded"), self.profile.take().expect("profile is still guarded"))
    }
}

impl Drop for RaptorGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        if let Some(profile) = self.profile.take() {
            remove_profile_blocking(&profile);
        }
    }
}

/// `flank.executable`, then `OPENCODE_BROWSER_CHROME`, then the container Chromium, then `PATH`.
fn resolve_executable(flank: &FlankConfig) -> anyhow::Result<PathBuf> {
    if let Some(path) = &flank.executable {
        return require_file(path, "FlankConfig::executable");
    }
    if let Some(path) = std::env::var_os("OPENCODE_BROWSER_CHROME") {
        return require_file(Path::new(&path), "OPENCODE_BROWSER_CHROME");
    }
    let container = Path::new(CONTAINER_CHROME);
    if container.is_file() {
        return Ok(container.to_path_buf());
    }
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        for name in COMMON_CHROME {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!("no Chromium/Chrome executable found: set FlankConfig::executable or OPENCODE_BROWSER_CHROME, or install google-chrome/chromium")
}

fn require_file(path: &Path, source: &str) -> anyhow::Result<PathBuf> {
    if path.is_file() { Ok(path.to_path_buf()) } else { anyhow::bail!("{source} points at {}, which is not a file", path.display()) }
}

/// Chromium refuses to run as root with its sandbox; containers ask for that explicitly too.
fn no_sandbox() -> bool {
    if std::env::var("OPENCODE_BROWSER_CHROME_NO_SANDBOX").is_ok_and(|value| !value.is_empty() && value != "0") {
        return true;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn unique_profile_dir() -> std::io::Result<PathBuf> {
    static NEXT: AtomicI64 = AtomicI64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    for _ in 0..8 {
        let dir = std::env::temp_dir().join(format!("rowse-raptor-{}-{nanos}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                restrict_profile(&dir)?;
                return Ok(dir);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no unique Raptor profile directory could be created"))
}

/// A Raptor profile holds cookies and storage: keep it private to this process.
#[cfg(unix)]
fn restrict_profile(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_profile(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Reads Chromium's stderr until it prints the DevTools endpoint, then keeps draining it so the pipe never fills.
async fn read_devtools_url(stderr: ChildStderr) -> anyhow::Result<String> {
    let mut lines = BufReader::new(stderr).lines();
    let mut tail: Vec<String> = Vec::new();
    let found = tokio::time::timeout(LAUNCH_TIMEOUT, async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(url) = line.strip_prefix(DEVTOOLS_PREFIX) {
                return Some(url.trim().to_string());
            }
            if tail.len() == 20 {
                tail.remove(0);
            }
            tail.push(line);
        }
        None
    })
    .await;
    match found {
        Ok(Some(url)) => {
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            Ok(url)
        }
        Ok(None) => Err(anyhow::anyhow!("Chromium exited before printing its DevTools URL{}", stderr_tail(&tail))),
        Err(_) => Err(anyhow::anyhow!("Chromium printed no DevTools URL within {} s{}", LAUNCH_TIMEOUT.as_secs(), stderr_tail(&tail))),
    }
}

fn stderr_tail(tail: &[String]) -> String {
    if tail.is_empty() { String::new() } else { format!("; stderr: {}", tail.join(" | ")) }
}

type Pending = std::collections::HashMap<i64, oneshot::Sender<Result<Value, CdpError>>>;

/// One DevTools WebSocket: requests matched to answers by id, everything else broadcast as events.
///
/// Backpressure policy: the writer queue is bounded ([`OUTBOUND_QUEUE_CAPACITY`]); a command waits for room up to
/// `OUTBOUND_ENQUEUE_TIMEOUT` and then fails with a typed `Timeout` (its pending oneshot is removed first, so
/// nothing is dropped silently). The reader task never waits on the writer: it only dispatches replies into
/// oneshots and events into the bounded broadcast ring, so a wedged socket cannot stall inbound processing.
struct WsConnection {
    out: mpsc::Sender<Message>,
    pending: Mutex<Pending>,
    next: AtomicI64,
    events: Mutex<Option<broadcast::Sender<CdpEvent>>>,
    closed: AtomicBool,
    reader: Mutex<Option<tokio::task::AbortHandle>>,
    writer: Mutex<Option<tokio::task::AbortHandle>>,
    stats: Arc<StreamStats>,
}

impl WsConnection {
    async fn connect(url: &str) -> anyhow::Result<Arc<WsConnection>> {
        Self::connect_with_limits(url, WS_MAX_MESSAGE_SIZE, WS_EVENT_CAPACITY).await
    }

    /// [`Self::connect`] with explicit inbound limits (tests use small caps to prove oversized/lag handling).
    async fn connect_with_limits(url: &str, max_message_size: usize, event_capacity: usize) -> anyhow::Result<Arc<WsConnection>> {
        let config = WebSocketConfig::default().max_message_size(Some(max_message_size)).max_frame_size(Some(max_message_size));
        let (socket, _) = tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::connect_async_with_config(url, Some(config), true))
            .await
            .map_err(|_| anyhow::anyhow!("connecting to {url} timed out"))?
            .map_err(|error| anyhow::anyhow!("connecting to {url}: {error}"))?;
        let (mut write, mut read) = socket.split();
        let (out, mut rx) = mpsc::channel::<Message>(OUTBOUND_QUEUE_CAPACITY);
        let (events, _) = broadcast::channel(event_capacity);
        let connection = Arc::new(WsConnection {
            out,
            pending: Mutex::new(Pending::new()),
            next: AtomicI64::new(1),
            events: Mutex::new(Some(events)),
            closed: AtomicBool::new(false),
            reader: Mutex::new(None),
            writer: Mutex::new(None),
            stats: Arc::new(StreamStats::default()),
        });
        // Weak, not a strong clone: the writer must not keep the connection alive by itself (that would be a
        // reference cycle through the outbound sender). It only needs `finish` when the socket write side dies.
        let writer_connection = Arc::downgrade(&connection);
        let writer_task = tokio::spawn(async move {
            while let Some(message) = rx.recv().await {
                let close = matches!(message, Message::Close(_));
                if write.send(message).await.is_err() || close {
                    break;
                }
            }
            let _ = write.close().await;
            if let Some(connection) = writer_connection.upgrade() {
                connection.finish();
            }
        });
        *connection.writer.lock().unwrap() = Some(writer_task.abort_handle());
        let reader = connection.clone();
        let task = tokio::spawn(async move {
            while let Some(message) = read.next().await {
                let message = match message {
                    Ok(message) => message,
                    Err(_) => {
                        // Includes tungstenite rejecting a message/frame over the configured cap: count it, then
                        // finish below so every in-flight command fails typed instead of hanging.
                        reader.stats.ws_read_errors.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                };
                let value = match message {
                    // tungstenite's `Utf8Bytes` borrows as `&str`: parse in place without copying the
                    // whole message into a new `String`.
                    Message::Text(text) => serde_json::from_str::<Value>(text.as_str()).ok(),
                    // Bytes are valid UTF-8 JSON for CDP; parse the slice directly instead of
                    // allocating a lossy `String` copy.
                    Message::Binary(bytes) => serde_json::from_slice::<Value>(&bytes).ok(),
                    Message::Close(_) => break,
                    _ => continue,
                };
                let Some(value) = value else { continue };
                reader.dispatch(value);
            }
            reader.finish();
        });
        *connection.reader.lock().unwrap() = Some(task.abort_handle());
        Ok(connection)
    }

    fn stats(&self) -> Arc<StreamStats> {
        self.stats.clone()
    }

    fn dispatch(&self, mut value: Value) {
        if let Some(id) = value.get("id").and_then(Value::as_i64) {
            let Some(tx) = self.pending.lock().unwrap().remove(&id) else { return };
            let result = match value.get("error") {
                Some(error) => Err(CdpError::Protocol(error.get("message").and_then(Value::as_str).unwrap_or("protocol error").to_string())),
                // Consume the owned reply instead of cloning the (possibly huge) result tree.
                None => Ok(value.get_mut("result").map(Value::take).unwrap_or(Value::Null)),
            };
            let _ = tx.send(result);
            return;
        }
        let method = match value.get_mut("method") {
            Some(Value::String(method)) => std::mem::take(method),
            _ => return,
        };
        let params = value.get_mut("params").map(Value::take).unwrap_or(Value::Null);
        let session_id = match value.get_mut("sessionId") {
            Some(Value::String(session)) => Some(std::mem::take(session)),
            _ => None,
        };
        let event = CdpEvent { method, params, session_id };
        if let Some(sender) = self.events.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).as_ref() {
            self.stats.events_dispatched.fetch_add(1, Ordering::Relaxed);
            let _ = sender.send(event);
        }
    }

    /// The socket closed: every request in flight fails, and event subscribers see the stream end.
    fn finish(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let pending: Vec<_> = self.pending.lock().unwrap().drain().collect();
        for (_, tx) in pending {
            let _ = tx.send(Err(CdpError::Disconnected));
        }
        self.events.lock().unwrap().take();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        match self.events.lock().unwrap().as_ref() {
            Some(sender) => sender.subscribe(),
            None => broadcast::channel(1).1,
        }
    }

    async fn send(&self, method: &str, params: Value, session: Option<&str>) -> Result<Value, CdpError> {
        if self.is_closed() {
            return Err(CdpError::Disconnected);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        if let Err(error) = enqueue_outbound(&self.out, Message::Text(message.to_string().into()), OUTBOUND_ENQUEUE_TIMEOUT, &self.stats).await {
            self.pending.lock().unwrap().remove(&id);
            return Err(error);
        }
        // A request racing the socket's close may have missed the drain.
        if self.is_closed()
            && let Some(tx) = self.pending.lock().unwrap().remove(&id)
        {
            let _ = tx.send(Err(CdpError::Disconnected));
        }
        match tokio::time::timeout(SEND_TIMEOUT, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(CdpError::Disconnected),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                Err(CdpError::Timeout(SEND_TIMEOUT.as_millis() as u64))
            }
        }
    }

    fn close(&self) {
        // Abort both halves' tasks (dropping the write half sends FIN, which Chrome treats as a disconnect) rather
        // than queueing a Close frame behind a possibly wedged socket: no writer/reader task outlives `close`.
        // Idempotent: handles are taken, and `finish` drains an already-empty pending map on later calls.
        if let Ok(mut writer) = self.writer.lock()
            && let Some(writer) = writer.take()
        {
            writer.abort();
        }
        if let Ok(mut reader) = self.reader.lock()
            && let Some(reader) = reader.take()
        {
            reader.abort();
        }
        self.finish();
    }
}

impl Drop for WsConnection {
    fn drop(&mut self) {
        if let Ok(mut writer) = self.writer.lock()
            && let Some(writer) = writer.take()
        {
            writer.abort();
        }
        if let Ok(mut reader) = self.reader.lock()
            && let Some(reader) = reader.take()
        {
            reader.abort();
        }
    }
}

/// Enqueues one outbound message on the bounded writer queue, waiting at most `timeout` for room. A full queue is
/// a typed `Timeout` and a closed channel is `Disconnected` — a command is never dropped without its caller seeing
/// an error. Dropping the `send` future on timeout discards the one message, which is exactly the error path.
async fn enqueue_outbound(tx: &mpsc::Sender<Message>, message: Message, timeout: Duration, stats: &StreamStats) -> Result<(), CdpError> {
    match tokio::time::timeout(timeout, tx.send(message)).await {
        Ok(Ok(())) => {
            stats.outbound_enqueued.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Ok(Err(_)) => {
            stats.outbound_closed.fetch_add(1, Ordering::Relaxed);
            Err(CdpError::Disconnected)
        }
        Err(_) => {
            stats.outbound_enqueue_timeouts.fetch_add(1, Ordering::Relaxed);
            Err(CdpError::Timeout(timeout.as_millis() as u64))
        }
    }
}

/// A launched Raptor: the browser-level connection plus the Chromium process behind it.
pub struct RaptorDriver {
    info: DriverInfo,
    ws: Arc<WsConnection>,
    events: broadcast::Sender<BrowserEvent>,
    flank: FlankConfig,
    default_user_agent: String,
    process: Mutex<Option<Child>>,
    profile: Mutex<Option<PathBuf>>,
    pump: tokio::task::AbortHandle,
    proxy_auth_pump: Option<tokio::task::AbortHandle>,
}

impl RaptorDriver {
    async fn start(ws: Arc<WsConnection>, child: Child, profile: PathBuf, flank: FlankConfig) -> anyhow::Result<Arc<RaptorDriver>> {
        let mut guard = RaptorGuard { child: Some(child), profile: Some(profile) };
        let version = ws.send("Browser.getVersion", json!({}), None).await?;
        let product = version.get("product").and_then(Value::as_str).unwrap_or_default();
        let default_user_agent = version.get("userAgent").and_then(Value::as_str).unwrap_or_default().to_string();
        let browser = match product.split_once('/') {
            Some((_, version)) if !version.is_empty() => format!("Chromium {version}"),
            _ => "Chromium".to_string(),
        };
        ws.send("Target.setDiscoverTargets", json!({ "discover": true }), None).await?;
        let (events, _) = broadcast::channel(BROWSER_EVENT_CAPACITY);
        let sender = events.clone();
        let pump_stats = ws.stats();
        let mut raw = ws.subscribe();
        let pump = tokio::spawn(async move {
            loop {
                match raw.recv().await {
                    Ok(event) => {
                        if let Some(mapped) = browser_event(&event) {
                            let _ = sender.send(mapped);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        pump_stats.note_lagged(missed);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            let _ = sender.send(BrowserEvent::Disconnected);
        });
        // Proxy-auth handler: its own broadcast subscriber, started before any tab can attach or navigate.
        // The credentials live only in this task (and the cloned `FlankConfig`); it ends when the socket ends.
        let proxy_auth_pump = flank.proxy_auth.as_ref().map(|auth| {
            let auth = Arc::new(auth.clone());
            let ws = ws.clone();
            let raw = ws.subscribe();
            tokio::spawn(async move { run_proxy_auth_pump(ws, auth, raw).await }).abort_handle()
        });
        let (child, profile) = guard.take();
        let info = DriverInfo { id: "rowser-raptor".into(), name: "Rowser Raptor".into(), protocol: "cdp".into(), transport: "ws".into(), browser };
        Ok(Arc::new(Self {
            info,
            ws,
            events,
            flank,
            default_user_agent,
            process: Mutex::new(Some(child)),
            profile: Mutex::new(Some(profile)),
            pump: pump.abort_handle(),
            proxy_auth_pump,
        }))
    }

    /// A snapshot of this connection's backpressure counters (bounded writer queue, broadcast lag, read errors):
    /// cheap enough for status/telemetry polling, and free of any payload.
    #[must_use]
    pub fn stream_stats(&self) -> crate::wire::StreamStatsSnapshot {
        self.ws.stats.snapshot()
    }

    /// PID of the Chromium browser process, while it is still owned
    /// (supervisors/tests use it to watch for crashes and zombies).
    #[must_use]
    pub fn process_id(&self) -> Option<u32> {
        self.process.lock().unwrap().as_ref().and_then(Child::id)
    }

    /// The still-owned `--user-data-dir` profile path, if tmp cleanup
    /// has not taken it yet.
    #[must_use]
    pub fn profile_dir(&self) -> Option<PathBuf> {
        self.profile.lock().unwrap().clone()
    }

    /// Browser-level `Target.getTargets`: every live target id the
    /// browser knows (pages, background pages, service workers…).
    pub async fn get_targets(&self) -> Result<Vec<String>, CdpError> {
        let result = self.ws.send("Target.getTargets", json!({}), None).await?;
        let targets = result
            .get("targetInfos")
            .and_then(Value::as_array)
            .map(|infos| infos.iter().filter_map(|info| info.get("targetId").and_then(Value::as_str).map(str::to_string)).collect())
            .unwrap_or_default();
        Ok(targets)
    }

    /// Sends one raw browser-level CDP command on this Raptor's own DevTools connection (no tab session attached):
    /// the browser-scoped counterpart of `TabDriver::protocol_send`. Additive: existing driver behavior is
    /// unchanged, and callers get the same typed [`CdpError`] as every other command. Used for browser-only
    /// domains (`Target.*` contexts, `Browser.*`), which the extension/relay session refuses (see
    /// `docs/rowser/CDP-LIMITS.md`) but a dedicated Raptor process allows.
    pub async fn send_browser_command(&self, method: &str, params: Value) -> Result<Value, CdpError> {
        self.ws.send(method, params, None).await
    }

    /// Ends the session and the browser: idempotent, and safe to call after the process already went away.
    async fn stop(&self) {
        self.ws.close();
        let child = self.process.lock().unwrap().take();
        if let Some(mut child) = child {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        }
        let profile = self.profile.lock().unwrap().take();
        if let Some(profile) = profile {
            remove_profile(&profile).await;
        }
    }
}

/// Removes a Raptor profile, retrying while Chromium's helpers finish flushing into it.
async fn remove_profile(profile: &Path) {
    for attempt in 0..40 {
        match std::fs::remove_dir_all(profile) {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 39 => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(_) => return,
        }
    }
}

fn remove_profile_blocking(profile: &Path) {
    for attempt in 0..20 {
        match std::fs::remove_dir_all(profile) {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 19 => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => return,
        }
    }
}

impl Drop for RaptorDriver {
    fn drop(&mut self) {
        self.pump.abort();
        if let Some(pump) = &self.proxy_auth_pump {
            pump.abort();
        }
        self.ws.close();
        if let Ok(mut process) = self.process.lock()
            && let Some(mut child) = process.take()
        {
            let _ = child.start_kill();
        }
        if let Ok(mut profile) = self.profile.lock()
            && let Some(profile) = profile.take()
        {
            remove_profile_blocking(&profile);
        }
    }
}

fn browser_event(event: &CdpEvent) -> Option<BrowserEvent> {
    if event.session_id.is_some() {
        return None;
    }
    let params = &event.params;
    match event.method.as_str() {
        "Target.targetCreated" if params["targetInfo"]["type"] == "page" => Some(BrowserEvent::TabOpened {
            target: TargetId::from(params["targetInfo"]["targetId"].as_str()?),
            opener: params["targetInfo"].get("openerId").and_then(Value::as_str).map(TargetId::from),
            url: params["targetInfo"].get("url").and_then(Value::as_str).unwrap_or_default().to_string(),
        }),
        "Target.targetDestroyed" => Some(BrowserEvent::TabClosed { target: TargetId::from(params["targetId"].as_str()?) }),
        _ => None,
    }
}

/// The `Fetch.enable` that arms proxy auth on one session: auth requests are handed to the driver, and the
/// guarded `Request`-stage pattern (the same shape `flank_hardening` proves) pauses every request so the
/// handler can `continueRequest` it — without the pattern Chrome may not surface `Fetch.authRequired` at all
/// for the tab's requests, so the proven shape wins over the maybe-slimmer no-pattern one.
fn fetch_enable_params() -> Value {
    json!({ "handleAuthRequests": true, "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] })
}

/// Answers proxy `407`s for one Raptor: subscribes to the connection broadcast (a clone stream — the tab and
/// browser pumps keep receiving their own copies untouched) and, per event, spawns the reply so a slow or
/// wedged writer queue can never stall the event loop or deadlock the pumps. Only `source: "Proxy"`
/// challenges receive the credentials; a server (`401`) challenge gets `Default`, so proxy credentials can
/// never be sent to an origin server. Nothing here logs a credential or a challenge payload.
async fn run_proxy_auth_pump(ws: Arc<WsConnection>, auth: Arc<ProxyAuth>, mut events: broadcast::Receiver<CdpEvent>) {
    loop {
        match events.recv().await {
            Ok(event) => handle_proxy_auth_event(&ws, &auth, event),
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn handle_proxy_auth_event(ws: &Arc<WsConnection>, auth: &Arc<ProxyAuth>, event: CdpEvent) {
    match event.method.as_str() {
        "Fetch.authRequired" => {
            let Some(request_id) = event.params.get("requestId").and_then(Value::as_str).map(str::to_string) else { return };
            let is_proxy = event.params.pointer("/authChallenge/source").and_then(Value::as_str) == Some("Proxy");
            let ws = ws.clone();
            let auth = auth.clone();
            let session = event.session_id.clone();
            tokio::spawn(async move {
                let response = if is_proxy {
                    json!({ "response": "ProvideCredentials", "username": auth.username(), "password": auth.password() })
                } else {
                    json!({ "response": "Default" })
                };
                let _ = ws.send("Fetch.continueWithAuth", json!({ "requestId": request_id, "authChallengeResponse": response }), session.as_deref()).await;
            });
        }
        "Fetch.requestPaused" => {
            let Some(request_id) = event.params.get("requestId").and_then(Value::as_str).map(str::to_string) else { return };
            let ws = ws.clone();
            let session = event.session_id.clone();
            tokio::spawn(async move {
                let _ = ws.send("Fetch.continueRequest", json!({ "requestId": request_id }), session.as_deref()).await;
            });
        }
        "Target.attachedToTarget" => {
            // A child session (OOPIF/worker) or a fresh tab session: arm Fetch on it before it can navigate.
            // The tab's own attach also runs `apply_flank`, so enabling twice is harmless; a session that
            // refuses Fetch (a worker target) is ignored — its requests simply get no auth handler.
            let Some(child) = event.params.get("sessionId").and_then(Value::as_str).map(str::to_string) else { return };
            let ws = ws.clone();
            tokio::spawn(async move {
                let _ = ws.send("Fetch.enable", fetch_enable_params(), Some(&child)).await;
            });
        }
        _ => {}
    }
}

/// Applies the Flank to one attached tab session, before any tool touches it.
async fn apply_flank(ws: &WsConnection, session: &str, flank: &FlankConfig, default_user_agent: &str) -> Result<(), CdpError> {
    // Proxy auth first, before anything can navigate this session: the Raptor's first tab is attached here
    // and only navigated afterwards (`create_tab_direct` opens blank, attaches, then navigates).
    if flank.proxy_auth.is_some() {
        ws.send("Fetch.enable", fetch_enable_params(), Some(session)).await?;
    }
    if let Some(timezone) = &flank.timezone {
        ws.send("Emulation.setTimezoneOverride", json!({ "timezoneId": timezone }), Some(session)).await?;
    }
    if let Some(locale) = &flank.locale {
        ws.send("Emulation.setLocaleOverride", json!({ "locale": locale }), Some(session)).await?;
    }
    // `navigator.language` follows the overridden Accept-Language, not `Emulation.setLocaleOverride` alone.
    if flank.locale.is_some() || flank.user_agent.is_some() {
        let mut params = json!({ "userAgent": flank.user_agent.as_deref().unwrap_or(default_user_agent) });
        if let Some(locale) = &flank.locale {
            params["acceptLanguage"] = json!(locale);
        }
        ws.send("Emulation.setUserAgentOverride", params, Some(session)).await?;
    }
    if let Some((width, height)) = flank.viewport {
        ws.send("Emulation.setDeviceMetricsOverride", json!({ "width": width, "height": height, "deviceScaleFactor": 1, "mobile": false }), Some(session))
            .await?;
    }
    if let Some(geolocation) = &flank.geolocation {
        // `setGeolocationOverride` only supplies coordinates; the site still needs the permission, and a Raptor
        // process is dedicated to one identity, so the grant is scoped to that whole process (never the user's
        // browser or another Raptor's process). Headless Chrome would otherwise deny the prompt.
        ws.send("Browser.grantPermissions", json!({ "permissions": ["geolocation"] }), None).await?;
        ws.send(
            "Emulation.setGeolocationOverride",
            json!({
                "latitude": geolocation.latitude,
                "longitude": geolocation.longitude,
                "accuracy": geolocation.accuracy,
            }),
            Some(session),
        )
        .await?;
    }
    Ok(())
}

fn map_cdp(error: CdpError) -> DriverError {
    match error {
        CdpError::TargetClosed => DriverError::Closed(CloseReason::Closed),
        CdpError::Disconnected => DriverError::Closed(CloseReason::BrowserDisconnected),
        CdpError::Timeout(ms) => DriverError::Timeout(Duration::from_millis(ms)),
        CdpError::Protocol(message) => DriverError::Protocol(message),
        CdpError::Navigation(navigation) => DriverError::Navigation(navigation),
    }
}

#[async_trait]
impl BrowserDriver for RaptorDriver {
    fn info(&self) -> &DriverInfo {
        &self.info
    }

    fn events(&self) -> broadcast::Receiver<BrowserEvent> {
        self.events.subscribe()
    }

    async fn open(&self, url: Option<&str>, _opts: &TabOptions) -> DriverResult<TargetId> {
        let created = self.ws.send("Target.createTarget", json!({ "url": url.unwrap_or("about:blank") }), None).await.map_err(map_cdp)?;
        created
            .get("targetId")
            .and_then(Value::as_str)
            .map(TargetId::from)
            .ok_or_else(|| DriverError::Protocol("Target.createTarget returned no targetId".into()))
    }

    async fn close(&self, target: &TargetId) -> DriverResult<()> {
        let closed = self.ws.send("Target.closeTarget", json!({ "targetId": target.as_str() }), None).await;
        match closed {
            Ok(_) => Ok(()),
            Err(CdpError::Protocol(message)) if message.contains("No target with given id") => Ok(()),
            Err(error) => Err(map_cdp(error)),
        }
    }

    async fn attach(&self, target: &TargetId) -> DriverResult<Arc<dyn TabDriver>> {
        let attached = self.ws.send("Target.attachToTarget", json!({ "targetId": target.as_str(), "flatten": true }), None).await.map_err(map_cdp)?;
        let session = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| DriverError::Protocol("Target.attachToTarget returned no sessionId".into()))?;
        if let Err(error) = apply_flank(&self.ws, &session, &self.flank, &self.default_user_agent).await {
            let _ = self.ws.send("Target.detachFromTarget", json!({ "sessionId": session }), None).await;
            return Err(map_cdp(error));
        }
        Ok(CdpTabDriver::new(Arc::new(TargetCdp::new(self.ws.clone(), target.clone(), session))))
    }

    async fn shutdown(&self) {
        self.stop().await;
    }

    async fn quit(&self) -> DriverResult<()> {
        let closed = tokio::time::timeout(Duration::from_secs(3), self.ws.send("Browser.close", json!({}), None)).await;
        self.stop().await;
        match closed {
            Ok(Ok(_)) | Ok(Err(CdpError::Disconnected)) | Err(_) => Ok(()),
            Ok(Err(error)) => Err(map_cdp(error)),
        }
    }
}

/// One Raptor tab's CDP pipe: a flat target session on the browser-level socket.
struct TargetCdp {
    ws: Arc<WsConnection>,
    base: String,
    detached: Arc<AtomicBool>,
    events: Arc<Mutex<Option<broadcast::Sender<CdpEvent>>>>,
    pump: tokio::task::AbortHandle,
}

impl TargetCdp {
    fn new(ws: Arc<WsConnection>, target: TargetId, base: String) -> Self {
        let children = Arc::new(Mutex::new(HashSet::new()));
        let detached = Arc::new(AtomicBool::new(false));
        let (events, _) = broadcast::channel(TAB_EVENT_CAPACITY);
        let hub = Arc::new(Mutex::new(Some(events)));
        let mut raw = ws.subscribe();
        let pump_stats = ws.stats();
        let pump_children = children.clone();
        let pump_detached = detached.clone();
        let pump_hub = hub.clone();
        let pump_base = base.clone();
        let pump_target = target.clone();
        let pump = tokio::spawn(async move {
            loop {
                match raw.recv().await {
                    Ok(event) => forward_event(&pump_hub, &pump_children, &pump_detached, &pump_base, &pump_target, event),
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        pump_stats.note_lagged(missed);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            pump_hub.lock().unwrap().take();
        });
        Self { ws, base, detached, events: hub, pump: pump.abort_handle() }
    }

    fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        match self.events.lock().unwrap().as_ref() {
            Some(sender) => sender.subscribe(),
            None => broadcast::channel(1).1,
        }
    }
}

impl Drop for TargetCdp {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

/// Maps browser-level session ids onto the tab's view: the base session is the tab, its children are OOPIFs and
/// workers, and everything else on the shared socket belongs to another Raptor tab.
fn forward_event(
    hub: &Mutex<Option<broadcast::Sender<CdpEvent>>>,
    children: &Mutex<HashSet<String>>,
    detached: &AtomicBool,
    base: &str,
    target: &TargetId,
    event: CdpEvent,
) {
    let session = event.session_id.clone();
    let mapped = match session.as_deref() {
        Some(session) if session == base => {
            match event.method.as_str() {
                "Target.attachedToTarget" => {
                    if let Some(child) = event.params.get("sessionId").and_then(Value::as_str) {
                        children.lock().unwrap().insert(child.to_string());
                    }
                }
                "Target.detachedFromTarget" => {
                    if let Some(child) = event.params.get("sessionId").and_then(Value::as_str) {
                        children.lock().unwrap().remove(child);
                    }
                }
                _ => {}
            }
            Some(CdpEvent { method: event.method, params: event.params, session_id: None })
        }
        Some(session) if children.lock().unwrap().contains(session) => Some(event),
        Some(_) => None,
        None => {
            // Browser-level: only this tab's own detachment matters here.
            let gone = (event.method == "Target.detachedFromTarget" && event.params.get("sessionId").and_then(Value::as_str) == Some(base))
                || (event.method == "Target.targetDestroyed" && event.params.get("targetId").and_then(Value::as_str) == Some(target.as_str()));
            if gone {
                detached.store(true, Ordering::SeqCst);
                Some(CdpEvent { method: "Inspector.detached".into(), params: json!({ "reason": "target closed" }), session_id: None })
            } else {
                None
            }
        }
    };
    if let Some(mapped) = mapped
        && let Some(sender) = hub.lock().unwrap().as_ref()
    {
        let _ = sender.send(mapped);
    }
}

#[async_trait]
impl Cdp for TargetCdp {
    async fn send(&self, method: &str, params: Value, session_id: Option<&str>) -> Result<Value, CdpError> {
        if self.detached.load(Ordering::SeqCst) {
            return Err(CdpError::TargetClosed);
        }
        let session = session_id.unwrap_or(&self.base);
        self.ws.send(method, params, Some(session)).await
    }

    fn events(&self) -> broadcast::Receiver<CdpEvent> {
        self.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_context_error_is_typed_and_hides_proxy_credentials() {
        let error = IsolatedContextUnavailable::new("spawning /usr/bin/chrome: No such file or directory");
        assert_eq!(error.code(), "isolated_context_not_available");
        assert!(error.to_string().starts_with("isolated_context_not_available: "), "{error}");

        let flank = FlankConfig { proxy: Some("http://user:sup3rsecret@proxy.example:8080".into()), ..Default::default() };
        let detail = redact("Chromium refused http://user:sup3rsecret@proxy.example:8080 for this Raptor", flank.proxy.as_deref());
        assert!(!detail.contains("sup3rsecret") && !detail.contains("user:"), "proxy credentials leaked: {detail}");
        assert!(detail.contains("<proxy>"), "{detail}");

        let scrubbed = redact("connecting to ws://operator:hunter2@example.test:9 failed", None);
        assert!(!scrubbed.contains("hunter2") && scrubbed.contains("<redacted>@"), "{scrubbed}");
        assert_eq!(redact("plain detail", None), "plain detail");
        assert_eq!(redact("opened https://example.test/u@x", None), "opened https://example.test/u@x");
    }

    #[test]
    fn proxy_auth_never_prints_and_the_flank_hides_it() {
        let auth = ProxyAuth::new("canary-user", "canary-pass");
        assert_eq!(auth.username(), "canary-user");
        assert_eq!(auth.password(), "canary-pass");
        let printed = format!("{auth:?}");
        assert!(!printed.contains("canary-user") && !printed.contains("canary-pass"), "ProxyAuth Debug leaked: {printed}");
        let flank = FlankConfig { proxy: Some("http://127.0.0.1:8080".into()), proxy_auth: Some(auth.clone()), ..Default::default() };
        let printed = format!("{flank:?}");
        assert!(!printed.contains("canary-user") && !printed.contains("canary-pass"), "FlankConfig Debug leaked: {printed}");
        assert_eq!(flank, flank.clone(), "the redacted credential still compares equal to itself");
        assert_ne!(flank.proxy_auth, Some(ProxyAuth::new("canary-user", "other-pass")));
    }

    #[test]
    fn devtools_endpoint_must_stay_on_loopback() {
        assert!(is_loopback_devtools("ws://127.0.0.1:9222/devtools/browser/abc"));
        assert!(is_loopback_devtools("ws://localhost:9222/devtools/browser/abc"));
        assert!(is_loopback_devtools("ws://[::1]:9222/devtools/browser/abc"));
        assert!(!is_loopback_devtools("ws://192.0.2.1:9222/devtools/browser/abc"));
        assert!(!is_loopback_devtools("ws://0.0.0.0:9222/devtools/browser/abc"));
        assert!(!is_loopback_devtools("wss://127.0.0.1:9222/devtools/browser/abc"));
        assert!(!is_loopback_devtools("http://127.0.0.1:9222/devtools/browser/abc"));
        assert!(!is_loopback_devtools(""));
    }

    #[test]
    fn bounded_caps_are_the_documented_ones() {
        assert_eq!(OUTBOUND_QUEUE_CAPACITY, 64);
        assert_eq!(WS_EVENT_CAPACITY, 512);
        assert_eq!(TAB_EVENT_CAPACITY, 512);
        assert_eq!(BROWSER_EVENT_CAPACITY, 256);
        assert_eq!(WS_MAX_MESSAGE_SIZE, 128 << 20);
    }

    /// Polls `condition` with yields (never a fixed sleep) until it holds or the deadline passes.
    async fn until<F: FnMut() -> bool>(mut condition: F, what: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn outbound_queue_is_bounded_and_a_full_queue_fails_typed_not_silently() {
        let stats = Arc::new(crate::wire::StreamStats::default());
        let (tx, _rx) = mpsc::channel::<Message>(2);
        assert_eq!(tx.capacity(), 2);
        enqueue_outbound(&tx, Message::Text("a".into()), Duration::from_millis(50), &stats).await.unwrap();
        enqueue_outbound(&tx, Message::Text("b".into()), Duration::from_millis(50), &stats).await.unwrap();
        assert_eq!(tx.capacity(), 0, "the queue stays at its bound: nothing grows behind a wedged writer");
        let refused = enqueue_outbound(&tx, Message::Text("c".into()), Duration::from_millis(50), &stats).await;
        assert!(matches!(refused, Err(CdpError::Timeout(50))), "a full queue is a typed timeout, not a silent drop: {refused:?}");
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.outbound_enqueued, 2);
        assert_eq!(snapshot.outbound_enqueue_timeouts, 1);
    }

    /// A loopback WebSocket server that waits for `go`, then runs `send`.
    async fn fake_server<F, Fut>(send: F) -> (String, oneshot::Sender<()>)
    where
        F: FnOnce(tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (go_tx, go_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = go_rx.await;
            send(socket).await;
            std::future::pending::<()>().await;
        });
        (format!("ws://{addr}"), go_tx)
    }

    #[tokio::test]
    async fn oversized_inbound_message_closes_the_connection_with_a_typed_error() {
        let (url, go) = fake_server(|mut socket| async move {
            use futures_util::SinkExt;
            let _ = socket.send(Message::Text("x".repeat(4096).into())).await;
        })
        .await;
        // A 1 KiB cap stands in for the production 128 MiB one: the mechanism (reject, count, finish) is the same.
        let connection = WsConnection::connect_with_limits(&url, 1024, 16).await.unwrap();
        let stats = connection.stats();
        let _ = go.send(());
        until(|| connection.is_closed(), "the oversized message to close the connection").await;
        assert!(stats.snapshot().ws_read_errors >= 1, "the rejection is counted: {:?}", stats.snapshot());
        let refused = connection.send("Browser.getVersion", json!({}), None).await;
        assert!(matches!(refused, Err(CdpError::Disconnected)), "commands after the close fail typed: {refused:?}");
        connection.close();
        connection.close();
    }

    #[tokio::test]
    async fn a_lagging_event_subscriber_gets_lagged_then_later_events() {
        let (first_tx, first_rx) = oneshot::channel::<()>();
        let (second_tx, second_rx) = oneshot::channel::<()>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = first_rx.await;
            for i in 0..32 {
                let _ = socket.send(Message::Text(json!({ "method": "Test.event", "params": { "i": i } }).to_string().into())).await;
            }
            let _ = second_rx.await;
            let _ = socket.send(Message::Text(json!({ "method": "Test.event", "params": { "i": 999 } }).to_string().into())).await;
            std::future::pending::<()>().await;
        });
        let connection = WsConnection::connect_with_limits(&format!("ws://{addr}"), 64 << 10, 8).await.unwrap();
        let stats = connection.stats();
        let mut events = connection.subscribe();
        let _ = first_tx.send(());
        until(|| stats.snapshot().events_dispatched >= 32, "all 32 events to be dispatched").await;
        // The 8-slot ring kept only the last 8: the first receive reports the lag instead of panicking or wedging.
        let first = events.recv().await;
        assert!(matches!(first, Err(broadcast::error::RecvError::Lagged(24))), "expected Lagged(24), got {first:?}");
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            seen.push(event.params["i"].as_i64().unwrap_or(-1));
        }
        assert_eq!(seen, (24..32).collect::<Vec<_>>());
        let _ = second_tx.send(());
        let marker = tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap();
        assert!(matches!(&marker, Ok(event) if event.params["i"] == 999), "events after a lag still flow: {marker:?}");
        connection.close();
    }

    fn test_connection() -> (Arc<WsConnection>, mpsc::Receiver<Message>) {
        let (out, rx) = mpsc::channel::<Message>(4);
        let (events, _) = broadcast::channel(8);
        let connection = Arc::new(WsConnection {
            out,
            pending: Mutex::new(Pending::new()),
            next: AtomicI64::new(1),
            events: Mutex::new(Some(events)),
            closed: AtomicBool::new(false),
            reader: Mutex::new(None),
            writer: Mutex::new(None),
            stats: Arc::new(StreamStats::default()),
        });
        (connection, rx)
    }

    #[test]
    fn dispatch_consumes_owned_results_and_event_fields() {
        let (connection, _out) = test_connection();

        let payload = json!({"nodes": [{"role": "button", "name": "Save"}], "bytes": 123});
        let (tx, mut reply) = oneshot::channel();
        connection.pending.lock().unwrap().insert(7, tx);
        connection.dispatch(json!({ "id": 7, "result": payload }));
        let result = reply.try_recv().expect("reply delivered").expect("no protocol error");
        assert_eq!(result, payload);

        let (tx, mut reply) = oneshot::channel();
        connection.pending.lock().unwrap().insert(8, tx);
        connection.dispatch(json!({ "id": 8, "error": { "message": "boom" } }));
        assert!(matches!(reply.try_recv().expect("reply delivered"), Err(CdpError::Protocol(message)) if message == "boom"));

        let (tx, mut reply) = oneshot::channel();
        connection.pending.lock().unwrap().insert(9, tx);
        connection.dispatch(json!({ "id": 9 }));
        assert_eq!(reply.try_recv().expect("reply delivered").expect("no error"), Value::Null);

        let mut events = connection.subscribe();
        connection.dispatch(json!({
            "method": "Page.screencastFrame",
            "params": { "data": "abc", "session": 9 },
            "sessionId": "sid-1",
        }));
        let event = events.try_recv().expect("event dispatched");
        assert_eq!(event.method, "Page.screencastFrame");
        assert_eq!(event.params, json!({ "data": "abc", "session": 9 }));
        assert_eq!(event.session_id.as_deref(), Some("sid-1"));

        connection.dispatch(json!({ "method": "Test.event" }));
        let event = events.try_recv().expect("event without params");
        assert_eq!(event.method, "Test.event");
        assert_eq!(event.params, Value::Null);
        assert!(event.session_id.is_none());

        connection.dispatch(json!({ "method": 7 }));
        assert!(events.try_recv().is_err(), "a non-string method is not an event");
        assert_eq!(connection.stats().snapshot().events_dispatched, 2);
    }
}
