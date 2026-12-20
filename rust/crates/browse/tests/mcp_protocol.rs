//! The real `browse mcp` over stdio against a real relay and a fake extension: an older client that initializes, a
//! 2026-07-28 client that probes with `server/discover` and sends its identity on every request, and two MCP
//! connections that see the same agent and lent tabs.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browse_relay::paths::Paths;
use browse_relay::protocol::stable_unpacked_origin;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const MODERN: &str = "2026-07-28";
/// Environment variables the product profile resolves; tests clear them unless a case sets one.
const PROFILE_ENV_VARS: &[&str] = &["OPENCODE_BROWSER_ROWSER_TOOLS", "ROWSER_TOOLS", "ROWSER_PROFILE", "OPENCODE_BROWSER_PROFILE"];
static NEXT_HOME: AtomicUsize = AtomicUsize::new(0);

/// One binary invocation with product-profile flags and environment for profile-resolution tests.
#[derive(Clone, Copy)]
struct ProfileLaunch<'a> {
    binary: &'a str,
    flags: &'a [&'a str],
    envs: &'a [(&'a str, &'a str)],
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_for(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {what}");
}

/// Kills its child on drop, so a failed assertion doesn't leave a relay behind.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A `browse mcp` client over its stdin and stdout.
struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Mcp {
    fn start(home: &Path, port: u16) -> Self {
        Self::start_with(home, port, Stdio::inherit())
    }

    /// Like [start](Self::start) but the child's stderr goes to `stderr_file`, for sweeps of that channel.
    fn start_with_stderr(home: &Path, port: u16, stderr_file: &Path) -> Self {
        let file = std::fs::File::create(stderr_file).expect("stderr file");
        Self::start_with(home, port, Stdio::from(file))
    }

    fn start_with(home: &Path, port: u16, stderr: Stdio) -> Self {
        Self::start_options(home, port, stderr, None, &[])
    }

    /// [start] with a surface argument (`--tools`) and extra environment for the child.
    fn start_options(home: &Path, port: u16, stderr: Stdio, tools: Option<&str>, envs: &[(&str, &str)]) -> Self {
        Self::start_launch(home, port, stderr, tools, &ProfileLaunch { binary: env!("CARGO_BIN_EXE_rowser"), flags: &[], envs })
    }

    /// [start_options] with a chosen binary and extra arguments (`--profile ...`), clearing ambient profile envs.
    fn start_launch(home: &Path, port: u16, stderr: Stdio, tools: Option<&str>, launch: &ProfileLaunch<'_>) -> Self {
        let mut command = Command::new(launch.binary);
        for name in PROFILE_ENV_VARS {
            command.env_remove(name);
        }
        command
            .arg("mcp")
            .args(launch.flags)
            .env("OPENCODE_BROWSER_HOME", home)
            .env("OPENCODE_BROWSER_PORT", port.to_string())
            .env("OPENCODE_BROWSER_AUTOSTART", "0")
            .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr);
        if let Some(tools) = tools {
            command.arg("--tools").arg(tools);
        }
        for (key, value) in launch.envs {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("browse mcp starts");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout, next_id: 1 }
    }

    fn send(&mut self, message: Value) {
        writeln!(self.stdin, "{message}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn send_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    /// The next message the server wrote.
    fn next_message(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap_or_else(|_| panic!("not JSON: {line:?}"))
    }

    /// One request; answers for other ids (a notification, an earlier call) are skipped.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let message = self.request_raw(method, params);
        assert!(message.get("error").is_none(), "{method} failed: {message}");
        message["result"].clone()
    }

    /// One request, returning the whole JSON-RPC message (result or error), for protocol-error checks.
    fn request_raw(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(Instant::now() < deadline, "no answer to {method}");
            let message = self.next_message();
            if message.get("id").and_then(Value::as_u64) == Some(id) {
                return message;
            }
        }
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The per-request `_meta` envelope OpenCode's 2026-07-28 client sends.
fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "opencode", "version": "test" },
    })
}

/// `modern_meta` plus the OpenCode session id OpenCode sends on `tools/call` (`ai.opencode/sessionID`).
/// Kept out of `modern_meta`: discover/list calls and the explicit-owner lease test use that one session-less.
fn session_meta(session: &str) -> Value {
    let mut meta = modern_meta();
    meta["ai.opencode/sessionID"] = json!(session);
    meta
}

/// `modern_meta` plus a session under the generic Rowser key (`io.rowser/sessionID`), the recommended one.
fn generic_session_meta(session: &str) -> Value {
    let mut meta = modern_meta();
    meta[browse_core::GENERIC_SESSION_META_KEY] = json!(session);
    meta
}

/// Answers the relay's extension commands like the browser extension does, so tabs can be opened and used. `lends`
/// names tabs the user lends with the toolbar button; every command the relay sends is kept in `seen`. `labs`, when
/// given, is sent as the extension's settings right after it connects (e.g. `{"pdf":"on"}`).
async fn fake_extension(port: u16, paths: Paths, profile: &str, seen: Arc<Mutex<Vec<Value>>>, mut lends: mpsc::UnboundedReceiver<i64>, labs: Option<Value>) {
    let token = browse_relay::pairing::issue_browser_token(&paths, profile, None, None).unwrap();
    let mut request = format!("ws://127.0.0.1:{port}/extension").into_client_request().unwrap();
    request.headers_mut().insert("Origin", stable_unpacked_origin().parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.expect("the extension connects");
    let nonce = "abcdefghijklmnopqrstuvwxyz012345";
    socket.send(Message::Text(json!({ "method": "protocol", "params": { "protocolVersion": 3 } }).to_string().into())).await.unwrap();
    socket
        .send(Message::Text(
            json!({ "method": "hello", "params": {
                "version": "9.9.9", "build": "test", "protocolVersion": 3, "capabilities": ["tab-release"],
                "profileId": profile, "profileName": "browse", "browser": "Chrome", "name": "Test Chrome",
                "pairing": { "nonce": nonce, "mode": "token" },
            } })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut created = 500;
    loop {
        tokio::select! {
            incoming = socket.next() => {
                let Some(Ok(message)) = incoming else { break };
                let Message::Text(text) = message else { continue };
                let command: Value = serde_json::from_str(&text).unwrap();
                let method = command["method"].as_str().unwrap_or_default();
                if method == "auth.challenge" {
                    let relay_nonce = command["params"]["nonce"].as_str().unwrap();
                    let proof = browse_relay::pairing::pairing_proof(&token, "extension", port, nonce, relay_nonce);
                    let response = json!({ "method": "auth.response", "params": { "proof": proof } });
                    socket.send(Message::Text(response.to_string().into())).await.unwrap();
                    socket
                        .send(Message::Text(json!({ "method": "ready" }).to_string().into()))
                        .await
                        .unwrap();
                    if let Some(labs) = labs.clone() {
                        socket
                            .send(Message::Text(json!({ "method": "settings", "params": { "labs": labs } }).to_string().into()))
                            .await
                            .unwrap();
                    }
                    continue;
                }
                let Some(id) = command["id"].as_u64() else { continue };
                let params = &command["params"];
                seen.lock().unwrap().push(json!({ "method": method, "params": params }));
                let result = match method {
                    "tabs.create" => {
                        created += 1;
                        json!({ "tabId": created })
                    }
                    "debugger.sendCommand" if params["method"] == "Target.getTargetInfo" => {
                        let tab = params["tabId"].as_i64().unwrap();
                        json!({ "targetInfo": { "targetId": format!("T{tab}"), "type": "page", "url": "about:blank", "title": "", "attached": true } })
                    }
                    "debugger.sendCommand" if params["method"] == "Accessibility.getFullAXTree" => json!({ "nodes": [
                        { "nodeId": 1, "role": { "value": "button" }, "name": { "value": "Save" }, "backendDOMNodeId": 11 },
                        { "nodeId": 2, "role": { "value": "textbox" }, "name": { "value": "Email" }, "backendDOMNodeId": 12 },
                    ] }),
                    _ => json!({}),
                };
                let response = json!({ "id": id, "result": result });
                socket.send(Message::Text(response.to_string().into())).await.unwrap();
            }
            lend = lends.recv() => {
                let Some(tab) = lend else { break };
                socket
                    .send(Message::Text(json!({ "method": "toolbar.clicked", "params": { "tabId": tab } }).to_string().into()))
                    .await
                    .unwrap();
            }
        }
    }
}

#[test]
fn mcp_speaks_both_eras_and_shares_tabs_across_connections() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-pool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::rooted(home.clone());
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();

    let relay = Guard(
        Command::new(env!("CARGO_BIN_EXE_rowser"))
            .arg("serve")
            .env("OPENCODE_BROWSER_HOME", &home)
            .env("OPENCODE_BROWSER_PORT", port.to_string())
            .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("browse serve starts"),
    );
    let running = || runtime.block_on(async { browse_relay::client::request(port, "GET", "/version", &[], None, Duration::from_secs(1)).await.is_ok() });
    wait_for("the relay", Duration::from_secs(15), running);
    let relay_token = format!("Bearer {}", std::fs::read_to_string(paths.relay_token()).unwrap().trim());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (lend, lends) = mpsc::unbounded_channel();
    runtime.spawn(fake_extension(port, paths, "pool-test", seen.clone(), lends, None));
    let connected = || {
        let body = serde_json::to_vec(&json!({ "name": "status", "arguments": {} })).unwrap();
        runtime.block_on(async {
            let output =
                browse_relay::client::request(port, "POST", "/tools/call", &[("Authorization", relay_token.as_str())], Some(&body), Duration::from_secs(5))
                    .await
                    .unwrap();
            output.json().is_some_and(|v| v["content"][0]["text"].as_str().is_some_and(|t| t.contains("\"connected\":true")))
        })
    };
    wait_for("the extension to connect", Duration::from_secs(15), connected);

    // (a) A 2025-11-25 client's initialize handshake still works, with the initialize-era result.
    let mut legacy = Mcp::start(&home, port);
    let init =
        legacy.request("initialize", json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "opencode", "version": "test" } }));
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert!(init["instructions"].as_str().unwrap_or_default().contains("Pass that `tab` to every other tool"), "{init}");
    legacy.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let listed = legacy.request("tools/list", json!({}));
    assert!(listed["tools"].as_array().is_some_and(|tools| !tools.is_empty()), "{listed}");
    assert!(listed.get("resultType").is_none(), "an initialize connection keeps the older result shape: {listed}");
    let status = legacy.request("tools/call", json!({ "name": "status", "arguments": {} }));
    assert_ne!(status["isError"], true, "{status}");

    // (b) A 2026-07-28 client probes with server/discover and never initializes.
    let mut modern = Mcp::start(&home, port);
    let discover = modern.request("server/discover", json!({ "_meta": modern_meta() }));
    assert_eq!(discover["resultType"], "complete", "{discover}");
    assert!(discover["supportedVersions"].as_array().is_some_and(|versions| versions.iter().any(|v| v == MODERN)), "{discover}");
    let listed = modern.request("tools/list", json!({ "_meta": modern_meta() }));
    assert_eq!(listed["resultType"], "complete", "{listed}");
    assert_eq!(listed["ttlMs"], 0);
    assert!(listed["tools"].as_array().is_some_and(|tools| !tools.is_empty()), "{listed}");
    let status = modern.request("tools/call", json!({ "name": "status", "arguments": {}, "_meta": modern_meta() }));
    assert_eq!(status["resultType"], "complete", "{status}");
    assert_ne!(status["isError"], true, "{status}");

    // (c) Two MCP connections see the same tabs: one opens a tab, the other lists and closes it by id.
    let mut alpha = modern;
    let mut beta = Mcp::start(&home, port);
    let opened = text(&alpha.request("tools/call", json!({ "name": "tabs", "arguments": { "action": "new", "group": "alpha" }, "_meta": modern_meta() })));
    let tab = opened["tab"].as_i64().unwrap_or_else(|| panic!("no tab id in {opened}"));
    for (who, mcp) in [("alpha", &mut alpha), ("beta", &mut beta)] {
        let listed = list_tabs(mcp);
        let found = listed["tabs"].as_array().unwrap().iter().find(|t| t["tab"] == tab).unwrap_or_else(|| panic!("{who} must see the agent tab: {listed}"));
        assert_eq!(found["group"], "alpha", "{who}: {listed}");
        assert_ne!(found["lent"], json!(true), "{who}: an agent tab isn't lent: {listed}");
    }
    let closed = text(&beta.request("tools/call", json!({ "name": "tabs", "arguments": { "action": "close", "tab": tab }, "_meta": modern_meta() })));
    assert_eq!(closed["closed"], json!([tab]), "either connection closes an agent tab by its id: {closed}");

    // A lent tab is listed for both connections, and closing it gives it back instead of closing the user's tab.
    let lent_tab = 700;
    lend.send(lent_tab).unwrap();
    wait_for("the lent tab", Duration::from_secs(15), || {
        list_tabs(&mut beta)["tabs"].as_array().unwrap().iter().any(|t| t["tab"] == lent_tab && t["lent"] == true)
    });
    let alpha_tabs = list_tabs(&mut alpha);
    let lent = alpha_tabs["tabs"].as_array().unwrap().iter().find(|t| t["tab"] == lent_tab).unwrap_or_else(|| panic!("{alpha_tabs}"));
    assert_eq!(lent["lent"], true, "{alpha_tabs}");
    let released = text(&alpha.request("tools/call", json!({ "name": "tabs", "arguments": { "action": "close", "tab": lent_tab }, "_meta": modern_meta() })));
    assert_eq!(released["released"], json!([lent_tab]), "{released}");
    let seen = seen.lock().unwrap();
    assert!(seen.iter().any(|c| c["method"] == "debugger.detach" && c["params"]["tabId"] == lent_tab), "a lent tab is detached: {seen:?}");
    assert!(seen.iter().all(|c| !(c["method"] == "tabs.remove" && c["params"]["tabId"] == lent_tab)), "a lent tab is never closed: {seen:?}");

    drop(beta);
    drop(alpha);
    drop(legacy);
    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}

fn text(result: &Value) -> Value {
    serde_json::from_str(result["content"][0]["text"].as_str().expect("a text tool result")).unwrap()
}

/// The text of a tool result that is an error, not JSON.
fn error_text(result: &Value) -> String {
    result["content"][0]["text"].as_str().unwrap_or_default().to_string()
}

/// The human message of a tool error: the text after the structured `{"error":...}` envelope line.
fn error_message(result: &Value) -> String {
    let text = error_text(result);
    match text.split_once('\n') {
        Some((first, rest)) if first.trim_start().starts_with("{\"error\":") => rest.to_string(),
        _ => text,
    }
}

fn list_tabs(mcp: &mut Mcp) -> Value {
    text(&mcp.request("tools/call", json!({ "name": "tabs", "arguments": {}, "_meta": modern_meta() })))
}

/// The Skills extension: a client that declares it gets browse's instructions as skill://browse/SKILL.md and no
/// `instructions`; any other client gets `instructions` and no skill.
#[test]
fn mcp_serves_its_instructions_as_a_skill_or_as_instructions() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-skills-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port();
    let skills = json!({ "extensions": { "io.modelcontextprotocol/skills": {} } });

    // Without the extension: instructions, and nothing about skills.
    let mut plain = Mcp::start(&home, port);
    let init =
        plain.request("initialize", json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "opencode", "version": "test" } }));
    let full = init["instructions"].as_str().unwrap_or_default().to_string();
    assert!(full.contains("Pass that `tab` to every other tool"), "{init}");
    assert_eq!(init["capabilities"], json!({ "tools": { "listChanged": false } }), "{init}");
    assert_eq!(plain.request("resources/list", json!({}))["resources"], json!([]));

    // A 2026-07-28 client that declares it: the skill, and no instructions.
    let mut modern = Mcp::start(&home, port);
    let mut meta = modern_meta();
    meta["io.modelcontextprotocol/clientCapabilities"] = skills.clone();
    let discover = modern.request("server/discover", json!({ "_meta": meta }));
    assert!(discover.get("instructions").is_none(), "{discover}");
    assert!(discover["capabilities"]["extensions"].get("io.modelcontextprotocol/skills").is_some(), "{discover}");
    assert!(discover["capabilities"].get("resources").is_some(), "{discover}");
    let listed = modern.request("skills/list", json!({ "_meta": meta }));
    assert_eq!(listed["resultType"], "complete", "{listed}");
    let entry = &listed["skills"][0];
    assert_eq!(entry["uri"], "skill://browse/SKILL.md", "{listed}");
    assert_eq!(entry["frontmatter"]["name"], "browse", "{listed}");
    let got = modern.request("skills/get", json!({ "_meta": meta, "uri": "skill://browse/SKILL.md" }));
    assert_eq!(&got["skill"], entry, "{got}");
    let content = modern.request("resources/read", json!({ "_meta": meta, "uri": "skill://browse/SKILL.md" }));
    let text = content["contents"][0]["text"].as_str().unwrap_or_default();
    let yaml = text.strip_prefix("---\n").and_then(|text| text.split("\n---\n").next()).unwrap();
    let frontmatter: serde_yaml::Value = serde_yaml::from_str(yaml).expect("valid skill frontmatter");
    assert_eq!(frontmatter["name"].as_str(), Some("browse"));
    assert!(frontmatter["description"].as_str().is_some_and(|description| description.contains("browse's tools")));
    assert!(text.contains(full.trim_end()), "the skill carries the instructions: {text}");
    use sha2::{Digest, Sha256};
    let digest: String = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(entry["resources"][0]["digest"], format!("sha256:{digest}"), "the digest covers the served bytes");
    assert_eq!(entry["resources"][0]["size"], text.len(), "{entry}");

    // An older client that declares it in initialize gets the skill, not instructions.
    let mut legacy = Mcp::start(&home, port);
    let init = legacy
        .request("initialize", json!({ "protocolVersion": "2025-11-25", "capabilities": skills, "clientInfo": { "name": "opencode", "version": "test" } }));
    assert!(init.get("instructions").is_none(), "{init}");
    assert_eq!(legacy.request("skills/list", json!({}))["skills"][0]["uri"], "skill://browse/SKILL.md");
    let _ = std::fs::remove_dir_all(&home);
}

/// The generic `lease` tool over MCP: two clients (two owners) coordinate one writer per tab on a numeric tab
/// id. The loser is refused naming the holder and fencing; the winner alone renews and releases.
#[test]
fn lease_tool_coordinates_one_writer_per_tab_across_mcp_clients() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-lease-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::rooted(home.clone());
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();

    let relay = Guard(
        Command::new(env!("CARGO_BIN_EXE_rowser"))
            .arg("serve")
            .env("OPENCODE_BROWSER_HOME", &home)
            .env("OPENCODE_BROWSER_PORT", port.to_string())
            .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("browse serve starts"),
    );
    let running = || runtime.block_on(async { browse_relay::client::request(port, "GET", "/version", &[], None, Duration::from_secs(1)).await.is_ok() });
    wait_for("the relay", Duration::from_secs(15), running);
    let relay_token = format!("Bearer {}", std::fs::read_to_string(paths.relay_token()).unwrap().trim());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (_lend, lends) = mpsc::unbounded_channel();
    runtime.spawn(fake_extension(port, paths, "lease-test", seen, lends, None));
    let connected = || {
        let body = serde_json::to_vec(&json!({ "name": "status", "arguments": {} })).unwrap();
        runtime.block_on(async {
            let output =
                browse_relay::client::request(port, "POST", "/tools/call", &[("Authorization", relay_token.as_str())], Some(&body), Duration::from_secs(5))
                    .await
                    .unwrap();
            output.json().is_some_and(|v| v["content"][0]["text"].as_str().is_some_and(|t| t.contains("\"connected\":true")))
        })
    };
    wait_for("the extension to connect", Duration::from_secs(15), connected);

    let mut alpha = Mcp::start(&home, port);
    let mut beta = Mcp::start(&home, port);
    for client in [&mut alpha, &mut beta] {
        let discover = client.request("server/discover", json!({ "_meta": modern_meta() }));
        assert_eq!(discover["resultType"], "complete", "{discover}");
    }
    let call =
        |client: &mut Mcp, name: &str, arguments: Value| client.request("tools/call", json!({ "name": name, "arguments": arguments, "_meta": modern_meta() }));

    let opened = text(&call(&mut alpha, "tabs", json!({ "action": "new", "group": "alpha" })));
    let tab = opened["tab"].as_i64().unwrap_or_else(|| panic!("no tab id in {opened}"));

    // Both clients see the lease tool, with its five actions.
    for client in [&mut alpha, &mut beta] {
        let listed = client.request("tools/list", json!({ "_meta": modern_meta() }));
        let lease = listed["tools"]
            .as_array()
            .and_then(|tools| tools.iter().find(|tool| tool["name"] == "lease"))
            .unwrap_or_else(|| panic!("no lease tool in {listed}"));
        assert_eq!(lease["inputSchema"]["properties"]["action"]["enum"], json!(["acquire", "renew", "release", "status", "list"]), "{lease}");
    }

    let acquired = text(&call(&mut alpha, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-1", "ttlSeconds": 60 })));
    assert_eq!(acquired["tab"], tab, "{acquired}");
    assert_eq!(acquired["held"], json!(true), "{acquired}");
    assert_eq!(acquired["owner"], json!("worker-1"), "{acquired}");
    assert_eq!(acquired["fencing"], json!(1), "{acquired}");
    let expires = acquired["expiresInMs"].as_u64().unwrap();
    assert!(expires > 0 && expires <= 60_000, "{acquired}");

    // The other owner is refused, naming the holder and its fencing.
    let contested = call(&mut beta, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-2", "ttlSeconds": 60 }));
    assert_eq!(contested["isError"], json!(true), "{contested}");
    let message = contested["content"][0]["text"].as_str().unwrap_or_default();
    assert!(message.contains("worker-1") && message.contains("fencing 1"), "{message}");

    let status = text(&call(&mut beta, "lease", json!({ "action": "status", "tab": tab })));
    assert_eq!(status["held"], json!(true), "{status}");
    assert_eq!(status["owner"], json!("worker-1"), "{status}");
    assert_eq!(status["fencing"], json!(1), "{status}");
    let expires = status["expiresInMs"].as_u64().unwrap();
    assert!(expires > 0 && expires <= 60_000, "{status}");

    let renewed = text(&call(&mut alpha, "lease", json!({ "action": "renew", "tab": tab, "owner": "worker-1", "ttlSeconds": 30 })));
    assert_eq!(renewed["fencing"], json!(1), "{renewed}");
    assert_eq!(renewed["ttlSeconds"], json!(30), "{renewed}");
    assert!(renewed["expiresInMs"].as_u64().unwrap() <= 30_000, "{renewed}");

    let refused = call(&mut beta, "lease", json!({ "action": "release", "tab": tab, "owner": "worker-2" }));
    assert_eq!(refused["isError"], json!(true), "{refused}");

    let released = text(&call(&mut alpha, "lease", json!({ "action": "release", "tab": tab, "owner": "worker-1" })));
    assert_eq!(released["held"], json!(false), "{released}");
    assert_eq!(released["fencing"], json!(1), "{released}");

    let second = text(&call(&mut beta, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-2", "ttlSeconds": 60 })));
    assert_eq!(second["fencing"], json!(2), "{second}");
    assert_eq!(second["owner"], json!("worker-2"), "{second}");

    let closed = text(&call(&mut beta, "tabs", json!({ "action": "close", "tab": tab })));
    assert_eq!(closed["closed"], json!([tab]), "{closed}");

    drop(beta);
    drop(alpha);
    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}

/// Session identity end to end (mcp-session rows 4-15, T-SESS-01/02/05/06/08/09/11): the `_meta` session id on
/// `tools/call` becomes the relay header and the lease owner; a spoofed explicit owner is refused generically;
/// invalid `_meta` sessions are dropped by the MCP proxy (never forwarded, so CRLF cannot smuggle headers), while
/// a directly-sent invalid session header is refused by lease mutations at the relay. Sessions are per request:
/// nothing sticks between calls on one connection, and discover/list carry no session.
#[test]
fn lease_binds_to_the_mcp_session_id_per_request() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-session-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::rooted(home.clone());
    let relay_log = paths.relay_log();
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();

    let relay = Guard(
        Command::new(env!("CARGO_BIN_EXE_rowser"))
            .arg("serve")
            .env("OPENCODE_BROWSER_HOME", &home)
            .env("OPENCODE_BROWSER_PORT", port.to_string())
            .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("browse serve starts"),
    );
    let running = || runtime.block_on(async { browse_relay::client::request(port, "GET", "/version", &[], None, Duration::from_secs(1)).await.is_ok() });
    wait_for("the relay", Duration::from_secs(15), running);
    let relay_token = format!("Bearer {}", std::fs::read_to_string(paths.relay_token()).unwrap().trim());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (_lend, lends) = mpsc::unbounded_channel();
    runtime.spawn(fake_extension(port, paths, "session-test", seen, lends, None));
    let connected = || {
        let body = serde_json::to_vec(&json!({ "name": "status", "arguments": {} })).unwrap();
        runtime.block_on(async {
            let output =
                browse_relay::client::request(port, "POST", "/tools/call", &[("Authorization", relay_token.as_str())], Some(&body), Duration::from_secs(5))
                    .await
                    .unwrap();
            output.json().is_some_and(|v| v["content"][0]["text"].as_str().is_some_and(|t| t.contains("\"connected\":true")))
        })
    };
    wait_for("the extension to connect", Duration::from_secs(15), connected);

    const ALPHA: &str = "ses_CANARY_ALPHA";
    const BETA: &str = "ses_CANARY_BETA";
    let mut alpha = Mcp::start(&home, port);
    let mut beta = Mcp::start(&home, port);
    for (client, session) in [(&mut alpha, ALPHA), (&mut beta, BETA)] {
        let discover = client.request("server/discover", json!({ "_meta": session_meta(session) }));
        assert_eq!(discover["resultType"], "complete", "{discover}");
    }
    let call = |client: &mut Mcp, meta: Value, name: &str, arguments: Value| {
        client.request("tools/call", json!({ "name": name, "arguments": arguments, "_meta": meta }))
    };

    // tools/list is the same with and without a session (rows 11/13, T-SESS-11): the catalog carries none.
    let tool_names = |client: &mut Mcp, meta: Value| {
        let listed = client.request("tools/list", json!({ "_meta": meta }));
        listed["tools"].as_array().unwrap().iter().map(|tool| tool["name"].clone()).collect::<Vec<_>>()
    };
    let with_session = tool_names(&mut alpha, session_meta(ALPHA));
    assert!(with_session.contains(&json!("lease")), "{with_session:?}");
    assert_eq!(with_session, tool_names(&mut alpha, modern_meta()));

    let opened = |client: &mut Mcp, meta: Value| text(&call(client, meta, "tabs", json!({ "action": "new" })))["tab"].as_i64().unwrap();

    // Row 11/T-SESS-09: a session on tools/list does not stick to the next bare call.
    let tab1 = opened(&mut alpha, session_meta(ALPHA));
    let _ = tool_names(&mut beta, session_meta(BETA));
    let bare = call(&mut beta, modern_meta(), "lease", json!({ "action": "acquire", "tab": tab1 }));
    assert_eq!(bare["isError"], json!(true), "{bare}");
    assert!(error_text(&bare).contains("owner is required for acquire"), "{}", error_text(&bare));

    // Row 4: alpha acquires with no owner; the session is the owner.
    let acquired = text(&call(&mut alpha, session_meta(ALPHA), "lease", json!({ "action": "acquire", "tab": tab1 })));
    assert_eq!(acquired["owner"], json!(ALPHA), "{acquired}");
    assert_eq!(acquired["held"], json!(true), "{acquired}");
    assert_eq!(acquired["fencing"], json!(1), "{acquired}");

    // Rows 5/7 (T-SESS-06): beta spoofing alpha's owner is a generic mismatch naming neither canary;
    // beta with no owner is simply held by alpha (the holder exception), explicitly matching alpha renews.
    let spoof = call(&mut beta, session_meta(BETA), "lease", json!({ "action": "acquire", "tab": tab1, "owner": ALPHA }));
    assert_eq!(spoof["isError"], json!(true), "{spoof}");
    assert_eq!(error_message(&spoof), "owner must match the calling session");
    let serialized = spoof.to_string();
    assert!(!serialized.contains(ALPHA) && !serialized.contains(BETA), "{serialized}");
    let contested = call(&mut beta, session_meta(BETA), "lease", json!({ "action": "acquire", "tab": tab1 }));
    assert_eq!(contested["isError"], json!(true), "{contested}");
    assert!(error_text(&contested).contains(&format!("leased by {ALPHA}")) && error_text(&contested).contains("fencing 1"), "{}", error_text(&contested));
    let renewed = text(&call(&mut alpha, session_meta(ALPHA), "lease", json!({ "action": "acquire", "tab": tab1, "owner": ALPHA })));
    assert_eq!(renewed["fencing"], json!(1), "{renewed}");
    let renewed = text(&call(&mut alpha, session_meta(ALPHA), "lease", json!({ "action": "renew", "tab": tab1, "ttlSeconds": 30 })));
    assert_eq!(renewed["ttlSeconds"], json!(30), "{renewed}");

    // Row 6: beta renews and releases its own tab with no owner, then re-acquires it at the next fencing.
    let tab2 = opened(&mut beta, session_meta(BETA));
    let own = text(&call(&mut beta, session_meta(BETA), "lease", json!({ "action": "acquire", "tab": tab2 })));
    assert_eq!(own["owner"], json!(BETA), "{own}");
    assert_eq!(own["fencing"], json!(1), "{own}");
    let renewed = text(&call(&mut beta, session_meta(BETA), "lease", json!({ "action": "renew", "tab": tab2 })));
    assert_eq!(renewed["fencing"], json!(1), "{renewed}");
    let released = text(&call(&mut beta, session_meta(BETA), "lease", json!({ "action": "release", "tab": tab2 })));
    assert_eq!(released["held"], json!(false), "{released}");
    let second = text(&call(&mut beta, session_meta(BETA), "lease", json!({ "action": "acquire", "tab": tab2 })));
    assert_eq!(second["fencing"], json!(2), "{second}");
    assert_eq!(second["owner"], json!(BETA), "{second}");

    // Rows 10/16 (T-SESS-08): one pooled connection, three calls, three identities -- no stickiness, no bleed.
    let tab3 = opened(&mut alpha, modern_meta());
    let pooled = text(&call(&mut alpha, modern_meta(), "lease", json!({ "action": "acquire", "tab": tab3, "owner": "worker-pooled" })));
    assert_eq!(pooled["owner"], json!("worker-pooled"), "a bare call must not inherit the previous session: {pooled}");
    let tab4 = opened(&mut alpha, session_meta("ses_A2"));
    let a2 = text(&call(&mut alpha, session_meta("ses_A2"), "lease", json!({ "action": "acquire", "tab": tab4 })));
    assert_eq!(a2["owner"], json!("ses_A2"), "{a2}");

    // Generic session key (io.rowser/sessionID): same validation and lease semantics, accepted additively.
    // With both keys valid the generic one wins; an invalid generic value falls back to the legacy key.
    let tab_generic = opened(&mut alpha, modern_meta());
    let generic = text(&call(&mut alpha, generic_session_meta("ses_GENERIC"), "lease", json!({ "action": "acquire", "tab": tab_generic })));
    assert_eq!(generic["owner"], json!("ses_GENERIC"), "{generic}");
    let mut both = generic_session_meta("ses_GENERIC_2");
    both[browse_core::SESSION_META_KEY] = json!("ses_LEGACY_LOSES");
    let tab_both = opened(&mut alpha, modern_meta());
    let both_lease = text(&call(&mut alpha, both, "lease", json!({ "action": "acquire", "tab": tab_both })));
    assert_eq!(both_lease["owner"], json!("ses_GENERIC_2"), "both keys valid: the generic key wins: {both_lease}");
    let mut invalid_generic = generic_session_meta("bad session");
    invalid_generic[browse_core::SESSION_META_KEY] = json!("ses_LEGACY_WINS");
    let tab_fallback = opened(&mut alpha, modern_meta());
    let fallback = text(&call(&mut alpha, invalid_generic, "lease", json!({ "action": "acquire", "tab": tab_fallback })));
    assert_eq!(fallback["owner"], json!("ses_LEGACY_WINS"), "an invalid generic value is ignored: {fallback}");

    // Row 12: a legacy initialize connection still forwards its tools/call session (no era gating).
    let mut legacy = Mcp::start(&home, port);
    let init =
        legacy.request("initialize", json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "opencode", "version": "test" } }));
    assert_eq!(init["protocolVersion"], "2025-11-25", "{init}");
    legacy.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let tab5 = opened(&mut legacy, session_meta("ses_LEGACY"));
    let legacy_lease = text(&call(&mut legacy, session_meta("ses_LEGACY"), "lease", json!({ "action": "acquire", "tab": tab5 })));
    assert_eq!(legacy_lease["owner"], json!("ses_LEGACY"), "{legacy_lease}");

    // T-SESS-08: concurrent pooled calls on ONE connection. The server spawns a thread per tools/call with
    // the session captured per request before the spawn, so four acquires sent back-to-back (before any
    // answer is read) on four tabs with two alternating sessions must each land on their own tab owner --
    // no bleed across the race, unlike the sequential pooled rows above.
    {
        let pool_tabs: Vec<i64> = (0..4).map(|_| opened(&mut alpha, modern_meta())).collect();
        let owners = ["ses_POOL_A", "ses_POOL_B", "ses_POOL_A", "ses_POOL_B"];
        let first_id = alpha.next_id;
        for (index, (tab, owner)) in pool_tabs.iter().zip(owners.iter()).enumerate() {
            alpha.send(json!({
                "jsonrpc": "2.0",
                "id": first_id + index as u64,
                "method": "tools/call",
                "params": { "name": "lease", "arguments": { "action": "acquire", "tab": tab, "ttlSeconds": 30 }, "_meta": session_meta(owner) },
            }));
        }
        alpha.next_id += 4;
        let mut answers: Vec<(u64, Value)> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while answers.len() < 4 {
            assert!(Instant::now() < deadline, "pipelined pooled calls never answered: {answers:?}");
            let mut line = String::new();
            alpha.stdout.read_line(&mut line).unwrap();
            let message: Value = serde_json::from_str(line.trim()).unwrap_or_else(|_| panic!("not JSON: {line:?}"));
            if let Some(id) = message.get("id").and_then(Value::as_u64)
                && (first_id..first_id + 4).contains(&id)
            {
                answers.push((id, message["result"].clone()));
            }
        }
        for (index, (tab, owner)) in pool_tabs.iter().zip(owners.iter()).enumerate() {
            let id = first_id + index as u64;
            let result = &answers.iter().find(|(answer_id, _)| *answer_id == id).map(|(_, result)| result).unwrap();
            let acquired = text(result);
            assert_eq!(acquired["tab"], json!(tab), "call {id}: {acquired}");
            assert_eq!(acquired["owner"], json!(owner), "pipelined call {id} bled onto another session's tab: {acquired}");
            assert_eq!(acquired["fencing"], json!(1), "call {id}: {acquired}");
        }
        for (tab, owner) in pool_tabs.iter().zip(owners.iter()) {
            let released = text(&call(&mut alpha, session_meta(owner), "lease", json!({ "action": "release", "tab": tab })));
            assert_eq!(released["held"], json!(false), "owner {owner} release: {released}");
        }
    }

    // Rows 9 (T-SESS-01): invalid `_meta` sessions -- CRLF-bearing, control, oversize, non-string -- are dropped
    // by the proxy, so the call runs session-less (explicit owner) and no smuggled header ever takes effect.
    let tab6 = opened(&mut alpha, modern_meta());
    let crlf = call(&mut alpha, session_meta("a\r\nOpenCode-Browser-Session: ses_victim"), "lease", json!({ "action": "acquire", "tab": tab6 }));
    assert_eq!(crlf["isError"], json!(true), "{crlf}");
    assert!(error_text(&crlf).contains("owner is required for acquire"), "{}", error_text(&crlf));
    assert!(!crlf.to_string().contains("ses_victim"), "{crlf}");
    let mut numeric = modern_meta();
    numeric["ai.opencode/sessionID"] = json!(42);
    let oversize = "a".repeat(257);
    for meta in [
        session_meta("a\r\nOpenCode-Browser-Session: ses_victim"),
        session_meta("bad session"),
        session_meta("bad\nsession"),
        session_meta(&oversize),
        numeric.clone(),
    ] {
        let acquired = text(&call(&mut alpha, meta, "lease", json!({ "action": "acquire", "tab": tab6, "owner": "worker-1" })));
        assert_eq!(acquired["owner"], json!("worker-1"), "an invalid session must be dropped, not forwarded: {acquired}");
        assert_eq!(acquired["fencing"], json!(1), "{acquired}");
    }
    let status = call(&mut alpha, session_meta(ALPHA), "status", json!({}));
    assert_ne!(status["isError"], true, "the connection after invalid sessions still answers: {status}");

    // T-SESS-02: a CRLF-bearing clientInfo.name is not forwarded verbatim either, so it cannot smuggle a session.
    let mut evil = Mcp::start(&home, port);
    let init = evil.request(
        "initialize",
        json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "opencode\r\nOpenCode-Browser-Session: ses_victim", "version": "test" } }),
    );
    assert_eq!(init["protocolVersion"], "2025-11-25", "{init}");
    evil.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let listed = evil.request("tools/list", json!({}));
    assert!(listed["tools"].as_array().is_some_and(|tools| tools.iter().any(|tool| tool["name"] == "lease")), "{listed}");
    let tab7 = text(&evil.request("tools/call", json!({ "name": "tabs", "arguments": { "action": "new" } })))["tab"].as_i64().unwrap();
    let smuggled = evil.request("tools/call", json!({ "name": "lease", "arguments": { "action": "acquire", "tab": tab7 } }));
    assert_eq!(smuggled["isError"], json!(true), "{smuggled}");
    assert!(error_text(&smuggled).contains("owner is required for acquire"), "{}", error_text(&smuggled));
    assert!(!smuggled.to_string().contains("ses_victim"), "{smuggled}");

    // Row 14 at the relay, direct HTTP: a valid header binds (mismatch refused generically), a present-but-invalid
    // header is refused on mutations (no downgrade), and an absent header keeps the legacy explicit owner.
    let direct = |session: Option<&str>, arguments: Value| -> Value {
        let mut headers = vec![("Authorization", relay_token.as_str())];
        if let Some(session) = session {
            headers.push(("OpenCode-Browser-Session", session));
        }
        let body = serde_json::to_vec(&json!({ "name": "lease", "arguments": arguments })).unwrap();
        runtime
            .block_on(async { browse_relay::client::request(port, "POST", "/tools/call", &headers, Some(&body), Duration::from_secs(5)).await.unwrap() })
            .json()
            .expect("a tool output")
    };
    let tab8 = opened(&mut alpha, modern_meta());
    let mismatch = direct(Some(BETA), json!({ "action": "acquire", "tab": tab1, "owner": ALPHA }));
    assert_eq!(mismatch["isError"], json!(true), "{mismatch}");
    assert_eq!(error_message(&mismatch), "owner must match the calling session");
    assert!(!mismatch.to_string().contains(ALPHA) && !mismatch.to_string().contains(BETA), "{mismatch}");
    for arguments in [json!({ "action": "acquire", "tab": tab8, "owner": "worker-direct" }), json!({ "action": "acquire", "tab": tab8 })] {
        let invalid = direct(Some("bad session"), arguments);
        assert_eq!(invalid["isError"], json!(true), "{invalid}");
        assert_eq!(error_message(&invalid), "invalid session header");
    }
    let legacy = text(&direct(None, json!({ "action": "acquire", "tab": tab8, "owner": "worker-direct" })));
    assert_eq!(legacy["owner"], json!("worker-direct"), "{legacy}");
    let released = text(&direct(None, json!({ "action": "release", "tab": tab8, "owner": "worker-direct" })));
    assert_eq!(released["held"], json!(false), "{released}");
    let bound = text(&direct(Some(BETA), json!({ "action": "acquire", "tab": tab8 })));
    assert_eq!(bound["owner"], json!(BETA), "{bound}");
    assert_eq!(bound["fencing"], json!(2), "{bound}");

    // Presence is explicit at the HTTP boundary too: an obs-text session header cannot be read as visible
    // ASCII, but it is still a present header, so it is `Invalid` rather than the legacy absent path. The
    // typed test client only sends `&str` header values, so this uses one raw loopback request.
    let body = serde_json::to_vec(&json!({
        "name": "lease",
        "arguments": { "action": "acquire", "tab": tab8, "owner": "worker-direct" }
    }))
    .unwrap();
    let mut raw_request =
        format!("POST /tools/call HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {relay_token}\r\nOpenCode-Browser-Session: ").into_bytes();
    raw_request.extend_from_slice(&[0xff, 0xfe]);
    raw_request.extend_from_slice(format!("\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes());
    raw_request.extend_from_slice(&body);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(&raw_request).unwrap();
    let mut raw_response = Vec::new();
    stream.read_to_end(&mut raw_response).unwrap();
    let split = raw_response.windows(4).position(|window| window == b"\r\n\r\n").expect("an HTTP response head");
    let unreadable: Value = serde_json::from_slice(&raw_response[split + 4..]).unwrap();
    assert_eq!(unreadable["isError"], json!(true), "{unreadable}");
    assert_eq!(error_message(&unreadable), "invalid session header", "{unreadable}");

    // Rows 15 (T-SESS-05/06): canaries appear nowhere outside lease owner/holder fields -- not in `status` or
    // `tabs` output, and not in the relay log, which records lease refusals generically.
    let status = call(&mut alpha, session_meta(ALPHA), "status", json!({}));
    assert!(!status.to_string().contains(ALPHA) && !status.to_string().contains(BETA), "{status}");
    let tabs = call(&mut beta, session_meta(BETA), "tabs", json!({ "action": "list" }));
    assert!(!tabs.to_string().contains(ALPHA) && !tabs.to_string().contains(BETA), "{tabs}");
    for canary in ["ses_GENERIC", "ses_GENERIC_2", "ses_LEGACY_LOSES", "ses_LEGACY_WINS"] {
        assert!(!status.to_string().contains(canary) && !tabs.to_string().contains(canary), "{canary} leaked: {status} {tabs}");
    }
    let holder = text(&call(&mut beta, session_meta(BETA), "lease", json!({ "action": "status", "tab": tab1 })));
    assert_eq!(holder["owner"], json!(ALPHA), "lease status shows the holder by design: {holder}");
    let log = std::fs::read_to_string(&relay_log).unwrap_or_default();
    assert!(log.contains("lease refused"), "lease refusals log generically: {log}");
    for canary in [ALPHA, BETA, "ses_victim", "ses_GENERIC", "ses_GENERIC_2", "ses_LEGACY_LOSES", "ses_LEGACY_WINS"] {
        assert!(!log.contains(canary), "relay log must not contain {canary}: {log}");
    }

    drop(evil);
    drop(legacy);
    drop(beta);
    drop(alpha);
    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}

/// Lease enforcement over MCP (the relay runs with `OPENCODE_BROWSER_LEASE_ENFORCE=write`): a write tool on a
/// tab refuses before any page work unless the calling session holds the tab's live lease -- no lease, another
/// session, and an expired lease all refuse, `fill_secret` included -- while the holder's fill reaches the page
/// (the fake extension sees its CDP; it cannot complete a real fill, so "reaches the page" is the CDP count
/// moving and the error no longer being a lease refusal) and the holder's fill_secret reaches its own
/// fail-closed resolver check. Read-only/bookkeeping tools stay ungated.
#[test]
fn lease_enforcement_gates_write_tools_over_mcp() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-lease-enforce-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::rooted(home.clone());
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();

    let relay = Guard(
        Command::new(env!("CARGO_BIN_EXE_rowser"))
            .arg("serve")
            .env("OPENCODE_BROWSER_HOME", &home)
            .env("OPENCODE_BROWSER_PORT", port.to_string())
            .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
            .env("OPENCODE_BROWSER_LEASE_ENFORCE", "write")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("browse serve starts"),
    );
    let running = || runtime.block_on(async { browse_relay::client::request(port, "GET", "/version", &[], None, Duration::from_secs(1)).await.is_ok() });
    wait_for("the relay", Duration::from_secs(15), running);
    let relay_token = format!("Bearer {}", std::fs::read_to_string(paths.relay_token()).unwrap().trim());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (_lend, lends) = mpsc::unbounded_channel();
    runtime.spawn(fake_extension(port, paths, "lease-enforce-test", seen.clone(), lends, None));
    let connected = || {
        let body = serde_json::to_vec(&json!({ "name": "status", "arguments": {} })).unwrap();
        runtime.block_on(async {
            let output =
                browse_relay::client::request(port, "POST", "/tools/call", &[("Authorization", relay_token.as_str())], Some(&body), Duration::from_secs(5))
                    .await
                    .unwrap();
            output.json().is_some_and(|v| v["content"][0]["text"].as_str().is_some_and(|t| t.contains("\"connected\":true")))
        })
    };
    wait_for("the extension to connect", Duration::from_secs(15), connected);

    const ALPHA: &str = "ses_enforce_alpha";
    const BETA: &str = "ses_enforce_beta";
    let mut alpha = Mcp::start(&home, port);
    let mut beta = Mcp::start(&home, port);
    for client in [&mut alpha, &mut beta] {
        let discover = client.request("server/discover", json!({ "_meta": modern_meta() }));
        assert_eq!(discover["resultType"], "complete", "{discover}");
    }
    let call = |client: &mut Mcp, name: &str, arguments: Value, session: &str| {
        client.request("tools/call", json!({ "name": name, "arguments": arguments, "_meta": session_meta(session) }))
    };
    let cdp_count = |seen: &Arc<Mutex<Vec<Value>>>| seen.lock().unwrap().iter().filter(|c| c["method"] == "debugger.sendCommand").count();
    let refused = |result: &Value, needle: &str| {
        assert_eq!(result["isError"], json!(true), "{result}");
        let message = error_text(result);
        assert!(message.contains(needle), "{message}");
        message
    };

    let tab = text(&call(&mut alpha, "tabs", json!({ "action": "new" }), ALPHA))["tab"].as_i64().unwrap();

    // No lease: fill and fill_secret refuse before any CDP reaches the extension.
    let before = cdp_count(&seen);
    let result = call(&mut beta, "fill", json!({ "tab": tab, "selector": "#field", "value": "x", "timeout": 1000 }), BETA);
    assert!(refused(&result, "no live lease").contains("lease acquire"));
    let result = call(&mut alpha, "fill_secret", json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw", "timeout": 1000 }), ALPHA);
    refused(&result, "no live lease");
    assert_eq!(cdp_count(&seen), before, "a lease refusal must not start page work");

    // Acquired by alpha's session: beta still refuses (naming the holder), alpha reaches the page.
    let acquired = text(&call(&mut alpha, "lease", json!({ "action": "acquire", "tab": tab }), ALPHA));
    assert_eq!(acquired["owner"], json!(ALPHA), "{acquired}");

    let before = cdp_count(&seen);
    let result = call(&mut beta, "fill", json!({ "tab": tab, "selector": "#field", "value": "x", "timeout": 1000 }), BETA);
    assert!(refused(&result, &format!("leased by {ALPHA}")).contains("fencing 1"));
    let result = call(&mut beta, "fill_secret", json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw", "timeout": 1000 }), BETA);
    refused(&result, &format!("leased by {ALPHA}"));
    assert_eq!(cdp_count(&seen), before, "another session's refusal must not start page work");

    // Bookkeeping is not gated: beta can still read the lease and the tabs.
    let status = text(&call(&mut beta, "lease", json!({ "action": "status", "tab": tab }), BETA));
    assert_eq!(status["owner"], json!(ALPHA), "{status}");
    let listed = text(&call(&mut beta, "tabs", json!({ "action": "list" }), BETA));
    assert!(listed["tabs"].as_array().is_some_and(|tabs| tabs.iter().any(|t| t["tab"] == tab)), "{listed}");

    // The holder's fill and fill_secret pass the gate and start page work: CDP moves and the failure (the fake
    // extension has no DOM to fill) is not a lease refusal.
    let not_a_lease_refusal = |result: &Value| {
        let message = error_text(result);
        for needle in ["no live lease", "leased by", "lease acquire", "owner must match"] {
            assert!(!message.contains(needle), "holder call must pass the lease gate: {message}");
        }
    };
    let before = cdp_count(&seen);
    let result = call(&mut alpha, "fill", json!({ "tab": tab, "selector": "#field", "value": "x", "timeout": 1000 }), ALPHA);
    not_a_lease_refusal(&result);
    assert!(cdp_count(&seen) > before, "the holder's fill must reach the page");
    // fill_secret then fails closed on its own terms (no resolver is configured in the public binary, before
    // the page is touched): that error, not a lease refusal and with no CDP, proves it passed the gate.
    let before = cdp_count(&seen);
    let result = call(&mut alpha, "fill_secret", json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw", "timeout": 1000 }), ALPHA);
    not_a_lease_refusal(&result);
    assert!(error_text(&result).contains("no secret resolver is configured"), "{}", error_text(&result));
    assert_eq!(cdp_count(&seen), before, "fill_secret fails closed before the page without a resolver");

    // click and eval are write-gated too: beta refuses before any CDP, alpha passes the gate and reaches the page.
    let before = cdp_count(&seen);
    let result = call(&mut beta, "click", json!({ "tab": tab, "selector": "#field", "timeout": 1000 }), BETA);
    refused(&result, &format!("leased by {ALPHA}"));
    assert_eq!(cdp_count(&seen), before, "click refusal must not start page work");
    let result = call(&mut alpha, "click", json!({ "tab": tab, "selector": "#field", "timeout": 1000 }), ALPHA);
    not_a_lease_refusal(&result);
    assert!(error_text(&result).contains("No element matches"), "the holder's click must reach the page: {}", error_text(&result));
    let before = cdp_count(&seen);
    let result = call(&mut beta, "eval", json!({ "tab": tab, "expression": "document.title" }), BETA);
    refused(&result, &format!("leased by {ALPHA}"));
    assert_eq!(cdp_count(&seen), before, "eval refusal must not start page work");
    let before = cdp_count(&seen);
    let result = call(&mut alpha, "eval", json!({ "tab": tab, "expression": "document.title" }), ALPHA);
    not_a_lease_refusal(&result);
    let message = error_text(&result);
    assert!(message.contains("document changed") || cdp_count(&seen) > before, "the holder's eval must reach the page: {message}");

    // Read-only snapshot is never gated: beta's call is not a lease refusal.
    let result = call(&mut beta, "snapshot", json!({ "tab": tab }), BETA);
    not_a_lease_refusal(&result);

    // hitl is write-gated deliberately (one-writer by design): beta's start refuses before page work.
    let before = cdp_count(&seen);
    let result = call(&mut beta, "hitl", json!({ "tab": tab, "action": "start" }), BETA);
    refused(&result, &format!("leased by {ALPHA}"));
    assert_eq!(cdp_count(&seen), before, "hitl refusal must not start page work");

    // Expired: a 1 s lease, waited out, refuses its former holder before page work.
    let tab2 = text(&call(&mut alpha, "tabs", json!({ "action": "new" }), ALPHA))["tab"].as_i64().unwrap();
    let acquired = text(&call(&mut alpha, "lease", json!({ "action": "acquire", "tab": tab2, "ttlSeconds": 1 }), ALPHA));
    assert_eq!(acquired["fencing"], json!(1), "{acquired}");
    std::thread::sleep(Duration::from_millis(1150));
    let before = cdp_count(&seen);
    let result = call(&mut alpha, "fill", json!({ "tab": tab2, "selector": "#field", "value": "x", "timeout": 1000 }), ALPHA);
    assert!(refused(&result, "no live lease").contains("last fencing 1"));
    assert_eq!(cdp_count(&seen), before);

    drop(beta);
    drop(alpha);
    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}

/// T-SESS-01/02/11 at the wire: a `TcpListener` spy stands in for the relay and records every raw request
/// head the `browse mcp` proxy sends it. A CRLF-bearing `_meta` session and a CRLF-bearing
/// `clientInfo.name` must smuggle no header (and no duplicate session header) onto the wire; a good
/// session goes out exactly once on `tools/call` only -- never on `tools/list`, discover or instructions --
/// and the call after an attack is unaffected. (The writer-level half is `http::tests` in `browse`.)
#[test]
fn mcp_wire_spy_shows_no_smuggled_or_sticky_session_headers() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-wirespy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    // The spy relay: answers just enough for the proxy to run (a current rust /version, instructions, one
    // tool spec, one ok tool result) and keeps every raw request it received.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    {
        let seen = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let complete = raw.windows(4).position(|w| w == b"\r\n\r\n").is_some_and(|at| {
                        let head = String::from_utf8_lossy(&raw[..at]).to_lowercase();
                        let len: usize = head
                            .lines()
                            .find(|line| line.starts_with("content-length:"))
                            .and_then(|line| line.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap_or(0));
                        raw.len() >= at + 4 + len
                    });
                    if complete {
                        break;
                    }
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&raw).into_owned();
                seen.lock().unwrap().push(text.clone());
                let path = text.split_whitespace().nth(1).unwrap_or("").split('?').next().unwrap_or("");
                let body = match path {
                    "/version" => json!({ "version": "0.3.1-spy", "buildId": "spy", "instanceId": "spy", "startedAt": "2026-01-01T00:00:00Z", "shutdownProtocol": 1, "runtime": "rust", "pid": 424242 }).to_string(),
                    "/instructions" => json!({ "instructions": "spy instructions" }).to_string(),
                    "/tools" => json!([{ "name": "status", "description": "spy status", "inputSchema": { "type": "object", "properties": {} } }]).to_string(),
                    "/tools/call" => json!({ "content": [{ "type": "text", "text": "ok" }] }).to_string(),
                    _ => json!({}).to_string(),
                };
                let response =
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(response.as_bytes());
            }
        });
    }

    let heads = |prefix: &str| -> Vec<String> {
        seen.lock().unwrap().iter().filter_map(|raw| raw.split("\r\n\r\n").next()).filter(|head| head.starts_with(prefix)).map(str::to_string).collect()
    };
    let session_lines: fn(&str) -> Vec<&str> = |head| head.lines().filter(|line| line.to_lowercase().starts_with("opencode-browser-session:")).collect();

    let mut client = Mcp::start(&home, port);
    let discover = client.request("server/discover", json!({ "_meta": modern_meta() }));
    assert_eq!(discover["resultType"], "complete", "{discover}");

    // T-SESS-11: a session on tools/list never reaches the wire.
    let _listed = client.request("tools/list", json!({ "_meta": session_meta("ses_spy_good") }));
    let tools_heads = heads("GET /tools ");
    assert!(!tools_heads.is_empty(), "the spy saw no GET /tools: {:?}", seen.lock().unwrap());
    assert!(tools_heads.iter().all(|head| session_lines(head).is_empty()), "tools/list must carry no session header: {tools_heads:?}");
    for head in heads("GET /instructions ") {
        assert!(session_lines(&head).is_empty(), "instructions must carry no session header: {head:?}");
    }

    // A valid session goes out exactly once on tools/call.
    let _ = client.request("tools/call", json!({ "name": "status", "arguments": {}, "_meta": session_meta("ses_spy_good") }));
    let calls = heads("POST /tools/call ");
    assert_eq!(session_lines(calls.last().unwrap()), vec!["OpenCode-Browser-Session: ses_spy_good"], "{calls:?}");
    assert!(calls.last().unwrap().contains("OpenCode-Browser-Client: opencode"), "{calls:?}");

    // The generic session key goes out under the same header exactly once; with both keys the generic one wins.
    let _ = client.request("tools/call", json!({ "name": "status", "arguments": {}, "_meta": generic_session_meta("ses_spy_generic") }));
    let calls = heads("POST /tools/call ");
    assert_eq!(session_lines(calls.last().unwrap()), vec!["OpenCode-Browser-Session: ses_spy_generic"], "{calls:?}");
    let mut both = generic_session_meta("ses_spy_generic2");
    both[browse_core::SESSION_META_KEY] = json!("ses_spy_legacy");
    let _ = client.request("tools/call", json!({ "name": "status", "arguments": {}, "_meta": both }));
    let calls = heads("POST /tools/call ");
    assert_eq!(session_lines(calls.last().unwrap()), vec!["OpenCode-Browser-Session: ses_spy_generic2"], "{calls:?}");

    // T-SESS-01: the CRLF session is dropped by the proxy, so nothing smuggled reaches the wire at all --
    // no injected header, no victim session, no duplicate session line; every head still parses as
    // a request line plus `name: value` lines.
    let _ = client.request(
        "tools/call",
        json!({ "name": "status", "arguments": {}, "_meta": session_meta("a\r\nX-Injected: 1\r\nOpenCode-Browser-Session: ses_victim") }),
    );
    let calls = heads("POST /tools/call ");
    let last = calls.last().unwrap();
    assert!(!last.contains("X-Injected") && !last.contains("ses_victim"), "smuggled header reached the wire: {last:?}");
    assert!(session_lines(last).is_empty(), "a dropped session must send no session header: {last:?}");
    for (index, line) in last.lines().enumerate() {
        assert!(index == 0 || line.contains(": "), "unparseable header line {index}: {line:?} in {last:?}");
    }

    // The generic key is validated the same way: a CRLF-bearing generic value smuggles nothing either.
    let _ = client.request(
        "tools/call",
        json!({ "name": "status", "arguments": {}, "_meta": generic_session_meta("a\r\nX-Injected: 1\r\nOpenCode-Browser-Session: ses_victim") }),
    );
    let calls = heads("POST /tools/call ");
    let last = calls.last().unwrap();
    assert!(!last.contains("X-Injected") && !last.contains("ses_victim"), "smuggled header reached the wire: {last:?}");
    assert!(session_lines(last).is_empty(), "a dropped generic session must send no session header: {last:?}");

    // The next call is unaffected: a good session still goes out exactly once.
    let _ = client.request("tools/call", json!({ "name": "status", "arguments": {}, "_meta": session_meta("ses_spy_good") }));
    let calls = heads("POST /tools/call ");
    assert_eq!(session_lines(calls.last().unwrap()), vec!["OpenCode-Browser-Session: ses_spy_good"], "{calls:?}");

    // T-SESS-02: a CRLF-bearing clientInfo.name (legacy initialize) is sent as no name, never verbatim.
    let mut legacy = Mcp::start(&home, port);
    let init = legacy.request(
        "initialize",
        json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "opencode\r\nOpenCode-Browser-Session: ses_victim", "version": "test" } }),
    );
    assert_eq!(init["protocolVersion"], "2025-11-25", "{init}");
    legacy.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let _ = legacy.request("tools/call", json!({ "name": "status", "arguments": {} }));
    let calls = heads("POST /tools/call ");
    let last = calls.last().unwrap();
    assert!(!last.contains("ses_victim") && !last.contains("X-Injected"), "smuggled header reached the wire: {last:?}");
    assert!(session_lines(last).is_empty(), "{last:?}");
    assert!(!last.contains("OpenCode-Browser-Client: opencode\r\n"), "an invalid client name must not go out verbatim: {last:?}");

    drop(legacy);
    drop(client);
    let _ = std::fs::remove_dir_all(&home);
}

/// T-SESS-05/06: the session/mismatch canaries appear nowhere outside lease owner/holder fields -- not in
/// `status`/`tabs` output, not in the wire-spy's sibling channels: the relay log file, the relay's debug
/// stderr (`OPENCODE_BROWSER_DEBUG=1`) and the MCP child's own stderr. The log file itself is mode 600.
#[test]
fn debug_stderr_and_relay_log_carry_no_session_canaries() {
    let home: PathBuf = std::env::temp_dir().join(format!("browse-mcp-debugsweep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::rooted(home.clone());
    let relay_log = paths.relay_log();
    let relay_stderr = home.join("relay-stderr.txt");
    let alpha_stderr = home.join("alpha-stderr.txt");
    let beta_stderr = home.join("beta-stderr.txt");
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();

    let relay_stderr_file = std::fs::File::create(&relay_stderr).unwrap();
    let relay = Guard(
        Command::new(env!("CARGO_BIN_EXE_rowser"))
            .arg("serve")
            .env("OPENCODE_BROWSER_HOME", &home)
            .env("OPENCODE_BROWSER_PORT", port.to_string())
            .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
            .env("OPENCODE_BROWSER_DEBUG", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::from(relay_stderr_file))
            .spawn()
            .expect("browse serve starts"),
    );
    let running = || runtime.block_on(async { browse_relay::client::request(port, "GET", "/version", &[], None, Duration::from_secs(1)).await.is_ok() });
    wait_for("the relay", Duration::from_secs(15), running);
    let relay_token = format!("Bearer {}", std::fs::read_to_string(paths.relay_token()).unwrap().trim());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (_lend, lends) = mpsc::unbounded_channel();
    runtime.spawn(fake_extension(port, paths.clone(), "debug-sweep-test", seen, lends, None));
    let connected = || {
        let body = serde_json::to_vec(&json!({ "name": "status", "arguments": {} })).unwrap();
        runtime.block_on(async {
            let output =
                browse_relay::client::request(port, "POST", "/tools/call", &[("Authorization", relay_token.as_str())], Some(&body), Duration::from_secs(5))
                    .await
                    .unwrap();
            output.json().is_some_and(|v| v["content"][0]["text"].as_str().is_some_and(|t| t.contains("\"connected\":true")))
        })
    };
    wait_for("the extension to connect", Duration::from_secs(15), connected);

    const ALPHA: &str = "ses_DEBUG_ALPHA";
    const BETA: &str = "ses_DEBUG_BETA";
    let mut alpha = Mcp::start_with_stderr(&home, port, &alpha_stderr);
    let mut beta = Mcp::start_with_stderr(&home, port, &beta_stderr);
    for (client, session) in [(&mut alpha, ALPHA), (&mut beta, BETA)] {
        let discover = client.request("server/discover", json!({ "_meta": session_meta(session) }));
        assert_eq!(discover["resultType"], "complete", "{discover}");
    }
    let call = |client: &mut Mcp, meta: Value, name: &str, arguments: Value| {
        client.request("tools/call", json!({ "name": name, "arguments": arguments, "_meta": meta }))
    };

    let tab = text(&call(&mut alpha, session_meta(ALPHA), "tabs", json!({ "action": "new" })))["tab"].as_i64().unwrap();
    let acquired = text(&call(&mut alpha, session_meta(ALPHA), "lease", json!({ "action": "acquire", "tab": tab })));
    assert_eq!(acquired["owner"], json!(ALPHA), "{acquired}");

    // Mismatch (spoof) and contested acquires: generic or holder-naming results, neither session in the log.
    let spoof = call(&mut beta, session_meta(BETA), "lease", json!({ "action": "acquire", "tab": tab, "owner": ALPHA }));
    assert_eq!(spoof["isError"], json!(true), "{spoof}");
    assert_eq!(error_message(&spoof), "owner must match the calling session");
    assert!(!spoof.to_string().contains(ALPHA) && !spoof.to_string().contains(BETA), "{spoof}");
    let contested = call(&mut beta, session_meta(BETA), "lease", json!({ "action": "acquire", "tab": tab }));
    assert_eq!(contested["isError"], json!(true), "{contested}");
    // Direct HTTP with the canary sessions: valid-header mismatch and a present-but-invalid header.
    let direct = |session: &str, owner: &str| -> Value {
        let body = serde_json::to_vec(&json!({ "name": "lease", "arguments": { "action": "acquire", "tab": tab, "owner": owner } })).unwrap();
        runtime
            .block_on(async {
                browse_relay::client::request(
                    port,
                    "POST",
                    "/tools/call",
                    &[("Authorization", relay_token.as_str()), ("OpenCode-Browser-Session", session)],
                    Some(&body),
                    Duration::from_secs(5),
                )
                .await
                .unwrap()
            })
            .json()
            .expect("a tool output")
    };
    let mismatch = direct(BETA, ALPHA);
    assert_eq!(mismatch["isError"], json!(true), "{mismatch}");
    assert!(!mismatch.to_string().contains(ALPHA) && !mismatch.to_string().contains(BETA), "{mismatch}");
    let invalid = direct("bad session", "worker-1");
    assert_eq!(invalid["isError"], json!(true), "{invalid}");

    // Non-lease output stays clean for both sessions; lease status is the one by-design holder display.
    for (client, meta) in [(&mut alpha, session_meta(ALPHA)), (&mut beta, session_meta(BETA))] {
        let status = call(client, meta.clone(), "status", json!({}));
        assert!(!status.to_string().contains(ALPHA) && !status.to_string().contains(BETA), "{status}");
        let tabs = call(client, meta, "tabs", json!({ "action": "list" }));
        assert!(!tabs.to_string().contains(ALPHA) && !tabs.to_string().contains(BETA), "{tabs}");
    }
    let holder = text(&call(&mut beta, session_meta(BETA), "lease", json!({ "action": "status", "tab": tab })));
    assert_eq!(holder["owner"], json!(ALPHA), "lease status shows the holder by design: {holder}");
    let released = text(&call(&mut alpha, session_meta(ALPHA), "lease", json!({ "action": "release", "tab": tab })));
    assert_eq!(released["held"], json!(false), "{released}");

    drop(beta);
    drop(alpha);

    // The log channels settle asynchronously; wait until the generic lease-refusal line is actually there,
    // so the absence assertions below are over a log that demonstrably recorded these calls.
    wait_for("the generic lease-refusal log line", Duration::from_secs(15), || {
        std::fs::read_to_string(&relay_log).map(|log| log.contains("lease refused")).unwrap_or(false)
    });
    let log = std::fs::read_to_string(&relay_log).unwrap_or_default();
    let stderr = std::fs::read_to_string(&relay_stderr).unwrap_or_default();
    assert!(stderr.contains("[browse relay]"), "debug stderr must be live for this sweep to mean anything: {stderr}");
    assert!(stderr.contains("lease refused"), "debug stderr must mirror the log line: {stderr}");
    for canary in [ALPHA, BETA, "ses_victim"] {
        assert!(!log.contains(canary), "relay log must not contain {canary}: {log}");
        assert!(!stderr.contains(canary), "relay debug stderr must not contain {canary}: {stderr}");
        for file in [&alpha_stderr, &beta_stderr] {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            assert!(!text.contains(canary), "MCP stderr {} must not contain {canary}: {text}", file.display());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&relay_log).unwrap().permissions().mode() & 0o777, 0o600, "relay.log must be mode 600");
    }

    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// Measured tools/list conformance, tool vs protocol errors, and ax_snapshot output schemas

fn scratch_home(name: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("browse-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    home
}

fn start_relay(runtime: &tokio::runtime::Runtime, home: &Path, port: u16, envs: &[(&str, &str)]) -> Guard {
    start_relay_launch(runtime, home, port, &ProfileLaunch { binary: env!("CARGO_BIN_EXE_rowser"), flags: &[], envs })
}

fn start_relay_launch(runtime: &tokio::runtime::Runtime, home: &Path, port: u16, launch: &ProfileLaunch<'_>) -> Guard {
    let mut command = Command::new(launch.binary);
    for name in PROFILE_ENV_VARS {
        command.env_remove(name);
    }
    command
        .arg("serve")
        .args(launch.flags)
        .env("OPENCODE_BROWSER_HOME", home)
        .env("OPENCODE_BROWSER_PORT", port.to_string())
        .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in launch.envs {
        command.env(key, value);
    }
    let relay = Guard(command.spawn().expect("browse serve starts"));
    let running = || runtime.block_on(async { browse_relay::client::request(port, "GET", "/version", &[], None, Duration::from_secs(1)).await.is_ok() });
    wait_for("the relay", Duration::from_secs(15), running);
    relay
}

fn initialize(mcp: &mut Mcp) {
    mcp.request("initialize", json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "opencode", "version": "test" } }));
    mcp.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
}

/// The real `tools/list` of one relay, on the `all` surface: 35/36 with the legacy profile (Labs off/on)
/// and 46/47 with the Rowser profile. Labs (`pdf`) turns on through the extension's settings event, so the
/// count is measured, never derived from `local_tools()`.
fn listed_tools(rowse: bool, pdf: bool, launch: &ProfileLaunch<'_>) -> Vec<Value> {
    let home = scratch_home(&format!("profile-{}-{}-{}", usize::from(rowse), usize::from(pdf), NEXT_HOME.fetch_add(1, Ordering::Relaxed)));
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let relay = start_relay_launch(&runtime, &home, port, launch);
    let paths = Paths::rooted(home.clone());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (_lend, lends) = mpsc::unbounded_channel();
    let labs = pdf.then(|| json!({ "pdf": "on" }));
    runtime.spawn(fake_extension(port, paths, "conformance", seen, lends, labs));
    let mut mcp = Mcp::start_launch(&home, port, Stdio::inherit(), Some("all"), launch);
    initialize(&mut mcp);
    let expected = match (rowse, pdf) {
        (false, false) => 35,
        (false, true) => 36,
        (true, false) => 46,
        (true, true) => 47,
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let tools = mcp.request("tools/list", json!({}))["tools"].as_array().cloned().unwrap_or_default();
        if tools.len() == expected || Instant::now() >= deadline {
            let names: Vec<&Value> = tools.iter().map(|tool| &tool["name"]).collect();
            assert_eq!(tools.len(), expected, "tools/list measured {names:?}");
            drop(mcp);
            drop(relay);
            let _ = std::fs::remove_dir_all(&home);
            return tools;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn has(tools: &[Value], name: &str) -> bool {
    tools.iter().any(|tool| tool["name"] == name)
}

fn tool_by_name(tools: &[Value], name: &str) -> Value {
    tools.iter().find(|tool| tool["name"] == name).unwrap_or_else(|| panic!("{name} missing from tools/list")).clone()
}

#[test]
fn mcp_tools_list_counts_are_measured_per_surface_and_labs() {
    // `rowser` default ON: 46 MCP tools with Labs off, 47 registered with `pdf` on.
    let rowser = ProfileLaunch { binary: env!("CARGO_BIN_EXE_rowser"), flags: &[], envs: &[] };
    let on = listed_tools(true, false, &rowser);
    for rowse in [
        "spawn_raptor",
        "destroy_raptor",
        "ax_snapshot",
        "act",
        "imprint_save",
        "imprint_clone",
        "request_flare",
        "vault_fill",
        "hunt",
        "human_control",
        "vault_totp",
    ] {
        assert!(has(&on, rowse), "{rowse} must be listed with the `rowser` default profile on");
    }
    assert!(has(&on, "execute"), "the all surface lists execute");
    assert!(!has(&on, "pdf"), "pdf is Labs and off by default");
    let on_pdf = listed_tools(true, true, &rowser);
    assert!(has(&on_pdf, "pdf"), "the extension's Labs setting lists pdf");

    // The schemas an agent reads are really on the wire: the completed output schemas and proxyRef.
    for name in ["ax_snapshot", "vault_fill", "human_control", "imprint_save", "imprint_clone"] {
        assert!(tool_by_name(&on, name)["outputSchema"].is_object(), "{name} declares outputSchema");
    }
    let save_schema = tool_by_name(&on, "imprint_save")["outputSchema"].clone();
    assert!(
        save_schema["required"].as_array().is_some_and(|required| required.iter().any(|field| field == "imprint_id")),
        "imprint_save requires its imprint_id: {save_schema}"
    );
    let clone_schema = tool_by_name(&on, "imprint_clone")["outputSchema"].clone();
    assert_eq!(clone_schema["properties"]["raptor_ids"]["type"], "array", "imprint_clone returns raptor_ids: {clone_schema}");
    assert_eq!(clone_schema["properties"]["tabs"]["items"]["type"], "integer", "imprint_clone returns tab ids: {clone_schema}");
    let spawn = tool_by_name(&on, "spawn_raptor");
    assert!(spawn["inputSchema"]["properties"]["flank"]["properties"]["proxyRef"].is_object(), "{spawn}");

    // Legacy alias (`ephemeral-browse`) default OFF: 35 MCP tools with Labs off, 36 registered with `pdf` on.
    let legacy = ProfileLaunch { binary: env!("CARGO_BIN_EXE_ephemeral-browse"), flags: &[], envs: &[] };
    let off = listed_tools(false, false, &legacy);
    assert!(has(&off, "execute"), "the all surface lists execute");
    assert!(!has(&off, "pdf"), "pdf is Labs and off by default");
    for rowse in ["ax_snapshot", "act", "vault_fill", "hunt", "human_control", "spawn_raptor", "vault_totp"] {
        assert!(!has(&off, rowse), "{rowse} must stay off with the legacy profile");
    }
    let off_pdf = listed_tools(false, true, &legacy);
    assert!(has(&off_pdf, "pdf"), "the extension's Labs setting lists pdf");
}

#[test]
fn mcp_profile_env_and_flag_overrides_are_measured_both_ways() {
    let rowser = env!("CARGO_BIN_EXE_rowser");
    let legacy = env!("CARGO_BIN_EXE_ephemeral-browse");

    // Boolean env off beats the `rowser` default; boolean env on beats the legacy alias default.
    let envs_off = [("OPENCODE_BROWSER_ROWSER_TOOLS", "0")];
    let off = listed_tools(false, false, &ProfileLaunch { binary: rowser, flags: &[], envs: &envs_off });
    assert!(!has(&off, "ax_snapshot") && !has(&off, "vault_totp"), "env 0 turns Rowser tools off on `rowser`");
    let envs_on = [("ROWSER_TOOLS", "1")];
    let on = listed_tools(true, false, &ProfileLaunch { binary: legacy, flags: &[], envs: &envs_on });
    for rowse in ["spawn_raptor", "ax_snapshot", "hunt", "human_control", "vault_totp"] {
        assert!(has(&on, rowse), "{rowse} must be listed when ROWSER_TOOLS=1 overrides the legacy alias");
    }

    // `ROWSER_PROFILE` overrides both ways.
    let profile_legacy = [("ROWSER_PROFILE", "legacy")];
    let off = listed_tools(false, false, &ProfileLaunch { binary: rowser, flags: &[], envs: &profile_legacy });
    assert!(!has(&off, "ax_snapshot"), "ROWSER_PROFILE=legacy turns Rowser tools off on `rowser`");
    let profile_rowser = [("ROWSER_PROFILE", "rowser")];
    let on = listed_tools(true, false, &ProfileLaunch { binary: legacy, flags: &[], envs: &profile_rowser });
    assert!(has(&on, "ax_snapshot"), "ROWSER_PROFILE=rowser turns Rowser tools on for the legacy alias");

    // Explicit CLI `--profile` beats argv0 both ways for both `serve` and `mcp`.
    let flag_legacy = ["--profile", "legacy"];
    let off = listed_tools(false, false, &ProfileLaunch { binary: rowser, flags: &flag_legacy, envs: &[] });
    assert!(!has(&off, "ax_snapshot"), "--profile legacy turns Rowser tools off on `rowser`");
    let flag_rowser = ["--profile=rowser"];
    let on = listed_tools(true, false, &ProfileLaunch { binary: legacy, flags: &flag_rowser, envs: &[] });
    assert!(has(&on, "ax_snapshot"), "--profile=rowser turns Rowser tools on for the legacy alias");
}

/// Runs `<binary> <args...>` with ambient profile envs cleared (unless `envs` sets them) and returns stdout.
fn run_cli(binary: &str, args: &[&str], envs: &[(&str, &str)]) -> String {
    let home = scratch_home(&format!("cli-{}", NEXT_HOME.fetch_add(1, Ordering::Relaxed)));
    let port = free_port();
    let mut command = Command::new(binary);
    for name in PROFILE_ENV_VARS {
        command.env_remove(name);
    }
    command
        .args(args)
        .env("OPENCODE_BROWSER_HOME", &home)
        .env("OPENCODE_BROWSER_PORT", port.to_string())
        .env("OPENCODE_BROWSER_AUTOSTART", "0")
        .env("OPENCODE_BROWSER_UPDATE_CHECK", "0");
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().expect("rowser CLI runs");
    let _ = std::fs::remove_dir_all(&home);
    assert!(output.status.success(), "rowser {args:?} failed: {output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn tool_lines(binary: &str, args: &[&str], envs: &[(&str, &str)]) -> usize {
    run_cli(binary, args, envs).lines().count()
}

fn local_mcp_tools(launch: &ProfileLaunch<'_>) -> usize {
    let home = scratch_home(&format!("mcp-local-{}", NEXT_HOME.fetch_add(1, Ordering::Relaxed)));
    let port = free_port();
    let mut mcp = Mcp::start_launch(&home, port, Stdio::inherit(), Some("all"), launch);
    initialize(&mut mcp);
    let listed = mcp.request("tools/list", json!({}));
    let count = listed["tools"].as_array().map_or(0, Vec::len);
    drop(mcp);
    let _ = std::fs::remove_dir_all(&home);
    count
}

#[test]
fn cli_and_mcp_local_paths_honor_profile_defaults_flags_and_env() {
    let rowser = env!("CARGO_BIN_EXE_rowser");
    let legacy = env!("CARGO_BIN_EXE_ephemeral-browse");

    // `rowser tools` default ON lists 46; legacy alias default OFF lists 35.
    assert_eq!(tool_lines(rowser, &["tools"], &[]), 46);
    assert_eq!(tool_lines(legacy, &["tools"], &[]), 35);
    // CLI `--profile` overrides both ways, before or after the command.
    assert_eq!(tool_lines(rowser, &["--profile", "legacy", "tools"], &[]), 35);
    assert_eq!(tool_lines(rowser, &["tools", "--profile", "legacy"], &[]), 35);
    assert_eq!(tool_lines(legacy, &["--profile=rowser", "tools"], &[]), 46);
    assert_eq!(tool_lines(legacy, &["tools", "--profile", "rowser"], &[]), 46);
    // CLI explicit flag beats env; env overrides the binary default both ways.
    assert_eq!(tool_lines(rowser, &["--profile", "rowser", "tools"], &[("OPENCODE_BROWSER_ROWSER_TOOLS", "0")]), 46);
    assert_eq!(tool_lines(rowser, &["tools"], &[("ROWSER_PROFILE", "legacy")]), 35);
    assert_eq!(tool_lines(legacy, &["tools"], &[("ROWSER_PROFILE", "rowser")]), 46);
    assert_eq!(tool_lines(legacy, &["tools"], &[("ROWSER_TOOLS", "1")]), 46);

    // MCP stdio local fallback (`--tools all`, no relay): 46 ON / 35 OFF per profile.
    assert_eq!(local_mcp_tools(&ProfileLaunch { binary: rowser, flags: &[], envs: &[] }), 46);
    assert_eq!(local_mcp_tools(&ProfileLaunch { binary: legacy, flags: &[], envs: &[] }), 35);
    assert_eq!(local_mcp_tools(&ProfileLaunch { binary: rowser, flags: &["--profile", "legacy"], envs: &[] }), 35);
    assert_eq!(local_mcp_tools(&ProfileLaunch { binary: legacy, flags: &["--profile", "rowser"], envs: &[] }), 46);
    assert_eq!(local_mcp_tools(&ProfileLaunch { binary: rowser, flags: &[], envs: &[("ROWSER_PROFILE", "legacy")] }), 35);
}

#[test]
fn mcp_reports_tool_errors_as_results_and_protocol_errors_as_jsonrpc() {
    let home = scratch_home("errors");
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let relay = start_relay(&runtime, &home, port, &[]);
    let mut mcp = Mcp::start(&home, port);
    initialize(&mut mcp);

    // Protocol errors: unknown method and malformed JSON-RPC.
    let unknown = mcp.request_raw("no/such/method", json!({}));
    assert_eq!(unknown["error"]["code"], json!(-32601), "{unknown}");
    assert!(unknown.get("result").is_none(), "{unknown}");
    mcp.send_raw("{not json");
    let malformed = mcp.next_message();
    assert_eq!(malformed["id"], Value::Null, "{malformed}");
    assert_eq!(malformed["error"]["code"], json!(-32700), "{malformed}");

    // Tool errors stay results (isError:true) the agent can read: an unknown tool name and invalid arguments.
    let missing = mcp.request("tools/call", json!({ "name": "no_such_tool", "arguments": {} }));
    assert_eq!(missing["isError"], json!(true), "{missing}");
    assert!(missing.get("error").is_none(), "not a protocol error: {missing}");
    assert!(error_text(&missing).contains("Unknown tool"), "{}", error_text(&missing));
    let invalid = mcp.request("tools/call", json!({ "name": "lease", "arguments": {} }));
    assert_eq!(invalid["isError"], json!(true), "{invalid}");
    assert!(error_text(&invalid).contains("action is required"), "{}", error_text(&invalid));

    // The session keeps answering after both kinds of error.
    let status = mcp.request("tools/call", json!({ "name": "status", "arguments": {} }));
    assert_ne!(status["isError"], json!(true), "{status}");

    drop(mcp);
    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn mcp_ax_snapshot_is_text_for_compact_and_structured_for_ax() {
    let home = scratch_home("ax");
    let port = free_port();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let relay = start_relay(&runtime, &home, port, &[("OPENCODE_BROWSER_ROWSER_TOOLS", "1")]);
    let paths = Paths::rooted(home.clone());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (_lend, lends) = mpsc::unbounded_channel();
    runtime.spawn(fake_extension(port, paths, "ax", seen, lends, None));
    let mut mcp = Mcp::start_options(&home, port, Stdio::inherit(), Some("all"), &[("OPENCODE_BROWSER_ROWSER_TOOLS", "1")]);
    initialize(&mut mcp);
    let listed = mcp.request("tools/list", json!({}));
    let schema = tool_by_name(listed["tools"].as_array().unwrap(), "ax_snapshot")["outputSchema"].clone();
    let opened = text(&mcp.request("tools/call", json!({ "name": "tabs", "arguments": { "action": "new", "group": "ax" } })));
    let tab = opened["tab"].as_i64().expect("a tab id");

    // Compact returns text: no structuredContent, and declaring an outputSchema must not make it an error.
    let compact = mcp.request("tools/call", json!({ "name": "ax_snapshot", "arguments": { "tab": tab, "includeBounds": false } }));
    assert_ne!(compact["isError"], json!(true), "{compact}");
    assert!(compact.get("structuredContent").is_none(), "text output has no structured content: {compact}");
    assert!(compact["content"][0]["text"].as_str().unwrap_or_default().contains("button \"Save\""), "{compact}");

    // mode "ax" is a JSON object: it becomes structuredContent and conforms to the declared schema.
    let ax = mcp.request("tools/call", json!({ "name": "ax_snapshot", "arguments": { "tab": tab, "mode": "ax", "includeBounds": false } }));
    assert_ne!(ax["isError"], json!(true), "{ax}");
    let structured = ax["structuredContent"].clone();
    assert!(structured.is_object(), "{ax}");
    assert_eq!(browse_core::schema_mismatch(&schema, &structured), None, "{structured}");
    assert_eq!(structured["count"], json!(2), "{structured}");

    drop(mcp);
    drop(relay);
    let _ = std::fs::remove_dir_all(&home);
}
