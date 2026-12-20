//! `rowser doctor`: read-only by construction. It never creates the state roots (not even the relay token),
//! never starts or stops the relay, and reports the relay it finds as a closed state name.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// This build's relay, as `/version` answers it.
const RELAY: &str = r#"{"version":"0.4.0","buildId":"ec24786","instanceId":"test-instance","startedAt":"2026-12-16T00:00:00.000Z","pid":4242,"managed":true,"shutdownProtocol":2,"runtime":"rust","extensionProtocol":{"min":3,"version":3},"pairing":"opencode-browser-pairing-v3","resources":{"attaching":0,"queued":0,"tabs":2,"maxAttachConcurrency":4,"pendingCommands":0,"pageEnableP50Ms":18,"unresponsive":false,"crashed":0,"lastErrorCode":null}}"#;
/// Another program's server on the port.
const FOREIGN: &str = r#"{"version":"0.12.0","pid":75049,"activeExecutes":0}"#;

fn scratch(name: &str) -> std::path::PathBuf {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let home = std::env::temp_dir().join(format!("rowse-doctor-{name}-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    home
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// What the fake server does with each request.
#[derive(Clone, Copy)]
enum Reply {
    Body(&'static str),
    /// Hold the connection open without answering: the client's read timeout is the answer.
    Silent,
}

/// Serves `reply` on a free loopback port for the rest of the test process.
fn serve(reply: Reply) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            match reply {
                Reply::Body(body) => {
                    let response =
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(response.as_bytes());
                }
                Reply::Silent => std::thread::sleep(Duration::from_secs(3)),
            }
        }
    });
    port
}

/// This binary in a throwaway environment: no real agent configs, relays or browse roots. PATH is an empty
/// folder so the host's Chrome can't make Chrome checks depend on the machine running the test.
fn doctor(home: &Path, port: u16, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rowser"));
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("XDG_STATE_HOME", home.join("xdg-state"))
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("XDG_BIN_HOME", home.join("bin"))
        .env("OPENCODE_BROWSER_HOME", home.join("browse-home"))
        .env("OPENCODE_BROWSER_PORT", port.to_string())
        .env("OPENCODE_BROWSER_AUTO_UPDATE", "off")
        .env("OPENCODE_BROWSER_UPDATE_CHECK", "0")
        .env("PATH", home.join("empty-path"))
        .env_remove("OPENCODE_BROWSER_PROFILE")
        .env_remove("OPENCODE_BROWSER_CHROME")
        .env_remove("OPENCODE_BROWSER_ROWSER_TOOLS")
        .env_remove("OPENCODE_BROWSER_TOOLS")
        .env_remove("OPENCODE_BROWSER_RELEASE_SERVICE")
        .arg("doctor")
        .args(args);
    command
}

fn json(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)))
}

fn code(output: &std::process::Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

#[test]
fn doctor_json_writes_nothing_and_is_deterministic() {
    let home = scratch("readonly");
    let port = free_port();
    let first = doctor(&home, port, &["--json"]).output().unwrap();
    let second = doctor(&home, port, &["--json"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert_eq!(code(&first), 0, "{stderr}");
    assert_eq!(first.stdout, second.stdout, "the same environment gives the same report");
    let value = json(&first);
    assert_eq!(value["schema"], 1);
    assert_eq!(value["ok"], true);
    assert_eq!(value["version"]["product"], "0.0.1");
    assert_eq!(value["version"]["internal"], env!("CARGO_PKG_VERSION"));
    assert_eq!(value["version"]["pilot"], true);
    assert_eq!(value["profile"]["name"], "rowser");
    assert_eq!(value["relay"]["state"], "absent");
    assert_eq!(value["relay"]["error"], Value::Null);
    assert_eq!(value["extension"]["protocol"], 3);
    assert_eq!(value["extension"]["minProtocol"], 3);
    // Nothing under the isolated root was created: no browse-home, no XDG roots, no Chrome folder.
    for name in ["browse-home", "config", "xdg-data", "xdg-state", "xdg-cache", "bin", "empty-path"] {
        assert!(!home.join(name).exists(), "doctor created {}", home.join(name).display());
    }
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn doctor_reports_the_relay_without_starting_or_stopping_one() {
    let home = scratch("relay");

    let running = serve(Reply::Body(RELAY));
    let output = doctor(&home, running, &["--json"]).output().unwrap();
    assert_eq!(code(&output), 0, "{}", String::from_utf8_lossy(&output.stderr));
    let value = json(&output);
    assert_eq!(value["relay"]["state"], "running");
    assert_eq!(value["relay"]["pid"], 4242);
    assert_eq!(value["relay"]["version"], "0.4.0");
    assert_eq!(value["relay"]["runtime"], "rust");
    assert_eq!(value["relay"]["extensionProtocol"]["version"], 3);
    assert_eq!(value["relay"]["resources"]["tabs"], 2, "the relay metadata reaches doctor");
    assert_eq!(value["relay"]["resources"]["pageEnableP50Ms"], 18);
    assert!(value["gates"].as_array().unwrap().iter().any(|gate| gate["id"] == "relay-running"), "{value}");

    let foreign = serve(Reply::Body(FOREIGN));
    let output = doctor(&home, foreign, &["--json"]).output().unwrap();
    assert_eq!(code(&output), 1, "another program on the port is a problem");
    let value = json(&output);
    assert_eq!(value["ok"], false);
    assert_eq!(value["relay"]["state"], "foreign");
    assert_eq!(value["relay"]["resources"], Value::Null, "a foreign server has no resources: unknown, never invented");

    let silent = serve(Reply::Silent);
    let output = doctor(&home, silent, &["--json"]).output().unwrap();
    assert_eq!(code(&output), 1, "a server that never answers is a problem, not a hang");
    assert_eq!(json(&output)["relay"]["state"], "timeout");

    let _ = std::fs::remove_dir_all(home);
}

#[cfg(unix)]
#[test]
fn doctor_never_reads_or_fixes_the_relay_token() {
    use std::os::unix::fs::PermissionsExt;

    let home = scratch("token");
    let root = home.join("browse-home");
    std::fs::create_dir_all(&root).unwrap();
    let token = root.join("relay-token");
    let secret = "s".repeat(43);
    std::fs::write(&token, format!("{secret}\n")).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();

    for args in [&["--json"][..], &[][..]] {
        let output = doctor(&home, free_port(), args).output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains(&secret), "the token value never reaches doctor's output");
        assert!(!stdout.contains("relay-token:"), "no file contents, only names: {stdout}");
    }
    let value = json(&doctor(&home, free_port(), &["--json"]).output().unwrap());
    assert_eq!(value["paths"]["files"]["relayToken"], true);
    // Reading the token through the relay API would chmod it; doctor only stats it.
    assert_eq!(std::fs::metadata(&token).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(value["checks"].as_array().unwrap().iter().any(|check| check["id"] == "relay-token-permissions" && check["status"] == "fail"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn doctor_reports_the_profile_it_runs_under() {
    let home = scratch("profile");
    let output = doctor(&home, free_port(), &["--json"]).output().unwrap();
    assert_eq!(json(&output)["profile"]["name"], "rowser");
    let output = doctor(&home, free_port(), &["--json"]).env("OPENCODE_BROWSER_PROFILE", "legacy").output().unwrap();
    let value = json(&output);
    assert_eq!(value["profile"]["name"], "legacy");
    assert_eq!(value["profile"]["source"], "env");
    assert!(value["gates"].as_array().unwrap().iter().any(|gate| gate["id"] == "profile-switch"), "{value}");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn doctor_finds_chrome_only_where_the_operator_pointed_it() {
    let home = scratch("chrome");
    let chrome = home.join("chrome-bin/chrome");
    std::fs::create_dir_all(chrome.parent().unwrap()).unwrap();
    std::fs::write(&chrome, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let output = doctor(&home, free_port(), &["--json"]).env("OPENCODE_BROWSER_CHROME", &chrome).output().unwrap();
    let value = json(&output);
    assert_eq!(value["chrome"]["found"], true);
    assert_eq!(value["chrome"]["source"], "OPENCODE_BROWSER_CHROME");
    assert_eq!(value["chrome"]["version"], Value::Null, "doctor never runs Chrome");

    // A wrong explicit path is a problem, not a silent fallback to PATH.
    let output = doctor(&home, free_port(), &["--json"]).env("OPENCODE_BROWSER_CHROME", home.join("missing")).output().unwrap();
    assert_eq!(code(&output), 1);
    let value = json(&output);
    assert_eq!(value["chrome"]["found"], false);
    assert!(value["checks"].as_array().unwrap().iter().any(|check| check["id"] == "chrome" && check["status"] == "fail"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn doctor_reports_the_effective_adapter_surface() {
    let home = scratch("surface");
    let config = home.join("config");
    std::fs::create_dir_all(config.join("opencode")).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::create_dir_all(home.join(".gemini")).unwrap();

    // OpenCode: an install wrote the declared plain surface.
    std::fs::write(
        config.join("opencode/opencode.json"),
        r#"{"theme":"canary-theme","mcp":{"servers":{"browse":{"type":"local","command":["/bin/rowser","mcp","--tools","plain"],"cwd":"/home/u","pool":true,"environment":{"OPENCODE_BROWSER_RUNTIME":"auto-update"}}}}}"#,
    )
    .unwrap();
    // Codex: the same, in TOML.
    std::fs::write(home.join(".codex/config.toml"), "[mcp_servers.browse]\ncommand = \"/bin/rowser\"\nargs = [\"mcp\", \"--tools\", \"plain\"]\n").unwrap();
    // Claude: the user's own explicit surface stays as the user asked; the file's other values are never printed.
    std::fs::write(
        home.join(".claude.json"),
        r#"{"mcpServers":{"browse":{"type":"stdio","command":"/bin/rowser","args":["mcp","--tools","execute"]}},"oauthAccount":"canary-do-not-print"}"#,
    )
    .unwrap();

    let output = doctor(&home, free_port(), &["--json"]).output().unwrap();
    assert_eq!(code(&output), 0, "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("canary-do-not-print"), "doctor must not print the rest of an agent config");
    let value = json(&output);
    assert_eq!(value["schema"], 1);
    assert_eq!(value["adapters"]["relayEnv"], Value::Null);
    let rows = value["adapters"]["entries"].as_array().unwrap();
    let row = |name: &str| rows.iter().find(|row| row["name"] == name).unwrap();
    assert_eq!(row("opencode")["configured"], true);
    assert_eq!(row("opencode")["surface"], "plain");
    assert_eq!(row("opencode")["source"], "entry");
    assert_eq!(row("codex")["configured"], true);
    assert_eq!(row("codex")["surface"], "plain");
    assert_eq!(row("codex")["source"], "entry");
    assert_eq!(row("claude")["configured"], true);
    assert_eq!(row("claude")["requested"], "execute");
    assert_eq!(row("claude")["surface"], "execute", "an explicit user choice is reported as it is");
    assert_eq!(row("claude")["source"], "entry");
    assert_eq!(row("gemini")["configured"], false);
    assert_eq!(row("gemini")["requested"], Value::Null);
    assert_eq!(row("gemini")["surface"], "execute");
    assert_eq!(row("gemini")["source"], "client-name");
    assert_eq!(row("gemini")["installSurface"], "plain");
    let surface_check = value["checks"].as_array().unwrap().iter().find(|check| check["id"] == "adapter-surface").unwrap();
    assert_eq!(surface_check["status"], "ok", "{value}");
    assert!(value["ok"] == true, "a user's explicit surface never fails doctor");

    // OPENCODE_BROWSER_TOOLS overrides every entry on the relay.
    let overridden = doctor(&home, free_port(), &["--json"]).env("OPENCODE_BROWSER_TOOLS", "all").output().unwrap();
    let value = json(&overridden);
    assert_eq!(value["adapters"]["relayEnv"], "all");
    for row in value["adapters"]["entries"].as_array().unwrap() {
        assert_eq!(row["surface"], "all", "{row}");
        assert_eq!(row["source"], "relay-env", "{row}");
        assert_eq!(row["installSurface"], "plain", "{row}");
    }
    assert!(value["checks"].as_array().unwrap().iter().any(|check| check["id"] == "adapter-surface" && check["status"] == "info"));

    // An owned entry with no --tools gets the 6-tool execute surface today: doctor warns and points at install.
    std::fs::write(home.join(".gemini/settings.json"), r#"{"mcpServers":{"browse":{"command":"/bin/rowser","args":["mcp"]}}}"#).unwrap();
    let stale = doctor(&home, free_port(), &["--json"]).output().unwrap();
    let value = json(&stale);
    let gemini = value["adapters"]["entries"].as_array().unwrap().iter().find(|row| row["name"] == "gemini").unwrap().clone();
    assert_eq!(gemini["configured"], true);
    assert_eq!(gemini["surface"], "execute");
    assert_eq!(gemini["source"], "client-name");
    assert_eq!(gemini["installSurface"], "plain");
    let surface_check = value["checks"].as_array().unwrap().iter().find(|check| check["id"] == "adapter-surface").unwrap();
    assert_eq!(surface_check["status"], "warn", "{value}");
    assert_eq!(value["ok"], true, "the warning never changes doctor's exit");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn doctor_help_and_unknown_options() {
    let output = Command::new(env!("CARGO_BIN_EXE_rowser")).args(["doctor", "--help"]).output().unwrap();
    assert_eq!(code(&output), 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("doctor [--json]"), "{stdout}");

    let home = scratch("args");
    let output = doctor(&home, free_port(), &["--bogus"]).output().unwrap();
    assert_eq!(code(&output), 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Unknown option --bogus for doctor"));
    let output = doctor(&home, free_port(), &["--json", "extra"]).output().unwrap();
    assert_eq!(code(&output), 1);
    let _ = std::fs::remove_dir_all(home);
}
