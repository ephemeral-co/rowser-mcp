//! `rowser doctor [--json]`: what this install is, checked without changing it.
//!
//! Doctor is read-only by construction: it reads environment variables, file metadata and, when something
//! answers, the relay's open `GET /version` (nothing else). It never creates a file (not even the relay
//! token), never starts or stops the relay, never touches the operator's browser profile and never launches
//! Chrome. Anything that only the operator may change is listed as a gate.
//!
//! The additive `adapters` block reports the surface each priority harness entry declares (`--tools`) and what
//! the relay will serve it from `OPENCODE_BROWSER_TOOLS` or the client-name heuristic. It reads only the
//! browse entry's command line from those agent configs, never the rest of them, and it never reads the relay
//! token; schema stays 1.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::bail;
use browse_relay::surface::Surface;
use serde_json::{Map, Value, json};

use crate::agents;
use crate::relay_api;
use crate::{VERSION, browsers, http, relay, setup, update};

/// The declared product version: the pilot. The internal numbering (`VERSION`) is inherited from the
/// upstream package and is reported beside it, never instead of it.
pub const PRODUCT_VERSION: &str = "0.0.1";
/// Short: doctor probes the relay, it never waits on it like a tool call would.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
/// The Chrome names a Raptor launch searches on PATH (browse-cdp searches the same ones).
const CHROME_NAMES: [&str; 4] = ["google-chrome", "chromium", "chromium-browser", "chrome"];

pub fn command(args: &[String]) -> anyhow::Result<i32> {
    let json = match args {
        [] => false,
        [flag] if flag == "--json" => true,
        [other] => bail!("Unknown option {other} for doctor. Run `rowser doctor --help`."),
        _ => bail!("doctor takes only --json. Run `rowser doctor --help`."),
    };
    let report = Report::collect();
    if json {
        let value = report.value();
        println!("{}", serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string()));
    } else {
        println!("{}", report.text());
    }
    Ok(if report.ok() { 0 } else { 1 })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Info,
    Warn,
    Fail,
}

impl Status {
    fn mark(self) -> &'static str {
        match self {
            Status::Ok => "✓",
            Status::Info => "·",
            Status::Warn => "!",
            Status::Fail => "✗",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Info => "info",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }
}

struct Check {
    id: &'static str,
    status: Status,
    detail: String,
}

impl Check {
    fn new(id: &'static str, status: Status, detail: impl Into<String>) -> Check {
        Check { id, status, detail: detail.into() }
    }
}

/// The profile this process runs under, as far as it can be told here: Rowser's own surface or the
/// legacy `browse` one. The profile switch itself belongs to the operator.
#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    source: &'static str,
}

fn profile_from(exe: Option<&Path>, env: Option<&str>) -> Profile {
    if let Some(value) = env.map(str::trim).filter(|value| !value.is_empty()) {
        let name = match value.to_ascii_lowercase().as_str() {
            "rowser" | "rowse" => "rowser",
            "browse" | "legacy" | "ephemeral-browse" => "legacy",
            _ => "unknown",
        };
        return Profile { name, source: "env" };
    }
    let name = match exe.and_then(Path::file_stem).and_then(|stem| stem.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("rowser") => "rowser",
        Some("browse" | "ephemeral-browse" | "opencode-browser") => "legacy",
        _ => "unknown",
    };
    Profile { name, source: "executable" }
}

fn kind(path: &Path) -> &'static str {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => "link",
        Ok(meta) if meta.is_dir() => "dir",
        Ok(meta) if meta.is_file() => "file",
        Ok(_) => "other",
        Err(_) => "missing",
    }
}

/// Whether only this user can read or write `meta` (no group/other bits).
#[cfg(unix)]
fn private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private(_meta: &std::fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &std::fs::Metadata) -> bool {
    true
}

fn path_report(path: &Path) -> Value {
    let kind = kind(path);
    let private = if kind == "missing" { None } else { std::fs::metadata(path).ok().map(|meta| private(&meta)) };
    json!({ "path": path.display().to_string(), "exists": kind != "missing", "kind": kind, "private": private })
}

struct Chrome {
    path: Option<PathBuf>,
    source: &'static str,
}

/// Where a Raptor would find Chrome: the operator's explicit variable first, then PATH. Nothing is run.
fn chrome_from(env: Option<PathBuf>, path_dirs: &[PathBuf]) -> Chrome {
    if let Some(path) = env {
        return Chrome { path: Some(path), source: "OPENCODE_BROWSER_CHROME" };
    }
    for dir in path_dirs {
        for name in CHROME_NAMES {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Chrome { path: Some(candidate), source: "PATH" };
            }
        }
    }
    Chrome { path: None, source: "none" }
}

/// The relay probe as one closed state name, plus an optional deterministic error text.
fn relay_state(answer: &Result<relay::Answer, http::Error>) -> (&'static str, Option<String>) {
    match answer {
        Ok(relay::Answer::Browse(_)) => ("running", None),
        Ok(relay::Answer::Starting) => ("starting", None),
        Ok(relay::Answer::Other) => ("foreign", Some("another program answered the relay port".into())),
        Err(http::Error::Unreachable(_)) => ("absent", None),
        Err(http::Error::Io(error)) if is_timeout(error) => ("timeout", Some(format!("no answer within {} ms", PROBE_TIMEOUT.as_millis()))),
        Err(http::Error::Io(error)) => ("error", Some(format!("{:?}", error.kind()))),
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

/// Existence and permissions of the state roots and the files doctor may name (never their contents).
fn paths_report(paths: &relay_api::Paths) -> (Value, Vec<Check>) {
    let mut checks = Vec::new();
    let mut dirs = Map::new();
    let configured = browse_relay::port::configured_port();
    for (name, id, path) in [
        ("config", "path-config", &paths.config),
        ("data", "path-data", &paths.data),
        ("state", "path-state", &paths.state),
        ("cache", "path-cache", &paths.cache),
    ] {
        let report = path_report(path);
        let kind = report["kind"].as_str().unwrap_or("missing");
        let shown = setup::tilde(path);
        let (status, detail) = match kind {
            "missing" => (Status::Info, format!("{shown} doesn't exist yet (created on first use)")),
            "dir" | "link" if report["private"] != Value::Bool(false) => (Status::Ok, shown),
            "dir" | "link" => (Status::Warn, format!("{shown} is readable by other users")),
            _ => (Status::Fail, format!("{shown} is not a folder")),
        };
        checks.push(Check::new(id, status, detail));
        dirs.insert(name.to_string(), report);
    }
    let token = paths.relay_token();
    let files = json!({
        "autoUpdate": paths.auto_update().is_file(),
        "browsers": paths.browsers().is_file(),
        "pairingCodes": paths.pairing_codes().is_file(),
        "relayLog": paths.relay_log().is_file(),
        "relayState": paths.relay_state(configured).is_file(),
        "relayToken": token.is_file(),
        "settings": paths.config.join("settings.json").is_file(),
    });
    if token.is_file()
        && let Some(meta) = std::fs::metadata(&token).ok()
        && !private(&meta)
    {
        checks.push(Check::new(
            "relay-token-permissions",
            Status::Fail,
            format!("{} is readable by other users; make it 0600 (doctor never changes it)", setup::tilde(&token)),
        ));
    }
    dirs.insert("files".into(), files);
    (Value::Object(dirs), checks)
}

/// The harnesses install writes an explicit surface for (`agents::default_surface`): the priority adapters whose
/// effective surface doctor reports. Only their config files are inspected, and only for the browse entry.
const SURFACE_ADAPTERS: [&str; 4] = ["opencode", "codex", "claude", "gemini"];

fn surface_name(surface: Surface) -> &'static str {
    match surface {
        Surface::Plain => "plain",
        Surface::Execute => "execute",
        Surface::All => "all",
    }
}

/// The relay's client-name heuristic (`browse_relay::surface::for_client`): OpenCode composes `plain` in its own code
/// mode, every other client gets `execute`. Doctor only reports it; it never decides a surface.
fn heuristic_surface(adapter: &str) -> Surface {
    if adapter.to_ascii_lowercase().contains("opencode") { Surface::Plain } else { Surface::Execute }
}

/// The surface each priority adapter's entry asks for and what the relay will serve it, from the entry's own
/// `--tools` flag and `OPENCODE_BROWSER_TOOLS`. Entries that aren't an install's (`owned`) or don't exist get the
/// heuristic, and `installSurface` says what a fresh install would declare. Read-only: no relay is started.
fn adapter_surfaces(opencode_entry: Option<Value>, locations: &[agents::Location]) -> (Value, Check) {
    let relay_env = std::env::var("OPENCODE_BROWSER_TOOLS").ok().and_then(|value| Surface::parse(&value));
    let mut rows = Vec::new();
    let mut parts = Vec::new();
    let mut missing = 0;
    let mut undeclared = Vec::new();
    for name in SURFACE_ADAPTERS {
        let entry = if name == "opencode" { opencode_entry.clone() } else { locations.iter().find(|location| location.name == name).and_then(agents::current) };
        let owned = entry.as_ref().is_some_and(agents::owned);
        let foreign = entry.is_some() && !owned;
        let requested = entry.as_ref().filter(|_| owned).and_then(|entry| agents::requested_surface(&agents::command_line(entry)));
        let (surface, source) = match relay_env {
            Some(surface) => (surface, "relay-env"),
            None => match requested.as_deref().and_then(Surface::parse) {
                Some(surface) => (surface, "entry"),
                None => (heuristic_surface(name), "client-name"),
            },
        };
        if !owned {
            missing += 1;
        } else if relay_env.is_none() && requested.is_none() && surface == Surface::Execute {
            undeclared.push(agents::label(name));
        }
        parts.push(if owned {
            format!("{} {} ({source})", agents::label(name), surface_name(surface))
        } else if foreign {
            format!("{} has a foreign browse entry", agents::label(name))
        } else {
            format!("{} not configured", agents::label(name))
        });
        rows.push(json!({
            "name": name,
            "label": agents::label(name),
            "configured": owned,
            "foreign": foreign,
            "requested": requested,
            "surface": surface_name(surface),
            "source": source,
            "installSurface": agents::default_surface(name),
        }));
    }
    let value = json!({ "relayEnv": relay_env.map(surface_name), "entries": rows });
    let detail = if let Some(surface) = relay_env {
        format!("OPENCODE_BROWSER_TOOLS={} overrides every entry; {}", surface_name(surface), parts.join(", "))
    } else if missing == SURFACE_ADAPTERS.len() {
        "no priority harness has a browse entry; install writes --tools plain for OpenCode, Codex, Claude Code and Gemini CLI".to_owned()
    } else {
        parts.join(", ")
    };
    let check = if !undeclared.is_empty() {
        let verb = if undeclared.len() == 1 { "has" } else { "have" };
        Check::new(
            "adapter-surface",
            Status::Warn,
            format!(
                "{} {verb} no explicit --tools, so the relay serves the 6-tool execute surface; rerun `rowser install` to record plain ({detail})",
                undeclared.join(", ")
            ),
        )
    } else if relay_env.is_some() || missing == SURFACE_ADAPTERS.len() {
        Check::new("adapter-surface", Status::Info, detail)
    } else {
        Check::new("adapter-surface", Status::Ok, detail)
    };
    (value, check)
}

struct Report {
    checks: Vec<Check>,
    gates: Vec<(&'static str, String)>,
    profile: Value,
    paths: Value,
    chrome: Value,
    relay: Value,
    extension: Value,
    adapters: Value,
    updates: Value,
}

impl Report {
    fn ok(&self) -> bool {
        !self.checks.iter().any(|check| check.status == Status::Fail)
    }

    fn collect() -> Report {
        let mut checks = Vec::new();
        let mut gates: Vec<(&'static str, String)> = Vec::new();

        checks.push(Check::new("version", Status::Ok, format!("{PRODUCT_VERSION} (pilot) + {VERSION} internal ({})", update::channel())));

        let exe = relay::current_exe().ok();
        let profile = profile_from(exe.as_deref(), std::env::var("OPENCODE_BROWSER_PROFILE").ok().as_deref());
        checks.push(match profile.name {
            "rowser" => Check::new("profile", Status::Ok, format!("rowser ({})", profile.source)),
            "legacy" => Check::new("profile", Status::Warn, "the legacy browse profile; Rowser's own profile is `rowser`"),
            _ => Check::new("profile", Status::Warn, "couldn't tell which profile this is (set OPENCODE_BROWSER_PROFILE to rowser or legacy)"),
        });
        if profile.name != "rowser" {
            gates.push(("profile-switch", "switching the profile is an operator action; doctor only reports it".into()));
        }

        let opencode_config = setup::opencode_config();
        let opencode_entry = setup::current_opencode(&opencode_config);
        let locations = agents::locations(&opencode_config, None);
        let (adapters, surface_check) = adapter_surfaces(opencode_entry, &locations);
        checks.push(surface_check);

        let paths = relay_api::paths();
        let configured = browse_relay::port::configured_port();
        let recorded = browse_relay::port::read_relay_state(&paths, configured);
        if let Some(state) = recorded.filter(|state| !browse_core::sys::process_alive(state.pid)) {
            checks.push(Check::new(
                "relay-state-stale",
                Status::Warn,
                format!("relay.json for port {} names pid {}, which isn't running; the next relay start replaces it", state.port, state.pid),
            ));
        }

        let (paths_value, path_checks) = paths_report(&paths);
        checks.extend(path_checks);

        let env_chrome = std::env::var_os("OPENCODE_BROWSER_CHROME").filter(|value| !value.is_empty()).map(PathBuf::from);
        let path_dirs: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
        let chrome = chrome_from(env_chrome, &path_dirs);
        let chrome_value = json!({
            "found": chrome.path.as_ref().is_some_and(|path| path.is_file()),
            "path": chrome.path.as_ref().map(|path| path.display().to_string()),
            "source": chrome.source,
            "executable": chrome.path.as_ref().and_then(|path| std::fs::metadata(path).ok()).map(|meta| executable(&meta)),
            // Never run: doctor doesn't launch Chrome, not even for its version.
            "version": Value::Null,
        });
        match &chrome.path {
            Some(path) if !path.is_file() => {
                checks.push(Check::new("chrome", Status::Fail, format!("{} points at {}, which isn't a file", chrome.source, path.display())))
            }
            Some(path) if std::fs::metadata(path).is_ok_and(|meta| !executable(&meta)) => {
                checks.push(Check::new("chrome", Status::Fail, format!("{} isn't executable", path.display())));
            }
            Some(path) => checks.push(Check::new("chrome", Status::Ok, format!("{} ({})", path.display(), chrome.source))),
            None => checks.push(Check::new(
                "chrome",
                Status::Warn,
                "no Chrome/Chromium on PATH; extension tabs work without it, Raptors need one (install Chrome or set OPENCODE_BROWSER_CHROME)",
            )),
        }

        let endpoint = relay_api::endpoint();
        let port = relay_api::port();
        let answer = relay::answer_at(&endpoint, PROBE_TIMEOUT);
        let (relay_name, relay_error) = relay_state(&answer);
        let relay_version = match &answer {
            Ok(relay::Answer::Browse(version)) => Some(version.clone()),
            _ => None,
        };
        let field = |key: &str| relay_version.as_ref().and_then(|value| value.get(key)).and_then(Value::as_str).map(str::to_owned);
        let relay_pid = relay_version.as_ref().and_then(|value| value.get("pid")).and_then(Value::as_u64);
        let extension_protocol = relay_version.as_ref().and_then(|value| value.get("extensionProtocol")).filter(|value| value.is_object()).cloned();
        let relay_value = json!({
            "configuredPort": configured,
            "port": port,
            "endpoint": endpoint,
            "state": relay_name,
            "version": field("version"),
            "runtime": field("runtime"),
            "pid": relay_pid,
            "profile": field("profile"),
            "extensionProtocol": extension_protocol,
            "pairing": field("pairing"),
            "resources": relay_version.as_ref().and_then(|value| value.get("resources")).cloned().unwrap_or(Value::Null),
            "error": relay_error,
        });
        let (status, detail) = match relay_name {
            "running" => (Status::Ok, format!("running at {endpoint}")),
            "starting" => (Status::Warn, format!("a relay is starting at {endpoint}")),
            "foreign" => (Status::Fail, format!("port {port} is answered by another program, not a rowser relay")),
            "absent" => (Status::Warn, format!("no relay is running at {endpoint} (it starts when an agent uses rowser)")),
            "timeout" => (Status::Fail, format!("no answer from {endpoint} within {} ms", PROBE_TIMEOUT.as_millis())),
            _ => (Status::Fail, format!("the relay at {endpoint} failed: {}", relay_error.as_deref().unwrap_or("unknown error"))),
        };
        checks.push(Check::new("relay", status, detail));
        if relay_name == "running" {
            let detail = match relay_pid {
                Some(pid) if pid != u64::from(std::process::id()) => {
                    format!("a relay is running (pid {pid}); restarting, stopping or switching it is an operator action, doctor never does it")
                }
                Some(_) => "this process is the relay; doctor never restarts or stops it".into(),
                None => "a relay is running; restarting, stopping or switching it is an operator action, doctor never does it".into(),
            };
            gates.push(("relay-running", detail));
        }

        let all = browsers::browsers();
        let found = browsers::detect(&all);
        let detected = found.len();
        let enabled = found.iter().filter(|found| found.enabled).count();
        let mut per_browser = Vec::new();
        for (index, browser) in all.iter().enumerate() {
            let mine: Vec<&browsers::Match> = found.iter().filter(|found| found.browser == index).collect();
            if mine.is_empty() {
                continue;
            }
            per_browser.push(json!({
                "name": browser.name,
                "profiles": mine.len(),
                "enabled": mine.iter().filter(|found| found.enabled).count(),
            }));
        }
        let extension_value = json!({
            "protocol": browse_relay::protocol::EXTENSION_PROTOCOL_VERSION,
            "minProtocol": browse_relay::protocol::MIN_EXTENSION_PROTOCOL_VERSION,
            "pairingScheme": browse_relay::protocol::PAIRING_SCHEME,
            "storeId": browsers::store_id(),
            "detectedProfiles": detected,
            "enabledProfiles": enabled,
            "browsers": per_browser,
            "relayProtocol": extension_protocol,
        });
        let (status, detail) = if detected == 0 {
            (Status::Warn, "no browser profile with the Rowser extension was found (add it with `rowser install`)".to_string())
        } else if enabled == 0 {
            (Status::Warn, format!("the extension is in {detected} profile(s), but turned off in all of them"))
        } else {
            (Status::Ok, format!("the extension is in {detected} profile(s), on in {enabled}"))
        };
        checks.push(Check::new("extension", status, detail));

        let install = update::install();
        let update_exe = exe.clone().unwrap_or_else(|| PathBuf::from("rowser"));
        let overridden_by = update::override_mode()
            .map(|_| if std::env::var_os("OPENCODE_BROWSER_AUTO_UPDATE").is_some() { "OPENCODE_BROWSER_AUTO_UPDATE" } else { "OPENCODE_BROWSER_UPDATE_CHECK" });
        let mode = update::effective_mode();
        let updates_value = json!({
            "install": install.compatible_name(),
            "method": install.name(),
            "mode": update::stored_mode().name(),
            "effective": mode.name(),
            "overriddenBy": overridden_by,
            "updateCommand": install.update_command(VERSION, &update_exe),
            "channel": update::channel(),
            // Only whether it is set: the URL itself may carry credentials.
            "releaseServiceConfigured": std::env::var_os("OPENCODE_BROWSER_RELEASE_SERVICE").is_some_and(|value| !value.is_empty()),
        });
        checks.push(Check::new("updates", if mode == update::Mode::Off { Status::Info } else { Status::Ok }, update::describe()));

        Report {
            checks,
            gates,
            profile: json!({ "name": profile.name, "source": profile.source }),
            paths: paths_value,
            chrome: chrome_value,
            relay: relay_value,
            extension: extension_value,
            adapters,
            updates: updates_value,
        }
    }

    fn value(&self) -> Value {
        let checks: Vec<Value> = self.checks.iter().map(|check| json!({ "id": check.id, "status": check.status.name(), "detail": check.detail })).collect();
        let gates: Vec<Value> = self.gates.iter().map(|(id, message)| json!({ "id": id, "message": message })).collect();
        json!({
            "schema": 1,
            "ok": self.ok(),
            "version": {
                "product": PRODUCT_VERSION,
                "internal": VERSION,
                "channel": update::channel(),
                "buildId": crate::serve::BUILD_ID,
                "pilot": true,
            },
            "profile": self.profile,
            "paths": self.paths,
            "chrome": self.chrome,
            "relay": self.relay,
            "extension": self.extension,
            "adapters": self.adapters,
            "updates": self.updates,
            "checks": checks,
            "gates": gates,
        })
    }

    fn text(&self) -> String {
        let mut lines = vec![format!("Rowser doctor (pilot {PRODUCT_VERSION} · internal {VERSION} · {})", update::channel())];
        for check in &self.checks {
            lines.push(format!("  {} {:<24} {}", check.status.mark(), check.id, check.detail));
        }
        if !self.gates.is_empty() {
            lines.push("Operator gates (doctor never acts on them):".into());
            for (id, message) in &self.gates {
                lines.push(format!("  → {:<24} {message}", id));
            }
        }
        let count = |status: Status| self.checks.iter().filter(|check| check.status == status).count();
        lines.push(format!(
            "{} check(s): {} ok, {} info, {} warn, {} fail",
            self.checks.len(),
            count(Status::Ok),
            count(Status::Info),
            count(Status::Warn),
            count(Status::Fail)
        ));
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_comes_from_the_override_then_the_executable_name() {
        let rowser = Path::new("/usr/bin/rowser");
        assert_eq!(profile_from(Some(rowser), None).name, "rowser");
        assert_eq!(profile_from(Some(Path::new("/usr/bin/browse")), None).name, "legacy");
        assert_eq!(profile_from(Some(Path::new("/usr/bin/ephemeral-browse")), None).name, "legacy");
        assert_eq!(profile_from(None, None).name, "unknown");
        assert_eq!(profile_from(Some(rowser), Some("legacy")).name, "legacy");
        assert_eq!(profile_from(Some(rowser), Some(" legado ")).name, "unknown");
        assert_eq!(profile_from(Some(rowser), Some("")).name, "rowser", "an empty override is no override");
        assert_eq!(profile_from(Some(rowser), Some("ROWSE")).source, "env");
    }

    #[test]
    fn relay_probes_map_to_closed_state_names() {
        let version = json!({ "version": "0.4.0", "buildId": "b", "instanceId": "i", "startedAt": "t", "shutdownProtocol": 2 });
        assert_eq!(relay_state(&Ok(relay::Answer::Browse(version))), ("running", None));
        assert_eq!(relay_state(&Ok(relay::Answer::Starting)), ("starting", None));
        assert_eq!(relay_state(&Ok(relay::Answer::Other)).0, "foreign");
        let unreachable = Err(http::Error::Unreachable(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused")));
        assert_eq!(relay_state(&unreachable), ("absent", None));
        let timeout = Err(http::Error::Io(std::io::Error::new(std::io::ErrorKind::WouldBlock, "timed out")));
        assert_eq!(relay_state(&timeout).0, "timeout");
        let reset = Err(http::Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset")));
        assert_eq!(relay_state(&reset).0, "error");
        assert!(relay_state(&reset).1.is_some());
    }

    #[test]
    fn a_failing_check_fails_the_report() {
        let report = |status| Report {
            checks: vec![Check::new("x", status, "detail")],
            gates: Vec::new(),
            profile: Value::Null,
            paths: Value::Null,
            chrome: Value::Null,
            relay: Value::Null,
            extension: Value::Null,
            adapters: Value::Null,
            updates: Value::Null,
        };
        assert!(report(Status::Ok).ok() && report(Status::Warn).ok() && report(Status::Info).ok());
        assert!(!report(Status::Fail).ok());
    }

    #[test]
    fn surfaces_are_named_like_the_relay_flags() {
        assert_eq!(surface_name(Surface::Plain), "plain");
        assert_eq!(surface_name(Surface::Execute), "execute");
        assert_eq!(surface_name(Surface::All), "all");
        assert_eq!(heuristic_surface("opencode"), Surface::Plain);
        assert_eq!(heuristic_surface("OpenCode-desktop"), Surface::Plain);
        assert_eq!(heuristic_surface("codex"), Surface::Execute);
    }
}
