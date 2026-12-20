//! The relay's own tools: tabs, handoff, demonstrate, status and settings.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use async_trait::async_trait;
use browse_core::{TabOptions, Tool, ToolContext, ToolOutput, ToolSpec};
use serde_json::{Value, json};

use crate::relay::{LeaseView, Leases, Owner, Relay};
use crate::serve::{RELAY, SESSION, SessionClaim};

fn relay() -> anyhow::Result<Arc<Relay>> {
    RELAY.try_with(Arc::clone).map_err(|_| anyhow!("This tool runs only inside the browse relay"))
}

/// The OpenCode session claim of the running call (serve.rs `SESSION`); absent outside a relay call.
fn calling_session() -> SessionClaim {
    SESSION.try_with(|session| session.clone()).unwrap_or_default()
}

fn json_output(value: Value) -> ToolOutput {
    ToolOutput::text(value.to_string())
}

fn string(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
}

/// The `id` of a `tabs new`: a lowercase slug like `work-mail`, never something that reads as a number.
fn chosen_id(args: &Value) -> anyhow::Result<Option<String>> {
    match args.get("id") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let id = text.trim();
            if !browse_core::valid_chosen_id(id) {
                bail!("id must be a lowercase slug like `work-mail` (letters, digits and dashes, starting with a letter, at most 64 characters), not {text:?}");
            }
            Ok(Some(id.to_string()))
        }
        Some(other) => bail!("id must be a string like `work-mail`, not {other}"),
    }
}

struct TabsTool;

#[async_trait]
impl Tool for TabsTool {
    fn spec(&self) -> ToolSpec {
        let mut properties = TabOptions::schema();
        properties.insert("action".into(), json!({ "type": "string", "enum": ["list", "new", "close"], "description": "What to do. Defaults to list." }));
        properties.insert("id".into(), json!({ "type": "string", "description": "new: an id you choose for the tab, like `work-mail` (lowercase letters, digits and dashes). Every tool takes it as `tab`. Opening with an id that already exists returns that tab without navigating it; the tab keeps the id while it stays open (a relay restart or extension reload keeps it, a browser restart loses it and the next open is a fresh tab). It closes when idle like every other agent tab unless opened with keepOpen." }));
        properties.insert("url".into(), json!({ "type": "string", "description": "new: the URL to open (else about:blank)." }));
        properties.insert(
            "tab".into(),
            json!({ "type": ["integer", "string"], "description": "close: the tab to close: its numeric id, or a chosen id like `work-mail`." }),
        );
        properties.insert(
            "tabs".into(),
            json!({ "type": "array", "items": { "type": ["integer", "string"] }, "description": "close: several tabs to close, by numeric or chosen id." }),
        );
        properties.insert("group".into(), json!({ "type": "string", "description": "new: the new tab's group label; it opens in the window where that group's tabs are, also after the user moves them. list: only that group's tabs. close: close every tab opened with that group (and their popups)." }));
        properties.insert("idleMinutes".into(), json!({ "type": "number", "minimum": 0, "description": "close: only tabs no call used for this long. It narrows tab, tabs or group; it doesn't pick tabs on its own." }));
        ToolSpec {
            name: "tabs".into(),
            description: "List, open or close tabs. Tabs are the handle every other tool takes as `tab`. `list` returns every agent tab and every tab the user lent (tab id, id when one was chosen, url, title, group, options, lent, lastUsed, busy, handoff, browser and window: the browser window it is in, to tell which tabs share one). `handoff` is there while a call in that tab waits on the user: it has the message shown to them and when it started (`startedAt`). An id or group from that list tells you which tabs you opened; use only those unless the user asks you to touch another. `new` opens a background tab (at `url`, else about:blank), waits for it to load and returns its `tab` id; `navigate` without `tab` does the same. Give it an `id` like `work-mail` to name the tab yourself: opening that id again returns the tab it already names, without navigating it, and the id lasts while the tab is open (a relay restart or extension reload keeps it; a browser restart loses it, and opening the id again is a fresh tab). Use it as `tab` in every tool. `keepOpen: true` keeps the tab until an agent or the user closes it, instead of idle cleanup. `close` needs explicit tabs: `tab`, `tabs` or a whole `group`; a lent tab is given back to the user instead of closed. Tabs open in the background and never take focus from the user; close the ones you opened when you're done.".into(),
            input_schema: object(Value::Object(properties), &[]),
            output_schema: Some(browse_core::output_schema(json!({ "tabs": { "type": "array", "description": "list: your tabs and the ones the user lent" }, "tab": { "type": "integer", "description": "new: the tab id" }, "url": { "type": "string" }, "title": { "type": "string" }, "window": { "type": "integer", "description": "the browser window the tab is in" }, "existed": { "type": "boolean" }, "closed": { "type": "array" } }), &[])),
        }
    }

    async fn call(&self, _ctx: ToolContext, args: Value) -> anyhow::Result<ToolOutput> {
        let relay = relay()?;
        let action = string(&args, "action").unwrap_or_else(|| "list".into());
        match action.as_str() {
            "list" => {
                refresh_titles(&relay).await;
                let group = string(&args, "group");
                let tabs: Vec<_> = relay.tab_infos().into_iter().filter(|t| group.is_none() || t.options.group == group).collect();
                let windows = relay.tab_windows(&tabs.iter().map(|t| t.tab).collect::<Vec<_>>()).await;
                let tabs = tabs
                    .into_iter()
                    .map(|info| {
                        let tab = info.tab;
                        let mut value = serde_json::to_value(info)?;
                        if let Some(window) = windows.get(&tab) {
                            value["window"] = (*window).into();
                        }
                        Ok(value)
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                Ok(json_output(json!({ "tabs": tabs })))
            }
            "new" => {
                let chosen = chosen_id(&args)?;
                let options = TabOptions::from_args(&args)?;
                if let Some(id) = &chosen {
                    let existing = relay.st().tab_by_chosen(id);
                    if let Some(tab) = existing {
                        let changed = args.get("keepOpen").is_some_and(|v| !v.is_null()) && relay.set_keep_open(tab, options.keep_open);
                        if changed {
                            // The call touched the tab: a warning from changing keepOpen comes back in its result.
                            relay.note_call_tab(tab);
                        }
                        let st = relay.st();
                        let info = relay.tab_info(&st, tab).context("The tab went away")?;
                        let mut value = serde_json::to_value(info)?;
                        value["existed"] = true.into();
                        let note = if changed {
                            format!("Tab {id} already existed, so browse didn't navigate it; keepOpen is now {}.", if options.keep_open { "on" } else { "off" })
                        } else {
                            format!("Tab {id} already existed, so browse didn't navigate it.")
                        };
                        value["note"] = note.into();
                        return Ok(json_output(value));
                    }
                    if relay.st().away_tab_by_chosen(id).is_some() {
                        bail!(
                            "`{id}` is in a browser that isn't connected right now. Open that browser and try again; browse gives the tab back when it reconnects."
                        );
                    }
                    if !relay.st().reserve_chosen(id) {
                        bail!("{id} is being opened by another call. Try again in a moment.");
                    }
                }
                struct ChosenGuard<'a> {
                    relay: &'a Relay,
                    chosen: Option<String>,
                }
                impl Drop for ChosenGuard<'_> {
                    fn drop(&mut self) {
                        if let Some(id) = self.chosen.take() {
                            self.relay.st().release_chosen(&id);
                        }
                    }
                }
                let chosen_guard = ChosenGuard { relay: &relay, chosen: chosen.clone() };
                let opened = relay.create_tab(string(&args, "url").as_deref(), &options, None, chosen.as_deref()).await;
                drop(chosen_guard);
                let tab = opened?;
                relay.note_call_tab(tab);
                let info = {
                    let st = relay.st();
                    relay.tab_info(&st, tab).context("The tab went away")?
                };
                let mut value = serde_json::to_value(info)?;
                if let Some(window) = relay.tab_windows(&[tab]).await.get(&tab) {
                    value["window"] = (*window).into();
                }
                Ok(json_output(value))
            }
            "close" => close_tabs(&relay, &args).await,
            other => bail!("Unknown action {other:?}: use list, new or close"),
        }
    }
}

/// Brings the tabs' URLs and titles up to date from the browser, briefly.
async fn refresh_titles(relay: &Arc<Relay>) {
    crate::drivers::refresh_direct_titles(relay).await;
    let tabs: Vec<i64> = relay.st().tabs.values().filter(|t| !t.is_direct()).map(|t| t.id).collect();
    let lookups =
        tabs.into_iter().map(|tab| async move { (tab, relay.debugger(tab, None, "Target.getTargetInfo", json!({}), Some(Duration::from_secs(2))).await) });
    let mut unanswered = Vec::new();
    for (tab, result) in futures_util::future::join_all(lookups).await {
        let Ok(result) = result else {
            unanswered.push(tab);
            continue;
        };
        if let Some(entry) = relay.st().tabs.get_mut(&tab) {
            // A tab on another extension's page reports no url; keep the one browse last knew.
            if let Some(url) = result["targetInfo"]["url"].as_str().filter(|url| !url.is_empty()) {
                entry.url = url.to_string();
            }
            if let Some(title) = result["targetInfo"]["title"].as_str() {
                entry.title = title.to_string();
            }
        }
    }
    // A tab whose debugger is detached (a password manager's prompt during a handoff) can't answer through CDP and
    // sends no navigation events; the browser's tab list still knows where it is, without attaching again.
    if unanswered.is_empty() {
        return;
    }
    for (tab, (url, title)) in relay.tab_pages(&unanswered).await {
        if let Some(entry) = relay.st().tabs.get_mut(&tab) {
            entry.url = url;
            entry.title = title;
        }
    }
}

/// A `tab` or `tabs` entry: the numeric id (possibly sent as a digit string), or a chosen id like `work-mail`.
fn picked_tab(relay: &Arc<Relay>, value: &Value) -> anyhow::Result<i64> {
    match browse_core::tab_argument(value)? {
        browse_core::TabArg::Id(tab) => Ok(tab),
        browse_core::TabArg::Chosen(chosen) => relay.resolve_chosen_tab(&chosen),
    }
}

async fn close_tabs(relay: &Arc<Relay>, args: &Value) -> anyhow::Result<ToolOutput> {
    let mut picked: Vec<i64> = Vec::new();
    if let Some(tab) = args.get("tab").filter(|v| !v.is_null()) {
        picked.push(picked_tab(relay, tab)?);
    }
    match args.get("tabs") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for tab in list.iter().filter(|v| !v.is_null()) {
                picked.push(picked_tab(relay, tab)?);
            }
        }
        Some(other) => bail!("tabs must be an array of tab ids, not {other}"),
    }
    let group = string(args, "group");
    let idle = match args.get("idleMinutes") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_f64()
                .filter(|m| m.is_finite() && *m >= 0.0)
                .with_context(|| format!("idleMinutes must be a number of minutes, 0 or more; got {value}"))?,
        ),
    };
    if picked.is_empty() && group.is_none() {
        bail!("Say which tabs to close: tab, tabs or group (idleMinutes only narrows the set).");
    }
    let mut forgotten = Vec::new();
    {
        let mut st = relay.st();
        if let Some(group) = &group {
            let mut members: Vec<i64> = st.tabs.values().filter(|t| t.owner == Owner::Relay && t.options.group.as_ref() == Some(group)).map(|t| t.id).collect();
            members.sort();
            picked.extend(members);
            // Tabs of the group whose browser is away close when it comes back.
            let away: Vec<(String, String, i64)> = st
                .reconnect_owners
                .iter()
                .filter(|(_, k)| k.owner == Owner::Relay && k.options.group.as_ref() == Some(group))
                .map(|(target, k)| (target.clone(), k.browser.clone(), k.tab))
                .chain(
                    st.restorable
                        .iter()
                        .filter(|(_, r)| r.options.group.as_ref() == Some(group))
                        .map(|(target, r)| (target.clone(), r.browser_key.clone(), r.tab)),
                )
                .collect();
            for (target, browser, tab) in away {
                st.reconnect_owners.remove(&target);
                st.restorable.remove(&target);
                st.tombstones.insert(target, browser);
                forgotten.push(tab);
            }
        }
        if let Some(minutes) = idle {
            let limit = Duration::from_secs_f64(minutes * 60.0);
            picked.retain(|tab| {
                st.tabs.get(tab).is_some_and(|t| !t.options.keep_open && t.last_used.elapsed() >= limit)
                    && st.handoff_for_tab(*tab).is_none()
                    && !st.tab_work_busy(*tab)
            });
        }
    }
    picked.dedup();
    if !forgotten.is_empty() {
        relay.schedule_persist();
    }
    // The Raptor/hunt/imprint scope of each tab about to close, captured before it goes: the
    // registry wipe below can then be audited with real ids after the tab is removed (its
    // `TabState` is retained briefly, so the zeroizing storage is still reachable).
    struct ClosingScope {
        tab: i64,
        raptor_id: Option<String>,
        hunt_id: Option<String>,
        imprint_id: Option<String>,
    }
    let closing_scopes: Vec<ClosingScope> = {
        let st = relay.st();
        picked
            .iter()
            .map(|tab| {
                let entry = st.tabs.get(tab);
                let raptor_id = entry.and_then(|entry| entry.direct()).and_then(|direct| direct.entry.key.strip_prefix("driver:cdp:").map(str::to_string));
                let provenance = raptor_id.as_deref().and_then(|id| st.raptor_provenance.get(id)).cloned().unwrap_or_default();
                ClosingScope { tab: *tab, raptor_id, hunt_id: provenance.hunt_id, imprint_id: provenance.imprint_id }
            })
            .collect()
    };
    let session_id = crate::serve::SESSION
        .try_with(|claim| match claim {
            crate::serve::SessionClaim::Valid(session) => Some(session.clone()),
            _ => None,
        })
        .ok()
        .flatten();
    let (mut closed, mut released, mut failed) = (forgotten, Vec::new(), Vec::new());
    for tab in picked {
        relay.await_tab(tab).await;
        if let Err(error) = relay.usable_tab(tab) {
            failed.push(json!({ "tab": tab, "error": error.to_string() }));
            continue;
        }
        let closed_outcome = tokio::time::timeout(Duration::from_secs(10), relay.close_or_release(tab)).await;
        let went = match closed_outcome {
            Ok(Ok("released")) => {
                released.push(tab);
                true
            }
            Ok(Ok(_)) => {
                closed.push(tab);
                true
            }
            Ok(Err(error)) => {
                failed.push(json!({ "tab": tab, "error": error.to_string() }));
                false
            }
            Err(_) => {
                failed.push(json!({ "tab": tab, "error": "the browser didn't close it within 10 s" }));
                false
            }
        };
        if went {
            let scope = closing_scopes.iter().find(|scope| scope.tab == tab);
            crate::serve::clear_and_audit_closed_tab(
                relay,
                tab,
                scope.and_then(|scope| scope.raptor_id.as_deref()),
                scope.and_then(|scope| scope.hunt_id.as_deref()),
                scope.and_then(|scope| scope.imprint_id.as_deref()),
                session_id.as_deref(),
            )
            .await;
        }
    }
    let mut output = json!({ "closed": closed });
    if !released.is_empty() {
        output["released"] = json!(released);
        output["note"] = "Lent tabs are given back to the user, not closed.".into();
    }
    let error = !failed.is_empty() && closed.is_empty() && released.is_empty();
    if !failed.is_empty() {
        output["failed"] = json!(failed);
    }
    Ok(ToolOutput { is_error: error, ..json_output(output) })
}

fn handoff_timeout(args: &Value) -> anyhow::Result<Duration> {
    match args.get("timeoutSeconds") {
        None | Some(Value::Null) => Ok(crate::presentation::DEFAULT_HANDOFF_TIMEOUT),
        Some(value) => match value.as_u64().filter(|s| *s > 0) {
            Some(seconds) => Ok(Duration::from_secs(seconds)),
            None => bail!("timeoutSeconds must be a whole number of seconds, at least 1 (it defaults to 600); got {value}"),
        },
    }
}

fn handoff_schema(message: &str) -> Value {
    object(
        json!({
            "message": { "type": "string", "description": message },
            "tab": browse_core::tab_schema(),
            "timeoutSeconds": { "type": "integer", "minimum": 1, "description": "How long to wait for the user. Defaults to 600." },
        }),
        &["message", "tab"],
    )
}

/// The tab a handoff or demonstration runs in, checked and noted as the call's.
async fn handoff_tab(relay: &Arc<Relay>, args: &Value) -> anyhow::Result<i64> {
    let tab = browse_core::require_tab(args)?;
    relay.await_tab(tab).await;
    relay.usable_tab(tab)?;
    relay.note_call_tab(tab);
    Ok(tab)
}

/// The effective `owner` a lease action runs as. With a valid calling session the owner is the session: an
/// explicit `owner` that differs is refused here, before any held-by-other check, and the refusal names neither
/// value. A present-but-invalid session header is refused outright (`invalid session header`), never downgraded
/// to the explicit-owner path. Without a session (the CLI, a stress caller, a session-less MCP call) the
/// explicit owner is required as before, now under the same allowlist as a session id but at most 128
/// characters -- so a legacy owner can carry no whitespace or control characters into errors or logs.
pub(crate) fn lease_effective_owner(session: &SessionClaim, explicit: Option<String>, action: &str) -> anyhow::Result<String> {
    match session {
        SessionClaim::Invalid => bail!("invalid session header"),
        SessionClaim::Valid(session) => match explicit {
            None => Ok(session.clone()),
            Some(owner) if owner == *session => Ok(session.clone()),
            Some(_) => bail!("owner must match the calling session"),
        },
        SessionClaim::Absent => match explicit {
            Some(owner) if browse_core::valid_session_id(&owner) && owner.len() <= 128 => Ok(owner),
            _ => bail!("owner is required for {action}: a non-empty string like \"worker-1\" (letters, digits and . _ : -, at most 128 characters)"),
        },
    }
}

/// Whether a tool call must hold the tab's lease, from `OPENCODE_BROWSER_LEASE_ENFORCE` on the relay. Default
/// (`0`, unset, or any unrecognized value) is off and preserves the advisory lease exactly as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseEnforce {
    Off,
    Write,
    All,
}

pub(crate) fn lease_enforce_from(value: Option<&str>) -> LeaseEnforce {
    match value.map(|value| value.trim().to_ascii_lowercase()).as_deref() {
        Some("all") => LeaseEnforce::All,
        Some("write" | "1" | "true" | "on") => LeaseEnforce::Write,
        _ => LeaseEnforce::Off,
    }
}

pub(crate) fn lease_enforce_mode() -> LeaseEnforce {
    // Tests scope an override around the dispatch instead of mutating the process environment (which other
    // test threads share). Production never sets it and reads the relay's environment per call.
    #[cfg(test)]
    if let Ok(mode) = LEASE_ENFORCE_OVERRIDE.try_with(|mode| *mode) {
        return mode;
    }
    lease_enforce_from(std::env::var("OPENCODE_BROWSER_LEASE_ENFORCE").ok().as_deref())
}

#[cfg(test)]
tokio::task_local! {
    /// Test-only lease-enforcement mode for the dispatch running in this task (see `lease_enforce_mode`).
    pub(crate) static LEASE_ENFORCE_OVERRIDE: LeaseEnforce;
}

/// The tools `write` mode gates: the page-mutating calls a worker makes in a tab it holds, plus `eval` and
/// `execute`, which can mutate the page just as surely (and `execute` runs the other tools inside the relay,
/// past this dispatch check, so leaving it ungated would bypass the gate entirely), plus `hitl`, whose
/// agent-driven actions (start/click/…) interact with the page and are one-writer by design — every action
/// is gated, whatever the tool's own per-tab session says.
pub(crate) const LEASE_WRITE_TOOLS: &[&str] =
    &["fill", "fill_secret", "click", "type", "press", "select", "upload", "eval", "execute", "hitl", "act", "vault_fill", "vault_totp"];

/// The further tools only `all` mode gates.
pub(crate) const LEASE_ALL_EXTRA_TOOLS: &[&str] = &["navigate", "hover", "drag", "scroll", "dialog", "emulate", "webmcp"];

/// Whether `tool` is gated under `mode`. Never gated, in either mode: the read-only tools (`snapshot`,
/// `wait_for`), the bookkeeping/operator tools (`status`, `tabs`, `lease`, `settings`, `handoff`,
/// `demonstrate`), and any call without a `tab` (the caller in `serve.rs` only checks calls that name one, so
/// e.g. a `navigate` that opens a new tab stays free).
pub(crate) fn lease_enforced(mode: LeaseEnforce, tool: &str) -> bool {
    match mode {
        LeaseEnforce::Off => false,
        LeaseEnforce::Write => LEASE_WRITE_TOOLS.contains(&tool),
        LeaseEnforce::All => LEASE_WRITE_TOOLS.contains(&tool) || LEASE_ALL_EXTRA_TOOLS.contains(&tool),
    }
}

/// The refusal for a gated call whose caller does not hold `tab`'s live lease at `now`, or `None` when the call
/// may proceed (mode off, tool ungated, a lent operator tab, or the caller is the holder). The caller is the
/// session claim when one is present, else the explicit `owner` argument (the session-less legacy path, under
/// the same allowlist as `lease_effective_owner`); an invalid session or a spoofed owner refuses without
/// naming either session. `leases.status` purges an expired lease first, so an expired holder reads as no
/// live lease. The message is for the caller (like a lease acquire refusal, it may name the holder); the
/// dispatch logs it only as the generic `lease refused`.
#[expect(clippy::too_many_arguments, reason = "refusal payload fields are all rendered")]
pub(crate) fn lease_write_refusal(
    mode: LeaseEnforce,
    tool: &str,
    tab: i64,
    session: &SessionClaim,
    explicit_owner: Option<String>,
    leases: &mut Leases,
    lent: bool,
    now: Instant,
) -> Option<String> {
    if lent || !lease_enforced(mode, tool) {
        return None;
    }
    let owner = match lease_effective_owner(session, explicit_owner, tool) {
        Ok(owner) => owner,
        Err(error) => {
            return Some(match session {
                SessionClaim::Invalid => "invalid session header".to_string(),
                SessionClaim::Valid(_) => format!(
                    "owner must match the calling session: {tool} on tab {tab} runs as the calling session, so the tab lease must be held by that session. Acquire it with lease acquire on tab {tab}, then retry."
                ),
                SessionClaim::Absent => format!(
                    "{tool} on tab {tab} refused: lease enforcement (OPENCODE_BROWSER_LEASE_ENFORCE) requires the caller to hold the tab lease, and this call has no session or valid owner ({error}). Acquire it first with lease acquire on tab {tab} (an OpenCode session is the owner when present; session-less callers pass owner), then retry."
                ),
            });
        }
    };
    let view = leases.status(tab, now);
    match view.owner.as_deref() {
        Some(holder) if holder == owner => None,
        Some(holder) => {
            let fencing = view.fencing.map_or_else(String::new, |fencing| format!(" (fencing {fencing})"));
            Some(format!(
                "{tool} on tab {tab} refused: tab is leased by {holder}{fencing}, not by the caller. Wait for the holder to release it or for it to expire (check with lease status), acquire it with lease acquire on tab {tab}, then retry."
            ))
        }
        None => {
            let fencing = view.fencing.map_or_else(String::new, |fencing| format!(" (last fencing {fencing}; the lease may have expired or been released)"));
            Some(format!(
                "{tool} on tab {tab} refused: the caller holds no live lease on this tab{fencing}. Acquire it first with lease acquire on tab {tab}, then retry."
            ))
        }
    }
}

/// [lease_write_refusal] for a dispatching call: the mode from the relay's environment, the tab's lent state
/// and its leases under one lock.
pub(crate) fn lease_call_refusal(relay: &Relay, tool: &str, tab: i64, session: &SessionClaim, explicit_owner: Option<String>) -> Option<String> {
    let mode = lease_enforce_mode();
    if !lease_enforced(mode, tool) {
        return None;
    }
    let mut st = relay.st();
    let lent = st.tabs.get(&tab).is_some_and(|tab| tab.owner == Owner::User);
    lease_write_refusal(mode, tool, tab, session, explicit_owner, &mut st.leases, lent, Instant::now())
}

/// The `ttlSeconds` of a lease action, when given: a whole number of seconds, 1 to 3600.
fn lease_ttl(args: &Value) -> anyhow::Result<Option<Duration>> {
    match args.get("ttlSeconds") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => match value.as_u64().filter(|seconds| (1..=3600).contains(seconds)) {
            Some(seconds) => Ok(Some(Duration::from_secs(seconds))),
            None => bail!("ttlSeconds must be a whole number of seconds, 1 to 3600 (it defaults to 60); got {value}"),
        },
    }
}

fn lease_expires_in_ms(view: &LeaseView, now: Instant) -> u64 {
    view.expires_at.map_or(0, |expires_at| expires_at.saturating_duration_since(now).as_millis() as u64)
}

fn lease_value(action: &str, view: &LeaseView, now: Instant) -> Value {
    json!({
        "action": action,
        "tab": view.tab,
        "held": view.owner.is_some(),
        "owner": view.owner,
        "fencing": view.fencing,
        "ttlSeconds": view.ttl.map(|ttl| ttl.as_secs()),
        "expiresInMs": lease_expires_in_ms(view, now),
    })
}

fn lease_entry(view: &LeaseView, now: Instant) -> Value {
    json!({
        "tab": view.tab,
        "owner": view.owner,
        "fencing": view.fencing,
        "ttlSeconds": view.ttl.map(|ttl| ttl.as_secs()),
        "expiresInMs": lease_expires_in_ms(view, now),
    })
}

struct LeaseTool;

#[async_trait]
impl Tool for LeaseTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "lease".into(),
            description: "Coordinate one writer per tab among workers: acquire/renew/release/status/list a short-lived lease on a tab, with a fencing number that increases on every new grant. Held by another owner, acquire fails naming the holder, fencing and when it expires. A lease is advisory by default, and it's lost when the relay restarts. When the relay runs with OPENCODE_BROWSER_LEASE_ENFORCE=write, the write tools (fill, fill_secret, click, type, press, select, upload, eval, execute, hitl) refuse before any page work unless the caller's session (or, when session-less, its explicit owner) holds the tab's live lease; =all also gates navigate, hover, drag, scroll, dialog, emulate and webmcp. Lent tabs the user handed over, and the read-only/bookkeeping tools, are never gated.".into(),
            input_schema: object(
                json!({
                    "action": { "type": "string", "enum": ["acquire", "renew", "release", "status", "list"] },
                    "tab": browse_core::tab_schema(),
                    "owner": { "type": "string", "minLength": 1, "maxLength": 128, "description": "For acquire/renew/release: your worker label, e.g. \"worker-1\". Required unless the call carries an OpenCode session, which is then the owner; an explicit owner that differs from the calling session is refused. Ignored by status/list." },
                    "ttlSeconds": { "type": "integer", "minimum": 1, "maximum": 3600, "description": "acquire/renew: lease length in seconds. Defaults to 60 (renew: the stored ttl). Ignored by release/status/list." },
                }),
                &[],
            ),
            output_schema: Some(browse_core::output_schema(
                json!({
                    "action": { "type": "string" },
                    "tab": { "type": "integer" },
                    "held": { "type": "boolean" },
                    "owner": { "type": ["string", "null"] },
                    "fencing": { "type": ["integer", "null"] },
                    "expiresInMs": { "type": "integer" },
                    "ttlSeconds": { "type": ["integer", "null"] },
                    "leases": { "type": "array" },
                }),
                &["action"],
            )),
        }
    }

    async fn call(&self, _ctx: ToolContext, args: Value) -> anyhow::Result<ToolOutput> {
        let relay = relay()?;
        let Some(action) = string(&args, "action") else {
            bail!("action is required: use acquire, renew, release, status or list");
        };
        if action == "list" {
            let now = Instant::now();
            let leases = {
                let mut st = relay.st();
                st.leases.list(now)
            };
            let leases: Vec<Value> = leases.iter().map(|view| lease_entry(view, now)).collect();
            return Ok(json_output(json!({ "action": "list", "leases": leases })));
        }
        if !matches!(action.as_str(), "acquire" | "renew" | "release" | "status") {
            bail!("Unknown action {action:?}: use acquire, renew, release, status or list");
        }
        // Lease bookkeeping deliberately does not note the call on the tab (no idle-reset, no busy marking):
        // polling `status` must not keep a tab alive. `status`/`list` ignore both the session and `owner`.
        let owner = if matches!(action.as_str(), "acquire" | "renew" | "release") {
            let session = calling_session();
            Some(lease_effective_owner(&session, string(&args, "owner"), &action)?)
        } else {
            None
        };
        let ttl = if matches!(action.as_str(), "acquire" | "renew") { lease_ttl(&args)? } else { None };
        let Some(tab_value) = args.get("tab").filter(|value| !value.is_null()) else {
            bail!(browse_core::MISSING_TAB);
        };
        let tab = picked_tab(&relay, tab_value)?;
        relay.await_tab(tab).await;
        relay.usable_tab(tab)?;
        let now = Instant::now();
        let result = {
            let mut st = relay.st();
            if !st.tabs.get(&tab).is_some_and(|t| !t.closing) {
                Err(format!(
                    "Tab {tab} isn't a browse tab: browse didn't open it and the user didn't lend it. Open one with navigate (without tab), or list the tabs you can use with tabs."
                ))
            } else {
                match action.as_str() {
                    "acquire" => st.leases.acquire(tab, owner.as_deref().unwrap_or_default(), ttl.unwrap_or(Duration::from_secs(60)), now),
                    "renew" => st.leases.renew(tab, owner.as_deref().unwrap_or_default(), ttl, now),
                    "release" => st.leases.release(tab, owner.as_deref().unwrap_or_default(), now),
                    _ => Ok(st.leases.status(tab, now)),
                }
            }
        };
        let view = result.map_err(anyhow::Error::msg)?;
        Ok(json_output(lease_value(&action, &view, now)))
    }
}

struct HandoffTool;

#[async_trait]
impl Tool for HandoffTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "handoff".into(),
            description: "Ask the user to do something in a tab only a person can do (sign in, 2FA, a payment confirmation, or a captcha you couldn't clear) and wait until they finish. The tab shows a card with your message and a Continue button (the browse toolbar button also continues). Returns `outcome`: continued, timeout, closed (the tab went away) or cancelled. For a captcha, try solving it first before handing off. Re-read the page afterwards: it has probably changed.".into(),
            input_schema: handoff_schema("What the user should do, in one or two plain sentences, e.g. \"Sign in to GitHub, then click Continue.\""),
            output_schema: Some(browse_core::output_schema(json!({ "outcome": { "type": "string", "description": "continued, timeout, closed or cancelled" } }), &["outcome"])),
        }
    }

    async fn call(&self, _ctx: ToolContext, args: Value) -> anyhow::Result<ToolOutput> {
        let relay = relay()?;
        let message = string(&args, "message").context("message is required")?;
        let timeout = handoff_timeout(&args)?;
        let tab = handoff_tab(&relay, &args).await?;
        let result = relay.run_handoff(tab, &message, timeout).await?;
        let output = json!({ "outcome": result.outcome, "tab": tab });
        Ok(if result.outcome == "continued" { json_output(output) } else { ToolOutput { is_error: true, ..json_output(output) } })
    }
}

struct DemonstrateTool;

#[async_trait]
impl Tool for DemonstrateTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "demonstrate".into(),
            description: "Ask the user to show you a flow in a tab, recording what they do until they click Continue: clicks (with a CSS selector, role and name), fills (password values are never recorded), checkbox and select changes, and navigations. Use it when you can't find how to do something and the user can show you. Returns `steps` (structured) and `summary` (one line each) to repeat with the page tools.".into(),
            input_schema: handoff_schema("What the user should demonstrate, e.g. \"Show me how to export the report, then click Continue.\""),
            output_schema: Some(browse_core::output_schema(json!({ "outcome": { "type": "string" }, "steps": { "type": "array" }, "summary": { "type": "array" } }), &["outcome"])),
        }
    }

    async fn call(&self, _ctx: ToolContext, args: Value) -> anyhow::Result<ToolOutput> {
        let relay = relay()?;
        let message = string(&args, "message").unwrap_or_default();
        let timeout = handoff_timeout(&args)?;
        let tab = handoff_tab(&relay, &args).await?;
        let result = crate::demonstrate::demonstrate(&relay, tab, &message, timeout).await?;
        let failed = result["outcome"] != "continued";
        Ok(ToolOutput { is_error: failed, ..json_output(result) })
    }
}

struct StatusTool;

#[async_trait]
impl Tool for StatusTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "status".into(),
            description: "Report the relay, the connected browsers (ids to pass as `browser` when opening a tab), pairing state and what to do when no browser is connected (`nextStep`), and the tabs you can use.".into(),
            input_schema: object(json!({}), &[]),
            output_schema: Some(browse_core::output_schema(
                json!({
                    "connected": { "type": "boolean" },
                    "pairingState": { "type": "string" },
                    "nextStep": { "description": "What to do when no browser is connected, or null" },
                    "resources": {
                        "type": "object",
                        "description": "Metadata-only attach admission and health counters: attaching, queued, tabs, maxAttachConcurrency, pendingCommands, pageEnableP50Ms (null until measured), unresponsive, crashed, lastErrorCode (null until a tool error)",
                        "properties": {
                            "attaching": { "type": "integer" },
                            "queued": { "type": "integer" },
                            "tabs": { "type": "integer" },
                            "maxAttachConcurrency": { "type": "integer" },
                            "pendingCommands": { "type": "integer" },
                            "pageEnableP50Ms": { "anyOf": [{ "type": "integer" }, { "type": "null" }] },
                            "unresponsive": { "type": "boolean" },
                            "crashed": { "type": "integer" },
                            "lastErrorCode": { "anyOf": [{ "type": "string" }, { "type": "null" }] }
                        }
                    },
                    "tabs": { "type": "array" }
                }),
                &["connected"],
            )),
        }
    }

    async fn call(&self, _ctx: ToolContext, _args: Value) -> anyhow::Result<ToolOutput> {
        let relay = relay()?;
        let extension = relay.extension_status();
        Ok(json_output(json!({
            // Any browser, the extension or one driven directly; `extension.connected` is the extension's alone.
            "connected": extension["browserConnected"],
            "pairingState": extension["pairingState"],
            "nextStep": extension.get("nextStep"),
            "relay": {
                "version": relay.version,
                "endpoint": format!("http://127.0.0.1:{}", relay.port),
                "instanceId": relay.instance_id,
                "startedAt": relay.started_at,
                "pid": std::process::id(),
            },
            "extension": extension,
            "resources": relay.attach_resources(),
            "tabs": relay.tab_summaries(),
            "autoUpdate": relay.auto_update_status(),
        })))
    }
}

struct SettingsTool;

#[async_trait]
impl Tool for SettingsTool {
    fn spec(&self) -> ToolSpec {
        let mut properties = serde_json::Map::new();
        for key in crate::settings::AGENT_KEYS {
            let spec = crate::settings::spec(key).unwrap();
            let schema = if key == "idleMinutes" {
                json!({ "anyOf": [{ "type": "integer", "enum": [10, 30, 60] }, { "type": "string", "enum": ["never"] }], "description": spec.label })
            } else {
                json!({ "type": "string", "enum": spec.values, "description": spec.label })
            };
            properties.insert(key.into(), schema);
        }
        ToolSpec {
            name: "settings".into(),
            description: format!(
                "Read or change the user's browse settings from the extension's options page: where agent tabs open (window), how they're grouped (grouping), whether browse collapses their groups by itself (groupCollapse), when untouched agent tabs close (idleMinutes), human-like input (humanInput), muting agent tabs (muteTabs) and handoff notifications (handoffNotifications). Use it only when the user asks to change how browse behaves. Without `set` it returns each setting's stored value, the value in effect and the relay environment variable that overrides it, if any. With `set` it validates every value, applies the change at once and returns what changed: tell the user what you changed. Security switches ({}) are environment-only and can't be read or changed here.",
                crate::settings::SECURITY_VARIABLES.join(", ")
            ),
            input_schema: object(
                json!({ "set": { "type": "object", "description": "Settings to change; omit to only read them.", "properties": properties, "additionalProperties": false } }),
                &[],
            ),
            output_schema: Some(browse_core::output_schema(json!({ "settings": { "type": "object" } }), &["settings"])),
        }
    }

    async fn call(&self, _ctx: ToolContext, args: Value) -> anyhow::Result<ToolOutput> {
        let relay = relay()?;
        let direct: Vec<String> = relay.st().drivers.iter().filter(|d| d.connected()).map(|d| d.name.clone()).collect();
        if relay.st().default_link().filter(|l| l.connected()).is_none() && !direct.is_empty() {
            bail!(
                "These settings belong to the browse Chrome extension, which isn't connected; the connected browser ({}) is driven directly and has no settings page. For it, set the relay's environment instead: OPENCODE_BROWSER_HUMAN_INPUT (human-like input on/off), OPENCODE_BROWSER_IDLE_TAB_TTL_MS (idle tab cleanup), and the security switches ({}).",
                direct.join(", "),
                crate::settings::SECURITY_VARIABLES.join(", ")
            );
        }
        let link = relay.st().default_link().filter(|l| l.connected()).ok_or_else(|| {
            anyhow!("The browse extension isn't connected, so its settings can't be read or changed. Ask the user to open the browser with the extension; its options page shows whether it's connected.")
        })?;
        let read = |answer: Result<Value, crate::link::RpcError>| -> anyhow::Result<Vec<(String, String)>> {
            let answer = answer.map_err(|error| match error.to_string() {
                text if text.contains("Invalid extension command") => {
                    anyhow!("The connected browse extension is too old to read or change settings from here. Update it, or change them on its options page.")
                }
                text => anyhow!(text),
            })?;
            crate::settings::from_extension(&answer).map_err(|e| anyhow!(e))
        };
        let before = read(relay.ext_link(&link, "settings.get", Value::Null).await)?;
        let Some(set) = args.get("set").filter(|v| !v.is_null()) else {
            return Ok(json_output(json!({ "settings": crate::settings::report(&before), "note": crate::settings::security_note() })));
        };
        let requested = crate::settings::parse_changes(set).map_err(|e| anyhow!(e))?;
        let fixed: Vec<&str> = crate::settings::overrides().iter().map(|(k, _, _)| *k).collect();
        let writable: Vec<(String, String)> = requested.iter().filter(|(k, _)| !fixed.contains(&k.as_str())).cloned().collect();
        let after = if writable.is_empty() {
            before.clone()
        } else {
            let after = read(relay.ext_link(&link, "settings.set", json!({ "values": crate::settings::to_extension(&writable) })).await)?;
            if link.idle_ttl().is_some() {
                link.set_idle_ttl(crate::settings::idle_ttl(&after));
            }
            after
        };
        crate::rlog!("settings.set", changes = writable.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>().join(","));
        Ok(json_output(crate::settings::describe_changes(&before, &after, &requested)))
    }
}

/// The relay's tools. They find the relay through the call, so they only work in the relay `serve` runs.
/// The Rowser tools join when the product profile enables them (default ON for `rowser`, OFF for legacy
/// aliases `browse`/`ephemeral-browse`; explicit `--profile`, `ROWSER_PROFILE` and
/// `OPENCODE_BROWSER_ROWSER_TOOLS`/`ROWSER_TOOLS` override; see `rowse_enabled`), so the legacy
/// surface stays exactly the six tools above; `browse_relay::rowse_tools()` registers them explicitly.
pub fn tools() -> Vec<Arc<dyn Tool>> {
    let mut tools: Vec<Arc<dyn Tool>> =
        vec![Arc::new(StatusTool), Arc::new(TabsTool), Arc::new(HandoffTool), Arc::new(DemonstrateTool), Arc::new(SettingsTool), Arc::new(LeaseTool)];
    if crate::rowse::rowse_enabled() {
        tools.extend(crate::rowse::rowse_tools());
    }
    tools
}
