//! One tab's CDP connection: commands go through the extension's chrome.debugger (child sessions by their
//! sessionId), after the relay's guardrails and the tab's allowlist; events come from the tab's broadcast.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use browse_cdp::{Cdp, CdpError, CdpEvent};
use browse_core::{NetQuiet, NetQuietDisarm, TabId};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::link::RpcError;
use crate::relay::{Relay, Tab};

/// How long a command waits on a tab another extension's popup blocks: well under a tool's own deadline (snapshot's
/// 10 s), so the caller hears about the popup instead of a timeout.
const PROTECTED_UI_TIMEOUT: Duration = Duration::from_secs(3);

pub struct TabCdp {
    pub relay: Arc<Relay>,
    pub tab: TabId,
    pub events: broadcast::WeakSender<CdpEvent>,
}

fn cdp_error(error: RpcError) -> CdpError {
    match error {
        RpcError::NotConnected(_) => CdpError::Disconnected,
        RpcError::Timeout(message) => {
            let ms = message.split("after ").nth(1).and_then(|rest| rest.split("ms").next()).and_then(|n| n.trim().parse().ok());
            match ms {
                Some(ms) => CdpError::Timeout(ms),
                None => CdpError::Protocol(message),
            }
        }
        RpcError::Remote(message) if crate::relay::missing_tab(&message) || message.contains("Debugger is not attached") => CdpError::TargetClosed,
        RpcError::Remote(message) | RpcError::ProtectedUi(message) | RpcError::Unattachable(message) => CdpError::Protocol(message),
        RpcError::Closed(message) if message.contains("Target closed") => CdpError::TargetClosed,
        // A crashed tab stays addressable (its tab entry survives): keep the crash in the message so the typed
        // TAB_CRASHED classification can see it, instead of flattening it into a generic close.
        RpcError::Closed(message) if message.contains("crashed") => CdpError::Protocol(message),
        RpcError::Closed(_) => CdpError::Disconnected,
    }
}

impl TabCdp {
    /// Chrome doesn't announce targets the relay's own auto-attach already attached: replay them.
    fn replay_children(&self) {
        let st = self.relay.st();
        let Some(ext) = st.tabs.get(&self.tab).and_then(|t| t.extension()) else { return };
        for (session, child) in &ext.children {
            let params = json!({
                "sessionId": session,
                "targetInfo": { "targetId": child.target_id, "type": child.kind, "url": child.url, "title": "", "attached": true, "canAccessOpener": false },
                "waitingForDebugger": false,
            });
            let _ = ext.events.send(CdpEvent { method: "Target.attachedToTarget".into(), params, session_id: None });
        }
    }

    /// The pages cookies and storage may be used for: this tab's, its opener's and popups', and its group's.
    fn page_urls(&self) -> Vec<String> {
        let st = self.relay.st();
        let Some(me) = st.tabs.get(&self.tab) else { return Vec::new() };
        let group = me.options.group.clone();
        st.tabs
            .values()
            .filter(|t| {
                t.id == self.tab
                    || t.opener == Some(self.tab)
                    || me.opener == Some(t.id)
                    || (group.is_some() && t.owner == crate::relay::Owner::Relay && t.options.group == group)
            })
            .map(|t| t.url.clone())
            .collect()
    }
}

#[async_trait]
impl Cdp for TabCdp {
    async fn send(&self, method: &str, params: Value, session_id: Option<&str>) -> Result<Value, CdpError> {
        let params = if params.is_null() { json!({}) } else { params };
        let navigate_url =
            (method == "Page.navigate" && session_id.is_none()).then(|| params.get("url").and_then(Value::as_str).unwrap_or("about:blank").to_string());
        let (options, recovering) = {
            let st = self.relay.st();
            let Some(tab) = st.tabs.get(&self.tab) else { return Err(CdpError::TargetClosed) };
            // A crashed tab's page is gone, but a reload asks Chrome for a fresh renderer: the only command allowed
            // through, and its success clears the flag (a reattach clears it by setting the tab up again).
            let reload = method == "Page.reload" && session_id.is_none();
            if tab.crashed && !reload {
                return Err(CdpError::Protocol(format!("Target crashed: tab {}", self.tab)));
            }
            (tab.options.clone(), tab.crashed && reload)
        };
        if let Some(refusal) = crate::guardrails::guard(method, &params, options.read_only, &|| self.page_urls()) {
            return Err(CdpError::Protocol(refusal));
        }
        if method == "Page.navigate" && session_id.is_none() {
            let url = params.get("url").and_then(Value::as_str).unwrap_or("about:blank");
            if let Some(refusal) = self.relay.navigation_refusal(&options, Some(self.tab), method, url).await {
                return Err(CdpError::Protocol(refusal));
            }
        }
        if let Some(tab) = self.relay.st().tabs.get_mut(&self.tab) {
            tab.touch();
        }
        if session_id.is_none() {
            self.relay.focus_for_call(self.tab).await;
        }
        let params = if method == "Emulation.setFocusEmulationEnabled" && session_id.is_none() {
            json!({ "enabled": self.relay.st().tabs.get(&self.tab).is_some_and(|t| t.is_focused()) })
        } else {
            params
        };
        let auto_attach = method == "Target.setAutoAttach" && session_id.is_none() && params["autoAttach"] == true;
        // A tab another extension's popup blocks may never answer: fail fast so the caller hears why.
        let protected = self.relay.st().tabs.get(&self.tab).and_then(Tab::extension).is_some_and(|e| e.protected_ui);
        let timeout = protected.then_some(PROTECTED_UI_TIMEOUT);
        let result = self.relay.debugger(self.tab, session_id, method, params, timeout).await.map_err(cdp_error)?;
        if recovering {
            if let Some(tab) = self.relay.st().tabs.get_mut(&self.tab) {
                tab.crashed = false;
                tab.touch();
            }
            crate::rlog!("tab.recovered", tabId = self.tab, method = method);
        }
        // A Page.navigate Chrome aborted: report the cause we can see instead of a bare ERR_ABORTED. The relay's
        // allowlist stop is the refusal the agent actually hit; the document response explains a download or a
        // 204/205 no-content answer when the network events were available. (The reverse allowlist race, where the
        // abort reaches the call before the stop is recorded, is resolved by the grace period in serve's
        // error_output.)
        if let Some(url) = navigate_url.as_deref()
            && let Some(error_text) = result.get("errorText").and_then(Value::as_str).filter(|e| e.contains("ERR_ABORTED"))
        {
            let allowlist = self.relay.take_allowlist_stop(self.tab, crate::tabs::ALLOWLIST_STOP_WINDOW);
            let document = self.relay.recent_document(self.tab, url);
            let is_download = result.get("isDownload").and_then(Value::as_bool).unwrap_or(false)
                || document.as_ref().is_some_and(crate::relay::DocumentResponse::is_download);
            let http_status = document.as_ref().filter(|document| document.no_content()).and_then(|document| u16::try_from(document.status).ok());
            if allowlist.is_some() || is_download || http_status.is_some() {
                return Err(CdpError::Navigation(browse_core::NavigationError {
                    kind: browse_core::NavigationErrorKind::Aborted,
                    detail: error_text.to_string(),
                    is_download,
                    allowlist,
                    http_status,
                }));
            }
        }
        if auto_attach {
            self.replay_children();
        }
        Ok(crate::guardrails::scope_result(method, result, &|| self.page_urls()))
    }

    /// The extension's per-tab request tracker (`net.quiet`), when it announced `net-quiet` and is watching the tab.
    async fn network_quiet(&self, quiet: Duration, max: Duration, disarm: NetQuietDisarm) -> Result<Option<NetQuiet>, CdpError> {
        let found = self.relay.st().browser_tab(self.tab);
        let Some((link, local)) = found else { return Err(CdpError::Disconnected) };
        link.net_quiet(local, quiet, max, disarm).await.map_err(cdp_error)
    }

    fn events(&self) -> broadcast::Receiver<CdpEvent> {
        match self.events.upgrade() {
            Some(sender) => sender.subscribe(),
            None => broadcast::channel(1).1,
        }
    }
}
