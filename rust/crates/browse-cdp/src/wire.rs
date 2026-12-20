//! Low-level Chrome DevTools Protocol transport trait.
//!
//! Implemented by any CDP transport: the Chrome extension's `chrome.debugger` tunnel (`browse-relay::TabCdp`),
//! a direct DevTools WebSocket (standalone/headless Chromium), or scripted test doubles.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use browse_core::{CloseReason, DriverError, NavigationError, NetQuiet, NetQuietDisarm};
use serde_json::Value;
use tokio::sync::broadcast;

#[derive(Debug, thiserror::Error)]
pub enum CdpError {
    #[error("{0}")]
    Protocol(String),
    #[error("the tab is gone")]
    TargetClosed,
    #[error("the browser isn't connected")]
    Disconnected,
    #[error("timed out after {0} ms")]
    Timeout(u64),
    /// A typed navigation failure the transport itself classified (e.g. a relay allowlist stop racing an abort).
    #[error("{0}")]
    Navigation(NavigationError),
}

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
    /// The child target session the event came from (an out-of-process iframe, a worker); None for the tab itself.
    pub session_id: Option<String>,
}

/// An event the relay puts on a tab's stream when it attaches the debugger to the same page again: the new
/// attachment has no domains enabled, so subscriptions that relied on them end with `CloseReason::Reattached`.
pub const DEBUGGER_REATTACHED: &str = "Browse.debuggerReattached";

/// Cheap counters for the CDP transport's bounded queues (P0 backpressure): a slow socket, a lagging broadcast
/// subscriber, or a screencast consumer that stopped reading must show up here instead of as silent memory
/// growth. No payload ever reaches a counter. One instance per WebSocket connection and per tab driver; read a
/// consistent-enough snapshot with [`StreamStats::snapshot`] for telemetry (P1-13 / stream status).
#[derive(Debug, Default)]
pub struct StreamStats {
    /// WS outbound messages accepted into the bounded writer queue.
    pub outbound_enqueued: AtomicU64,
    /// WS outbound enqueues that timed out on a full queue (the caller gets a typed `Timeout`, never a silent drop).
    pub outbound_enqueue_timeouts: AtomicU64,
    /// WS outbound enqueues that found the writer channel closed.
    pub outbound_closed: AtomicU64,
    /// Inbound WS read errors (including a message over `WS_MAX_MESSAGE_SIZE`, which tungstenite rejects).
    pub ws_read_errors: AtomicU64,
    /// CDP events dispatched into the connection broadcast ring.
    pub events_dispatched: AtomicU64,
    /// Broadcast `Lagged` occurrences seen by pumps/subscribers.
    pub events_lagged: AtomicU64,
    /// Events a lagging subscriber missed, summed over occurrences.
    pub events_lagged_missed: AtomicU64,
    /// Screencast frames decoded and published into the latest-only slot.
    pub screencast_produced: AtomicU64,
    /// Screencast frames handed to the subscription queue.
    pub screencast_delivered: AtomicU64,
    /// Screencast frames skipped because a newer frame superseded them before delivery.
    pub screencast_coalesced: AtomicU64,
    /// Screencast frames taken for delivery but dropped (shutdown or a gone consumer) before delivery.
    pub screencast_dropped: AtomicU64,
    /// Sum of produced screencast JPEG sizes, in bytes.
    pub screencast_bytes_produced: AtomicU64,
    /// `Page.screencastFrameAck` commands answered by the single ack task.
    pub screencast_ack_sent: AtomicU64,
    /// Acks dropped because the bounded ack queue was full.
    pub screencast_ack_dropped: AtomicU64,
    /// Acks that failed or timed out in the ack task.
    pub screencast_ack_failed: AtomicU64,
    /// Base64 payloads decoded inline on a Tokio worker (small payloads).
    pub decode_inline: AtomicU64,
    /// Base64 payloads decoded on the blocking pool (large payloads).
    pub decode_blocking: AtomicU64,
    /// Base64 payloads that failed to decode.
    pub decode_failed: AtomicU64,
    /// Normal network events (Request/Response) dropped because the bounded network queue was full (RA-STREAM-05:
    /// drop-not-block; the consumer correlates by request id and ignores orphans).
    pub network_dropped: AtomicU64,
    /// Terminal network events (Finished/Failed/Closed/Lagged) dropped because the queue — terminal reserve
    /// included — was still full. Rare by construction (see the reserve in `network.rs`); counted, never silent.
    pub network_terminal_dropped: AtomicU64,
    /// Console entries dropped because the bounded console queue was full (RA-STREAM-05: diagnostic stream,
    /// drop-not-block so a noisy page cannot grow memory behind a slow capture consumer).
    pub console_dropped: AtomicU64,
}

impl StreamStats {
    /// A point-in-time copy of every counter, for status/telemetry output.
    #[must_use]
    pub fn snapshot(&self) -> StreamStatsSnapshot {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        StreamStatsSnapshot {
            outbound_enqueued: get(&self.outbound_enqueued),
            outbound_enqueue_timeouts: get(&self.outbound_enqueue_timeouts),
            outbound_closed: get(&self.outbound_closed),
            ws_read_errors: get(&self.ws_read_errors),
            events_dispatched: get(&self.events_dispatched),
            events_lagged: get(&self.events_lagged),
            events_lagged_missed: get(&self.events_lagged_missed),
            screencast_produced: get(&self.screencast_produced),
            screencast_delivered: get(&self.screencast_delivered),
            screencast_coalesced: get(&self.screencast_coalesced),
            screencast_dropped: get(&self.screencast_dropped),
            screencast_bytes_produced: get(&self.screencast_bytes_produced),
            screencast_ack_sent: get(&self.screencast_ack_sent),
            screencast_ack_dropped: get(&self.screencast_ack_dropped),
            screencast_ack_failed: get(&self.screencast_ack_failed),
            decode_inline: get(&self.decode_inline),
            decode_blocking: get(&self.decode_blocking),
            decode_failed: get(&self.decode_failed),
            network_dropped: get(&self.network_dropped),
            network_terminal_dropped: get(&self.network_terminal_dropped),
            console_dropped: get(&self.console_dropped),
        }
    }

    pub(crate) fn note_lagged(&self, missed: u64) {
        self.events_lagged.fetch_add(1, Ordering::Relaxed);
        self.events_lagged_missed.fetch_add(missed, Ordering::Relaxed);
    }
}

/// A copied [`StreamStats`]: plain counters, safe to log or serialize (no payload, no secret ever counted here).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStatsSnapshot {
    pub outbound_enqueued: u64,
    pub outbound_enqueue_timeouts: u64,
    pub outbound_closed: u64,
    pub ws_read_errors: u64,
    pub events_dispatched: u64,
    pub events_lagged: u64,
    pub events_lagged_missed: u64,
    pub screencast_produced: u64,
    pub screencast_delivered: u64,
    pub screencast_coalesced: u64,
    pub screencast_dropped: u64,
    pub screencast_bytes_produced: u64,
    pub screencast_ack_sent: u64,
    pub screencast_ack_dropped: u64,
    pub screencast_ack_failed: u64,
    pub decode_inline: u64,
    pub decode_blocking: u64,
    pub decode_failed: u64,
    pub network_dropped: u64,
    pub network_terminal_dropped: u64,
    pub console_dropped: u64,
}

/// One tab's raw Chrome DevTools Protocol pipe.
#[async_trait]
pub trait Cdp: Send + Sync {
    async fn send(&self, method: &str, params: Value, session_id: Option<&str>) -> Result<Value, CdpError>;
    fn events(&self) -> broadcast::Receiver<CdpEvent>;
    /// The tab's network-quiet signal (`TabDriver::network_quiet`), when the transport has one outside CDP (the
    /// extension's observe-only request tracker); `Ok(None)` when it can't tell.
    async fn network_quiet(&self, _quiet: Duration, _max: Duration, _disarm: NetQuietDisarm) -> Result<Option<NetQuiet>, CdpError> {
        Ok(None)
    }
}

/// Translates Chrome/CDP error text into typed `DriverError` variants once, at the protocol boundary.
pub(crate) fn map_cdp_error(error: CdpError) -> DriverError {
    match error {
        CdpError::TargetClosed => DriverError::Closed(CloseReason::Closed),
        CdpError::Disconnected => DriverError::Closed(CloseReason::BrowserDisconnected),
        CdpError::Timeout(ms) => DriverError::Timeout(std::time::Duration::from_millis(ms)),
        CdpError::Protocol(message) => classify_protocol_error(message),
        CdpError::Navigation(navigation) => DriverError::Navigation(navigation),
    }
}

pub(crate) fn classify_protocol_error(message: String) -> DriverError {
    if message.contains("Detached while handling command")
        || message.contains("Target closed")
        || message.contains("No target with given id")
        || message.contains("Debugger is not attached")
    {
        return DriverError::Closed(CloseReason::Detached(message));
    }
    if is_stale_cdp_message(&message) {
        return DriverError::Stale;
    }
    if message.contains("browse blocked") {
        return DriverError::Refused(message);
    }
    DriverError::Protocol(message)
}

fn is_stale_cdp_message(message: &str) -> bool {
    [
        "Cannot find context with specified id",
        "Execution context was destroyed",
        "Cannot find default execution context",
        "Inspected target navigated or closed",
        "Could not find object with given id",
        "No frame with given id",
        "Frame with the given id was not found",
        "Cannot find object with id",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}
