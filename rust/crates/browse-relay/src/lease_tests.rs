//! The `lease` tool against the pure `Leases` state (with an injected clock) and against a real relay with a
//! fake extension: one writer per tab, fencing that only grows, expiry, and the tool's validation.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{connected, human_text, text, tool, tool_text};
use crate::relay::Leases;
use crate::serve::SessionClaim;
use crate::tools::{LEASE_WRITE_TOOLS, LeaseEnforce, lease_effective_owner, lease_enforce_from, lease_enforced, lease_write_refusal};
use browse_core::secrets::{ResolvedSecret, SecretRef, SecretResolver, SecretValue};

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

#[test]
fn lease_acquire_free_foreign_and_same_owner() {
    let mut leases = Leases::default();
    let now = Instant::now();
    let view = leases.acquire(501, "worker-1", secs(60), now).unwrap();
    assert_eq!(view.tab, 501);
    assert_eq!(view.owner.as_deref(), Some("worker-1"));
    assert_eq!(view.fencing, Some(1));
    assert_eq!(view.ttl, Some(secs(60)));
    assert_eq!(view.expires_at, Some(now + secs(60)));

    // Held by another: the error names the holder, its fencing and when it expires.
    let error = leases.acquire(501, "worker-2", secs(60), now + secs(5)).unwrap_err();
    assert!(error.contains("leased by worker-1"), "{error}");
    assert!(error.contains("fencing 1"), "{error}");
    assert!(error.contains("expires in 55000 ms"), "{error}");

    // The same owner acquiring again renews: fencing unchanged, expiry and ttl replaced.
    let later = now + secs(50);
    let view = leases.acquire(501, "worker-1", secs(30), later).unwrap();
    assert_eq!(view.fencing, Some(1));
    assert_eq!(view.ttl, Some(secs(30)));
    assert_eq!(view.expires_at, Some(later + secs(30)));
}

#[test]
fn lease_renew_owner_ttl_and_errors() {
    let mut leases = Leases::default();
    let now = Instant::now();
    leases.acquire(502, "worker-1", secs(60), now).unwrap();

    // Renew without a ttl reuses the stored one; fencing is unchanged.
    let later = now + secs(10);
    let view = leases.renew(502, "worker-1", None, later).unwrap();
    assert_eq!(view.fencing, Some(1));
    assert_eq!(view.ttl, Some(secs(60)));
    assert_eq!(view.expires_at, Some(later + secs(60)));

    // Renew with a ttl replaces the stored one.
    let view = leases.renew(502, "worker-1", Some(secs(5)), later).unwrap();
    assert_eq!(view.ttl, Some(secs(5)));
    assert_eq!(view.expires_at, Some(later + secs(5)));

    // A foreign owner cannot renew.
    let error = leases.renew(502, "worker-2", None, later).unwrap_err();
    assert!(error.contains("leased by worker-1"), "{error}");
    assert!(error.contains("only worker-1 can renew it"), "{error}");

    // Renewing a free or expired lease never silently re-acquires.
    let mut free = Leases::default();
    let error = free.renew(503, "worker-1", None, now).unwrap_err();
    assert!(error.contains("has no live lease to renew"), "{error}");
    leases.acquire(504, "worker-1", secs(10), now).unwrap();
    let error = leases.renew(504, "worker-1", None, now + secs(11)).unwrap_err();
    assert!(error.contains("has no live lease to renew"), "{error}");
}

#[test]
fn lease_release_owner_foreign_and_idempotent() {
    let mut leases = Leases::default();
    let now = Instant::now();
    leases.acquire(505, "worker-1", secs(60), now).unwrap();

    let error = leases.release(505, "worker-2", now).unwrap_err();
    assert!(error.contains("leased by worker-1"), "{error}");
    assert!(error.contains("only worker-1 can release it"), "{error}");
    assert_eq!(leases.status(505, now).owner.as_deref(), Some("worker-1"), "a refused release changes nothing");

    let view = leases.release(505, "worker-1", now).unwrap();
    assert_eq!(view.owner, None);
    assert_eq!(view.fencing, Some(1), "a free view keeps the last fencing number");
    assert_eq!(view.ttl, None);
    assert_eq!(view.expires_at, None);

    // Releasing a free lease succeeds whatever owner asks.
    assert_eq!(leases.release(505, "worker-2", now).unwrap().owner, None);
    assert_eq!(leases.release(599, "worker-9", now).unwrap().fencing, None, "never leased: no fencing yet");

    // Releasing after expiry also succeeds, with the last fencing.
    leases.acquire(506, "worker-1", secs(5), now).unwrap();
    let view = leases.release(506, "worker-2", now + secs(6)).unwrap();
    assert_eq!(view.owner, None);
    assert_eq!(view.fencing, Some(1));
}

#[test]
fn lease_status_free_held_and_expiry_boundary() {
    let mut leases = Leases::default();
    let now = Instant::now();
    let view = leases.status(507, now);
    assert_eq!(view.owner, None);
    assert_eq!(view.fencing, None);
    assert_eq!(view.ttl, None);
    assert_eq!(view.expires_at, None);

    leases.acquire(507, "worker-1", secs(10), now).unwrap();
    let view = leases.status(507, now + secs(9));
    assert_eq!(view.owner.as_deref(), Some("worker-1"));
    assert_eq!(view.fencing, Some(1));

    // At the expiry instant the lease is already gone (live iff expires_at > now).
    let view = leases.status(507, now + secs(10));
    assert_eq!(view.owner, None);
    assert_eq!(view.fencing, Some(1), "the last fencing survives expiry");
}

#[test]
fn lease_fencing_increases_on_every_new_grant() {
    let mut leases = Leases::default();
    let now = Instant::now();
    assert_eq!(leases.acquire(508, "worker-1", secs(60), now).unwrap().fencing, Some(1));
    leases.release(508, "worker-1", now).unwrap();
    assert_eq!(leases.acquire(508, "worker-2", secs(60), now).unwrap().fencing, Some(2), "after release");
    assert_eq!(leases.acquire(508, "worker-1", secs(10), now + secs(61)).unwrap().fencing, Some(3), "after expiry, even for a previous owner");
    leases.purge_tab(508);
    assert_eq!(leases.acquire(508, "worker-1", secs(60), now + secs(61)).unwrap().fencing, Some(4), "after a tab purge");
}

#[test]
fn lease_list_sweep_and_purge() {
    let mut leases = Leases::default();
    let now = Instant::now();
    leases.acquire(513, "worker-3", secs(60), now).unwrap();
    leases.acquire(511, "worker-1", secs(60), now).unwrap();
    leases.acquire(512, "worker-2", secs(5), now).unwrap();

    let listed = leases.list(now);
    assert_eq!(listed.iter().map(|view| view.tab).collect::<Vec<_>>(), [511, 512, 513], "sorted by tab");
    let later = leases.list(now + secs(6));
    assert_eq!(later.iter().map(|view| view.tab).collect::<Vec<_>>(), [511, 513], "expired leases are excluded");

    let mut expiring = Leases::default();
    expiring.acquire(514, "worker-1", secs(5), now).unwrap();
    expiring.acquire(515, "worker-2", secs(5), now).unwrap();
    expiring.acquire(516, "worker-3", secs(60), now).unwrap();
    assert_eq!(expiring.sweep(now + secs(5)), 2);
    assert_eq!(expiring.sweep(now + secs(5)), 0, "already swept");
    assert_eq!(expiring.status(516, now + secs(5)).owner.as_deref(), Some("worker-3"));

    expiring.purge_tab(516);
    let view = expiring.status(516, now);
    assert_eq!(view.owner, None);
    assert_eq!(view.fencing, Some(1), "purge forgets the grant but keeps the fencing");
    assert_eq!(expiring.seq.get(&516), Some(&1));
}

fn lease_json(output: &browse_core::ToolOutput) -> Value {
    text(&serde_json::to_value(output).unwrap())
}

async fn opened_tab(relay: &std::sync::Arc<crate::relay::Relay>, arguments: Value) -> i64 {
    let mut args = json!({ "action": "new" });
    args.as_object_mut().unwrap().extend(arguments.as_object().unwrap().clone());
    let output = tool(relay, "tabs", args).await;
    assert!(!output.is_error, "{}", tool_text(&output));
    lease_json(&output)["tab"].as_i64().unwrap()
}

#[tokio::test]
async fn lease_relay_lifecycle_contention_and_close_purge() {
    let (h, _seen, _events) = connected("profile-lease", 700).await;
    let relay = h.handle.relay.clone();
    // A chosen id works serially (concurrent calls on one would race the chosen-id busy guard).
    let tab = opened_tab(&relay, json!({ "id": "lease-work" })).await;

    let acquired = tool(&relay, "lease", json!({ "action": "acquire", "tab": "lease-work", "owner": "worker-1" })).await;
    assert!(!acquired.is_error, "{}", tool_text(&acquired));
    let acquired = lease_json(&acquired);
    assert_eq!(acquired["tab"], tab);
    assert_eq!(acquired["held"], true);
    assert_eq!(acquired["owner"], "worker-1");
    assert_eq!(acquired["fencing"], 1);
    assert_eq!(acquired["ttlSeconds"], 60, "the default ttl");
    let expires = acquired["expiresInMs"].as_u64().unwrap();
    assert!(expires > 0 && expires <= 60_000, "{acquired}");

    let contested = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-2" })).await;
    assert!(contested.is_error, "{contested:?}");
    let message = tool_text(&contested);
    assert!(message.contains("worker-1") && message.contains("fencing 1"), "{message}");

    for args in [json!({ "action": "renew", "tab": tab, "owner": "worker-2" }), json!({ "action": "release", "tab": tab, "owner": "worker-2" })] {
        let refused = tool(&relay, "lease", args).await;
        assert!(refused.is_error && tool_text(&refused).contains("only worker-1 can"), "{}", tool_text(&refused));
    }

    let renewed = tool(&relay, "lease", json!({ "action": "renew", "tab": tab, "owner": "worker-1", "ttlSeconds": 30 })).await;
    assert!(!renewed.is_error, "{}", tool_text(&renewed));
    let renewed = lease_json(&renewed);
    assert_eq!(renewed["fencing"], 1);
    assert_eq!(renewed["ttlSeconds"], 30);
    assert!(renewed["expiresInMs"].as_u64().unwrap() <= 30_000, "{renewed}");

    let listed = lease_json(&tool(&relay, "lease", json!({ "action": "list" })).await);
    assert_eq!(listed["leases"].as_array().unwrap().len(), 1);
    assert_eq!(listed["leases"][0]["tab"], tab);
    assert_eq!(listed["leases"][0]["owner"], "worker-1");

    let released = tool(&relay, "lease", json!({ "action": "release", "tab": tab, "owner": "worker-1" })).await;
    assert!(!released.is_error, "{}", tool_text(&released));
    let released = lease_json(&released);
    assert_eq!(released["held"], false);
    assert_eq!(released["owner"], Value::Null);
    assert_eq!(released["fencing"], 1);
    assert_eq!(released["expiresInMs"], 0);

    let status = lease_json(&tool(&relay, "lease", json!({ "action": "status", "tab": tab })).await);
    assert_eq!(status["held"], false);
    assert_eq!(status["fencing"], 1);

    // The next grant is worker-2's, at the next fencing number.
    let second = lease_json(&tool(&relay, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-2" })).await);
    assert_eq!(second["fencing"], 2);
    assert_eq!(second["owner"], "worker-2");

    // Closing the tab purges its lease, so `list` no longer shows it.
    let closed = tool(&relay, "tabs", json!({ "action": "close", "tab": tab })).await;
    assert!(!closed.is_error, "{}", tool_text(&closed));
    let listed = lease_json(&tool(&relay, "lease", json!({ "action": "list" })).await);
    assert!(listed["leases"].as_array().unwrap().iter().all(|lease| lease["tab"] != tab), "{listed}");
}

#[tokio::test]
async fn lease_relay_validation_and_missing_tabs() {
    let (h, _seen, _events) = connected("profile-lease-validation", 800).await;
    let relay = h.handle.relay.clone();
    let tab = opened_tab(&relay, json!({})).await;

    let missing_action = tool(&relay, "lease", json!({})).await;
    assert!(missing_action.is_error && tool_text(&missing_action).contains("action is required"), "{}", tool_text(&missing_action));
    let unknown = tool(&relay, "lease", json!({ "action": "steal", "tab": tab })).await;
    assert!(unknown.is_error && tool_text(&unknown).contains("Unknown action \"steal\""), "{}", tool_text(&unknown));

    let missing_owner = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab })).await;
    assert!(missing_owner.is_error && tool_text(&missing_owner).contains("owner is required for acquire"), "{}", tool_text(&missing_owner));
    let long_owner = "w".repeat(129);
    let too_long = tool(&relay, "lease", json!({ "action": "renew", "tab": tab, "owner": long_owner })).await;
    assert!(too_long.is_error && tool_text(&too_long).contains("owner is required for renew"), "{}", tool_text(&too_long));

    for ttl in [json!(0), json!(3601), json!(1.5)] {
        let refused = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-1", "ttlSeconds": ttl })).await;
        assert!(refused.is_error && tool_text(&refused).contains("ttlSeconds must be a whole number"), "{ttl}: {}", tool_text(&refused));
    }

    let no_tab = tool(&relay, "lease", json!({ "action": "status" })).await;
    assert!(no_tab.is_error && tool_text(&no_tab).contains("Pass `tab`"), "{}", tool_text(&no_tab));
    for action in ["status", "release", "acquire"] {
        let mut arguments = json!({ "action": action, "tab": 999_999 });
        if action != "status" {
            arguments["owner"] = json!("worker-1");
        }
        let missing = tool(&relay, "lease", arguments).await;
        assert!(missing.is_error && tool_text(&missing).contains("isn't a browse tab"), "{action}: {}", tool_text(&missing));
    }

    // status ignores owner and ttl entirely, even nonsense values.
    let status = tool(&relay, "lease", json!({ "action": "status", "tab": tab, "owner": "", "ttlSeconds": 0 })).await;
    assert!(!status.is_error, "{}", tool_text(&status));
    assert_eq!(lease_json(&status)["held"], false);

    // Releasing a free lease is idempotent, whoever asks.
    let released = tool(&relay, "lease", json!({ "action": "release", "tab": tab, "owner": "anyone" })).await;
    assert!(!released.is_error, "{}", tool_text(&released));
    assert_eq!(lease_json(&released)["fencing"], Value::Null);
}

#[tokio::test]
async fn lease_relay_expiry_then_reacquire_bumps_fencing() {
    let (h, _seen, _events) = connected("profile-lease-expiry", 900).await;
    let relay = h.handle.relay.clone();
    let tab = opened_tab(&relay, json!({})).await;

    let acquired = lease_json(&tool(&relay, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-1", "ttlSeconds": 1 })).await);
    assert_eq!(acquired["fencing"], 1);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let status = lease_json(&tool(&relay, "lease", json!({ "action": "status", "tab": tab })).await);
    assert_eq!(status["held"], false, "{status}");
    assert_eq!(status["fencing"], 1);

    // Renewing after expiry is refused; acquiring again is a new grant.
    let renew = tool(&relay, "lease", json!({ "action": "renew", "tab": tab, "owner": "worker-1" })).await;
    assert!(renew.is_error && tool_text(&renew).contains("has no live lease to renew"), "{}", tool_text(&renew));
    let again = lease_json(&tool(&relay, "lease", json!({ "action": "acquire", "tab": tab, "owner": "worker-1", "ttlSeconds": 30 })).await);
    assert_eq!(again["fencing"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_relay_concurrent_acquire_has_exactly_one_winner() {
    let (h, _seen, _events) = connected("profile-lease-race", 1000).await;
    let relay = h.handle.relay.clone();
    let tab = opened_tab(&relay, json!({})).await;

    let attempts: Vec<_> = (0..4)
        .map(|i| {
            let relay = relay.clone();
            tokio::spawn(async move {
                let owner = format!("worker-{i}");
                let output = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab, "owner": owner, "ttlSeconds": 30 })).await;
                (owner, output)
            })
        })
        .collect();
    let mut winners = Vec::new();
    let mut losers = Vec::new();
    for attempt in attempts {
        let (owner, output) = attempt.await.unwrap();
        if output.is_error {
            losers.push((owner, tool_text(&output)));
        } else {
            winners.push((owner, lease_json(&output)));
        }
    }
    assert_eq!(winners.len(), 1, "winners: {winners:?}, losers: {losers:?}");
    assert_eq!(losers.len(), 3);
    let (winner, view) = &winners[0];
    assert_eq!(view["fencing"], 1);
    assert_eq!(view["owner"], *winner);
    for (_owner, message) in &losers {
        assert!(message.contains(&format!("leased by {winner}")), "{message}");
        assert!(message.contains("fencing 1"), "{message}");
    }
}

#[test]
fn lease_effective_owner_session_match_mismatch_and_legacy() {
    let valid = |session: &str| SessionClaim::Valid(session.to_string());
    // A valid session is the owner, with or without an explicit owner that matches it.
    assert_eq!(lease_effective_owner(&valid("ses_alpha"), None, "acquire").unwrap(), "ses_alpha");
    assert_eq!(lease_effective_owner(&valid("ses_alpha"), Some("ses_alpha".into()), "renew").unwrap(), "ses_alpha");
    let long = "s".repeat(200);
    assert_eq!(
        lease_effective_owner(&SessionClaim::Valid(long.clone()), Some(long.clone()), "acquire").unwrap(),
        long,
        "a matching explicit owner is not cut by the legacy 128 limit"
    );

    // A differing explicit owner is refused, naming neither value.
    let error = lease_effective_owner(&valid("ses_beta"), Some("ses_alpha".into()), "acquire").unwrap_err();
    let message = error.to_string();
    assert_eq!(message, "owner must match the calling session");
    assert!(!message.contains("ses_alpha") && !message.contains("ses_beta"), "{message}");

    // A present-but-invalid session is refused outright, explicit owner or not: no legacy downgrade, no echo.
    for explicit in [None, Some("worker-1".to_string())] {
        let error = lease_effective_owner(&SessionClaim::Invalid, explicit, "acquire").unwrap_err();
        assert_eq!(error.to_string(), "invalid session header");
    }

    // No session: the legacy explicit owner (required, the session allowlist at most 128 characters).
    assert_eq!(lease_effective_owner(&SessionClaim::Absent, Some("worker-1".into()), "acquire").unwrap(), "worker-1");
    assert_eq!(lease_effective_owner(&SessionClaim::Absent, Some("w".repeat(128)), "acquire").unwrap().len(), 128);
    for owner in [
        None,
        Some("".to_string()),
        Some("w".repeat(129)),
        Some("bad owner".to_string()),
        Some("a\nb".to_string()),
        Some("a\rb".to_string()),
        Some("a/b".to_string()),
        Some("a+b".to_string()),
        Some("☃".to_string()),
    ] {
        let refused = owner.clone();
        let error = lease_effective_owner(&SessionClaim::Absent, owner, "renew").unwrap_err();
        let message = error.to_string();
        assert!(message.contains("owner is required for renew"), "{message}");
        if let Some(owner) = refused.filter(|owner| !owner.is_empty()) {
            assert!(!message.contains(owner.trim()), "{owner:?} must not be echoed: {message}");
        }
    }
}

/// A lease call as a given OpenCode session made it (the relay's `SESSION` task-local, via `call_tool_with_session`).
async fn tool_session(relay: &std::sync::Arc<crate::relay::Relay>, name: &str, arguments: Value, session: Option<&str>) -> browse_core::ToolOutput {
    crate::serve::call_tool_with_session(
        relay,
        browse_core::ToolCallRequest { name: name.into(), arguments },
        None,
        None,
        SessionClaim::from_raw(session.map(str::to_string)),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn lease_relay_session_is_the_owner_and_spoofing_is_refused() {
    let (h, _seen, _events) = connected("profile-lease-session", 1100).await;
    let relay = h.handle.relay.clone();
    let (alpha, beta) = ("ses_alpha", "ses_beta");
    let tab_a = opened_tab(&relay, json!({})).await;
    let tab_b = opened_tab(&relay, json!({})).await;
    let tab_c = opened_tab(&relay, json!({})).await;

    // Alpha acquires with no owner: the session is the owner.
    let acquired = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab_a }), Some(alpha)).await;
    assert!(!acquired.is_error, "{}", tool_text(&acquired));
    let acquired = lease_json(&acquired);
    assert_eq!(acquired["owner"], alpha);
    assert_eq!(acquired["fencing"], 1);
    assert_eq!(acquired["held"], true);

    // Beta spoofing alpha's owner is refused as a mismatch (before any held-by-other refusal),
    // and the refusal carries neither session.
    let spoof = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab_a, "owner": alpha }), Some(beta)).await;
    assert!(spoof.is_error, "{spoof:?}");
    let message = tool_text(&spoof);
    assert_eq!(human_text(&message), "owner must match the calling session");
    assert!(!message.contains(alpha) && !message.contains(beta), "{message}");

    // Beta without an owner is simply held by alpha; alpha's explicit matching owner renews.
    let contested = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab_a }), Some(beta)).await;
    assert!(
        contested.is_error && tool_text(&contested).contains(&format!("leased by {alpha}")) && tool_text(&contested).contains("fencing 1"),
        "{}",
        tool_text(&contested)
    );
    let renewed = tool_session(&relay, "lease", json!({ "action": "renew", "tab": tab_a, "owner": alpha }), Some(alpha)).await;
    assert!(!renewed.is_error && lease_json(&renewed)["fencing"] == 1, "{}", tool_text(&renewed));

    // Only the owning session renews or releases; beta acquires its own second tab as its session.
    let foreign = tool_session(&relay, "lease", json!({ "action": "renew", "tab": tab_a }), Some(beta)).await;
    assert!(foreign.is_error && tool_text(&foreign).contains(&format!("only {alpha} can renew it")), "{}", tool_text(&foreign));
    let own = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab_b }), Some(beta)).await;
    assert!(!own.is_error && lease_json(&own)["owner"] == beta, "{}", tool_text(&own));
    let spoofed_release = tool_session(&relay, "lease", json!({ "action": "release", "tab": tab_b, "owner": alpha }), Some(beta)).await;
    assert!(spoofed_release.is_error && human_text(&tool_text(&spoofed_release)) == "owner must match the calling session", "{}", tool_text(&spoofed_release));
    let status = lease_json(&tool_session(&relay, "lease", json!({ "action": "status", "tab": tab_b }), Some(alpha)).await);
    assert_eq!(status["owner"], beta, "status ignores the caller's session and shows the holder: {status}");

    // Alpha releases with no owner; beta then acquires the tab as its own session, at the next fencing.
    let released = tool_session(&relay, "lease", json!({ "action": "release", "tab": tab_a }), Some(alpha)).await;
    assert!(!released.is_error && lease_json(&released)["held"] == false, "{}", tool_text(&released));
    let second = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab_a }), Some(beta)).await;
    assert!(!second.is_error && lease_json(&second)["fencing"] == 2 && lease_json(&second)["owner"] == beta, "{}", tool_text(&second));

    // A present-but-invalid session is refused on mutations, explicit owner or not (no legacy downgrade);
    // status ignores the claim entirely. The MCP proxy drops invalid `_meta` sessions before this point, so
    // this is the direct-caller path (a raw session header, or a direct call like this helper).
    let oversize = "a".repeat(257);
    for invalid in ["bad session", "bad\nsession", oversize.as_str()] {
        for arguments in [
            json!({ "action": "acquire", "tab": tab_c }),
            json!({ "action": "acquire", "tab": tab_c, "owner": "worker-1" }),
            json!({ "action": "renew", "tab": tab_c }),
            json!({ "action": "release", "tab": tab_c, "owner": "worker-1" }),
        ] {
            let refused = tool_session(&relay, "lease", arguments, Some(invalid)).await;
            assert!(refused.is_error && human_text(&tool_text(&refused)) == "invalid session header", "{invalid:?}: {}", tool_text(&refused));
        }
        let status = tool_session(&relay, "lease", json!({ "action": "status", "tab": tab_c }), Some(invalid)).await;
        assert!(!status.is_error, "status ignores an invalid claim: {}", tool_text(&status));
    }

    // The legacy explicit owner is allowlisted too: whitespace/control/slash owners never acquire (or echo).
    for owner in ["bad owner", "a\ntool.ok forged=1", "a/b", "a+b"] {
        let refused = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab_c, "owner": owner })).await;
        assert!(
            refused.is_error && tool_text(&refused).contains("owner is required for acquire") && !tool_text(&refused).contains(owner),
            "{owner:?}: {}",
            tool_text(&refused)
        );
    }
    let legacy = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab_c, "owner": "worker-1" })).await;
    assert!(!legacy.is_error && lease_json(&legacy)["owner"] == "worker-1", "{}", tool_text(&legacy));

    // And a genuinely session-less call (the `tool` helper) is unchanged.
    let released = tool(&relay, "lease", json!({ "action": "release", "tab": tab_c, "owner": "worker-1" })).await;
    assert!(!released.is_error, "{}", tool_text(&released));
    let no_owner = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab_c })).await;
    assert!(no_owner.is_error && tool_text(&no_owner).contains("owner is required for acquire"), "{}", tool_text(&no_owner));
    let explicit = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab_c, "owner": "worker-2" })).await;
    assert!(!explicit.is_error && lease_json(&explicit)["owner"] == "worker-2" && lease_json(&explicit)["fencing"] == 2, "{}", tool_text(&explicit));

    // Concurrent acquires by distinct sessions on distinct tabs never cross over.
    let mut attempts = Vec::new();
    for i in 0..4 {
        let tab = opened_tab(&relay, json!({})).await;
        let relay = relay.clone();
        let session = format!("ses_concurrent_{i}");
        attempts.push((
            session.clone(),
            tab,
            tokio::spawn(async move { tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab }), Some(&session)).await }),
        ));
    }
    for (session, tab, attempt) in attempts {
        let output = attempt.await.unwrap();
        assert!(!output.is_error, "{session}: {}", tool_text(&output));
        let view = lease_json(&output);
        assert_eq!(view["tab"], tab);
        assert_eq!(view["owner"], session, "each tab's owner is its own caller's session");
    }

    // list shows every holder by its effective owner, whoever asks.
    let listed = lease_json(&tool_session(&relay, "lease", json!({ "action": "list" }), Some(alpha)).await);
    let owners: Vec<Value> = listed["leases"].as_array().unwrap().iter().map(|lease| lease["owner"].clone()).collect();
    assert!(owners.contains(&json!(beta)) && owners.contains(&json!("worker-2")), "{listed}");
}

#[test]
fn lease_enforce_env_values_and_tool_sets() {
    use LeaseEnforce::*;

    // Default off: unset and every off spelling, plus an unrecognized value, preserve the advisory lease.
    assert_eq!(lease_enforce_from(None), Off);
    for value in ["0", "false", "off", "", "  ", "garbage", "writ"] {
        assert_eq!(lease_enforce_from(Some(value)), Off, "{value:?}");
    }
    for value in ["write", "WRITE", " write ", "1", "true", "on"] {
        assert_eq!(lease_enforce_from(Some(value)), Write, "{value:?}");
    }
    assert_eq!(lease_enforce_from(Some("all")), All);
    assert_eq!(lease_enforce_from(Some("ALL")), All);

    for tool in LEASE_WRITE_TOOLS {
        assert!(lease_enforced(Write, tool), "{tool} must be gated in write mode");
        assert!(lease_enforced(All, tool), "{tool} must be gated in all mode");
        assert!(!lease_enforced(Off, tool), "{tool} must not be gated when off");
    }
    // `eval`, `execute` and `hitl` are write-gated too (asserted via LEASE_WRITE_TOOLS above): the first two
    // can mutate the page (`execute` also calls gated tools in-process past dispatch), and `hitl` interacts
    // one-writer by design. Only `all` reaches the remaining
    // page tools, and the read-only/bookkeeping tools are never gated.
    for tool in ["navigate", "hover", "drag", "scroll", "dialog", "emulate", "webmcp"] {
        assert!(!lease_enforced(Write, tool), "{tool} must not be gated in write mode");
        assert!(lease_enforced(All, tool), "{tool} must be gated in all mode");
    }
    for tool in ["snapshot", "wait_for", "status", "tabs", "lease", "settings", "handoff", "demonstrate"] {
        assert!(!lease_enforced(Write, tool), "{tool} must never be gated (write)");
        assert!(!lease_enforced(All, tool), "{tool} must never be gated (all)");
    }
}

#[test]
fn lease_write_refusal_holder_expired_lent_and_spoof() {
    use LeaseEnforce::*;

    let valid = |session: &str| SessionClaim::Valid(session.to_string());
    let mut leases = Leases::default();
    let now = Instant::now();
    let check = |leases: &mut Leases, mode: LeaseEnforce, tool: &str, tab: i64, session: &SessionClaim, owner: Option<&str>, lent: bool, at: Instant| {
        lease_write_refusal(mode, tool, tab, session, owner.map(str::to_string), leases, lent, at)
    };

    // No lease at all: a valid session, and a session-less explicit owner, are both refused actionably.
    let refused = check(&mut leases, Write, "fill", 601, &valid("ses_alpha"), None, false, now).unwrap();
    assert!(refused.contains("no live lease") && refused.contains("lease acquire"), "{refused}");
    let refused = check(&mut leases, Write, "fill", 601, &SessionClaim::Absent, Some("worker-1"), false, now).unwrap();
    assert!(refused.contains("no live lease"), "{refused}");
    // Session-less with no owner cannot be checked against any lease.
    let refused = check(&mut leases, Write, "fill", 601, &SessionClaim::Absent, None, false, now).unwrap();
    assert!(refused.contains("no session or valid owner") && refused.contains("owner is required for fill"), "{refused}");
    // An invalid claim and a spoofed owner refuse as the lease tool refuses them, naming neither session.
    assert_eq!(check(&mut leases, Write, "fill", 601, &SessionClaim::Invalid, Some("worker-1"), false, now).as_deref(), Some("invalid session header"));
    let spoof = check(&mut leases, Write, "fill", 601, &valid("ses_beta"), Some("ses_alpha"), false, now).unwrap();
    assert!(spoof.contains("owner must match the calling session"), "{spoof}");
    assert!(!spoof.contains("ses_alpha") && !spoof.contains("ses_beta"), "{spoof}");

    leases.acquire(601, "ses_alpha", secs(10), now).unwrap();
    // The holder passes, by session and (session-less) by its explicit owner; another session and
    // another explicit owner are refused naming the holder and its fencing.
    assert_eq!(check(&mut leases, Write, "fill", 601, &valid("ses_alpha"), None, false, now), None);
    assert_eq!(check(&mut leases, Write, "fill_secret", 601, &valid("ses_alpha"), Some("ses_alpha"), false, now), None);
    // `eval`/`execute`/`hitl` are write-gated like the input tools: the holder runs them, another session refuses.
    assert_eq!(check(&mut leases, Write, "eval", 601, &valid("ses_alpha"), None, false, now), None);
    assert_eq!(check(&mut leases, Write, "execute", 601, &valid("ses_alpha"), None, false, now), None);
    assert_eq!(check(&mut leases, Write, "hitl", 601, &valid("ses_alpha"), None, false, now), None);
    assert!(check(&mut leases, Write, "eval", 601, &valid("ses_beta"), None, false, now).unwrap().contains("leased by ses_alpha"));
    assert!(check(&mut leases, Write, "execute", 601, &valid("ses_beta"), None, false, now).unwrap().contains("leased by ses_alpha"));
    assert!(check(&mut leases, Write, "hitl", 601, &valid("ses_beta"), None, false, now).unwrap().contains("leased by ses_alpha"));
    assert_eq!(check(&mut leases, Write, "fill", 601, &SessionClaim::Absent, Some("ses_alpha"), false, now), None);
    let refused = check(&mut leases, Write, "fill", 601, &valid("ses_beta"), None, false, now).unwrap();
    assert!(refused.contains("leased by ses_alpha") && refused.contains("fencing 1") && refused.contains("lease status"), "{refused}");
    let refused = check(&mut leases, Write, "click", 601, &SessionClaim::Absent, Some("worker-2"), false, now).unwrap();
    assert!(refused.contains("leased by ses_alpha"), "{refused}");

    // At the expiry instant the holder's own call is refused as no live lease, with the last fencing.
    let refused = check(&mut leases, Write, "fill", 601, &valid("ses_alpha"), None, false, now + secs(10)).unwrap();
    assert!(refused.contains("no live lease") && refused.contains("last fencing 1"), "{refused}");

    // Ungated tools, a lent operator tab, write-mode `navigate`, and the off mode all pass.
    assert_eq!(check(&mut leases, All, "snapshot", 601, &valid("ses_beta"), None, false, now), None);
    assert_eq!(check(&mut leases, Write, "fill", 601, &valid("ses_beta"), None, true, now), None, "lent tabs are exempt");
    assert_eq!(check(&mut leases, Write, "navigate", 601, &valid("ses_beta"), None, false, now), None);
    assert!(check(&mut leases, All, "navigate", 601, &valid("ses_beta"), None, false, now).is_some());
    assert_eq!(check(&mut leases, Off, "fill", 601, &valid("ses_beta"), None, false, now), None);
}

/// A tool call as a given session made it, under a scoped lease-enforcement mode (the test-only override
/// `lease_enforce_mode` reads; the production path reads `OPENCODE_BROWSER_LEASE_ENFORCE`, exercised over MCP).
async fn enforced_tool(relay: &Arc<crate::relay::Relay>, mode: LeaseEnforce, name: &str, arguments: Value, session: Option<&str>) -> browse_core::ToolOutput {
    crate::tools::LEASE_ENFORCE_OVERRIDE.scope(mode, tool_session(relay, name, arguments, session)).await
}

/// A page-write tool stand-in for dispatch tests: records that page work started and answers ok.
struct StubWriteTool {
    name: &'static str,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl browse_core::Tool for StubWriteTool {
    fn spec(&self) -> browse_core::ToolSpec {
        browse_core::ToolSpec {
            name: self.name.into(),
            description: "lease-enforcement test stub".into(),
            input_schema: json!({ "type": "object", "properties": { "tab": { "type": "integer" }, "owner": { "type": "string" } } }),
            output_schema: None,
        }
    }

    async fn call(&self, _ctx: browse_core::ToolContext, args: Value) -> anyhow::Result<browse_core::ToolOutput> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(browse_core::ToolOutput::text(json!({ "stub": self.name, "tab": args.get("tab") }).to_string()))
    }
}

fn register_stub(relay: &Arc<crate::relay::Relay>, name: &'static str, calls: &Arc<AtomicUsize>) {
    relay.tools.write().unwrap_or_else(|poisoned| poisoned.into_inner()).push(Arc::new(StubWriteTool { name, calls: calls.clone() }));
}

/// Dispatch-level enforcement (`serve.rs`), under a scoped `write` mode (the MCP test covers the real
/// `OPENCODE_BROWSER_LEASE_ENFORCE=write` environment variable): a write tool reaches
/// its page work only for the lease holder; no lease, another session/owner, a spoofed owner, an invalid
/// session and an expired lease all refuse before the stub is called, `fill_secret`, `eval`, `execute` and
/// `hitl` (every action) included. Ungated tools,
/// lent-bound tab bookkeeping and the default-off mode are unchanged; `all` additionally gates `navigate`.
#[tokio::test]
async fn lease_enforcement_gates_write_tools_at_dispatch() {
    let mut mode = LeaseEnforce::Write;
    let (h, _seen, _events) = connected("profile-lease-enforce", 1200).await;
    let relay = h.handle.relay.clone();
    let (alpha, beta) = ("ses_enforce_alpha", "ses_enforce_beta");
    let fill_calls = Arc::new(AtomicUsize::new(0));
    let secret_calls = Arc::new(AtomicUsize::new(0));
    let eval_calls = Arc::new(AtomicUsize::new(0));
    let execute_calls = Arc::new(AtomicUsize::new(0));
    let hitl_calls = Arc::new(AtomicUsize::new(0));
    let navigate_calls = Arc::new(AtomicUsize::new(0));
    let snapshot_calls = Arc::new(AtomicUsize::new(0));
    register_stub(&relay, "fill", &fill_calls);
    register_stub(&relay, "fill_secret", &secret_calls);
    register_stub(&relay, "eval", &eval_calls);
    register_stub(&relay, "execute", &execute_calls);
    register_stub(&relay, "hitl", &hitl_calls);
    register_stub(&relay, "navigate", &navigate_calls);
    register_stub(&relay, "snapshot", &snapshot_calls);
    let tab = opened_tab(&relay, json!({})).await;

    // No lease: refused before page work for the holder-to-be, another session and a session-less call.
    for (name, arguments, session) in [
        ("fill", json!({ "tab": tab, "selector": "#field", "value": "x" }), Some(alpha)),
        ("fill", json!({ "tab": tab, "selector": "#field", "value": "x" }), Some(beta)),
        ("fill_secret", json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw" }), Some(alpha)),
        ("hitl", json!({ "tab": tab, "action": "start" }), Some(alpha)),
    ] {
        let refused = enforced_tool(&relay, mode, name, arguments, session).await;
        assert!(
            refused.is_error && tool_text(&refused).contains("no live lease") && tool_text(&refused).contains("lease acquire"),
            "{name}: {}",
            tool_text(&refused)
        );
    }
    let refused = enforced_tool(&relay, mode, "fill", json!({ "tab": tab }), None).await;
    assert!(refused.is_error && tool_text(&refused).contains("no session or valid owner"), "{}", tool_text(&refused));
    assert_eq!(fill_calls.load(Ordering::SeqCst) + secret_calls.load(Ordering::SeqCst), 0, "no page work without a lease");

    // Acquired: the holder's fill and fill_secret reach page work; another session and a spoof refuse.
    let acquired = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab }), Some(alpha)).await;
    assert!(!acquired.is_error, "{}", tool_text(&acquired));
    let filled = enforced_tool(&relay, mode, "fill", json!({ "tab": tab, "selector": "#field", "value": "x" }), Some(alpha)).await;
    assert!(!filled.is_error && tool_text(&filled).contains("\"stub\":\"fill\""), "{}", tool_text(&filled));
    let filled = enforced_tool(&relay, mode, "fill_secret", json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw" }), Some(alpha)).await;
    assert!(!filled.is_error && tool_text(&filled).contains("\"stub\":\"fill_secret\""), "{}", tool_text(&filled));
    assert_eq!((fill_calls.load(Ordering::SeqCst), secret_calls.load(Ordering::SeqCst)), (1, 1));

    // `eval` and `execute` are write-gated too: another session is refused before page work (execute could
    // otherwise reach the gated tools above in-process), while the holder's eval/execute run.
    for (name, arguments, calls) in [
        ("eval", json!({ "tab": tab, "expression": "document.title" }), &eval_calls),
        ("execute", json!({ "tab": tab, "code": "return await tools.fill({ tab, selector: '#field', value: 'x' })" }), &execute_calls),
    ] {
        let refused = enforced_tool(&relay, mode, name, arguments.clone(), Some(beta)).await;
        let message = tool_text(&refused);
        assert!(refused.is_error && message.contains(&format!("leased by {alpha}")) && message.contains("fencing 1"), "{name}: {message}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{name} refusal must not reach page work");
        let ran = enforced_tool(&relay, mode, name, arguments, Some(alpha)).await;
        assert!(!ran.is_error && tool_text(&ran).contains(&format!("\"stub\":\"{name}\"")), "{name} holder: {}", tool_text(&ran));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{name} holder call must reach page work");
    }

    // `hitl` is gated on every action (one-writer by design): another session's start/click refuse before
    // page work, while the holder's start and click run.
    for action in ["start", "click"] {
        let refused = enforced_tool(&relay, mode, "hitl", json!({ "tab": tab, "action": action }), Some(beta)).await;
        let message = tool_text(&refused);
        assert!(refused.is_error && message.contains(&format!("leased by {alpha}")) && message.contains("fencing 1"), "hitl {action}: {message}");
    }
    assert_eq!(hitl_calls.load(Ordering::SeqCst), 0, "hitl refusals must not reach page work");
    for action in ["start", "click"] {
        let ran = enforced_tool(&relay, mode, "hitl", json!({ "tab": tab, "action": action }), Some(alpha)).await;
        assert!(!ran.is_error && tool_text(&ran).contains("\"stub\":\"hitl\""), "hitl {action} holder: {}", tool_text(&ran));
    }
    assert_eq!(hitl_calls.load(Ordering::SeqCst), 2, "holder hitl start/click must reach page work");

    for (name, arguments) in [
        ("fill", json!({ "tab": tab, "selector": "#field", "value": "x" })),
        ("fill_secret", json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw" })),
    ] {
        let refused = enforced_tool(&relay, mode, name, arguments, Some(beta)).await;
        let message = tool_text(&refused);
        assert!(refused.is_error && message.contains(&format!("leased by {alpha}")) && message.contains("fencing 1"), "{name}: {message}");
    }
    let spoof = enforced_tool(&relay, mode, "fill", json!({ "tab": tab, "owner": alpha }), Some(beta)).await;
    let message = tool_text(&spoof);
    assert!(spoof.is_error && message.contains("owner must match the calling session"), "{message}");
    assert!(!message.contains(alpha) && !message.contains(beta), "{message}");
    let invalid = enforced_tool(&relay, mode, "fill", json!({ "tab": tab }), Some("bad session")).await;
    assert!(invalid.is_error && human_text(&tool_text(&invalid)) == "invalid session header", "{}", tool_text(&invalid));
    assert_eq!((fill_calls.load(Ordering::SeqCst), secret_calls.load(Ordering::SeqCst)), (1, 1), "refusals never reach page work");

    // Read-only and bookkeeping tools are not gated, and write mode leaves `navigate` alone.
    let read = enforced_tool(&relay, mode, "snapshot", json!({ "tab": tab }), Some(beta)).await;
    assert!(!read.is_error && snapshot_calls.load(Ordering::SeqCst) == 1, "{}", tool_text(&read));
    let status = tool_session(&relay, "lease", json!({ "action": "status", "tab": tab }), Some(beta)).await;
    assert!(!status.is_error, "{}", tool_text(&status));
    let navigated = enforced_tool(&relay, mode, "navigate", json!({ "tab": tab, "url": "https://example.test/" }), Some(beta)).await;
    assert!(!navigated.is_error && navigate_calls.load(Ordering::SeqCst) == 1, "write mode must not gate navigate: {}", tool_text(&navigated));

    // The legacy session-less path: acquire as worker-1, fill as worker-1 through its explicit owner.
    let tab2 = opened_tab(&relay, json!({})).await;
    let acquired = tool(&relay, "lease", json!({ "action": "acquire", "tab": tab2, "owner": "worker-1" })).await;
    assert!(!acquired.is_error, "{}", tool_text(&acquired));
    let filled = enforced_tool(&relay, mode, "fill", json!({ "tab": tab2, "owner": "worker-1" }), None).await;
    assert!(!filled.is_error, "session-less owner fill: {}", tool_text(&filled));
    let refused = enforced_tool(&relay, mode, "fill", json!({ "tab": tab2, "owner": "worker-2" }), None).await;
    assert!(refused.is_error && tool_text(&refused).contains("leased by worker-1"), "{}", tool_text(&refused));
    let refused = enforced_tool(&relay, mode, "fill", json!({ "tab": tab2 }), Some(beta)).await;
    assert!(refused.is_error && tool_text(&refused).contains("leased by worker-1"), "{}", tool_text(&refused));

    // Expired: a 1 s lease, waited out, refuses its former holder (and fill_secret alike) before page work.
    let tab3 = opened_tab(&relay, json!({})).await;
    let acquired = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab3, "ttlSeconds": 1 }), Some(alpha)).await;
    assert!(!acquired.is_error, "{}", tool_text(&acquired));
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let (fill_before, secret_before) = (fill_calls.load(Ordering::SeqCst), secret_calls.load(Ordering::SeqCst));
    for name in ["fill", "fill_secret"] {
        let refused = enforced_tool(&relay, mode, name, json!({ "tab": tab3 }), Some(alpha)).await;
        let message = tool_text(&refused);
        assert!(refused.is_error && message.contains("no live lease") && message.contains("last fencing 1"), "{name}: {message}");
    }
    assert_eq!((fill_calls.load(Ordering::SeqCst), secret_calls.load(Ordering::SeqCst)), (fill_before, secret_before));

    // Default off: the same calls reach page work with no lease, another holder, or an expired one.
    mode = LeaseEnforce::Off;
    let filled = enforced_tool(&relay, mode, "fill", json!({ "tab": tab3 }), Some(beta)).await;
    assert!(!filled.is_error, "default off must not gate fill: {}", tool_text(&filled));
    let filled = enforced_tool(&relay, mode, "fill", json!({ "tab": tab }), Some(beta)).await;
    assert!(!filled.is_error, "default off must not gate fill on a held tab: {}", tool_text(&filled));
    let ran = enforced_tool(&relay, mode, "hitl", json!({ "tab": tab, "action": "start" }), Some(beta)).await;
    assert!(!ran.is_error && hitl_calls.load(Ordering::SeqCst) == 3, "default off must not gate hitl: {}", tool_text(&ran));

    // `all` additionally gates `navigate` (and still not the read-only tools).
    mode = LeaseEnforce::All;
    let (navigate_before, snapshot_before) = (navigate_calls.load(Ordering::SeqCst), snapshot_calls.load(Ordering::SeqCst));
    let refused = enforced_tool(&relay, mode, "navigate", json!({ "tab": tab, "url": "https://example.test/" }), Some(beta)).await;
    assert!(refused.is_error && tool_text(&refused).contains(&format!("leased by {alpha}")), "{}", tool_text(&refused));
    assert_eq!(navigate_calls.load(Ordering::SeqCst), navigate_before);
    let navigated = enforced_tool(&relay, mode, "navigate", json!({ "tab": tab, "url": "https://example.test/" }), Some(alpha)).await;
    assert!(!navigated.is_error, "{}", tool_text(&navigated));
    let read = enforced_tool(&relay, mode, "snapshot", json!({ "tab": tab }), Some(beta)).await;
    assert!(!read.is_error && snapshot_calls.load(Ordering::SeqCst) == snapshot_before + 1, "{}", tool_text(&read));
}

/// The inner-call lease check (`RelayBrowser::check_lease`, which `execute`'s host runs before every tool a
/// script calls in-process): tab A/B. The caller holds A only, so a call on B is refused with the same
/// message dispatch gives, whatever tool it names -- and `execute` without a tab gets no free pass.
#[tokio::test]
async fn lease_enforcement_covers_tools_called_inside_execute() {
    use crate::browser::RelayBrowser;
    use crate::tools::LEASE_ENFORCE_OVERRIDE;
    use browse_core::Browser;

    async fn check(browser: &RelayBrowser, mode: LeaseEnforce, tool: &'static str, tab: i64, session: Option<&str>) -> anyhow::Result<()> {
        let claim = session.map(|session| SessionClaim::Valid(session.into())).unwrap_or_default();
        LEASE_ENFORCE_OVERRIDE.scope(mode, crate::serve::SESSION.scope(claim, browser.check_lease(tool, tab))).await
    }

    let (h, _seen, _events) = connected("profile-lease-inner", 1201).await;
    let relay = h.handle.relay.clone();
    let (alpha, beta) = ("ses_inner_alpha", "ses_inner_beta");
    let tab_a = opened_tab(&relay, json!({})).await;
    let tab_b = opened_tab(&relay, json!({})).await;
    for (tab, session) in [(tab_a, alpha), (tab_b, beta)] {
        let acquired = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab }), Some(session)).await;
        assert!(!acquired.is_error, "{}", tool_text(&acquired));
    }
    let browser = h.handle.browser();
    assert!(check(&browser, LeaseEnforce::Write, "fill", tab_a, Some(alpha)).await.is_ok(), "the holder may act on its own tab");
    let refused = check(&browser, LeaseEnforce::Write, "fill", tab_b, Some(alpha)).await.unwrap_err().to_string();
    assert!(refused.contains(&format!("leased by {beta}")) && refused.contains("lease acquire"), "{refused}");
    for tool in ["fill_secret", "eval", "execute", "hitl"] {
        assert!(check(&browser, LeaseEnforce::Write, tool, tab_b, Some(alpha)).await.is_err(), "{tool} must be gated inside execute");
    }
    assert!(check(&browser, LeaseEnforce::Write, "navigate", tab_b, Some(alpha)).await.is_ok(), "write mode leaves navigate alone");
    assert!(check(&browser, LeaseEnforce::All, "navigate", tab_b, Some(alpha)).await.is_err(), "all mode gates navigate inside execute too");
    assert!(check(&browser, LeaseEnforce::Write, "snapshot", tab_b, Some(alpha)).await.is_ok(), "read-only tools stay free");
    let no_session = check(&browser, LeaseEnforce::Write, "fill", tab_a, None).await.unwrap_err().to_string();
    assert!(no_session.contains("no session or valid owner"), "{no_session}");
    assert!(check(&browser, LeaseEnforce::Off, "fill", tab_b, Some(alpha)).await.is_ok(), "off mode preserves the advisory lease");
}

/// Counts `resolve` calls, so a lease refusal can be proven to stop before the secret resolver.
struct CountingResolver {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl SecretResolver for CountingResolver {
    async fn resolve(&self, _reference: &SecretRef) -> anyhow::Result<ResolvedSecret> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ResolvedSecret::new(SecretValue::new("test-value")?, vec!["https://example.test".into()])?)
    }
}

/// Clears the process-wide resolver slot even when the test fails.
struct ResolverGuard;

impl Drop for ResolverGuard {
    fn drop(&mut self) {
        crate::serve::clear_secret_resolver();
    }
}

/// A `fill_secret` stand-in that resolves through the relay's resolver slot (as the real tool does) and answers ok.
struct StubSecretTool {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl browse_core::Tool for StubSecretTool {
    fn spec(&self) -> browse_core::ToolSpec {
        browse_core::ToolSpec {
            name: "fill_secret".into(),
            description: "lease-enforcement secret stub".into(),
            input_schema: json!({ "type": "object", "properties": { "tab": { "type": "integer" }, "secret_ref": { "type": "string" }, "selector": { "type": "string" } } }),
            output_schema: None,
        }
    }

    async fn call(&self, _ctx: browse_core::ToolContext, _args: Value) -> anyhow::Result<browse_core::ToolOutput> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let resolver = crate::serve::current_secret_resolver().expect("the test resolver is installed");
        let reference = SecretRef::parse("vault://test/secret")?;
        resolver.resolve(&reference).await?;
        Ok(browse_core::ToolOutput::text(json!({ "stub": "fill_secret" }).to_string()))
    }
}

/// Two sessions on one tab: the non-holder's `fill_secret` is refused by the lease gate before the resolver runs
/// (zero resolver calls), and the holder's call reaches the resolver and succeeds.
#[tokio::test]
async fn lease_enforcement_refuses_fill_secret_before_the_resolver() {
    let (h, _seen, _events) = connected("profile-lease-resolver", 1300).await;
    let relay = h.handle.relay.clone();
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    crate::serve::set_secret_resolver(Arc::new(CountingResolver { calls: resolver_calls.clone() }));
    let _resolver = ResolverGuard;
    let secret_calls = Arc::new(AtomicUsize::new(0));
    relay.tools.write().unwrap_or_else(|poisoned| poisoned.into_inner()).push(Arc::new(StubSecretTool { calls: secret_calls.clone() }));
    let tab = opened_tab(&relay, json!({})).await;
    let (alpha, beta) = ("ses_resolver_alpha", "ses_resolver_beta");
    let acquired = tool_session(&relay, "lease", json!({ "action": "acquire", "tab": tab }), Some(alpha)).await;
    assert!(!acquired.is_error, "{}", tool_text(&acquired));

    let args = json!({ "tab": tab, "secret_ref": "vault://test/secret", "selector": "#pw" });
    let refused = enforced_tool(&relay, LeaseEnforce::Write, "fill_secret", args.clone(), Some(beta)).await;
    let message = tool_text(&refused);
    assert!(refused.is_error && message.contains(&format!("leased by {alpha}")), "{message}");
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 0, "a refused fill_secret must never reach the resolver");
    assert_eq!(secret_calls.load(Ordering::SeqCst), 0, "a refused fill_secret must not start the tool");

    let filled = enforced_tool(&relay, LeaseEnforce::Write, "fill_secret", args, Some(alpha)).await;
    assert!(!filled.is_error && tool_text(&filled).contains("\"stub\":\"fill_secret\""), "{}", tool_text(&filled));
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 1, "the holder's fill_secret resolves once");
    assert_eq!(secret_calls.load(Ordering::SeqCst), 1, "the holder's fill_secret runs");
}
