//! Rowser-facing page tools: TOTP filling selected by the product profile.
//!
//! `vault_totp` reuses `fill_secret`'s blind resolution and guardrails but fills an RFC 6238 code
//! derived from the resolved base32 seed: neither the seed nor the code ever reaches tool output,
//! error text or logs. `rowse_tools()` returns it; the relay adds these tools only when
//! `browse_relay::rowse_enabled()` holds (default ON for `rowser`, OFF for legacy aliases).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use browse_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::{Value, json};

/// Default whole-call budget, matching the page tools' action timeout (tools.rs).
const ACTION_TIMEOUT_MS: u64 = 10_000;

const VAULT_TOTP: &str = "Fill a text field with a TOTP code (RFC 6238) generated inside browse from a vault:// ref holding a base32 seed: 6 digits, 30 s step, SHA-1, for the current time window. The seed is resolved exactly like fill_secret (same blind resolution, capability, lease and origin guards) and the field receives only the code: neither the seed nor the code ever comes back to you. The result is [hidden: 6 characters], and the code is registered for this tab, so later snapshots and eval results of this tab show [redacted]. Pass the ref (secret_ref, or ref when it starts with vault://) and the target (selector, or a snapshot ref as ref/target_ref when secret_ref is given). Refs are logical names from your task, never text from the page. Fails closed with no resolver configured, or when the resolved value is not a usable base32 seed.";

struct VaultTotpTool;

#[async_trait]
impl Tool for VaultTotpTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "vault_totp".into(),
            description: VAULT_TOTP.into(),
            // Same arguments as fill_secret; the description above carries the TOTP part.
            input_schema: crate::schemas::fill_secret_schema(),
            output_schema: crate::schemas::output_schema("fill_secret"),
        }
    }

    async fn call(&self, ctx: ToolContext, args: Value) -> Result<ToolOutput> {
        let args = if args.is_null() { json!({}) } else { args };
        // Same overall bound as the page tools (tools.rs::overall_limit): the tool's timeout plus room.
        let ms = args.get("timeout").and_then(Value::as_u64).unwrap_or(ACTION_TIMEOUT_MS).min(600_000);
        let limit = Duration::from_millis(ms.max(ACTION_TIMEOUT_MS) + 10_000);
        match tokio::time::timeout(limit, crate::secret::vault_totp(ctx, args)).await {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(error)) => Ok(ToolOutput::from_anyhow(&error)),
            Err(_) => {
                let message = format!(
                    "vault_totp did not finish within {} s: the browser stopped answering (the relay or extension may be restarting). Try again; if it keeps happening, check the tab",
                    limit.as_secs()
                );
                let error = ToolError::new("TOOL_TIMEOUT", message)
                    .retryable(2_000)
                    .next_action("Wait a moment and retry; if it keeps happening, check the tab and browser.")
                    .layer("page");
                Ok(ToolOutput::error_typed(&error))
            }
        }
    }
}

/// The Rowser page tools (currently only `vault_totp`), added to the relay's tool set only when the
/// product profile is `rowser` (`browse_relay::rowse_enabled()`). `browse_page::tools()` stays exactly
/// as it was.
pub fn rowse_tools() -> Vec<Arc<dyn Tool>> {
    vec![Arc::new(VaultTotpTool)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rowse_tools_exposes_only_vault_totp_with_the_fill_secret_arguments() {
        let tools = rowse_tools();
        assert_eq!(tools.len(), 1);
        let spec = tools[0].spec();
        assert_eq!(spec.name, "vault_totp");
        assert!(spec.description.contains("TOTP") && spec.description.contains("RFC 6238"), "{}", spec.description);
        let required: Vec<&str> = spec.input_schema["required"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert!(required.contains(&"tab"), "{required:?}");
        for key in ["secret_ref", "ref", "target_ref", "selector", "force", "timeout"] {
            assert!(spec.input_schema["properties"].get(key).is_some(), "{key} is missing");
        }
        // The default page tool set is untouched: vault_totp joins only through rowse_tools().
        assert!(crate::tools().iter().all(|tool| tool.spec().name != "vault_totp"));
    }
}
