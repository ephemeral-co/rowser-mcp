//! `execute_secret_guard`: page.evaluate (and every other caller-script evaluation an execute can reach:
//! locator.evaluate, a direct browse.eval, $$eval/evaluateAll through the query op) refuses on a tab whose
//! secret registry fill_secret filled into, in either world, while other tools on the same tab and evaluate
//! on a sibling tab keep working. The fake `eval` tool below deliberately performs no guard of its own, so
//! the refusal proven here is browse-script's, at its dispatch. No browser: the fake harness only.

use std::sync::Arc;

use async_trait::async_trait;
use browse_core::secrets::tab_registry;
use browse_core::{Browser, HandoffResult, TabDriver, TabId, TabInfo, TabOptions, TabState, Tool, ToolContext, ToolOutput, ToolSpec};
use serde_json::{Value, json};

/// Obviously fake, never a real credential: proves the refusal (and everything around it) never echoes it.
const CANARY: &str = "canary-filled-secret-value";

#[derive(Default)]
struct FakeBrowser {
    states: std::sync::Mutex<std::collections::HashMap<TabId, Arc<TabState>>>,
}

#[async_trait]
impl Browser for FakeBrowser {
    async fn open_tab(&self, _: Option<&str>, _: &TabOptions) -> anyhow::Result<TabInfo> {
        anyhow::bail!("no tabs here")
    }
    async fn tabs(&self) -> anyhow::Result<Vec<TabInfo>> {
        Ok([7, 8]
            .into_iter()
            .map(|tab| TabInfo {
                tab,
                url: "https://example.com/".into(),
                title: "Example".into(),
                lent: false,
                opener: None,
                chosen: None,
                last_used: None,
                busy: false,
                crashed: false,
                handoff: None,
                options: TabOptions::default(),
            })
            .collect())
    }
    async fn close_tab(&self, _: TabId) -> anyhow::Result<()> {
        Ok(())
    }
    async fn tab_driver(&self, _: TabId) -> anyhow::Result<Arc<dyn TabDriver>> {
        anyhow::bail!("no driver here")
    }
    async fn state(&self, tab: TabId) -> anyhow::Result<Arc<TabState>> {
        Ok(self.states.lock().unwrap().entry(tab).or_default().clone())
    }
    async fn handoff(&self, _: TabId, _: &str) -> anyhow::Result<HandoffResult> {
        anyhow::bail!("no handoff here")
    }
    async fn read_only(&self, _: TabId) -> bool {
        false
    }
}

/// `eval` echoes what it was asked to run, unguarded on purpose; `status` just answers.
struct Fake(&'static str);

#[async_trait]
impl Tool for Fake {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: self.0.into(), description: String::new(), input_schema: json!({ "type": "object" }), output_schema: None }
    }
    async fn call(&self, _ctx: ToolContext, args: Value) -> anyhow::Result<ToolOutput> {
        Ok(match self.0 {
            "eval" => ToolOutput::text(json!({ "value": 42, "expression": args["expression"], "tab": args["tab"], "world": args["world"] }).to_string()),
            _ => ToolOutput::text("status-ok"),
        })
    }
}

fn context() -> ToolContext {
    ToolContext { browser: Arc::new(FakeBrowser::default()), file_roots: vec![] }
}

async fn run(ctx: &ToolContext, code: &str, tab: i64) -> (String, ToolOutput) {
    let fakes: Vec<Arc<dyn Tool>> = ["eval", "status"].into_iter().map(|n| Arc::new(Fake(n)) as Arc<dyn Tool>).collect();
    let output = browse_script::tools(&fakes).remove(0).call(ctx.clone(), json!({ "code": code, "tab": tab })).await.unwrap();
    let text = output
        .content
        .iter()
        .filter_map(|c| if let browse_core::Content::Text { text } = c { Some(text.clone()) } else { None })
        .collect::<Vec<_>>()
        .join("\n");
    (text, output)
}

#[tokio::test]
async fn execute_secret_guard() {
    let ctx = context();

    // Empty registry: page.evaluate reaches the eval tool, in the default world and in main (isolated=false).
    for code in [
        "return await page.evaluate(() => 1 + 1)",
        "return await page.evaluate(() => 1 + 1, undefined, false)",
        "return await page.evaluate('document.title')",
        "return await browse.eval({ expression: 'document.title' })",
        "return await page.locator('#pw').evaluate((el) => el.value)",
    ] {
        let (text, output) = run(&ctx, code, 7).await;
        assert!(!output.is_error && text.contains(r#""value":42"#), "empty registry must let evaluate run: {code}: {text}");
    }

    // A secret is now registered on tab 7 only.
    tab_registry(&ctx, 7).await.unwrap().register(CANARY);

    // Every caller-script path refuses before the eval tool (or the query attach) runs, in either world,
    // and the refusal never carries the filled value.
    for (code, refusal) in [
        ("return await page.evaluate(() => document.getElementById('pw').value)", "eval is refused on a tab where fill_secret filled a secret"),
        (
            "return await page.evaluate(() => document.getElementById('pw').value, undefined, false)",
            "eval is refused on a tab where fill_secret filled a secret",
        ),
        ("return await page.evaluate('document.getElementById(\"pw\").value')", "eval is refused on a tab where fill_secret filled a secret"),
        ("return await browse.eval({ expression: \"document.getElementById('pw').value\" })", "eval is refused on a tab where fill_secret filled a secret"),
        (
            "return await browse.eval({ expression: \"document.getElementById('pw').value\", world: 'main' })",
            "eval is refused on a tab where fill_secret filled a secret",
        ),
        ("return await page.locator('#pw').evaluate((el) => el.value)", "eval is refused on a tab where fill_secret filled a secret"),
        ("return await page.$$eval('#pw', (els) => els.map((e) => e.value))", "query is refused on a tab where fill_secret filled a secret"),
        ("return await page.locator('#pw').evaluateAll((els) => els.map((e) => e.value))", "query is refused on a tab where fill_secret filled a secret"),
    ] {
        let (text, output) = run(&ctx, code, 7).await;
        assert!(output.is_error && text.contains(refusal), "filled tab must refuse evaluate: {code}: {text}");
        assert!(!text.contains(CANARY) && !text.contains(r#""value":42"#), "refusal must not run the script or echo the secret: {code}: {text}");
    }

    // A caught refusal is a plain script error the caller can handle, still value-free.
    let (text, output) = run(&ctx, "try { await page.evaluate(() => 1) } catch (e) { return 'caught: ' + e.message.slice(0, 70) }", 7).await;
    assert!(!output.is_error && text.contains("caught: eval is refused on a tab where fill_secret"), "{text}");

    // The sibling tab's registry is untouched: evaluate runs there.
    let (text, output) = run(&ctx, "return await page.evaluate(() => 1 + 1)", 8).await;
    assert!(!output.is_error && text.contains(r#""value":42"#), "sibling tab must keep evaluate: {text}");

    // Tools that do not evaluate caller script are not blocked on the filled tab.
    let (text, output) = run(&ctx, "return await browse.status({ tab: 7 })", 7).await;
    assert!(!output.is_error && text.contains("status-ok"), "non-evaluating tools must keep working on a filled tab: {text}");

    // The registry's scrubbing of other output is unchanged.
    let registry = tab_registry(&ctx, 7).await.unwrap();
    assert_eq!(registry.redact_text(&format!("seen {CANARY} here")), "seen [redacted] here");
    assert!(tab_registry(&ctx, 8).await.unwrap().is_empty(), "registering on tab 7 must not touch tab 8");
}
