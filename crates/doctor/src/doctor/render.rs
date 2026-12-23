use super::{Outcome, Status};
use std::fmt::Write as _;

pub fn render_text(outcomes: &[Outcome], verbose: bool) -> String {
    // SKIP rows shown: hiding unprobed services PASSed broken stacks.
    // `verbose` kept for call-site compatibility.
    let _ = verbose;
    let mut s = String::from("nyams doctor\n");
    let mut section = None;
    for o in outcomes {
        if section != Some(o.section) {
            section = Some(o.section);
            let _ = writeln!(s, "  [{}]", o.section.label());
        }
        let _ = writeln!(s, "  {} {:<22} {}", o.status.label(), o.id, o.detail);
        if let Some(fix) = &o.fix {
            let _ = writeln!(s, "  {:<4} {:<22} fix: {fix}", "", "");
        }
    }
    let count = |st: Status| outcomes.iter().filter(|o| o.status == st).count();
    let _ = writeln!(
        s,
        "Doctor: {} FAIL, {} WARN, {} PASS, {} SKIP",
        count(Status::Fail),
        count(Status::Warn),
        count(Status::Pass),
        count(Status::Skip)
    );
    s
}

/// Stable ids for dashboard reuse: [{id,status,detail,fix}], via shared serde_json.
pub fn render_json(outcomes: &[Outcome]) -> String {
    let rows: Vec<nyams_arr::serde_json::Value> = outcomes
        .iter()
        .map(|o| {
            nyams_arr::serde_json::json!({
                "id": o.id,
                "status": o.status.label(),
                "detail": o.detail,
                "fix": o.fix,
            })
        })
        .collect();
    nyams_arr::serde_json::Value::Array(rows).to_string()
}
