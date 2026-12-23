use super::{Outcome, Status};
use std::fmt::Write as _;

pub fn render_text(outcomes: &[Outcome], verbose: bool) -> String {
    // SKIP rows are shown, not hidden: a configured-but-unprobed
    // service (https external, external Arr wiring) hiding behind
    // a clean-looking sheet is how doctor PASSed broken stacks.
    // `verbose` is kept for call-site compatibility.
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

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Stable ids for dashboard reuse: [{id,status,detail,fix}]
pub fn render_json(outcomes: &[Outcome]) -> String {
    let mut s = String::from("[");
    for (i, o) in outcomes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let fix = match &o.fix {
            Some(f) => format!("\"{}\"", json_escape(f)),
            None => "null".to_string(),
        };
        let _ = write!(
            s,
            "{{\"id\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\",\"fix\":{fix}}}",
            json_escape(&o.id),
            o.status.label(),
            json_escape(&o.detail)
        );
    }
    s.push(']');
    s
}
