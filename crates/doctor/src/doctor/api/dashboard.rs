use super::http::{http_get, HttpResponse};
use super::super::{Ctx, Outcome};
use super::S;

/// Dashboard identity: login page must carry NYAMS marker; a squatter
/// on the port FAILs, not PASSes as dashboard.
pub fn dashboard_outcome(port: u16, resp: Option<HttpResponse>) -> Outcome {
    match resp {
        Some(r) if r.status == 200 && is_nyams_login(&r.body) => {
            Outcome::pass("api.dashboard", S, format!("nyams dashboard on 127.0.0.1:{port}"))
        }
        Some(r) if r.status == 200 => Outcome::fail(
            "api.dashboard",
            S,
            format!("port {port} answered 200 but is not the nyams dashboard login page; another service is on the dashboard port"),
            "stop the other service, or change NYAMS_DASHBOARD_PORT in .env",
        ),
        Some(r) => Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard port {port} answered HTTP {}", r.status),
            "restart dashboard: nyams dashboard",
        ),
        None => Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard not running on 127.0.0.1:{port}"),
            "nyams autostart enable (systemd user service)",
        ),
    }
}

fn is_nyams_login(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("nyams") && (lower.contains("password") || lower.contains("nyams_admin_password"))
}

pub fn dashboard(ctx: &Ctx) -> Vec<Outcome> {
    let port: u16 = ctx
        .get("NYAMS_DASHBOARD_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(8765);
    // Specific host probed there; wildcard via loopback.
    let host = match ctx.get("NYAMS_DASHBOARD_HOST").map(str::trim) {
        Some(h) if !h.is_empty() && h != "0.0.0.0" && h != "::" => h,
        _ => "127.0.0.1",
    };
    vec![dashboard_outcome(
        port,
        http_get(host, port, "/login", &[], ctx.probe_timeout),
    )]
}
