use super::super::http::{HttpProbe, HttpResponse};
use super::super::qbit_outcome::{qbit_outcome_inner, QbitCreds};
use super::super::qbit_target::QbitTarget;
use super::{
    qbit_cooldown_in_state, qbit_state_with_doctor_record, QbitCooldown, QbitCooldownKind,
};
use std::cell::Cell;

const NOW: u64 = 1_700_000_000;

#[test]
fn cooldown_parsed_by_verify_base_and_expires() {
    let text = r#"{"version":1,"loginFailures":[{"fingerprint":"abc","verifyBase":"http://127.0.0.1:8081","kind":"rejected","atUnix":1699999940},{"fingerprint":"def","verifyBase":"http://nas.local:8080","kind":"banned","atUnix":1699999940}],"appliedClients":{"download-client:Sonarr":"fp"}}"#;
    let bases = vec!["http://127.0.0.1:8081".to_string()];
    let cooldown = qbit_cooldown_in_state(text, &bases, NOW).unwrap();
    assert_eq!(cooldown.kind, QbitCooldownKind::Rejected);
    assert_eq!(cooldown.remaining_secs, 15 * 60 - 60);
    assert!(qbit_cooldown_in_state(
        text,
        &["http://other.local:8080".to_string()],
        NOW
    )
    .is_none());
    assert!(qbit_cooldown_in_state(text, &bases, NOW + 15 * 60).is_none());
    assert!(qbit_cooldown_in_state(text, &bases, NOW - 10_000).is_none());
    assert!(qbit_cooldown_in_state("not json", &bases, NOW).is_none());
}

#[test]
fn doctor_record_preserves_applied_clients() {
    let existing = r#"{"version":1,"loginFailures":[],"appliedClients":{"download-client:Sonarr":"fp-keep"}}"#;
    let updated = qbit_state_with_doctor_record(
        Some(existing),
        "http://127.0.0.1:8081",
        QbitCooldownKind::Rejected,
        NOW,
    )
    .unwrap();
    assert!(updated.contains("fp-keep"), "{updated}");
    let cooldown = qbit_cooldown_in_state(
        &updated,
        &["http://127.0.0.1:8081".to_string()],
        NOW + 30,
    )
    .unwrap();
    assert_eq!(cooldown.remaining_secs, 15 * 60 - 30);
    assert!(qbit_state_with_doctor_record(
        Some(&updated),
        "http://127.0.0.1:8081",
        QbitCooldownKind::Rejected,
        NOW + 30,
    )
    .is_none());
    // IPv6 base with ']' survives a second insertion.
    let fresh = qbit_state_with_doctor_record(
        None,
        "http://[::1]:8080",
        QbitCooldownKind::Banned,
        NOW,
    )
    .unwrap();
    let again = qbit_state_with_doctor_record(
        Some(&fresh),
        "http://127.0.0.1:8081",
        QbitCooldownKind::Rejected,
        NOW,
    )
    .unwrap();
    assert!(again.contains("[::1]"), "{again}");
    assert!(qbit_cooldown_in_state(
        &again,
        &["http://[::1]:8080".to_string()],
        NOW
    )
    .is_some());
    assert!(qbit_state_with_doctor_record(
        Some("garbage"),
        "http://127.0.0.1:8081",
        QbitCooldownKind::Rejected,
        NOW,
    )
    .is_none());
}

#[test]
fn cooldown_suppresses_login_attempt() {
    let target = QbitTarget::local();
    let version = HttpProbe::Response(HttpResponse {
        status: 403,
        body: "Forbidden".into(),
    });
    let calls = Cell::new(0);
    let cooldown = QbitCooldown {
        kind: QbitCooldownKind::Rejected,
        remaining_secs: 600,
        verify_base: "http://127.0.0.1:8081".into(),
    };
    let out = qbit_outcome_inner(
        &target,
        "127.0.0.1:8081",
        &version,
        &QbitCreds::Cooldown(cooldown),
        &|_, _| {
            calls.set(calls.get() + 1);
            HttpProbe::Response(HttpResponse {
                status: 204,
                body: String::new(),
            })
        },
    );
    assert_eq!(calls.get(), 0, "login spent inside cooldown");
    assert!(out.detail.contains("cooldown"), "{}", out.detail);
    assert!(out.detail.contains("login not attempted"), "{}", out.detail);
}
