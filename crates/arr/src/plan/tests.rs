use super::*;

use crate::{field_value, ArrKind};

fn desired() -> DesiredClient {
    DesiredClient {
        host: "127.0.0.1".into(),
        port: 8080,
        use_ssl: false,
        url_base: String::new(),
        username: "pedi".into(),
        password: Secret::new("hunter2"),
        category: "tv".into(),
        this_machine: true,
    }
}

fn adopted_client(enable: bool) -> Map<String, Value> {
    json!({
        "id": 7, "name": "My qBit", "enable": enable,
        "implementation": "QBittorrent",
        "fields": [
            {"name": "host", "value": "127.0.0.1"},
            {"name": "port", "value": 8080},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "tvCategory", "value": "my-tv"},
            {"name": "username", "value": "mine"},
            {"name": "password", "value": "mine-pass"}
        ]
    })
    .as_object()
    .unwrap()
    .clone()
}

#[test]
fn adopted_disabled_client_is_reenabled_not_noop() {
    // Correct routing but disabled: update enable, never already-correct.
    match plan_download_client(ArrKind::Sonarr, &desired(), &[adopted_client(false)]) {
        Action::UpdateClient { id, payload, adopted } => {
            assert_eq!(id, 7);
            assert!(adopted);
            assert_eq!(payload["enable"], json!(true));
            let m = payload.as_object().unwrap();
            assert_eq!(field_value(m, "tvCategory").unwrap(), "my-tv");
            assert_eq!(field_value(m, "password").unwrap(), "mine-pass");
        }
        other => panic!("disabled adopted client must update, got {other:?}"),
    }
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired(), &[adopted_client(true)]),
        Action::Noop { .. }
    ));
}
