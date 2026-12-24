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

#[test]
fn diff_create_update_noop_field_level_redacted() {
    // Create: every desired field named, secret redacted.
    let create = diff_download_client(ArrKind::Sonarr, &desired(), None, true);
    assert_eq!(create.kind, ChangeKind::Create);
    assert!(create.field_names().contains(&"host"));
    assert!(create.field_names().contains(&"password"));
    let summary = create.summary();
    assert!(summary.starts_with("create download client:"), "{summary}");
    assert!(summary.contains("password (absent) -> <redacted>"), "{summary}");
    assert!(!summary.contains("secret-pass"), "{summary}");
    assert!(!format!("{create:?}").contains("secret-pass"));

    // Noop: exact managed client (masked password counts, as planner).
    let mut actual = adopted_client(true);
    actual.insert("name".into(), json!(MANAGED_CLIENT_NAME));
    if let Some(fields) = actual.get_mut("fields").and_then(Value::as_array_mut) {
        for f in fields.iter_mut() {
            match f["name"].as_str() {
                Some("tvCategory") => f["value"] = json!("tv"),
                Some("username") => f["value"] = json!("pedi"),
                Some("password") => f["value"] = json!("********"),
                _ => {}
            }
        }
    }
    let noop = diff_download_client(ArrKind::Sonarr, &desired(), Some(&actual), true);
    assert_eq!(noop.kind, ChangeKind::Noop, "{}", noop.summary());
    assert!(noop.fields.is_empty());
    assert_eq!(noop.id, Some(7));

    // Drift is named field-by-field, not skip-by-name: host,
    // category, enable and a readable wrong password all surface.
    let mut drifted = actual.clone();
    drifted.insert("enable".into(), json!(false));
    if let Some(fields) = drifted.get_mut("fields").and_then(Value::as_array_mut) {
        for f in fields.iter_mut() {
            match f["name"].as_str() {
                Some("host") => f["value"] = json!("192.168.1.50"),
                Some("tvCategory") => f["value"] = json!("wrong-cat"),
                Some("password") => f["value"] = json!("old-pass"),
                _ => {}
            }
        }
    }
    let update = diff_download_client(ArrKind::Sonarr, &desired(), Some(&drifted), true);
    assert_eq!(update.kind, ChangeKind::Update);
    assert_eq!(
        update.field_names(),
        vec!["host", "tvCategory", "password", "enable"],
        "{}",
        update.summary()
    );
    let summary = update.summary();
    assert!(summary.contains("host 192.168.1.50 -> 127.0.0.1"), "{summary}");
    assert!(summary.contains("password <redacted> -> <redacted>"), "{summary}");
    assert!(!summary.contains("old-pass") && !summary.contains("secret-pass"), "{summary}");

    // Adopted diff: credentials/category are the user's, excluded.
    let adopted = diff_download_client(
        ArrKind::Sonarr,
        &desired(),
        Some(&adopted_client(false)),
        false,
    );
    assert_eq!(adopted.field_names(), vec!["enable"], "{}", adopted.summary());

    assert_eq!(
        summarize_changes(&[create, noop, update]),
        "1 to create, 1 to update, 1 already correct"
    );
}

#[test]
fn diff_application_and_mapping_and_category_order() {
    // Anime before base, in the desired list and the helper.
    let cats = ArrKind::Sonarr.sync_categories();
    assert_eq!(cats[0], 5070);
    assert!(cats.iter().position(|c| *c == 5070) < cats.iter().position(|c| *c == 5000));
    assert_eq!(
        crate::order_mapped_categories(&[5000, 5010, 5070, 5000]),
        vec![5070, 5000, 5010]
    );
    assert_eq!(crate::order_mapped_categories(&[2000, 2010]), vec![2000, 2010]);

    let desired_app = DesiredApplication {
        kind: ArrKind::Sonarr,
        app_url: "http://sonarr:8989".into(),
        prowlarr_url: "http://prowlarr:9696".into(),
        api_key: Secret::new("sonarr-key"),
    };
    // Stored in the old 5000-first order + addOnly: update naming
    // syncCategories and syncLevel, apiKey masked counts as match.
    let actual: Map<String, Value> = serde_json::from_value(json!({
        "id": 3, "name": "Sonarr (NYAMS)", "syncLevel": "addOnly",
        "fields": [
            {"name": "prowlarrUrl", "value": "http://prowlarr:9696"},
            {"name": "baseUrl", "value": "http://sonarr:8989"},
            {"name": "apiKey", "value": "********"},
            {"name": "syncCategories", "value": [5000, 5010, 5020, 5030, 5040, 5045, 5050, 5060, 5070, 5080]}
        ]
    }))
    .unwrap();
    let change = diff_application(&desired_app, Some(&actual));
    assert_eq!(change.kind, ChangeKind::Update);
    assert_eq!(change.field_names(), vec!["syncCategories", "syncLevel"], "{}", change.summary());
    assert!(!change.summary().contains("sonarr-key"));

    // URL userinfo in a drifted baseUrl never reaches the summary.
    let mut leaky = actual.clone();
    if let Some(fields) = leaky.get_mut("fields").and_then(Value::as_array_mut) {
        for f in fields.iter_mut() {
            if f["name"] == "baseUrl" {
                f["value"] = json!("http://user:hunter2@sonarr:8989");
            }
        }
    }
    let change = diff_application(&desired_app, Some(&leaky));
    assert!(!change.summary().contains("hunter2"), "{}", change.summary());

    let mapping = DesiredMapping {
        host: "qbittorrent".into(),
        remote_path: "/data/torrents".into(),
        local_path: "/data/torrents".into(),
        this_machine: true,
    };
    let actual_map: Map<String, Value> = serde_json::from_value(json!({
        "id": 2, "host": "qbittorrent",
        "remotePath": "/data/torrents/", "localPath": "/wrong"
    }))
    .unwrap();
    let change = diff_remote_path_mapping(&mapping, Some(&actual_map));
    assert_eq!(change.field_names(), vec!["localPath"], "{}", change.summary());
    assert_eq!(
        diff_remote_path_mapping(&mapping, None).kind,
        ChangeKind::Create
    );
}
