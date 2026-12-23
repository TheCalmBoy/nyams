//! Servarr media-management: imports must hardlink, not copy.

use serde_json::{Map, Value};

/// Payload turning `copyUsingHardlinks` on, preserving unknown fields.
/// None when already on (no-op, no PUT churn).
pub fn plan_hardlinks(obj: &Map<String, Value>) -> Option<Value> {
    if obj.get("copyUsingHardlinks").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let mut payload = obj.clone();
    payload.insert("copyUsingHardlinks".into(), Value::Bool(true));
    Some(Value::Object(payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hardlinks_turned_on_unknown_fields_kept() {
        let obj: Map<String, Value> = serde_json::from_str(
            r#"{"id":1,"copyUsingHardlinks":false,"futureField":"x"}"#).unwrap();
        let p = plan_hardlinks(&obj).unwrap();
        assert_eq!(p["copyUsingHardlinks"], true);
        assert_eq!(p["futureField"], "x");
        let on: Map<String, Value> = serde_json::from_str(
            r#"{"id":1,"copyUsingHardlinks":true}"#).unwrap();
        assert!(plan_hardlinks(&on).is_none());
        let missing: Map<String, Value> = serde_json::from_str(r#"{"id":1}"#).unwrap();
        assert!(plan_hardlinks(&missing).is_some());
    }
}
