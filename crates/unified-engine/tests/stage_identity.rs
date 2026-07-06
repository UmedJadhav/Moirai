//! Temporary course exercises for canonical identity and ordered properties.

use moirai_core_types::ScalarValue;
use moirai_unified_engine::{EntityKey, Properties, UnifiedError};

#[test]
fn canonical_keys_preserve_identity_and_sort_by_text() {
    let key = EntityKey::new("user:ada").expect("canonical key");
    assert_eq!(key.as_str(), "user:ada");
    assert_eq!(key, EntityKey::new("user:ada").expect("same key"));
    assert_ne!(key, EntityKey::new("team:ada").expect("other namespace"));
    assert!(key < EntityKey::new("user:grace").expect("later key"));
}

#[test]
fn malformed_keys_return_the_original_input_in_a_typed_error() {
    for value in ["", "user", "_user:ada", "user:ad\na", "user:ad\0a"] {
        assert!(matches!(
            EntityKey::new(value),
            Err(UnifiedError::InvalidEntityKey(rejected)) if rejected == value
        ));
    }
}

#[test]
fn key_validation_does_not_invent_a_stricter_namespace_grammar() {
    for value in [":", "user:", ":ada", "user:ada:profile", "人:名前"] {
        assert_eq!(
            EntityKey::new(value).expect("source accepts key").as_str(),
            value
        );
    }
}

#[test]
fn properties_have_deterministic_name_order() {
    let properties = Properties::from([
        ("role".into(), ScalarValue::String("engineer".into())),
        ("active".into(), ScalarValue::Bool(true)),
    ]);
    assert_eq!(
        properties.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["active", "role"]
    );
}
