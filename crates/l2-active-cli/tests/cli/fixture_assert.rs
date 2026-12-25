use std::error::Error;

use serde_json::Value;

pub fn assert_pointers(value: &Value, expected: &[(&str, Value)], label: &str) {
    for (pointer, want) in expected {
        assert_eq!(value.pointer(pointer), Some(want), "{label}: {pointer}");
    }
}

pub fn sampled_non_vlan_scope(value: &Value) {
    assert_pointers(
        value,
        &[
            ("/scope/vlan", Value::Null),
            ("/scope/scope_validation", Value::String("sampled".into())),
        ],
        "sampled_non_vlan_scope",
    );
}

pub fn frame_hex(value: &Value, expected: &[u8]) -> Result<(), Box<dyn Error>> {
    let encoded = value
        .get("frame_hex")
        .and_then(Value::as_str)
        .ok_or("missing captured frame")?;
    assert_eq!(encoded.len(), expected.len() * 2);
    for (pair, byte) in encoded.as_bytes().as_chunks::<2>().0.iter().zip(expected) {
        assert_eq!(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?, *byte);
    }
    Ok(())
}
