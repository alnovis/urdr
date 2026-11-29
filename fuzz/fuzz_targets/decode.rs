//! The decoder never panics on any text or JSON object, and decodes the same
//! input to the same tree.

#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use urdr_decode::tree;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let first = tree::text(&text);
    assert_eq!(first, tree::text(&text));
    if let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(data) {
        tree::fields(&object.into_iter().collect());
    }
});
