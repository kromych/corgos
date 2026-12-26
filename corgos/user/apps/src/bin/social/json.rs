//! Limit JSON tree size and nesting before allocating serde_json::Value.
use serde_json::Value;

pub fn parse(data: &str) -> Result<Value, &'static str> {
    let mut depth = 0u32;
    let mut tokens = 0;
    let mut quoted = false;
    let mut escaped = false;
    for byte in data.bytes() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    tokens += 1;
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                b',' | b':' => tokens += 1,
                _ => {}
            }
            if depth > 32 || tokens > 32_768 {
                return Err("JSON too complex");
            }
        }
    }
    serde_json::from_str(data).map_err(|_| "invalid JSON")
}
