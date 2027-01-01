//! HuJSON ("JSON with comments and trailing commas"), the format of
//! Tailscale policy files, reduced to plain JSON.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HujsonError {
    #[error("unterminated block comment starting at byte {0}")]
    UnterminatedComment(usize),
    #[error("unterminated string starting at byte {0}")]
    UnterminatedString(usize),
    /// What is left without comments and trailing commas is not JSON.
    #[error("{0}")]
    Json(String),
}

/// How many repeated keys [`parse`] tells of. Its text may come from
/// anyone who may ask whether a policy is valid, so noting them must not
/// cost more time or memory than reading the text does.
pub const REPEATS_NOTED: usize = 20;

/// A HuJSON text as read by [`parse`].
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    /// Of a key an object has more than once, the last value.
    pub value: Value,
    /// The keys an object has more than once, which `value` cannot show,
    /// in the order of the text: the first [`REPEATS_NOTED`] of them.
    pub repeated: Vec<RepeatedKey>,
}

/// A key that one object has more than once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatedKey {
    /// Where the object is, such as `acls[0]` or `autoApprovers.routes`.
    /// Empty for the outermost one.
    pub object: String,
    pub key: String,
}

/// Reads HuJSON and notes the keys that JSON parsers drop silently: of a
/// key given twice in one object they keep one value.
pub fn parse(input: &str) -> Result<Parsed, HujsonError> {
    let json = to_json(input)?;
    let failed = |e: serde_json::Error| HujsonError::Json(e.to_string());
    let mut repeated = Vec::new();
    let mut deserializer = serde_json::Deserializer::from_str(&json);
    let value = ReadValue {
        at: &mut Vec::new(),
        repeated: &mut repeated,
    }
    .deserialize(&mut deserializer)
    .map_err(failed)?;
    deserializer.end().map_err(failed)?;
    Ok(Parsed { value, repeated })
}

impl fmt::Display for RepeatedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let object = match self.object.as_str() {
            "" => "the policy",
            object => object,
        };
        write!(f, "{object} gives {:?} more than once", self.key)
    }
}

/// One step from a value to one inside it.
enum Step {
    Key(String),
    Index(usize),
}

fn path(steps: &[Step]) -> String {
    let mut path = String::new();
    for step in steps {
        match step {
            Step::Index(index) => path.push_str(&format!("[{index}]")),
            Step::Key(key) if key.bytes().all(|b| b.is_ascii_alphanumeric()) && !key.is_empty() => {
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(key);
            }
            Step::Key(key) => path.push_str(&format!("[{key:?}]")),
        }
    }
    path
}

/// Reads one value, `at` being the way to it from the outermost one.
struct ReadValue<'r> {
    at: &'r mut Vec<Step>,
    repeated: &'r mut Vec<RepeatedKey>,
}

impl<'de> DeserializeSeed<'de> for ReadValue<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ReadValue<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        loop {
            self.at.push(Step::Index(items.len()));
            let item = seq.next_element_seed(ReadValue {
                at: self.at,
                repeated: self.repeated,
            })?;
            self.at.pop();
            match item {
                Some(item) => items.push(item),
                None => return Ok(Value::Array(items)),
            }
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        // The repeated keys of this object that were noted.
        let mut noted: Vec<String> = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            // Once is enough for a key given three times. The path is
            // made last, since it can be long.
            if self.repeated.len() < REPEATS_NOTED
                && fields.contains_key(&key)
                && !noted.contains(&key)
            {
                noted.push(key.clone());
                self.repeated.push(RepeatedKey {
                    object: path(self.at),
                    key: key.clone(),
                });
            }
            self.at.push(Step::Key(key.clone()));
            let value = map.next_value_seed(ReadValue {
                at: self.at,
                repeated: self.repeated,
            })?;
            self.at.pop();
            fields.insert(key, value);
        }
        Ok(Value::Object(fields))
    }
}

/// Rewrites HuJSON as standard JSON: comments become nothing and a comma
/// directly before a closing `}` or `]` is dropped. Everything else is
/// copied through, so a JSON parser reports any remaining syntax error.
pub fn to_json(input: &str) -> Result<String, HujsonError> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    // Position in `out` of a comma that is trailing unless a value follows.
    let mut pending_comma: Option<usize> = None;
    // The last byte copied that was not whitespace.
    let mut last = b' ';
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                pending_comma = None;
                last = b'"';
                out.push(b'"');
                i += 1;
                loop {
                    match bytes.get(i) {
                        None => return Err(HujsonError::UnterminatedString(start)),
                        Some(b'\\') => {
                            out.push(b'\\');
                            if let Some(escaped) = bytes.get(i + 1) {
                                out.push(*escaped);
                            }
                            i += 2;
                        }
                        Some(b'"') => {
                            out.push(b'"');
                            i += 1;
                            break;
                        }
                        Some(other) => {
                            out.push(*other);
                            i += 1;
                        }
                    }
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                loop {
                    if i + 1 >= bytes.len() {
                        return Err(HujsonError::UnterminatedComment(start));
                    }
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                // Keep tokens on either side of the comment apart.
                out.push(b' ');
            }
            b',' => {
                // Only a comma that follows a value can be a trailing one;
                // `[,]` and `[1,,]` stay errors.
                if !matches!(last, b'[' | b'{' | b',') {
                    pending_comma = Some(out.len());
                }
                out.push(b',');
                last = b',';
                i += 1;
            }
            close @ (b'}' | b']') => {
                if let Some(at) = pending_comma.take() {
                    out[at] = b' ';
                }
                out.push(close);
                last = close;
                i += 1;
            }
            space if space.is_ascii_whitespace() => {
                out.push(space);
                i += 1;
            }
            other => {
                pending_comma = None;
                out.push(other);
                last = other;
                i += 1;
            }
        }
    }

    // Only whole comments, ASCII commas and string/other bytes copied in
    // order were touched, so the result is still valid UTF-8.
    Ok(String::from_utf8(out).expect("comment stripping preserves UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> serde_json::Value {
        serde_json::from_str(&to_json(input).unwrap()).unwrap()
    }

    #[test]
    fn comments_and_trailing_commas_are_removed() {
        let value = parse(
            r#"{
                // a line comment
                "a": [1, 2, /* inline */ 3,],
                "b": {"c": "d",}, /* block
                over lines */
            }"#,
        );
        assert_eq!(value, serde_json::json!({"a": [1, 2, 3], "b": {"c": "d"}}));
    }

    #[test]
    fn strings_keep_comment_markers_commas_and_escapes() {
        let value = parse(r#"{"a": "// not, a comment ,]", "b": "quote \" /* x */,}"}"#);
        assert_eq!(value["a"], "// not, a comment ,]");
        assert_eq!(value["b"], "quote \" /* x */,}");
    }

    #[test]
    fn non_ascii_text_survives() {
        assert_eq!(parse(r#"{"a": "caf\u00e9 ☕",} // ☕"#)["a"], "café ☕");
    }

    #[test]
    fn a_comma_between_values_is_kept() {
        for text in ["[1,,]", "[,]", "{,}", "[1,2,,]", "[,1]"] {
            let json = to_json(text).unwrap();
            assert!(
                serde_json::from_str::<serde_json::Value>(&json).is_err(),
                "{text} became {json}"
            );
        }
        assert_eq!(parse("[[1,],[2,],]"), serde_json::json!([[1], [2]]));
        assert_eq!(parse("[1, // one\n 2]"), serde_json::json!([1, 2]));
    }

    #[test]
    fn a_key_given_twice_in_one_object_is_noted_at_any_depth() {
        let parsed = super::parse(
            r#"{
                "a": 1, "a": 2, "a": 3,
                "list": [{}, {"dst": [1], /* again */ "dst": [2],}],
                "tagOwners": {"tag:web": {"x": 1, "\u0078": 2}},
                "A": 4, // another key, as far as JSON goes
            }"#,
        )
        .unwrap();
        assert_eq!(
            parsed.value,
            serde_json::json!({
                "a": 3, "list": [{}, {"dst": [2]}], "tagOwners": {"tag:web": {"x": 2}}, "A": 4,
            })
        );
        let repeated: Vec<_> = (parsed.repeated.iter())
            .map(|repeat| (repeat.object.as_str(), repeat.key.as_str()))
            .collect();
        assert_eq!(
            repeated,
            [
                ("", "a"),
                ("list[1]", "dst"),
                ("tagOwners[\"tag:web\"]", "x")
            ]
        );
    }

    #[test]
    fn a_text_full_of_repeated_keys_costs_little_more_than_any_other() {
        let distinct: String = (0..60_000)
            .map(|i| format!(r#""{i}":0,"{i}":0,"#))
            .collect();
        // Every repeat is in an object with a long way to it.
        let long = "k".repeat(500_000);
        let one_key = r#""a":0,"#.repeat(80_000);
        let started = std::time::Instant::now();
        for (text, noted) in [
            (format!("{{{distinct}}}"), REPEATS_NOTED),
            (format!(r#"{{"{long}": {{{distinct}}}}}"#), REPEATS_NOTED),
            (format!(r#"{{"{long}": {{{one_key}}}}}"#), 1),
        ] {
            assert_eq!(super::parse(&text).unwrap().repeated.len(), noted);
        }
        // Well under a second. Comparing every repeat with every other,
        // or writing out every path, takes minutes.
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(20), "{took:?}");
    }

    #[test]
    fn values_are_read_as_serde_json_reads_them() {
        let text = r#"[null, true, -3, 18446744073709551615, 1.5e3, "caf\u00e9", {"a": [[]]}]"#;
        let parsed = super::parse(text).unwrap();
        assert_eq!(parsed.value, parse(text));
        assert!(parsed.repeated.is_empty());
        for broken in ["{", "[1] 2", "", r#"{"a" 1}"#, &"[".repeat(100_000)] {
            assert!(
                matches!(super::parse(broken), Err(HujsonError::Json(_))),
                "{}",
                &broken[..broken.len().min(10)]
            );
        }
    }

    #[test]
    fn unterminated_input_is_an_error() {
        assert_eq!(
            to_json("{ /* open"),
            Err(HujsonError::UnterminatedComment(2))
        );
        assert_eq!(to_json(r#"{"a"#), Err(HujsonError::UnterminatedString(1)));
    }

    #[test]
    fn only_a_whole_comment_is_taken_out() {
        assert_eq!(
            parse("[1, /* a * b / c ** */ 2]"),
            serde_json::json!([1, 2])
        );
        // The star that opens a comment does not close it too.
        for open in ["[1, /*/ 2]", "[1, /* *", "/*"] {
            assert!(
                matches!(to_json(open), Err(HujsonError::UnterminatedComment(_))),
                "{open}"
            );
        }
        // A slash that opens none stays, and is then no JSON.
        assert_eq!(to_json("[6 / 2 */ 3]").unwrap(), "[6 / 2 */ 3]");
    }
}
