//! HuJSON ("JSON with comments and trailing commas"), the format of
//! Tailscale policy files, reduced to plain JSON.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HujsonError {
    #[error("unterminated block comment starting at byte {0}")]
    UnterminatedComment(usize),
    #[error("unterminated string starting at byte {0}")]
    UnterminatedString(usize),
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
    fn unterminated_input_is_an_error() {
        assert_eq!(
            to_json("{ /* open"),
            Err(HujsonError::UnterminatedComment(2))
        );
        assert_eq!(to_json(r#"{"a"#), Err(HujsonError::UnterminatedString(1)));
    }
}
