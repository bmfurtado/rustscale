//! A small HuJSON reader that remembers where every value started.
//!
//! Tailscale policy files are HuJSON: JSON plus `//` and `/* */` comments
//! and trailing commas. Policy problems are reported to the admin with the
//! line and column of the value at fault, which a generic JSON library does
//! not keep, so the policy is read into this position-carrying tree.

use std::fmt;

/// A 1-based position in the policy text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Pos {
    pub line: u32,
    pub column: u32,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, column {}", self.line, self.column)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Value {
    pub pos: Pos,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Null,
    Bool(bool),
    /// Kept as written; the policy sections read here never need numbers.
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Members in file order.
    Object(Vec<Member>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub key: String,
    pub key_pos: Pos,
    pub value: Value,
}

impl Value {
    /// What the value is, for "expected X, found Y" messages.
    pub fn describe(&self) -> &'static str {
        match self.kind {
            Kind::Null => "null",
            Kind::Bool(_) => "a boolean",
            Kind::Number(_) => "a number",
            Kind::String(_) => "a string",
            Kind::Array(_) => "a list",
            Kind::Object(_) => "an object",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    pub pos: Pos,
    pub message: String,
}

/// Values may nest this deep. Real policies nest four or five levels; the
/// limit keeps a hostile file from overflowing the stack.
const MAX_DEPTH: usize = 64;

pub fn parse(text: &str) -> Result<Value, SyntaxError> {
    let mut reader = Reader {
        chars: text.chars().peekable(),
        pos: Pos { line: 1, column: 1 },
    };
    reader.skip_trivia()?;
    let value = reader.value(0)?;
    reader.skip_trivia()?;
    if reader.chars.peek().is_some() {
        return Err(reader.error("unexpected text after the end of the policy"));
    }
    Ok(value)
}

struct Reader<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    pos: Pos,
}

impl Reader<'_> {
    fn error(&self, message: impl Into<String>) -> SyntaxError {
        SyntaxError {
            pos: self.pos,
            message: message.into(),
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.chars.peek().copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.chars.next()?;
        if c == '\n' {
            self.pos.line += 1;
            self.pos.column = 1;
        } else {
            self.pos.column += 1;
        }
        Some(c)
    }

    /// Skip whitespace and comments.
    fn skip_trivia(&mut self) -> Result<(), SyntaxError> {
        loop {
            match self.peek() {
                Some(' ' | '\t' | '\r' | '\n') => {
                    self.next();
                }
                Some('/') => {
                    let start = self.pos;
                    self.next();
                    match self.next() {
                        Some('/') => {
                            while let Some(c) = self.peek() {
                                if c == '\n' {
                                    break;
                                }
                                self.next();
                            }
                        }
                        Some('*') => {
                            let mut star = false;
                            loop {
                                match self.next() {
                                    Some('/') if star => break,
                                    Some(c) => star = c == '*',
                                    None => {
                                        return Err(SyntaxError {
                                            pos: start,
                                            message: "comment is never closed".into(),
                                        });
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err(SyntaxError {
                                pos: start,
                                message: "unexpected `/`".into(),
                            });
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, SyntaxError> {
        if depth > MAX_DEPTH {
            return Err(self.error("the policy is nested too deeply"));
        }
        let pos = self.pos;
        let kind = match self.peek() {
            Some('{') => self.object(depth)?,
            Some('[') => self.array(depth)?,
            Some('"') => Kind::String(self.string()?),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number()?,
            Some(c) if c.is_ascii_alphabetic() => self.word()?,
            Some(c) => return Err(self.error(format!("unexpected `{c}`"))),
            None => return Err(self.error("the policy ends where a value was expected")),
        };
        Ok(Value { pos, kind })
    }

    fn object(&mut self, depth: usize) -> Result<Kind, SyntaxError> {
        self.next();
        let mut members: Vec<Member> = Vec::new();
        loop {
            self.skip_trivia()?;
            match self.peek() {
                Some('}') => {
                    self.next();
                    return Ok(Kind::Object(members));
                }
                Some('"') => {}
                Some(c) => return Err(self.error(format!("expected a quoted key, found `{c}`"))),
                None => return Err(self.error("object is never closed")),
            }
            let key_pos = self.pos;
            let key = self.string()?;
            if members.iter().any(|m| m.key == key) {
                return Err(SyntaxError {
                    pos: key_pos,
                    message: format!("key {key:?} appears twice"),
                });
            }
            self.skip_trivia()?;
            if self.peek() != Some(':') {
                return Err(self.error(format!("expected `:` after key {key:?}")));
            }
            self.next();
            self.skip_trivia()?;
            let value = self.value(depth + 1)?;
            members.push(Member {
                key,
                key_pos,
                value,
            });
            self.skip_trivia()?;
            match self.peek() {
                Some(',') => {
                    self.next();
                }
                Some('}') => {}
                Some(c) => return Err(self.error(format!("expected `,` or `}}`, found `{c}`"))),
                None => return Err(self.error("object is never closed")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Kind, SyntaxError> {
        self.next();
        let mut items = Vec::new();
        loop {
            self.skip_trivia()?;
            match self.peek() {
                Some(']') => {
                    self.next();
                    return Ok(Kind::Array(items));
                }
                None => return Err(self.error("list is never closed")),
                Some(_) => {}
            }
            items.push(self.value(depth + 1)?);
            self.skip_trivia()?;
            match self.peek() {
                Some(',') => {
                    self.next();
                }
                Some(']') => {}
                Some(c) => return Err(self.error(format!("expected `,` or `]`, found `{c}`"))),
                None => return Err(self.error("list is never closed")),
            }
        }
    }

    fn string(&mut self) -> Result<String, SyntaxError> {
        let start = self.pos;
        self.next();
        let mut out = String::new();
        loop {
            match self.next() {
                Some('"') => return Ok(out),
                Some('\\') => match self.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{8}'),
                    Some('f') => out.push('\u{c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => out.push(self.unicode_escape()?),
                    _ => return Err(self.error("unknown escape in string")),
                },
                Some(c) if (c as u32) < 0x20 => {
                    return Err(self.error("control character in string"));
                }
                Some(c) => out.push(c),
                None => {
                    return Err(SyntaxError {
                        pos: start,
                        message: "string is never closed".into(),
                    });
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, SyntaxError> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = self
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| self.error("`\\u` needs four hex digits"))?;
            code = code * 16 + digit;
        }
        Ok(code)
    }

    fn unicode_escape(&mut self) -> Result<char, SyntaxError> {
        let first = self.hex4()?;
        let code = if (0xD800..0xDC00).contains(&first) {
            if self.next() != Some('\\') || self.next() != Some('u') {
                return Err(self.error("unpaired surrogate in string"));
            }
            let second = self.hex4()?;
            if !(0xDC00..0xE000).contains(&second) {
                return Err(self.error("unpaired surrogate in string"));
            }
            0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
        } else {
            first
        };
        char::from_u32(code).ok_or_else(|| self.error("unpaired surrogate in string"))
    }

    fn number(&mut self) -> Result<Kind, SyntaxError> {
        let mut raw = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E') {
                raw.push(c);
                self.next();
            } else {
                break;
            }
        }
        if raw.parse::<f64>().is_err() {
            return Err(self.error(format!("`{raw}` is not a number")));
        }
        Ok(Kind::Number(raw))
    }

    fn word(&mut self) -> Result<Kind, SyntaxError> {
        let start = self.pos;
        let mut word = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() {
                word.push(c);
                self.next();
            } else {
                break;
            }
        }
        match word.as_str() {
            "null" => Ok(Kind::Null),
            "true" => Ok(Kind::Bool(true)),
            "false" => Ok(Kind::Bool(false)),
            _ => Err(SyntaxError {
                pos: start,
                message: format!("unexpected `{word}`; strings need double quotes"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: &Value) -> &[Member] {
        match &value.kind {
            Kind::Object(members) => members,
            other => panic!("not an object: {other:?}"),
        }
    }

    #[test]
    fn comments_and_trailing_commas_are_accepted() {
        let text = "// header\n{\n  /* block */ \"a\": [1, 2,], // tail\n  \"b\": \"x\",\n}\n";
        let value = parse(text).unwrap();
        let members = object(&value);
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].key, "a");
        assert_eq!(members[0].key_pos, Pos { line: 3, column: 15 });
        assert_eq!(members[1].value.kind, Kind::String("x".into()));
        assert_eq!(members[1].value.pos, Pos { line: 4, column: 8 });
    }

    #[test]
    fn string_escapes_are_decoded() {
        let value = parse(r#""a\n\u00e9\ud83d\ude00\"""#).unwrap();
        assert_eq!(value.kind, Kind::String("a\né😀\"".into()));
    }

    #[test]
    fn syntax_errors_carry_their_position() {
        let err = parse("{\n  \"acls\": [\n    {\"action\" \"accept\"}\n  ]\n}").unwrap_err();
        assert_eq!(err.pos, Pos { line: 3, column: 15 });
        assert!(err.message.contains("expected `:`"), "{}", err.message);

        let err = parse("{\"a\": 1, \"a\": 2}").unwrap_err();
        assert!(err.message.contains("appears twice"), "{}", err.message);

        assert!(parse("{\"a\": accept}").is_err());
        assert!(parse("{\"a\": 1} x").is_err());
        assert!(parse("/* open").is_err());
        assert!(parse("\"open").is_err());
    }

    #[test]
    fn deep_nesting_is_refused_instead_of_overflowing_the_stack() {
        let text = "[".repeat(100_000);
        let err = parse(&text).unwrap_err();
        assert!(err.message.contains("nested too deeply"));
    }
}
