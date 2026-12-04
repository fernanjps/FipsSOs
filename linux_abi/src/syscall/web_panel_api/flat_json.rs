#![forbid(unsafe_code)]

use alloc::{string::String, vec::Vec};

pub(super) enum Value {
    Text(String),
    Number(u32),
    Bool(bool),
    Strings(Vec<String>),
}

impl Value {
    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(super) fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Number(number) => Some(*number),
            _ => {
                let text = self.as_str()?;
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                text.parse().ok()
            }
        }
    }
}

fn trim(input: &str) -> &str {
    input.trim_start_matches([' ', '\t', '\r', '\n'])
}

fn take<'a>(input: &mut &'a str, prefix: char) -> Option<()> {
    *input = trim(input).strip_prefix(prefix)?;
    Some(())
}

fn text(input: &mut &str) -> Option<String> {
    take(input, '"')?;
    let mut chars = input.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                *input = chars.as_str();
                return Some(out);
            }
            '\\' => out.push(match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => '\x08',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let first = hex_quad(&mut chars)?;
                    if (0xd800..=0xdbff).contains(&first) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let second = hex_quad(&mut chars)?;
                        if !(0xdc00..=0xdfff).contains(&second) {
                            return None;
                        }
                        char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00))?
                    } else {
                        char::from_u32(first)?
                    }
                }
                _ => return None,
            }),
            '\0'..='\x1f' => return None,
            _ => out.push(ch),
        }
    }
    None
}

fn hex_quad(chars: &mut core::str::Chars<'_>) -> Option<u32> {
    let mut value = 0;
    for _ in 0..4 {
        value = value * 16 + chars.next()?.to_digit(16)?;
    }
    Some(value)
}

fn value(input: &mut &str) -> Option<Value> {
    *input = trim(input);
    match input.as_bytes().first()? {
        b'"' => text(input).map(Value::Text),
        b't' => {
            *input = input.strip_prefix("true")?;
            Some(Value::Bool(true))
        }
        b'f' => {
            *input = input.strip_prefix("false")?;
            Some(Value::Bool(false))
        }
        b'[' => {
            take(input, '[')?;
            let mut strings = Vec::new();
            if take(input, ']').is_none() {
                loop {
                    if strings.len() == crate::container::MAX_CTR_BINDS {
                        return None;
                    }
                    strings.push(text(input)?);
                    if take(input, ']').is_some() {
                        break;
                    }
                    take(input, ',')?;
                }
            }
            Some(Value::Strings(strings))
        }
        b'0'..=b'9' => {
            let len = input.bytes().take_while(u8::is_ascii_digit).count();
            let (number, rest) = input.split_at(len);
            if len > 1 && number.starts_with('0') {
                return None;
            }
            *input = rest;
            number.parse().ok().map(Value::Number)
        }
        _ => None,
    }
}

pub(super) fn object(mut input: &str) -> Option<Vec<(String, Value)>> {
    take(&mut input, '{')?;
    let mut fields: Vec<(String, Value)> = Vec::new();
    if take(&mut input, '}').is_none() {
        loop {
            let name = text(&mut input)?;
            if fields.iter().any(|(key, _)| *key == name) {
                return None;
            }
            take(&mut input, ':')?;
            fields.push((name, value(&mut input)?));
            if take(&mut input, '}').is_some() {
                break;
            }
            take(&mut input, ',')?;
        }
    }
    trim(input).is_empty().then_some(fields)
}
