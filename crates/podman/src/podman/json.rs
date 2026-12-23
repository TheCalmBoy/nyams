use super::error::{Error, Result};

// Mini JSON for podman output: objects/arrays/strings (\u + surrogates)/
// numbers/bool/null. Depth-capped against stack overflow.

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(map) => map.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub(super) fn get_any(&self, keys: &[&str]) -> Option<&Json> {
        keys.iter().find_map(|k| self.get(k))
    }
    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub(super) fn str_any(&self, keys: &[&str]) -> Option<&str> {
        self.get_any(keys).and_then(Json::as_str)
    }
    pub(super) fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if n.is_finite() && *n >= 0.0 && *n <= u64::MAX as f64 => {
                Some(*n as u64)
            }
            Json::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
    pub(super) fn u16_any(&self, keys: &[&str]) -> Option<u16> {
        self.get_any(keys)
            .and_then(Json::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    }
}

/// Whole-document JSON else NDJSON (bad lines skipped). Non-empty yielding
/// nothing is Parse — returning [] masked broken podman as "no containers".
pub(super) fn json_objects(raw: &str) -> Result<Vec<Json>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = JsonParser::new(trimmed).parse_document() {
        return match value {
            Json::Arr(items) if items.iter().all(|i| matches!(i, Json::Obj(_))) => {
                Ok(items)
            }
            obj @ Json::Obj(_) => Ok(vec![obj]),
            // Scalar / array of non-objects is not ps/stats output; do not mask it.
            _ => Err(Error::Parse(format!(
                "not a JSON object/array of objects: {}",
                trimmed.chars().take(120).collect::<String>()
            ))),
        };
    }
    let values: Vec<Json> = trimmed
        .lines()
        .filter_map(|line| JsonParser::new(line.trim()).parse_document().ok())
        .filter(|v| matches!(v, Json::Obj(_)))
        .collect();
    if values.is_empty() {
        Err(Error::Parse(format!(
            "not JSON: {}",
            trimmed.chars().take(120).collect::<String>()
        )))
    } else {
        Ok(values)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self { bytes: s.as_bytes(), pos: 0 }
    }
    fn parse_document(&mut self) -> std::result::Result<Json, ()> {
        let v = self.value(0)?;
        self.ws();
        if self.pos == self.bytes.len() { Ok(v) } else { Err(()) }
    }
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> std::result::Result<u8, ()> {
        self.ws();
        self.bytes.get(self.pos).copied().ok_or(())
    }
    fn value(&mut self, depth: usize) -> std::result::Result<Json, ()> {
        if depth > 128 {
            return Err(());
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut map = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::Str(s) => s,
                        _ => return Err(()),
                    };
                    if self.peek()? != b':' {
                        return Err(());
                    }
                    self.pos += 1;
                    let val = self.value(depth + 1)?;
                    map.push((key, val));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(map));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => self.number(),
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> std::result::Result<Json, ()> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(())
        }
    }
    fn number(&mut self) -> std::result::Result<Json, ()> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .map(Json::Num)
            .ok_or(())
    }
    fn string(&mut self) -> std::result::Result<String, ()> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or(())?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or(())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(()),
                    }
                }
                _ => {
                    let len = utf8_len(b);
                    let end = (self.pos - 1 + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[self.pos - 1..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(()),
                    }
                }
            }
        }
    }
    fn hex4(&mut self) -> std::result::Result<u32, ()> {
        let s = self.bytes.get(self.pos..self.pos + 4).ok_or(())?;
        let n = u32::from_str_radix(std::str::from_utf8(s).map_err(|_| ())?, 16)
            .map_err(|_| ())?;
        self.pos += 4;
        Ok(n)
    }
    fn unicode_escape(&mut self) -> std::result::Result<char, ()> {
        let hi = self.hex4()?;
        if (0xD800..0xDC00).contains(&hi) {
            // High surrogate: expect low surrogate next.
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                self.pos += 2;
                let lo = self.hex4()?;
                if (0xDC00..0xE000).contains(&lo) {
                    let c = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    return char::from_u32(c).ok_or(());
                }
            }
            return Ok('\u{FFFD}');
        }
        Ok(char::from_u32(hi).unwrap_or('\u{FFFD}'))
    }
}

fn utf8_len(lead: u8) -> usize {
    match lead {
        0..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}
