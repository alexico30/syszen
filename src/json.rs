//! Check disk snapshots before embedding them verbatim in another JSON document.
//! No allocations, and nesting is bounded even when the file is corrupt.
pub(crate) fn valid_object(text: &str) -> bool {
    let bytes = text.as_bytes().trim_ascii();
    bytes.starts_with(b"{") && value(bytes, 32).is_some_and(|tail| ws(tail).is_empty())
}

pub(crate) fn incident_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| valid_object(line))
        .collect()
}

fn ws(mut s: &[u8]) -> &[u8] {
    while matches!(s.first(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        s = &s[1..];
    }
    s
}

fn string(s: &[u8]) -> Option<&[u8]> {
    let mut s = s.strip_prefix(b"\"")?;
    while let Some((&ch, tail)) = s.split_first() {
        s = tail;
        match ch {
            b'"' => return Some(s),
            0..=31 => return None,
            b'\\' => {
                let (&escaped, tail) = s.split_first()?;
                s = match escaped {
                    b'u' if tail.get(..4)?.iter().all(u8::is_ascii_hexdigit) => &tail[4..],
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => tail,
                    _ => return None,
                };
            }
            _ => {}
        }
    }
    None
}

fn digits(s: &[u8]) -> Option<&[u8]> {
    let count = s.iter().take_while(|c| c.is_ascii_digit()).count();
    (count != 0).then_some(&s[count..])
}

fn number(mut s: &[u8]) -> Option<&[u8]> {
    s = s.strip_prefix(b"-").unwrap_or(s);
    s = if s.first() == Some(&b'0') {
        &s[1..]
    } else {
        digits(s)?
    };
    if let Some(tail) = s.strip_prefix(b".") {
        s = digits(tail)?;
    }
    if matches!(s.first(), Some(b'e' | b'E')) {
        s = &s[1..];
        if matches!(s.first(), Some(b'+' | b'-')) {
            s = &s[1..];
        }
        s = digits(s)?;
    }
    Some(s)
}

fn value(mut s: &[u8], depth: u8) -> Option<&[u8]> {
    let end = match s.first()? {
        b'{' => b'}',
        b'[' => b']',
        b'"' => return string(s),
        b't' => return s.strip_prefix(b"true"),
        b'f' => return s.strip_prefix(b"false"),
        b'n' => return s.strip_prefix(b"null"),
        _ => return number(s),
    };
    let depth = depth.checked_sub(1)?;
    s = ws(&s[1..]);
    if s.first() == Some(&end) {
        return Some(&s[1..]);
    }
    loop {
        if end == b'}' {
            s = ws(ws(string(s)?).strip_prefix(b":")?);
        }
        s = ws(value(s, depth)?);
        if s.first() == Some(&end) {
            return Some(&s[1..]);
        }
        s = ws(s.strip_prefix(b",")?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_entire_snapshot_before_embedding() {
        assert!(valid_object(
            r#" {"тест" : [true,false,null,{},[],0,-1.23e+4,"\u00ff\t\""]} "#
        ));
        for v in [
            "",
            "01",
            "1.",
            "-.5",
            "1e-",
            "NaN",
            "[0,]",
            "{,}",
            "truex",
            r#""\u000g""#,
            r#""\a""#,
            "\"a\tb\"",
            "0} , {\"y\":1",
        ] {
            assert!(!valid_object(&format!(r#"{{"x":{v}}}"#)), "{v}");
        }
        assert!(!valid_object(&format!(
            r#"{{"x":{}0{}}}"#,
            "[".repeat(5000),
            "]".repeat(5000)
        )));
    }
}
