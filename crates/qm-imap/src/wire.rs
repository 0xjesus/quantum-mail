//! Escritura de valores IMAP (RFC 3501 §4): cadenas entre comillas o literales, NIL y listas.

/// Escribe `s` como cadena: entre comillas si es ASCII imprimible y corta; si no, como literal `{n}`.
pub fn string(out: &mut Vec<u8>, s: &[u8]) {
    let quotable = s.len() <= 1024 && s.iter().all(|&b| (0x20..0x7f).contains(&b));
    if quotable {
        out.push(b'"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
    } else {
        literal(out, s);
    }
}

pub fn literal(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", s.len()).as_bytes());
    out.extend_from_slice(s);
}

pub fn nstring(out: &mut Vec<u8>, s: Option<&[u8]>) {
    match s {
        Some(s) => string(out, s),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// Nombre de carpeta (astring): átomo si se puede, si no cadena.
pub fn mailbox(out: &mut Vec<u8>, name: &str) {
    if name.eq_ignore_ascii_case("INBOX") {
        out.extend_from_slice(b"INBOX");
        return;
    }
    string(out, crate::utf7::encode(name).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(f: impl Fn(&mut Vec<u8>)) -> String {
        let mut v = vec![];
        f(&mut v);
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn quoting_and_literals() {
        assert_eq!(s(|o| string(o, b"hola")), "\"hola\"");
        assert_eq!(s(|o| string(o, br#"a"b\c"#)), r#""a\"b\\c""#);
        assert_eq!(s(|o| string(o, "ñ".as_bytes())), "{2}\r\nñ");
        assert_eq!(s(|o| string(o, b"a\r\nb")), "{4}\r\na\r\nb");
        assert_eq!(s(|o| nstring(o, None)), "NIL");
        assert_eq!(s(|o| mailbox(o, "inbox")), "INBOX");
        assert_eq!(s(|o| mailbox(o, "Sent Items")), "\"Sent Items\"");
    }
}
