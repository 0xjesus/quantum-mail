//! UTF-7 modificado para nombres de carpeta (RFC 3501 §5.1.3). El almacén guarda UTF-8; IMAP habla UTF-7.

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending: Vec<u16> = vec![];
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        out.push('&');
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            let k = chunk.len() + 1;
            for i in 0..k {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if c == '&' {
            flush(&mut pending, &mut out);
            out.push_str("&-");
        } else if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            out.push(c);
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// `None` si no es UTF-7 modificado válido.
pub fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !(0x20..=0x7e).contains(&c) {
            return None;
        }
        if c != b'&' {
            out.push(c as char);
            i += 1;
            continue;
        }
        let end = i + 1 + b[i + 1..].iter().position(|x| *x == b'-')?;
        if end == i + 1 {
            out.push('&');
            i = end + 1;
            continue;
        }
        let mut bits = 0u32;
        let mut nbits = 0;
        let mut units = vec![];
        for &x in &b[i + 1..end] {
            let v = B64.iter().position(|y| *y == x)? as u32;
            bits = (bits << 6) | v;
            nbits += 6;
            if nbits >= 16 {
                nbits -= 16;
                units.push((bits >> nbits) as u16);
                bits &= (1 << nbits) - 1;
            }
        }
        if nbits >= 6 || bits != 0 {
            return None;
        }
        let text = String::from_utf16(&units).ok()?;
        // Lo imprimible debió ir tal cual: una codificación así no es canónica.
        if text.chars().any(|c| (' '..='~').contains(&c)) {
            return None;
        }
        out.push_str(&text);
        i = end + 1;
    }
    Some(out)
}

/// Nombre recibido del cliente → UTF-8. Si llega con bytes de 8 bits se toma como UTF-8 tal cual; si es ASCII se
/// decodifica, y si no es UTF-7 válido se usa literal.
pub fn from_client(s: &str) -> String {
    if !s.is_ascii() {
        return s.to_string();
    }
    decode(s).unwrap_or_else(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for (u, m) in [
            ("INBOX", "INBOX"),
            ("Papá", "Pap&AOE-"),
            ("Año 2026/Reuniones", "A&APE-o 2026/Reuniones"),
            ("Tom & Jerry", "Tom &- Jerry"),
            ("日本語", "&ZeVnLIqe-"),
            ("😀", "&2D3eAA-"),
            ("~peter/mail/台北/日本語", "~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
        ] {
            assert_eq!(encode(u), m, "{u}");
            assert_eq!(decode(m).as_deref(), Some(u), "{m}");
        }
        assert_eq!(decode("&Jjo!"), None);
        assert_eq!(decode("&AGE-"), None); // "a" codificada: no canónica
        assert_eq!(from_client("Papá"), "Papá");
        assert_eq!(from_client("&Jjo!"), "&Jjo!");
    }
}
