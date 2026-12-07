//! Extensiones que el decodificador no entiende y que se leen antes de pasarle el comando:
//! ESEARCH (RFC 4731, `SEARCH RETURN (...)`) y LIST-EXTENDED (RFC 5258, con SPECIAL-USE de RFC 6154).

/// Opciones de `SEARCH RETURN (...)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Esearch {
    pub min: bool,
    pub max: bool,
    pub count: bool,
    pub all: bool,
}

/// `LIST` extendido ya interpretado.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ListExt {
    pub reference: String,
    pub patterns: Vec<String>,
    pub sel_subscribed: bool,
    pub sel_special_use: bool,
    pub recursive_match: bool,
    pub ret_subscribed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Atom(Vec<u8>),
    Str(Vec<u8>),
    Open,
    Close,
}

/// Separa en átomos, cadenas (entre comillas o literales `{n}`/`{n+}`) y paréntesis. `None` si no se entiende.
fn tokenize(b: &[u8]) -> Option<Vec<Tok>> {
    let mut v = vec![];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b' ' => i += 1,
            b'\r' | b'\n' => {
                // Solo al final (los literales se consumen enteros más abajo).
                if b[i..].iter().all(|c| *c == b'\r' || *c == b'\n') {
                    break;
                }
                return None;
            }
            b'(' => {
                v.push(Tok::Open);
                i += 1;
            }
            b')' => {
                v.push(Tok::Close);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut s = vec![];
                loop {
                    let c = *b.get(i)?;
                    i += 1;
                    match c {
                        b'"' => break,
                        b'\\' => {
                            s.push(*b.get(i)?);
                            i += 1;
                        }
                        b'\r' | b'\n' => return None,
                        _ => s.push(c),
                    }
                }
                v.push(Tok::Str(s));
            }
            b'{' => {
                let end = i + b[i..].iter().position(|c| *c == b'}')?;
                let num = std::str::from_utf8(&b[i + 1..end]).ok()?;
                let n: usize = num.trim_end_matches('+').parse().ok()?;
                if b.get(end + 1..end + 3)? != b"\r\n" {
                    return None;
                }
                let start = end + 3;
                v.push(Tok::Str(b.get(start..start + n)?.to_vec()));
                i = start + n;
            }
            _ => {
                let start = i;
                while i < b.len() && !b" ()\r\n\"".contains(&b[i]) {
                    i += 1;
                }
                v.push(Tok::Atom(b[start..i].to_vec()));
            }
        }
    }
    Some(v)
}

fn word(t: &Tok) -> Option<String> {
    match t {
        Tok::Atom(a) => Some(String::from_utf8_lossy(a).to_ascii_uppercase()),
        _ => None,
    }
}

fn text(t: &Tok) -> Option<String> {
    match t {
        Tok::Atom(a) | Tok::Str(a) => Some(String::from_utf8_lossy(a).to_string()),
        _ => None,
    }
}

/// Átomos dentro de un grupo entre paréntesis que empieza en `toks[*i]`; deja `*i` después del cierre.
fn group(toks: &[Tok], i: &mut usize) -> Result<Vec<Tok>, String> {
    if toks.get(*i) != Some(&Tok::Open) {
        return Err("se esperaba (".into());
    }
    *i += 1;
    let mut out = vec![];
    loop {
        match toks.get(*i) {
            None => return Err("falta )".into()),
            Some(Tok::Close) => {
                *i += 1;
                return Ok(out);
            }
            Some(Tok::Open) => return Err("paréntesis anidados no admitidos".into()),
            Some(t) => {
                out.push(t.clone());
                *i += 1;
            }
        }
    }
}

fn starts_ci(b: &[u8], p: &[u8]) -> bool {
    b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p)
}

/// `tag [UID] SEARCH RETURN (opts) resto` → `tag [UID] SEARCH resto` y las opciones.
/// `Ok(None)` si el comando no es un SEARCH con RETURN.
pub fn search_return(buf: &[u8]) -> Result<Option<(Vec<u8>, Esearch)>, String> {
    let Some(sp) = buf.iter().position(|c| *c == b' ') else {
        return Ok(None);
    };
    let mut i = sp + 1;
    if starts_ci(&buf[i..], b"UID ") {
        i += 4;
    }
    if !starts_ci(&buf[i..], b"SEARCH ") {
        return Ok(None);
    }
    i += 7;
    if !starts_ci(&buf[i..], b"RETURN ") {
        return Ok(None);
    }
    let head = i;
    i += 7;
    if buf.get(i) != Some(&b'(') {
        return Err("RETURN sin lista de opciones".into());
    }
    let close = i + buf[i..]
        .iter()
        .position(|c| *c == b')')
        .ok_or("RETURN sin cierre")?;
    let mut o = Esearch::default();
    for w in buf[i + 1..close]
        .split(|c| *c == b' ')
        .filter(|w| !w.is_empty())
    {
        match w.to_ascii_uppercase().as_slice() {
            b"MIN" => o.min = true,
            b"MAX" => o.max = true,
            b"COUNT" => o.count = true,
            b"ALL" => o.all = true,
            other => {
                return Err(format!(
                    "opción de RETURN no soportada: {}",
                    String::from_utf8_lossy(other)
                ));
            }
        }
    }
    if o == Esearch::default() {
        o.all = true; // RETURN () equivale a RETURN (ALL)
    }
    let mut rest = close + 1;
    while buf.get(rest) == Some(&b' ') {
        rest += 1;
    }
    let mut out = buf[..head].to_vec();
    out.extend_from_slice(&buf[rest..]);
    Ok(Some((out, o)))
}

/// Tolerancia: `SEARCH UTF-8 ...` sin la palabra `CHARSET` (lo manda `imaplib.uid("search", "UTF-8", ...)` de Python,
/// que usa el MCP de correo). Un nombre de juego de caracteres no es una clave de búsqueda válida, así que no hay
/// ambigüedad: se reescribe como `SEARCH CHARSET UTF-8 ...`.
pub fn search_bare_charset(buf: &[u8]) -> Option<Vec<u8>> {
    let sp = buf.iter().position(|c| *c == b' ')?;
    let mut i = sp + 1;
    if starts_ci(&buf[i..], b"UID ") {
        i += 4;
    }
    if !starts_ci(&buf[i..], b"SEARCH ") {
        return None;
    }
    i += 7;
    for cs in [&b"UTF-8 "[..], &b"US-ASCII "[..]] {
        if starts_ci(&buf[i..], cs) {
            let mut out = buf[..i].to_vec();
            out.extend_from_slice(b"CHARSET ");
            out.extend_from_slice(&buf[i..]);
            return Some(out);
        }
    }
    None
}

/// Respuesta ESEARCH (RFC 4731 §3.1). `hits` en orden creciente.
pub fn esearch_line(tag: &str, uid: bool, o: &Esearch, hits: &[u32]) -> String {
    let mut s = format!("* ESEARCH (TAG \"{tag}\")");
    if uid {
        s.push_str(" UID");
    }
    if let (true, Some(m)) = (o.min, hits.first()) {
        s.push_str(&format!(" MIN {m}"));
    }
    if let (true, Some(m)) = (o.max, hits.last()) {
        s.push_str(&format!(" MAX {m}"));
    }
    if o.count {
        s.push_str(&format!(" COUNT {}", hits.len()));
    }
    if o.all && !hits.is_empty() {
        s.push_str(&format!(" ALL {}", compress(hits)));
    }
    s.push_str("\r\n");
    s
}

/// `1,2,3,5` → `1:3,5`.
pub fn compress(v: &[u32]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        i += 1;
    }
    out
}

/// `tag LIST` con sintaxis extendida: opciones de selección, varios patrones o `RETURN`.
/// `Ok(None)` si es un LIST simple (lo atiende el decodificador).
pub fn list_extended(buf: &[u8]) -> Result<Option<ListExt>, String> {
    let Some(sp) = buf.iter().position(|c| *c == b' ') else {
        return Ok(None);
    };
    if !starts_ci(&buf[sp + 1..], b"LIST ") {
        return Ok(None);
    }
    let toks = tokenize(&buf[sp + 6..]).ok_or("LIST mal formado")?;
    let mut i = 0;
    let mut l = ListExt::default();
    let mut extended = false;
    if toks.first() == Some(&Tok::Open) {
        extended = true;
        for t in group(&toks, &mut i)? {
            match word(&t).as_deref() {
                Some("SUBSCRIBED") => l.sel_subscribed = true,
                Some("SPECIAL-USE") => l.sel_special_use = true,
                Some("REMOTE") => {}
                Some("RECURSIVEMATCH") => l.recursive_match = true,
                _ => return Err("opción de selección no soportada".into()),
            }
        }
        if l.recursive_match && !l.sel_subscribed {
            return Err("RECURSIVEMATCH necesita otra opción de selección".into());
        }
    }
    l.reference = toks.get(i).and_then(text).ok_or("falta la referencia")?;
    i += 1;
    match toks.get(i) {
        Some(Tok::Open) => {
            extended = true;
            for t in group(&toks, &mut i)? {
                l.patterns.push(text(&t).ok_or("patrón inválido")?);
            }
            if l.patterns.is_empty() {
                return Err("lista de patrones vacía".into());
            }
        }
        Some(t) => {
            l.patterns.push(text(t).ok_or("patrón inválido")?);
            i += 1;
        }
        None => return Err("falta el patrón".into()),
    }
    if let Some(t) = toks.get(i) {
        if word(t).as_deref() != Some("RETURN") {
            return Err("argumento de más".into());
        }
        extended = true;
        i += 1;
        for t in group(&toks, &mut i)? {
            match word(&t).as_deref() {
                Some("SUBSCRIBED") => l.ret_subscribed = true,
                // Los atributos de hijos y de uso especial se devuelven siempre.
                Some("CHILDREN") | Some("SPECIAL-USE") => {}
                _ => return Err("opción de RETURN no soportada".into()),
            }
        }
        if i != toks.len() {
            return Err("argumento de más".into());
        }
    }
    Ok(extended.then_some(l))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_return_is_rewritten() {
        let (b, o) = search_return(b"a1 UID SEARCH RETURN (MIN count) UNSEEN\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(b, b"a1 UID SEARCH UNSEEN\r\n");
        assert!(o.min && o.count && !o.max && !o.all);
        let (b, o) = search_return(b"x search return () ALL").unwrap().unwrap();
        assert_eq!(b, b"x search ALL");
        assert!(o.all);
        assert!(search_return(b"a SEARCH ALL").unwrap().is_none());
        assert!(search_return(b"a SEARCH RETURN (SAVE) ALL").is_err());
    }

    #[test]
    fn bare_charset_is_tolerated() {
        assert_eq!(
            search_bare_charset(b"a1 UID SEARCH utf-8 TEXT \"x\"\r\n").unwrap(),
            b"a1 UID SEARCH CHARSET utf-8 TEXT \"x\"\r\n"
        );
        assert!(search_bare_charset(b"a SEARCH CHARSET UTF-8 ALL").is_none());
        assert!(search_bare_charset(b"a SEARCH TEXT UTF-8").is_none());
    }

    #[test]
    fn esearch_lines() {
        let o = Esearch {
            min: true,
            max: true,
            count: true,
            all: true,
        };
        assert_eq!(
            esearch_line("t", true, &o, &[2, 3, 4, 9, 11, 12]),
            "* ESEARCH (TAG \"t\") UID MIN 2 MAX 12 COUNT 6 ALL 2:4,9,11:12\r\n"
        );
        assert_eq!(
            esearch_line("t", false, &o, &[]),
            "* ESEARCH (TAG \"t\") COUNT 0\r\n"
        );
    }

    #[test]
    fn list_extended_forms() {
        assert_eq!(list_extended(b"a LIST \"\" *\r\n").unwrap(), None);
        let l = list_extended(b"a LIST (SUBSCRIBED RECURSIVEMATCH) \"\" (INBOX \"Sent Items\" {3}\r\nX/%) RETURN (CHILDREN)\r\n")
            .unwrap()
            .unwrap();
        assert!(l.sel_subscribed && l.recursive_match);
        assert_eq!(l.patterns, ["INBOX", "Sent Items", "X/%"]);
        let l = list_extended(b"a list \"\" \"*\" return (special-use subscribed)")
            .unwrap()
            .unwrap();
        assert!(l.ret_subscribed && !l.sel_subscribed);
        assert!(list_extended(b"a LIST (RECURSIVEMATCH) \"\" *").is_err());
        assert!(list_extended(b"a LIST (FOO) \"\" *").is_err());
        assert!(list_extended(b"a LIST \"\" * RETURN (STATUS (MESSAGES))").is_err());
    }
}
