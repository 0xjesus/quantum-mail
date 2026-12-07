//! Estructura MIME de un mensaje tal como la necesita IMAP: rangos de bytes exactos de cabecera y cuerpo de cada parte,
//! `ENVELOPE`, `BODYSTRUCTURE` y las secciones de `BODY[...]` (RFC 3501 §6.4.5 y §7.4.2).
//!
//! No decodifica nada: IMAP devuelve los bytes tal cual están guardados.
use crate::wire::{nstring, string};
use std::ops::Range;

/// Profundidad máxima de anidamiento (multipart dentro de multipart, mensajes adjuntos).
const MAX_DEPTH: usize = 32;
/// Partes máximas por mensaje: un mensaje hostil no debe hacer crecer la estructura sin tope.
const MAX_PARTS: usize = 5000;

#[derive(Debug, Clone)]
pub struct Entity {
    /// Cabecera, incluida la línea en blanco que la termina.
    pub header: Range<usize>,
    pub body: Range<usize>,
    pub mtype: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
    pub children: Vec<Entity>,
    /// Para `message/rfc822`: el mensaje encapsulado.
    pub message: Option<Box<Entity>>,
}

impl Entity {
    pub fn is_multipart(&self) -> bool {
        self.mtype.eq_ignore_ascii_case("multipart")
    }
    fn is_message(&self) -> bool {
        self.mtype.eq_ignore_ascii_case("message") && self.subtype.eq_ignore_ascii_case("rfc822")
    }
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Fin de la cabecera que empieza en `start`: índice justo después de la línea en blanco (o el final).
fn header_end(raw: &[u8], start: usize, end: usize) -> usize {
    let mut i = start;
    // Cabecera vacía: la parte empieza con la línea en blanco.
    if raw[i..end].starts_with(b"\r\n") {
        return i + 2;
    }
    if raw[i..end].starts_with(b"\n") {
        return i + 1;
    }
    while i < end {
        match memchr(b'\n', &raw[i..end]) {
            Some(p) => {
                let nl = i + p;
                let next = nl + 1;
                if raw[next..end].starts_with(b"\r\n") {
                    return next + 2;
                }
                if raw[next..end].starts_with(b"\n") {
                    return next + 1;
                }
                i = next;
            }
            None => return end,
        }
    }
    end
}

fn memchr(b: u8, s: &[u8]) -> Option<usize> {
    s.iter().position(|&x| x == b)
}

/// Campos de una cabecera: (nombre, valor sin desplegar, rango completo del campo incluido su fin de línea).
pub fn fields(raw: &[u8], header: Range<usize>) -> Vec<(String, Vec<u8>, Range<usize>)> {
    let mut out: Vec<(String, Vec<u8>, Range<usize>)> = Vec::new();
    let h = &raw[header.clone()];
    let mut i = 0;
    while i < h.len() {
        let line_end = memchr(b'\n', &h[i..]).map(|p| i + p + 1).unwrap_or(h.len());
        let line = &h[i..line_end];
        let content = trim_eol(line);
        if content.is_empty() {
            break; // la línea en blanco final
        }
        if (line[0] == b' ' || line[0] == b'\t') && !out.is_empty() {
            let last = out.last_mut().expect("no vacío");
            last.1.extend_from_slice(content);
            last.2.end = header.start + line_end;
        } else if let Some(colon) = memchr(b':', content) {
            let name = String::from_utf8_lossy(&content[..colon])
                .trim()
                .to_string();
            out.push((
                name,
                content[colon + 1..].to_vec(),
                header.start + i..header.start + line_end,
            ));
        }
        i = line_end;
    }
    out
}

fn trim_eol(line: &[u8]) -> &[u8] {
    let mut l = line;
    if l.ends_with(b"\n") {
        l = &l[..l.len() - 1];
    }
    if l.ends_with(b"\r") {
        l = &l[..l.len() - 1];
    }
    l
}

fn trim(v: &[u8]) -> &[u8] {
    let s = v
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(v.len());
    let e = v
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|p| p + 1)
        .unwrap_or(s);
    &v[s..e.max(s)]
}

pub fn header_value<'a>(f: &'a [(String, Vec<u8>, Range<usize>)], name: &str) -> Option<&'a [u8]> {
    f.iter()
        .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v, _)| trim(v))
}

/// `tipo/subtipo; a=b; c="d"` → (tipo, subtipo, parámetros). Sin comentarios anidados raros.
/// Tipo, subtipo y parámetros de un `Content-Type`.
type ContentType = (String, String, Vec<(String, String)>);

fn parse_content_type(v: &[u8]) -> Option<ContentType> {
    let s = String::from_utf8_lossy(v);
    let mut it = split_params(&s).into_iter();
    let t = it.next()?;
    let (a, b) = t.split_once('/')?;
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() || b.is_empty() || !is_token(a) || !is_token(b) {
        return None;
    }
    Some((a.to_string(), b.to_string(), it.filter_map(param).collect()))
}

fn is_token(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

/// Separa por `;` fuera de comillas y quita comentarios `( ... )`.
fn split_params(s: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let (mut quoted, mut depth, mut esc) = (false, 0usize, false);
    for c in s.chars() {
        let cur = parts.last_mut().expect("no vacío");
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if quoted => {
                cur.push(c);
                esc = true;
            }
            '"' if depth == 0 => {
                quoted = !quoted;
                cur.push(c);
            }
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            ';' if !quoted && depth == 0 => parts.push(String::new()),
            _ if depth > 0 => {}
            _ => cur.push(c),
        }
    }
    parts
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

fn param(p: String) -> Option<(String, String)> {
    let (k, v) = p.split_once('=')?;
    let k = k.trim();
    if k.is_empty() {
        return None;
    }
    let v = v.trim();
    let v = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let mut out = String::new();
        let mut esc = false;
        for c in v[1..v.len() - 1].chars() {
            if esc {
                out.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else {
                out.push(c);
            }
        }
        out
    } else {
        v.to_string()
    };
    Some((k.to_ascii_lowercase(), v))
}

/// Analiza la entidad que ocupa `range`. `digest`: dentro de multipart/digest el tipo por omisión es message/rfc822.
fn entity(
    raw: &[u8],
    range: Range<usize>,
    digest: bool,
    depth: usize,
    count: &mut usize,
) -> Entity {
    *count += 1;
    let he = header_end(raw, range.start, range.end);
    let header = range.start..he;
    let body = he..range.end;
    let f = fields(raw, header.clone());
    let (mtype, subtype, params) =
        match header_value(&f, "Content-Type").and_then(parse_content_type) {
            Some(t) => t,
            None if digest => ("message".into(), "rfc822".into(), vec![]),
            None => (
                "text".into(),
                "plain".into(),
                vec![("charset".into(), "us-ascii".into())],
            ),
        };
    let mut e = Entity {
        header,
        body: body.clone(),
        mtype,
        subtype,
        params,
        children: vec![],
        message: None,
    };
    if depth >= MAX_DEPTH || *count >= MAX_PARTS {
        return e;
    }
    if e.is_multipart() {
        if let Some(boundary) = e.param("boundary").map(str::to_string)
            && !boundary.is_empty()
        {
            let digest = e.subtype.eq_ignore_ascii_case("digest");
            for r in split_multipart(raw, body, boundary.as_bytes()) {
                if *count >= MAX_PARTS {
                    break;
                }
                e.children.push(entity(raw, r, digest, depth + 1, count));
            }
        }
        if e.children.is_empty() {
            // RFC 3501: un multipart sin partes se presenta con una parte vacía de texto.
            e.children.push(Entity {
                header: e.body.end..e.body.end,
                body: e.body.end..e.body.end,
                mtype: "text".into(),
                subtype: "plain".into(),
                params: vec![("charset".into(), "us-ascii".into())],
                children: vec![],
                message: None,
            });
        }
    } else if e.is_message() {
        e.message = Some(Box::new(entity(raw, body, false, depth + 1, count)));
    }
    e
}

/// Rangos de las partes de un multipart (RFC 2046 §5.1.1): el CRLF antes de cada delimitador es del delimitador.
fn split_multipart(raw: &[u8], body: Range<usize>, boundary: &[u8]) -> Vec<Range<usize>> {
    let mut parts = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = body.start;
    while i < body.end {
        let line_end = memchr(b'\n', &raw[i..body.end])
            .map(|p| i + p + 1)
            .unwrap_or(body.end);
        let line = trim_eol(&raw[i..line_end]);
        if line.len() >= 2 + boundary.len()
            && line.starts_with(b"--")
            && line[2..].starts_with(boundary)
        {
            let rest = &line[2 + boundary.len()..];
            let closing = rest.starts_with(b"--");
            if closing || trim(rest).is_empty() {
                if let Some(s) = start {
                    // Quita el salto de línea que precede al delimitador.
                    let mut e = i;
                    if e > s && raw[e - 1] == b'\n' {
                        e -= 1;
                        if e > s && raw[e - 1] == b'\r' {
                            e -= 1;
                        }
                    }
                    parts.push(s..e.max(s));
                }
                if closing {
                    return parts;
                }
                start = Some(line_end);
            }
        }
        i = line_end;
    }
    // Sin delimitador de cierre: la última parte llega hasta el final.
    if let Some(s) = start {
        parts.push(s..body.end);
    }
    parts
}

pub fn parse(raw: &[u8]) -> Entity {
    let mut count = 0;
    entity(raw, 0..raw.len(), false, 0, &mut count)
}

fn lines(b: &[u8]) -> usize {
    let n = b.iter().filter(|&&c| c == b'\n').count();
    if !b.is_empty() && !b.ends_with(b"\n") {
        n + 1
    } else {
        n
    }
}

/// `BODYSTRUCTURE` (con datos de extensión) o `BODY` (sin ellos).
pub fn bodystructure(raw: &[u8], e: &Entity, extended: bool, out: &mut Vec<u8>) {
    let f = fields(raw, e.header.clone());
    out.push(b'(');
    if e.is_multipart() {
        for c in &e.children {
            bodystructure(raw, c, extended, out);
        }
        out.push(b' ');
        string(out, e.subtype.as_bytes());
        if extended {
            out.push(b' ');
            params(out, &e.params);
            out.push(b' ');
            ext_tail(out, &f);
        }
    } else {
        string(out, e.mtype.as_bytes());
        out.push(b' ');
        string(out, e.subtype.as_bytes());
        out.push(b' ');
        params(out, &e.params);
        for h in ["Content-ID", "Content-Description"] {
            out.push(b' ');
            nstring(out, header_value(&f, h).filter(|v| !v.is_empty()));
        }
        out.push(b' ');
        let enc = header_value(&f, "Content-Transfer-Encoding")
            .map(|v| String::from_utf8_lossy(v).trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "7bit".into());
        string(out, enc.as_bytes());
        out.extend_from_slice(format!(" {}", e.body.len()).as_bytes());
        if let Some(m) = &e.message {
            out.push(b' ');
            envelope(raw, m.header.clone(), out);
            out.push(b' ');
            bodystructure(raw, m, extended, out);
            out.extend_from_slice(format!(" {}", lines(&raw[e.body.clone()])).as_bytes());
        } else if e.mtype.eq_ignore_ascii_case("text") {
            out.extend_from_slice(format!(" {}", lines(&raw[e.body.clone()])).as_bytes());
        }
        if extended {
            out.push(b' ');
            nstring(
                out,
                header_value(&f, "Content-MD5").filter(|v| !v.is_empty()),
            );
            out.push(b' ');
            ext_tail(out, &f);
        }
    }
    out.push(b')');
}

fn params(out: &mut Vec<u8>, p: &[(String, String)]) {
    if p.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (k, v)) in p.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        string(out, k.as_bytes());
        out.push(b' ');
        string(out, v.as_bytes());
    }
    out.push(b')');
}

/// disposición, idioma y ubicación.
fn ext_tail(out: &mut Vec<u8>, f: &[(String, Vec<u8>, Range<usize>)]) {
    match header_value(f, "Content-Disposition").map(|v| split_params(&String::from_utf8_lossy(v)))
    {
        Some(p) if !p.is_empty() && is_token(&p[0]) => {
            out.push(b'(');
            string(out, p[0].as_bytes());
            out.push(b' ');
            let ps: Vec<(String, String)> = p[1..].iter().cloned().filter_map(param).collect();
            params(out, &ps);
            out.push(b')');
        }
        _ => out.extend_from_slice(b"NIL"),
    }
    out.push(b' ');
    match header_value(f, "Content-Language") {
        Some(v) if !v.is_empty() => {
            let langs: Vec<String> = String::from_utf8_lossy(v)
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if langs.len() == 1 {
                string(out, langs[0].as_bytes());
            } else {
                out.push(b'(');
                for (i, l) in langs.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    string(out, l.as_bytes());
                }
                out.push(b')');
            }
        }
        _ => out.extend_from_slice(b"NIL"),
    }
    out.push(b' ');
    nstring(
        out,
        header_value(f, "Content-Location").filter(|v| !v.is_empty()),
    );
}

/// `ENVELOPE` de la cabecera dada (valores crudos, sin decodificar palabras codificadas, como pide RFC 3501).
pub fn envelope(raw: &[u8], header: Range<usize>, out: &mut Vec<u8>) {
    let f = fields(raw, header);
    let v = |n: &str| header_value(&f, n).filter(|v| !v.is_empty());
    out.push(b'(');
    nstring(out, v("Date"));
    out.push(b' ');
    nstring(out, v("Subject"));
    let from = v("From");
    for (name, fallback) in [
        ("From", None),
        ("Sender", from),
        ("Reply-To", from),
        ("To", None),
        ("Cc", None),
        ("Bcc", None),
    ] {
        out.push(b' ');
        let list = v(name).map(addresses).filter(|l| !l.is_empty());
        let list = list.or_else(|| fallback.map(addresses).filter(|l| !l.is_empty()));
        match list {
            Some(l) => {
                out.push(b'(');
                for a in l {
                    out.push(b'(');
                    nstring(out, a.name.as_deref());
                    out.extend_from_slice(b" NIL ");
                    nstring(out, a.mailbox.as_deref());
                    out.push(b' ');
                    nstring(out, a.host.as_deref());
                    out.push(b')');
                }
                out.push(b')');
            }
            None => out.extend_from_slice(b"NIL"),
        }
    }
    out.push(b' ');
    nstring(out, v("In-Reply-To"));
    out.push(b' ');
    nstring(out, v("Message-ID"));
    out.push(b')');
}

#[derive(Debug, PartialEq)]
pub struct Addr {
    pub name: Option<Vec<u8>>,
    pub mailbox: Option<Vec<u8>>,
    pub host: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Clone)]
enum Tok {
    Word(Vec<u8>),
    Quoted(Vec<u8>),
    Special(u8),
}

fn tokenize(v: &[u8]) -> Vec<Tok> {
    let mut t = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let c = v[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'(' => {
                // comentario, posiblemente anidado
                let mut depth = 0;
                while i < v.len() {
                    match v[i] {
                        b'\\' => i += 1,
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'"' => {
                let mut s = Vec::new();
                i += 1;
                while i < v.len() && v[i] != b'"' {
                    if v[i] == b'\\' && i + 1 < v.len() {
                        i += 1;
                    }
                    s.push(v[i]);
                    i += 1;
                }
                i += 1;
                t.push(Tok::Quoted(s));
            }
            b'<' | b'>' | b'@' | b',' | b':' | b';' => {
                t.push(Tok::Special(c));
                i += 1;
            }
            // `)` suelto (sin comentario abierto): se ignora. Sin esto, la palabra vacía no avanza nunca.
            b')' => i += 1,
            _ => {
                let s = i;
                while i < v.len() && !b" \t\r\n()\"<>@,:;".contains(&v[i]) {
                    i += 1;
                }
                t.push(Tok::Word(v[s..i].to_vec()));
            }
        }
    }
    t
}

fn text_of(toks: &[Tok]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        let (b, special) = match t {
            Tok::Word(w) | Tok::Quoted(w) => (w.clone(), false),
            Tok::Special(c) => (vec![*c], true),
        };
        if i > 0 && !special && !matches!(toks[i - 1], Tok::Special(b'.')) {
            out.push(b' ');
        }
        out.extend_from_slice(&b);
    }
    out
}

/// Dirección simple `local@dominio` desde fichas.
fn addr_spec(toks: &[Tok]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let at = toks.iter().rposition(|t| *t == Tok::Special(b'@'));
    let join = |ts: &[Tok]| -> Vec<u8> {
        let mut o = Vec::new();
        for t in ts {
            match t {
                Tok::Word(w) => o.extend_from_slice(w),
                Tok::Quoted(w) => {
                    o.push(b'"');
                    o.extend_from_slice(w);
                    o.push(b'"');
                }
                Tok::Special(c) => o.push(*c),
            }
        }
        o
    };
    match at {
        Some(p) => {
            // Ruta de origen `@a,@b:` se descarta.
            let local = toks[..p]
                .iter()
                .rposition(|t| *t == Tok::Special(b':'))
                .map(|c| &toks[c + 1..p])
                .unwrap_or(&toks[..p]);
            (Some(join(local)), Some(join(&toks[p + 1..])))
        }
        None => (Some(join(toks)), None),
    }
}

/// Lista de direcciones (RFC 5322 §3.4) con grupos; tolerante con lo mal formado.
pub fn addresses(v: &[u8]) -> Vec<Addr> {
    let toks = tokenize(v);
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_group = false;
    while i < toks.len() {
        // Elemento hasta ',' fuera de <> (o ';' que cierra grupo).
        let mut j = i;
        let mut angle = false;
        while j < toks.len() {
            match toks[j] {
                Tok::Special(b'<') => angle = true,
                Tok::Special(b'>') => angle = false,
                Tok::Special(b',') if !angle => break,
                Tok::Special(b';') if !angle && in_group => break,
                Tok::Special(b':') if !angle && !in_group => {
                    // ¿Inicio de grupo? Solo si antes no hay '@' ni '<'.
                    if !toks[i..j]
                        .iter()
                        .any(|t| matches!(t, Tok::Special(b'@') | Tok::Special(b'<')))
                    {
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        let item = &toks[i..j];
        let stop = toks.get(j).cloned();
        if stop == Some(Tok::Special(b':')) && !in_group {
            out.push(Addr {
                name: None,
                mailbox: Some(text_of(item)),
                host: None,
            });
            in_group = true;
            i = j + 1;
            continue;
        }
        if !item.is_empty() {
            if let Some(lt) = item.iter().position(|t| *t == Tok::Special(b'<')) {
                let gt = item
                    .iter()
                    .position(|t| *t == Tok::Special(b'>'))
                    .unwrap_or(item.len());
                let name = text_of(&item[..lt]);
                let (mailbox, host) = addr_spec(&item[lt + 1..gt.max(lt + 1)]);
                out.push(Addr {
                    name: (!name.is_empty()).then_some(name),
                    mailbox,
                    host,
                });
            } else {
                let (mailbox, host) = addr_spec(item);
                out.push(Addr {
                    name: None,
                    mailbox,
                    host,
                });
            }
        }
        if stop == Some(Tok::Special(b';')) && in_group {
            out.push(Addr {
                name: None,
                mailbox: None,
                host: None,
            });
            in_group = false;
        }
        i = j + 1;
    }
    if in_group {
        out.push(Addr {
            name: None,
            mailbox: None,
            host: None,
        });
    }
    out
}

/// Qué parte de la entidad pide una sección.
pub enum Spec<'a> {
    /// Nada después de los números de parte (o `BODY[]`).
    Whole,
    Header,
    Fields(&'a [Vec<u8>], bool),
    Text,
    Mime,
}

/// Bytes de `BODY[parte.spec]`. `None` si la parte no existe (IMAP responde cadena vacía o NIL).
pub fn section(raw: &[u8], root: &Entity, part: &[u32], spec: Spec) -> Option<Vec<u8>> {
    // `ctx`: entidad cuyas partes se numeran (un mensaje o un multipart); `target`: la parte elegida.
    let mut ctx = root;
    let mut target: Option<&Entity> = None;
    for (k, &p) in part.iter().enumerate() {
        let chosen = if ctx.is_multipart() {
            ctx.children.get((p as usize).checked_sub(1)?)?
        } else if p == 1 {
            ctx
        } else {
            return None;
        };
        target = Some(chosen);
        if k + 1 < part.len() {
            ctx = match &chosen.message {
                Some(m) => m,
                None if chosen.is_multipart() && !std::ptr::eq(chosen, ctx) => chosen,
                None => return None,
            };
        }
    }
    let slice = |r: Range<usize>| Some(raw[r].to_vec());
    match (target, spec) {
        (None, Spec::Whole) => slice(0..raw.len()),
        (None, Spec::Header) => slice(root.header.clone()),
        (None, Spec::Text) => slice(root.body.clone()),
        (None, Spec::Fields(names, not)) => {
            Some(filter_fields(raw, root.header.clone(), names, not))
        }
        (None, Spec::Mime) => None,
        (Some(t), Spec::Whole) => slice(t.body.clone()),
        (Some(t), Spec::Mime) => slice(t.header.clone()),
        (Some(t), Spec::Header) => t.message.as_ref().map(|m| raw[m.header.clone()].to_vec()),
        (Some(t), Spec::Text) => t.message.as_ref().map(|m| raw[m.body.clone()].to_vec()),
        (Some(t), Spec::Fields(names, not)) => t
            .message
            .as_ref()
            .map(|m| filter_fields(raw, m.header.clone(), names, not)),
    }
}

/// `HEADER.FIELDS (...)` / `HEADER.FIELDS.NOT (...)`: los campos (con sus pliegues) y la línea en blanco final.
pub fn filter_fields(raw: &[u8], header: Range<usize>, names: &[Vec<u8>], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, _, r) in fields(raw, header) {
        let listed = names.iter().any(|x| x.eq_ignore_ascii_case(n.as_bytes()));
        if listed != not {
            out.extend_from_slice(&raw[r.clone()]);
            if !out.ends_with(b"\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bs(raw: &[u8], ext: bool) -> String {
        let mut o = vec![];
        bodystructure(raw, &parse(raw), ext, &mut o);
        String::from_utf8(o).unwrap()
    }

    fn env(raw: &[u8]) -> String {
        let mut o = vec![];
        envelope(raw, parse(raw).header, &mut o);
        String::from_utf8(o).unwrap()
    }

    const MULTI: &[u8] = b"From: Sofia <sofia@correo.test>\r\nSubject: hola\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\npreambulo\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nlinea uno\r\nlinea dos\r\n--XX\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\r\nQUJD\r\n--XX\r\nContent-Type: message/rfc822\r\n\r\nFrom: otro@x.test\r\nSubject: adentro\r\n\r\ncuerpo\r\n--XX--\r\nepilogo\r\n";

    #[test]
    fn simple_text_message() {
        let raw = b"From: a@b.test\r\nSubject: s\r\n\r\nhola\r\nmundo\r\n";
        assert_eq!(
            bs(raw, true),
            "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" 13 2 NIL NIL NIL NIL)"
        );
        assert_eq!(
            bs(raw, false),
            "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" 13 2)"
        );
        let e = parse(raw);
        assert_eq!(
            section(raw, &e, &[1], Spec::Whole).unwrap(),
            b"hola\r\nmundo\r\n"
        );
        assert_eq!(
            section(raw, &e, &[], Spec::Header).unwrap(),
            b"From: a@b.test\r\nSubject: s\r\n\r\n"
        );
        assert_eq!(
            section(raw, &e, &[], Spec::Text).unwrap(),
            b"hola\r\nmundo\r\n"
        );
        assert!(section(raw, &e, &[2], Spec::Whole).is_none());
    }

    #[test]
    fn multipart_structure_and_sections() {
        let e = parse(MULTI);
        assert_eq!(e.children.len(), 3);
        let s = bs(MULTI, true);
        assert!(
            s.starts_with("((\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"7bit\" 20 2 NIL NIL NIL NIL)(\"application\" \"pdf\" (\"name\" \"a.pdf\") NIL NIL \"base64\" 4 NIL (\"attachment\" (\"filename\" \"a.pdf\")) NIL NIL)(\"message\" \"rfc822\" NIL NIL NIL \"7bit\" 45 (NIL \"adentro\" ((NIL NIL \"otro\" \"x.test\"))"),
            "{s}"
        );
        assert!(
            s.ends_with(" \"mixed\" (\"boundary\" \"XX\") NIL NIL NIL)"),
            "{s}"
        );
        assert_eq!(
            section(MULTI, &e, &[1], Spec::Whole).unwrap(),
            b"linea uno\r\nlinea dos"
        );
        assert_eq!(section(MULTI, &e, &[2], Spec::Whole).unwrap(), b"QUJD");
        assert!(
            String::from_utf8(section(MULTI, &e, &[2], Spec::Mime).unwrap())
                .unwrap()
                .starts_with("Content-Type: application/pdf")
        );
        assert_eq!(section(MULTI, &e, &[3, 1], Spec::Whole).unwrap(), b"cuerpo");
        assert_eq!(section(MULTI, &e, &[3], Spec::Text).unwrap(), b"cuerpo");
        assert_eq!(
            section(MULTI, &e, &[3], Spec::Header).unwrap(),
            b"From: otro@x.test\r\nSubject: adentro\r\n\r\n"
        );
        assert!(section(MULTI, &e, &[4], Spec::Whole).is_none());
        assert!(section(MULTI, &e, &[1, 1], Spec::Whole).is_none());
        let names = vec![b"subject".to_vec(), b"x-nada".to_vec()];
        assert_eq!(
            section(MULTI, &e, &[], Spec::Fields(&names, false)).unwrap(),
            b"Subject: hola\r\n\r\n"
        );
    }

    #[test]
    fn envelope_addresses_and_groups() {
        let raw = b"Date: Mon, 7 Dec 2026 10:00:00 +0000\r\nFrom: \"Jes\\\"us\" <sofia@correo.test>\r\nTo: ana@otro.test (Ana), Equipo: a@x.test, b@y.test;\r\nCc: undisclosed-recipients:;\r\nSubject: =?utf-8?q?hola?=\r\nMessage-ID: <1@x>\r\n\r\n";
        assert_eq!(
            env(raw),
            "(\"Mon, 7 Dec 2026 10:00:00 +0000\" \"=?utf-8?q?hola?=\" ((\"Jes\\\"us\" NIL \"sofia\" \"correo.test\")) ((\"Jes\\\"us\" NIL \"sofia\" \"correo.test\")) ((\"Jes\\\"us\" NIL \"sofia\" \"correo.test\")) ((NIL NIL \"ana\" \"otro.test\")(NIL NIL \"Equipo\" NIL)(NIL NIL \"a\" \"x.test\")(NIL NIL \"b\" \"y.test\")(NIL NIL NIL NIL)) ((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL)) NIL NIL \"<1@x>\")"
        );
    }

    #[test]
    fn no_blank_line_and_lf_only() {
        let raw = b"Subject: solo cabecera\r\n";
        let e = parse(raw);
        assert_eq!(e.body.len(), 0);
        assert_eq!(section(raw, &e, &[], Spec::Header).unwrap(), raw);
        let raw = b"Subject: x\n\ncuerpo\n";
        let e = parse(raw);
        assert_eq!(section(raw, &e, &[], Spec::Text).unwrap(), b"cuerpo\n");
    }

    #[test]
    fn hostile_nesting_is_bounded() {
        let mut raw = Vec::new();
        for i in 0..200 {
            raw.extend_from_slice(
                format!("Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n")
                    .as_bytes(),
            );
        }
        let e = parse(&raw);
        let mut depth = 0;
        let mut cur = &e;
        while let Some(c) = cur.children.first() {
            depth += 1;
            cur = c;
        }
        assert!(depth <= MAX_DEPTH + 1);
        let mut o = vec![];
        bodystructure(&raw, &e, true, &mut o);
    }

    #[test]
    fn stray_closing_parenthesis_does_not_hang() {
        // Hallado por fuzzing: un `)` fuera de comentario dejaba el analizador de direcciones en un bucle sin fin.
        let raw = include_bytes!("../tests/data/fuzz-oom-cc.bin");
        let e = parse(raw);
        let mut out = vec![];
        envelope(raw, e.header.clone(), &mut out);
        assert!(out.len() < 4096);
        assert_eq!(tokenize(b"a ) b").len(), 2);
    }
}
