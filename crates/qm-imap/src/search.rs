//! `SEARCH` (RFC 3501 §6.4.4). Las claves de texto comparan sin distinguir mayúsculas, sobre el texto decodificado
//! (palabras codificadas, base64, quoted-printable) y también sobre los bytes crudos.
//!
//! Las claves de texto se contestan con el índice (`fts`) cuando se puede; si no, se lee y analiza cada mensaje. Las
//! dos vías dan el mismo resultado (hay una prueba que lo compara).
use crate::fts::{self, Field};
use crate::mime;
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, TimeZone, Utc};
use imap_codec::imap_types::search::SearchKey;
use imap_codec::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use qm_types::{Flag, FlagSet};
use std::collections::HashMap;

/// Lo que se sabe de un mensaje al buscar (el cuerpo, ya analizado, va aparte y solo si alguna clave lo necesita).
pub struct Item<'a> {
    pub seq: u32,
    pub uid: u32,
    pub flags: &'a FlagSet,
    pub recent: bool,
    pub size: u64,
    pub internal_date: i64,
}

pub fn needs_body(k: &SearchKey) -> bool {
    use SearchKey::*;
    match k {
        And(v) => v.as_ref().iter().any(needs_body),
        Not(k) => needs_body(k),
        Or(a, b) => needs_body(a) || needs_body(b),
        Bcc(_) | Body(_) | Cc(_) | From(_) | Header(..) | Subject(_) | Text(_) | To(_)
        | SentBefore(_) | SentOn(_) | SentSince(_) => true,
        _ => false,
    }
}

/// ¿Está `n` en el conjunto? `max` es el valor de `*`.
pub fn in_set(set: &SequenceSet, n: u32, max: u32) -> bool {
    let v = |x: &SeqOrUid| match x {
        SeqOrUid::Value(v) => v.get(),
        SeqOrUid::Asterisk => max,
    };
    set.0.as_ref().iter().any(|s| match s {
        Sequence::Single(x) => v(x) == n,
        Sequence::Range(a, b) => {
            let (a, b) = (v(a), v(b));
            (a.min(b)..=a.max(b)).contains(&n)
        }
    })
}

fn lower(s: &[u8]) -> String {
    String::from_utf8_lossy(s).to_lowercase()
}

/// Texto decodificado del mensaje, una vez por mensaje.
pub struct Parsed {
    headers_raw: Vec<(String, Vec<u8>)>,
    decoded_headers: Vec<(String, String)>,
    body_text: String,
    raw_lower_header: String,
    raw_lower_body: String,
}

impl Parsed {
    pub fn new(raw: &[u8]) -> Parsed {
        let e = mime::parse(raw);
        let f = mime::fields(raw, e.header.clone());
        let msg = mail_parser::MessageParser::default().parse(raw);
        let mut decoded_headers = vec![];
        let mut body_text = String::new();
        if let Some(m) = &msg {
            if let Some(v) = m.subject() {
                decoded_headers.push(("subject".to_string(), v.to_lowercase()));
            }
            for (name, list) in [
                ("from", m.from()),
                ("to", m.to()),
                ("cc", m.cc()),
                ("bcc", m.bcc()),
            ] {
                if let Some(l) = list {
                    let v: Vec<String> = l
                        .mailboxes()
                        .map(|x| {
                            format!("{} <{}>", x.name().unwrap_or(""), x.address().unwrap_or(""))
                        })
                        .collect();
                    decoded_headers.push((name.to_string(), v.join(", ").to_lowercase()));
                }
            }
            for i in 0..64 {
                let Some(t) = m.body_text(i) else { break };
                body_text.push_str(&t.to_lowercase());
                body_text.push('\n');
            }
        }
        Parsed {
            headers_raw: f
                .into_iter()
                .map(|(n, v, _)| (n.to_ascii_lowercase(), v))
                .collect(),
            decoded_headers,
            body_text,
            raw_lower_header: lower(&raw[e.header.clone()]),
            raw_lower_body: lower(&raw[e.body.clone()]),
        }
    }

    /// Valores crudos (en minúsculas) de un campo.
    pub fn raw_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = String> + 'a {
        self.headers_raw
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| lower(v))
    }

    /// Valores decodificados (en minúsculas) de un campo.
    pub fn decoded_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.decoded_headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn decoded_all(&self) -> impl Iterator<Item = &str> {
        self.decoded_headers.iter().map(|(_, v)| v.as_str())
    }

    pub fn raw_header(&self) -> &str {
        &self.raw_lower_header
    }

    pub fn raw_body(&self) -> &str {
        &self.raw_lower_body
    }

    pub fn body_text(&self) -> &str {
        &self.body_text
    }

    /// Día de la cabecera `Date`, en días desde el año 1.
    pub fn sent_day(&self) -> Option<i64> {
        self.sent_date().map(|d| d.num_days_from_ce() as i64)
    }

    /// ¿El campo contiene la aguja (en minúsculas)? Misma regla que SEARCH.
    pub fn has_text(&self, f: Field, needle: &str) -> bool {
        match f {
            Field::From => self.header_has("from", needle),
            Field::To => self.header_has("to", needle),
            Field::Cc => self.header_has("cc", needle),
            Field::Bcc => self.header_has("bcc", needle),
            Field::Subject => self.header_has("subject", needle),
            Field::Body => self.body_text.contains(needle) || self.raw_lower_body.contains(needle),
            Field::Text => {
                self.body_text.contains(needle)
                    || self.raw_lower_body.contains(needle)
                    || self.raw_lower_header.contains(needle)
                    || self.decoded_headers.iter().any(|(_, v)| v.contains(needle))
            }
        }
    }

    fn header_has(&self, name: &str, needle: &str) -> bool {
        let name = name.to_ascii_lowercase();
        let present = self.headers_raw.iter().any(|(n, _)| *n == name);
        if needle.is_empty() {
            return present;
        }
        self.headers_raw
            .iter()
            .any(|(n, v)| *n == name && lower(v).contains(needle))
            || self
                .decoded_headers
                .iter()
                .any(|(n, v)| *n == name && v.contains(needle))
    }

    fn sent_date(&self) -> Option<NaiveDate> {
        let v = self.headers_raw.iter().find(|(n, _)| n == "date")?;
        let s = String::from_utf8_lossy(&v.1);
        let s = s.trim();
        DateTime::parse_from_rfc2822(s)
            .ok()
            .or_else(|| DateTime::parse_from_rfc2822(s.split(" (").next().unwrap_or(s)).ok())
            .map(|d: DateTime<FixedOffset>| d.date_naive())
    }
}

fn internal_day(t: i64) -> NaiveDate {
    Utc.timestamp_opt(t, 0)
        .single()
        .unwrap_or_default()
        .date_naive()
}

fn imap_date(d: &imap_codec::imap_types::datetime::NaiveDate) -> NaiveDate {
    let n: &chrono::NaiveDate = d.as_ref();
    NaiveDate::from_ymd_opt(n.year(), n.month(), n.day()).unwrap_or_default()
}

pub struct Ctx {
    pub max_seq: u32,
    pub max_uid: u32,
    #[allow(dead_code)]
    pub now: i64,
}

/// De dónde salen las claves de texto de un mensaje.
pub enum Src<'a> {
    /// Mensaje leído y analizado.
    Parsed(&'a Parsed),
    /// Contestado por el índice: id del mensaje.
    Index(&'a Plan, i64),
    /// No se pudo leer.
    Missing,
}

fn node(k: &SearchKey) -> usize {
    k as *const SearchKey as usize
}

/// Aguja de texto de una clave, en minúsculas, y el campo que le toca en el índice.
fn text_key(k: &SearchKey) -> Option<(Field, String)> {
    use SearchKey::*;
    let (f, s) = match k {
        Bcc(s) => (Field::Bcc, s.as_ref()),
        Cc(s) => (Field::Cc, s.as_ref()),
        From(s) => (Field::From, s.as_ref()),
        To(s) => (Field::To, s.as_ref()),
        Subject(s) => (Field::Subject, s.as_ref()),
        Body(s) => (Field::Body, s.as_ref()),
        Text(s) => (Field::Text, s.as_ref()),
        Header(name, s) => (
            Field::header(&String::from_utf8_lossy(name.as_ref()))?,
            s.as_ref(),
        ),
        _ => return None,
    };
    Some((f, lower(s)))
}

/// Qué claves contesta el índice. `complete`: todas las que necesitan el cuerpo.
#[derive(Default)]
pub struct Plan {
    pub queries: Vec<(Field, String)>,
    nodes: Vec<usize>,
    pub want_sent: bool,
    pub complete: bool,
    hits: HashMap<usize, std::collections::HashSet<i64>>,
    sent: HashMap<i64, i64>,
    pub watermark: i64,
    unindexed: std::collections::HashSet<i64>,
}

impl Plan {
    pub fn new(k: &SearchKey) -> Plan {
        let mut p = Plan {
            complete: true,
            ..Plan::default()
        };
        p.walk(k);
        p
    }

    fn walk(&mut self, k: &SearchKey) {
        use SearchKey::*;
        match k {
            And(v) => v.as_ref().iter().for_each(|k| self.walk(k)),
            Not(k) => self.walk(k),
            Or(a, b) => {
                self.walk(a);
                self.walk(b);
            }
            SentBefore(_) | SentOn(_) | SentSince(_) => self.want_sent = true,
            _ if needs_body(k) => match text_key(k) {
                Some((f, n)) if fts::indexable(&n) => {
                    self.queries.push((f, n));
                    self.nodes.push(node(k));
                }
                _ => self.complete = false,
            },
            _ => {}
        }
    }

    /// Guarda lo que devolvió el índice.
    pub fn fill(&mut self, h: fts::Hits) {
        self.watermark = h.watermark;
        self.hits = self.nodes.iter().copied().zip(h.sets).collect();
        self.sent = h.sent.unwrap_or_default();
        self.unindexed = h.unindexed;
    }

    /// ¿Este mensaje se contesta sin leerlo?
    pub fn covers(&self, id: i64) -> bool {
        self.complete && id <= self.watermark && !self.unindexed.contains(&id)
    }
}

pub fn matches(k: &SearchKey, it: &Item, src: &Src, cx: &Ctx) -> bool {
    match src {
        Src::Index(plan, id) => {
            if let Some(set) = plan.hits.get(&node(k)) {
                return set.contains(id);
            }
            if let SearchKey::SentBefore(_) | SearchKey::SentOn(_) | SearchKey::SentSince(_) = k {
                let day = plan
                    .sent
                    .get(id)
                    .and_then(|d| NaiveDate::from_num_days_from_ce_opt(*d as i32));
                return sent_match(k, day);
            }
        }
        Src::Parsed(p) => {
            if let SearchKey::SentBefore(_) | SearchKey::SentOn(_) | SearchKey::SentSince(_) = k {
                return sent_match(k, p.sent_date());
            }
        }
        Src::Missing => {}
    }
    matches_inner(k, it, src, cx)
}

fn sent_match(k: &SearchKey, day: Option<NaiveDate>) -> bool {
    match k {
        SearchKey::SentBefore(d) => day.is_some_and(|x| x < imap_date(d)),
        SearchKey::SentOn(d) => day.is_some_and(|x| x == imap_date(d)),
        SearchKey::SentSince(d) => day.is_some_and(|x| x >= imap_date(d)),
        _ => false,
    }
}

fn matches_inner(k: &SearchKey, it: &Item, src: &Src, cx: &Ctx) -> bool {
    let p = match src {
        Src::Parsed(p) => Some(*p),
        _ => None,
    };
    use SearchKey::*;
    let has = |f: Flag| it.flags.contains(&f);
    let text = |a: &[u8]| lower(a);
    match k {
        And(v) => v.as_ref().iter().all(|k| matches(k, it, src, cx)),
        SequenceSet(s) => in_set(s, it.seq, cx.max_seq),
        Uid(s) => in_set(s, it.uid, cx.max_uid),
        All => true,
        Answered => has(Flag::Answered),
        Unanswered => !has(Flag::Answered),
        Deleted => has(Flag::Deleted),
        Undeleted => !has(Flag::Deleted),
        Draft => has(Flag::Draft),
        Undraft => !has(Flag::Draft),
        Flagged => has(Flag::Flagged),
        Unflagged => !has(Flag::Flagged),
        Seen => has(Flag::Seen),
        Unseen => !has(Flag::Seen),
        Recent => it.recent,
        Old => !it.recent,
        New => it.recent && !has(Flag::Seen),
        Keyword(a) => Flag::parse(a.as_ref()).is_some_and(|f| it.flags.contains(&f)),
        Unkeyword(a) => !Flag::parse(a.as_ref()).is_some_and(|f| it.flags.contains(&f)),
        Larger(n) => it.size > *n as u64,
        Smaller(n) => it.size < *n as u64,
        Before(d) => internal_day(it.internal_date) < imap_date(d),
        On(d) => internal_day(it.internal_date) == imap_date(d),
        Since(d) => internal_day(it.internal_date) >= imap_date(d),
        Not(k) => !matches(k, it, src, cx),
        Or(a, b) => matches(a, it, src, cx) || matches(b, it, src, cx),
        Header(name, s) => p.is_some_and(|p| {
            p.header_has(&String::from_utf8_lossy(name.as_ref()), &text(s.as_ref()))
        }),
        Bcc(_) | Cc(_) | From(_) | To(_) | Subject(_) | Body(_) | Text(_) => {
            let (f, n) = text_key(k).expect("clave de texto");
            p.is_some_and(|p| p.has_text(f, &n))
        }
        #[allow(unreachable_patterns)]
        _ => false,
    }
}
