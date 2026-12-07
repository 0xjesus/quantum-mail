//! Arma mensajes RFC 5322 con MIME: texto (y HTML opcional) en UTF-8 y adjuntos, todo en base64 para que viaje
//! intacto por cualquier relevo. Asunto y nombres no ASCII van como palabras codificadas (RFC 2047).
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct Draft {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub text: String,
    pub html: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub attachments: Vec<Attachment>,
    pub message_id: String,
    pub date: String,
    /// `Bcc` solo se escribe en el borrador guardado; al enviar se quita del mensaje.
    pub keep_bcc: bool,
}

/// Palabra codificada si hace falta (una por cada 45 bytes para no pasar de 76 columnas).
pub fn encode_word(s: &str) -> String {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return s.to_string();
    }
    let mut out = vec![];
    let mut chunk = String::new();
    for c in s.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            out.push(format!("=?UTF-8?B?{}?=", B64.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        out.push(format!("=?UTF-8?B?{}?=", B64.encode(&chunk)));
    }
    out.join("\r\n ")
}

fn wrap64(data: &[u8]) -> String {
    let b = B64.encode(data);
    let mut out = String::with_capacity(b.len() + b.len() / 76 * 2 + 2);
    for line in b.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).expect("ascii"));
        out.push_str("\r\n");
    }
    out
}

/// `Nombre <dir>` → nombre codificado; una dirección suelta va tal cual.
fn address(a: &str) -> String {
    let a = a.trim();
    match a.rsplit_once('<') {
        Some((name, rest)) if !name.trim().is_empty() => {
            let name = name.trim().trim_matches('"');
            let enc = encode_word(name);
            if enc == name {
                format!("\"{}\" <{rest}", name.replace('"', ""))
            } else {
                format!("{enc} <{rest}")
            }
        }
        _ => a.to_string(),
    }
}

fn list(v: &[String]) -> String {
    v.iter()
        .map(|a| address(a))
        .collect::<Vec<_>>()
        .join(",\r\n ")
}

/// Una cabecera no puede traer saltos de línea (inyección de cabeceras): cada racha se vuelve un espacio.
fn safe(s: &str) -> String {
    s.split(['\r', '\n'])
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn boundary(tag: &str, id: &str) -> String {
    format!(
        "=_qm_{tag}_{}",
        id.trim_matches(['<', '>']).replace(['@', '.'], "_")
    )
}

impl Draft {
    pub fn build(&self) -> Vec<u8> {
        let mut h = String::new();
        h.push_str(&format!("From: {}\r\n", address(&safe(&self.from))));
        if !self.to.is_empty() {
            h.push_str(&format!(
                "To: {}\r\n",
                list(&self.to.iter().map(|x| safe(x)).collect::<Vec<_>>())
            ));
        }
        if !self.cc.is_empty() {
            h.push_str(&format!(
                "Cc: {}\r\n",
                list(&self.cc.iter().map(|x| safe(x)).collect::<Vec<_>>())
            ));
        }
        if self.keep_bcc && !self.bcc.is_empty() {
            h.push_str(&format!(
                "Bcc: {}\r\n",
                list(&self.bcc.iter().map(|x| safe(x)).collect::<Vec<_>>())
            ));
        }
        h.push_str(&format!(
            "Subject: {}\r\n",
            encode_word(&safe(&self.subject))
        ));
        h.push_str(&format!("Date: {}\r\n", self.date));
        h.push_str(&format!("Message-ID: {}\r\n", self.message_id));
        if let Some(r) = &self.in_reply_to {
            h.push_str(&format!("In-Reply-To: {}\r\n", safe(r)));
        }
        if !self.references.is_empty() {
            h.push_str(&format!(
                "References: {}\r\n",
                self.references
                    .iter()
                    .map(|x| safe(x))
                    .collect::<Vec<_>>()
                    .join("\r\n ")
            ));
        }
        h.push_str("MIME-Version: 1.0\r\n");
        let text_part = |ct: &str, body: &str| {
            format!(
                "Content-Type: {ct}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
                wrap64(body.as_bytes())
            )
        };
        let body_part = match &self.html {
            None => text_part("text/plain", &self.text),
            Some(html) => {
                let b = boundary("alt", &self.message_id);
                format!(
                    "Content-Type: multipart/alternative; boundary=\"{b}\"\r\n\r\n--{b}\r\n{}--{b}\r\n{}--{b}--\r\n",
                    text_part("text/plain", &self.text),
                    text_part("text/html", html)
                )
            }
        };
        let mut out = h;
        if self.attachments.is_empty() {
            out.push_str(&body_part);
        } else {
            let b = boundary("mix", &self.message_id);
            out.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"{b}\"\r\n\r\nEste es un mensaje MIME.\r\n--{b}\r\n{body_part}"
            ));
            for a in &self.attachments {
                let name = encode_word(&safe(&a.filename)).replace('"', "");
                out.push_str(&format!(
                    "--{b}\r\nContent-Type: {}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
                    safe(&a.content_type),
                    wrap64(&a.data)
                ));
            }
            out.push_str(&format!("--{b}--\r\n"));
        }
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_message_that_parses_back() {
        let d = Draft {
            from: "Sofía <sofia@correo.test>".into(),
            to: vec!["ana@x.test".into(), "Beto Pérez <beto@x.test>".into()],
            bcc: vec!["oculto@x.test".into()],
            subject: "Reunión del año ñandú\r\nX-Inyectada: sí".into(),
            text: "Hola,\nva el archivo.".into(),
            html: Some("<p>Hola</p>".into()),
            attachments: vec![Attachment {
                filename: "reporte año.pdf".into(),
                content_type: "application/pdf".into(),
                data: vec![0, 1, 2, 255],
            }],
            message_id: "<abc@correo.test>".into(),
            date: "Mon, 7 Dec 2026 12:00:00 +0000".into(),
            references: vec!["<r1@x>".into()],
            in_reply_to: Some("<r1@x>".into()),
            ..Default::default()
        };
        let raw = d.build();
        let m = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert_eq!(m.subject(), Some("Reunión del año ñandú X-Inyectada: sí"));
        assert_eq!(m.from().unwrap().first().unwrap().name(), Some("Sofía"));
        assert_eq!(m.to().unwrap().mailboxes().count(), 2);
        assert!(m.bcc().is_none(), "Bcc no viaja");
        assert_eq!(m.body_text(0).unwrap().trim_end(), "Hola,\nva el archivo.");
        assert_eq!(m.body_html(0).unwrap().trim_end(), "<p>Hola</p>");
        let a = m.attachments().next().unwrap();
        assert_eq!(a.attachment_name(), Some("reporte año.pdf"));
        assert_eq!(a.decoded().as_ref(), &[0, 1, 2, 255]);
        assert_eq!(m.in_reply_to().unwrap().first(), Some("r1@x"));
        assert!(!String::from_utf8_lossy(&raw).contains("\nX-Inyectada"));
    }
}
