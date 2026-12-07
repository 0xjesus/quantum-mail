//! Aviso de no entrega (DSN): multipart/report con message/delivery-status (RFC 3464) y las cabeceras del original
//! (text/rfc822-headers), nunca su cuerpo. Se envía con remitente nulo y `Auto-Submitted: auto-replied` (RFC 3834).
use qm_smtp::inbound::rfc5322_date;

pub(crate) struct Failed {
    pub rcpt: String,
    pub status: String,
    pub diagnostic: String,
}

/// Código extendido de una respuesta SMTP ("550 5.1.1 …" → "5.1.1"); si no trae, la clase básica.
pub(crate) fn status_of(response: &str) -> String {
    let mut it = response.split_whitespace();
    let code = it.next().unwrap_or("");
    if let Some(ext) = it.next() {
        let parts: Vec<&str> = ext.split('.').collect();
        if parts.len() == 3
            && matches!(parts[0], "2" | "4" | "5")
            && parts[1..]
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return ext.to_string();
        }
    }
    match code.as_bytes().first() {
        Some(b'5') => "5.0.0".into(),
        _ => "4.0.0".into(),
    }
}

fn original_headers(msg: &[u8]) -> &[u8] {
    let end = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(msg.len());
    &msg[..end.min(64 * 1024)]
}

fn subject(headers: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(headers);
    let mut lines = text.split("\r\n").peekable();
    while let Some(l) = lines.next() {
        if l.len() >= 8 && l[..8].eq_ignore_ascii_case("subject:") {
            let mut v = l[8..].trim().to_string();
            while let Some(n) = lines.peek().filter(|n| n.starts_with([' ', '\t'])) {
                v.push(' ');
                v.push_str(n.trim());
                lines.next();
            }
            return Some(v);
        }
    }
    None
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub(crate) fn build(
    hostname: &str,
    now: i64,
    arrival: i64,
    sender: &str,
    original: &[u8],
    failed: &[Failed],
    token: &str,
) -> Vec<u8> {
    let headers = original_headers(original);
    let subj = subject(headers).map(|s| clean(&s)).unwrap_or_default();
    let boundary = format!("=_qm_{token}");
    let mut m = String::new();
    m.push_str(&format!(
        "From: Sistema de correo <MAILER-DAEMON@{hostname}>\r\n"
    ));
    m.push_str(&format!("To: <{sender}>\r\n"));
    m.push_str(&format!("Subject: No se pudo entregar: {subj}\r\n"));
    m.push_str(&format!("Date: {}\r\n", rfc5322_date(now)));
    m.push_str(&format!("Message-ID: <dsn.{token}@{hostname}>\r\n"));
    m.push_str("Auto-Submitted: auto-replied\r\n");
    m.push_str("MIME-Version: 1.0\r\n");
    m.push_str(&format!(
        "Content-Type: multipart/report; report-type=delivery-status;\r\n\tboundary=\"{boundary}\"\r\n\r\n"
    ));
    m.push_str(&format!("--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"));
    m.push_str("Este es un aviso automático de ");
    m.push_str(hostname);
    m.push_str(".\r\n\r\nTu mensaje no se pudo entregar a:\r\n\r\n");
    for f in failed {
        m.push_str(&format!("  {}\r\n    {}\r\n", f.rcpt, clean(&f.diagnostic)));
    }
    m.push_str("\r\nNo se volverá a intentar. Abajo van los detalles técnicos y las cabeceras del mensaje original.\r\n\r\n");
    m.push_str(&format!(
        "--{boundary}\r\nContent-Type: message/delivery-status\r\n\r\n"
    ));
    m.push_str(&format!(
        "Reporting-MTA: dns; {hostname}\r\nArrival-Date: {}\r\n",
        rfc5322_date(arrival)
    ));
    for f in failed {
        m.push_str(&format!(
            "\r\nFinal-Recipient: rfc822; {}\r\nAction: failed\r\nStatus: {}\r\nDiagnostic-Code: smtp; {}\r\nLast-Attempt-Date: {}\r\n",
            f.rcpt,
            f.status,
            clean(&f.diagnostic),
            rfc5322_date(now)
        ));
    }
    m.push_str(&format!(
        "\r\n--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n"
    ));
    let mut out = m.into_bytes();
    out.extend_from_slice(headers);
    if !headers.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes() {
        assert_eq!(status_of("550 5.1.1 no existe"), "5.1.1");
        assert_eq!(status_of("451 4.3.0 luego"), "4.3.0");
        assert_eq!(status_of("554 rechazado"), "5.0.0");
        assert_eq!(status_of("421 servicio no disponible"), "4.0.0");
        assert_eq!(status_of("conexión rechazada"), "4.0.0");
        assert_eq!(status_of("550 5.x.1 raro"), "5.0.0");
    }

    #[test]
    fn subject_is_unfolded() {
        assert_eq!(
            subject(b"From: a\r\nSubject: uno\r\n\tdos\r\nTo: b\r\n\r\n").as_deref(),
            Some("uno dos")
        );
    }
}
