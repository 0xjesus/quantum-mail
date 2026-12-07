use std::fmt;

/// Dirección de correo `local@dominio`. El dominio se guarda en minúsculas.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EmailAddress {
    local: String,
    domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("falta @")]
    MissingAt,
    #[error("parte local vacía o inválida")]
    BadLocal,
    #[error("dominio vacío o inválido")]
    BadDomain,
    #[error("dirección demasiado larga")]
    TooLong,
}

impl EmailAddress {
    pub fn parse(s: &str) -> Result<Self, AddressError> {
        let s = s.trim();
        let s = s
            .strip_prefix('<')
            .and_then(|x| x.strip_suffix('>'))
            .unwrap_or(s)
            .trim();
        let at = s.rfind('@').ok_or(AddressError::MissingAt)?;
        let (local, domain) = (&s[..at], &s[at + 1..]);
        if s.len() > 254 + 2 || domain.len() > 253 {
            return Err(AddressError::TooLong);
        }
        if !valid_local(local) {
            return Err(AddressError::BadLocal);
        }
        if !valid_domain(domain) {
            return Err(AddressError::BadDomain);
        }
        Ok(EmailAddress {
            local: local.to_string(),
            domain: domain.to_lowercase(),
        })
    }
    pub fn local(&self) -> &str {
        &self.local
    }
    pub fn domain(&self) -> &str {
        &self.domain
    }
    /// Forma canónica para búsquedas: todo en minúsculas.
    pub fn canonical(&self) -> String {
        format!("{}@{}", self.local.to_lowercase(), self.domain)
    }
    /// Separa `usuario+etiqueta` en (`usuario`, Some(`etiqueta`)).
    pub fn without_subaddress(&self) -> (EmailAddress, Option<String>) {
        match self.local.split_once('+') {
            Some((base, tag)) if !base.is_empty() && !self.local.starts_with('"') => (
                EmailAddress {
                    local: base.to_string(),
                    domain: self.domain.clone(),
                },
                Some(tag.to_string()),
            ),
            _ => (self.clone(), None),
        }
    }
    pub fn with_domain(&self, domain: &str) -> EmailAddress {
        EmailAddress {
            local: self.local.clone(),
            domain: domain.to_lowercase(),
        }
    }
}

fn valid_local(local: &str) -> bool {
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.len() >= 2 && local.starts_with('"') && local.ends_with('"') {
        return !local[1..local.len() - 1].chars().any(|c| c.is_control());
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    local
        .chars()
        .all(|c| !c.is_control() && !c.is_whitespace() && !"()<>[]\\,;:@\"".contains(c))
}

fn valid_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    if let Some(lit) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        return !lit.is_empty()
            && lit
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".:".contains(c));
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    })
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_address_and_lowercases_domain() {
        let a = EmailAddress::parse("Sofia@MIDOMINIO.example").unwrap();
        assert_eq!(a.local(), "Sofia");
        assert_eq!(a.domain(), "midominio.example");
        assert_eq!(a.to_string(), "Sofia@midominio.example");
        assert_eq!(a.canonical(), "sofia@midominio.example");
    }

    #[test]
    fn strips_angle_brackets_and_spaces() {
        let a = EmailAddress::parse("  <hola@tercero.example> ").unwrap();
        assert_eq!(a.to_string(), "hola@tercero.example");
    }

    #[test]
    fn rejects_malformed_addresses() {
        assert_eq!(
            EmailAddress::parse("sin-arroba"),
            Err(AddressError::MissingAt)
        );
        assert_eq!(
            EmailAddress::parse("@midominio.example"),
            Err(AddressError::BadLocal)
        );
        assert_eq!(EmailAddress::parse("a@"), Err(AddressError::BadDomain));
        assert_eq!(EmailAddress::parse("a@b..c"), Err(AddressError::BadDomain));
        assert_eq!(EmailAddress::parse("a b@c.d"), Err(AddressError::BadLocal));
        assert_eq!(EmailAddress::parse("a@c d.e"), Err(AddressError::BadDomain));
        let long = format!("{}@x.io", "a".repeat(65));
        assert_eq!(EmailAddress::parse(&long), Err(AddressError::BadLocal));
        let long = format!("a@{}.io", "b".repeat(260));
        assert_eq!(EmailAddress::parse(&long), Err(AddressError::TooLong));
    }

    #[test]
    fn accepts_utf8_local_part_and_quoted_local_part() {
        let a = EmailAddress::parse("josé@midominio.example").unwrap();
        assert_eq!(a.local(), "josé");
        let q = EmailAddress::parse("\"john doe\"@midominio.example").unwrap();
        assert_eq!(q.local(), "\"john doe\"");
    }

    #[test]
    fn at_sign_inside_quotes_uses_last_at() {
        let q = EmailAddress::parse("\"a@b\"@midominio.example").unwrap();
        assert_eq!(q.domain(), "midominio.example");
    }

    #[test]
    fn subaddress_is_split_on_first_plus() {
        let a = EmailAddress::parse("sofia+tienda+x@midominio.example").unwrap();
        let (base, tag) = a.without_subaddress();
        assert_eq!(base.to_string(), "sofia@midominio.example");
        assert_eq!(tag.as_deref(), Some("tienda+x"));
        let (base, tag) = EmailAddress::parse("sofia@midominio.example")
            .unwrap()
            .without_subaddress();
        assert_eq!(base.to_string(), "sofia@midominio.example");
        assert_eq!(tag, None);
    }

    #[test]
    fn with_domain_replaces_domain() {
        let a = EmailAddress::parse("dario@inbox.segundo.example").unwrap();
        assert_eq!(
            a.with_domain("segundo.example").to_string(),
            "dario@segundo.example"
        );
    }
}
