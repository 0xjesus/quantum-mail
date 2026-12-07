use std::fmt;

/// Bandera IMAP de un mensaje.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Flag {
    Seen,
    Answered,
    Flagged,
    Deleted,
    Draft,
    Keyword(String),
}

impl Flag {
    pub fn parse(s: &str) -> Option<Flag> {
        if let Some(sys) = s.strip_prefix('\\') {
            return match sys.to_ascii_lowercase().as_str() {
                "seen" => Some(Flag::Seen),
                "answered" => Some(Flag::Answered),
                "flagged" => Some(Flag::Flagged),
                "deleted" => Some(Flag::Deleted),
                "draft" => Some(Flag::Draft),
                _ => None,
            };
        }
        // atom de IMAP: sin espacios, controles ni especiales.
        if s.is_empty()
            || s.chars()
                .any(|c| c.is_control() || c == ' ' || "(){%*\"\\]".contains(c) || !c.is_ascii())
        {
            return None;
        }
        Some(Flag::Keyword(s.to_string()))
    }
}

impl fmt::Display for Flag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Flag::Seen => f.write_str("\\Seen"),
            Flag::Answered => f.write_str("\\Answered"),
            Flag::Flagged => f.write_str("\\Flagged"),
            Flag::Deleted => f.write_str("\\Deleted"),
            Flag::Draft => f.write_str("\\Draft"),
            Flag::Keyword(k) => f.write_str(k),
        }
    }
}

/// Conjunto ordenado y sin repetidos de banderas.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct FlagSet(Vec<Flag>);

impl FlagSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_flags<I: IntoIterator<Item = Flag>>(it: I) -> Self {
        let mut v: Vec<Flag> = it.into_iter().collect();
        v.sort();
        v.dedup();
        FlagSet(v)
    }
    /// Lee la forma guardada: banderas separadas por espacios. Ignora lo inválido.
    pub fn parse(s: &str) -> Self {
        Self::from_flags(s.split_ascii_whitespace().filter_map(Flag::parse))
    }
    pub fn contains(&self, f: &Flag) -> bool {
        self.0.contains(f)
    }
    pub fn insert(&mut self, f: Flag) -> bool {
        match self.0.binary_search(&f) {
            Ok(_) => false,
            Err(i) => {
                self.0.insert(i, f);
                true
            }
        }
    }
    pub fn remove(&mut self, f: &Flag) -> bool {
        match self.0.binary_search(f) {
            Ok(i) => {
                self.0.remove(i);
                true
            }
            Err(_) => false,
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &Flag> {
        self.0.iter()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for FlagSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, fl) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            fl.fmt(f)?;
        }
        Ok(())
    }
}

impl serde::Serialize for FlagSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for FlagSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(FlagSet::parse(&s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_flags_parse_case_insensitively() {
        assert_eq!(Flag::parse("\\SEEN"), Some(Flag::Seen));
        assert_eq!(Flag::parse("\\answered"), Some(Flag::Answered));
        assert_eq!(Flag::parse("\\Flagged"), Some(Flag::Flagged));
        assert_eq!(Flag::parse("\\Deleted"), Some(Flag::Deleted));
        assert_eq!(Flag::parse("\\Draft"), Some(Flag::Draft));
        assert_eq!(Flag::parse("$Junk"), Some(Flag::Keyword("$Junk".into())));
        assert_eq!(Flag::parse("\\Recent"), None);
        assert_eq!(Flag::parse("\\Otra"), None);
        assert_eq!(Flag::parse(""), None);
        assert_eq!(Flag::parse("a b"), None);
    }

    #[test]
    fn flagset_is_sorted_deduplicated_and_round_trips() {
        let fs = FlagSet::parse("\\Seen work \\Flagged \\seen work");
        assert_eq!(fs.len(), 3);
        assert_eq!(fs.to_string(), "\\Seen \\Flagged work");
        assert_eq!(FlagSet::parse(&fs.to_string()), fs);
        assert_eq!(FlagSet::parse("").to_string(), "");
    }

    #[test]
    fn insert_and_remove_report_changes() {
        let mut fs = FlagSet::new();
        assert!(fs.insert(Flag::Seen));
        assert!(!fs.insert(Flag::Seen));
        assert!(fs.contains(&Flag::Seen));
        assert!(fs.remove(&Flag::Seen));
        assert!(!fs.remove(&Flag::Seen));
        assert!(fs.is_empty());
    }

    #[test]
    fn serde_uses_string_form() {
        let fs = FlagSet::from_flags([Flag::Draft, Flag::Seen]);
        let j = serde_json::to_string(&fs).unwrap();
        assert_eq!(j, "\"\\\\Seen \\\\Draft\"");
        let back: FlagSet = serde_json::from_str(&j).unwrap();
        assert_eq!(back, fs);
    }
}
