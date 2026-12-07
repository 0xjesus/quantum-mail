//! Servidor IMAP (IMAP4rev1, RFC 3501, con IDLE, UIDPLUS, MOVE, SPECIAL-USE, NAMESPACE, LITERAL+, SASL-IR, ENABLE,
//! UNSELECT, CHILDREN, ID, ESEARCH, LIST-EXTENDED y APPENDLIMIT).
#![forbid(unsafe_code)]
mod ext;
pub mod fts;
pub mod mime;
pub mod search;
mod selected;
pub mod server;
pub mod session;
pub mod utf7;
pub mod wire;

/// Analizadores con bytes arbitrarios, para fuzzing: MIME (estructura, sobre, secciones), búsqueda, UTF-7 y las
/// extensiones que se leen a mano.
#[doc(hidden)]
pub fn fuzz_parsers(raw: &[u8]) {
    let e = mime::parse(raw);
    let mut out = Vec::new();
    mime::bodystructure(raw, &e, true, &mut out);
    mime::envelope(raw, e.header.clone(), &mut out);
    for part in [&[][..], &[1][..], &[1, 2][..], &[2, 1, 3][..]] {
        for spec in [
            mime::Spec::Whole,
            mime::Spec::Header,
            mime::Spec::Text,
            mime::Spec::Mime,
        ] {
            let _ = mime::section(raw, &e, part, spec);
        }
    }
    let _ = search::Parsed::new(raw);
    if let Ok(s) = std::str::from_utf8(raw) {
        let _ = utf7::decode(s);
        let enc = utf7::encode(s);
        assert_eq!(
            utf7::decode(&enc).as_deref(),
            Some(s),
            "UTF-7 no vuelve igual"
        );
    }
    let _ = ext::search_return(raw);
    let _ = ext::list_extended(raw);
}

pub use server::{ImapListenOptions, serve};
pub use session::{Imap, ImapConfig, Session};
