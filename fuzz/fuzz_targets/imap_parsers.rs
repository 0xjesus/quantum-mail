#![no_main]
//! Analizadores IMAP con bytes arbitrarios (MIME, sobre, secciones, búsqueda, UTF-7, ESEARCH y LIST-EXTENDED): sin
//! pánicos, y el UTF-7 modificado siempre vuelve igual.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    qm_imap::fuzz_parsers(input);
});
