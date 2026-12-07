#![no_main]
//! Analizador de comandos y lector de DATA con bytes arbitrarios: nunca entran en pánico y el lector
//! nunca guarda más que el máximo.
use libfuzzer_sys::fuzz_target;
use qm_smtp::command;
use qm_smtp::data::DataDecoder;

fuzz_target!(|input: &[u8]| {
    for line in input.split(|&b| b == b'\n') {
        let _ = command::parse(line);
    }
    let max = 4096;
    let mut d = DataDecoder::new(max);
    let mut used = 0;
    for chunk in input.chunks(7) {
        used += d.feed(chunk);
        if d.is_done() {
            break;
        }
    }
    assert!(used <= input.len());
    let exceeded = d.exceeded();
    let msg = d.into_message();
    assert!(msg.len() <= max || exceeded);
    if exceeded {
        assert!(msg.is_empty());
    }
});
