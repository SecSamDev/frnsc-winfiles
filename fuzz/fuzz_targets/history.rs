#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limit = data.len() + 2;
    let n = frnsc_winfiles::psreadline::HistoryReader::new(data)
        .take(limit)
        .count();
    assert!(n < limit, "the reader did not end");
});
