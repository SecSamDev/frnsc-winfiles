#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = frnsc_winfiles::recyclebin::read_i_file(data);
});
