//! Drives the SOS store directly and checks its bounds and the
//! store-and-forward order against a shadow model after every step. The
//! driver lives in `src/sos_store.rs`.
#![no_main]

use bonghwa_core_fuzz::sos_store::{StoreInput, run_store};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: StoreInput| {
    run_store(&input);
});
