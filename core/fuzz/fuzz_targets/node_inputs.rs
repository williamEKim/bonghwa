//! Drives one node with an arbitrary sequence of link events, raw PDUs,
//! validly signed frames with arbitrary fields, application commands, and
//! time steps (including backward jumps). Checks: no panic, and every
//! bounded structure stays within its configured bound after every step.
//! The driver lives in `src/lib.rs`.
#![no_main]

use bonghwa_core_fuzz::{Op, run};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|ops: Vec<Op>| {
    run(&ops);
});
