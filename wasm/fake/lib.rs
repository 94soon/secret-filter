//! The interface between secret-filter-fake and `fake.ts`. Only `fake.ts` may
//! call it.
//!
//! Each function leaves JSON in the memory, which stays readable until the next
//! call: [`result_at`] and [`result_len`] tell where.
#![cfg(target_family = "wasm")]

use std::cell::RefCell;

use secret_filter_fake::{rules, shapes};

thread_local! {
    static RESULT: RefCell<String> = const { RefCell::new(String::new()) };
}

#[unsafe(no_mangle)]
extern "C" fn result_at() -> *const u8 {
    RESULT.with_borrow(|result| result.as_ptr())
}

#[unsafe(no_mangle)]
extern "C" fn result_len() -> usize {
    RESULT.with_borrow(String::len)
}

/// Lists the names of all rules and then those of all shapes.
#[unsafe(no_mangle)]
extern "C" fn names() {
    let names = [rules().collect(), shapes().collect::<Vec<_>>()];
    RESULT.set(serde_json::to_string(&names).expect("names are strings"));
}

/// Makes the fake for the name at this place of both lists together.
#[unsafe(no_mangle)]
extern "C" fn fake(index: usize, seed: u32) {
    let name = rules().chain(shapes()).nth(index).expect("fake.ts knows the names");
    let mut fake = secret_filter_fake::fake(name, seed);
    // A string of JavaScript counts UTF-16 code units.
    let units = |place| fake.text[..place].encode_utf16().count();
    (fake.start, fake.end) = (units(fake.start), units(fake.end));
    RESULT.set(serde_json::to_string(&fake).expect("a fake has no maps"));
}
