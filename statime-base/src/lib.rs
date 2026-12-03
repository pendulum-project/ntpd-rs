//! Base types and traits for time management.
#![no_std]

use libm as _;

mod algorithm;
mod clock;
mod identifiers;
mod time_types;

pub use algorithm::*;
pub use clock::*;
pub use identifiers::*;
pub use time_types::*;

#[cfg(feature = "std")]
extern crate std;

#[cfg(not(feature = "std"))]
mod float_polyfill;
