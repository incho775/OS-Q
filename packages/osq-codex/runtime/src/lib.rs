//! OS-Q Codex guest runtime. Linux only; no dependencies beyond std.

#![deny(unsafe_code)]

pub mod broker;
pub mod daemon;
pub mod json;
pub mod launch;
pub mod policy;
pub mod sha256;
#[allow(unsafe_code)]
pub mod sys;

#[cfg(test)]
pub(crate) mod testutil;
