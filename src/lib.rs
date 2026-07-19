//! verdict — behavioral verdict layer for AI coding agent skills and trajectories.
//!
//! Core idea: a single `CapabilityContract` (declared vs actual capabilities)
//! shared by two enforcement points — install-time skill scanning (P1) and
//! runtime trajectory auditing (P2). See SPEC.md.

pub mod contract;
pub mod scan;
