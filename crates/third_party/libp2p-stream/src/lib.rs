// Vendored from libp2p-stream 0.5.0-alpha (https://github.com/libp2p/rust-libp2p),
// MIT, Copyright Parity Technologies (UK) Ltd. and the rust-libp2p contributors;
// see LICENSE in this directory. Algod DAO modifications (issues #2762, #2816) are MIT
// too.
//
// SPDX-License-Identifier: MIT

#![doc = include_str!("../README.md")]
// Vendored upstream code: `libp2p_core::util::unreachable(Infallible)` trips
// `unreachable_code`, which a registry dependency gets capped but a path
// dependency does not (CI builds with `-D warnings`).
#![allow(unreachable_code)]

mod behaviour;
mod control;
mod handler;
mod shared;
mod upgrade;

pub use behaviour::{AlreadyRegistered, Behaviour};
pub use control::{Control, IncomingStreams, OpenStreamError};
pub use shared::Connection;
