// matrix-sdk futures are deep enough to exceed the default limit when proving them Send.
#![recursion_limit = "256"]
mod capabilities;
mod encrypted;
mod env;
mod harness;
mod river_smoke;
mod rooms;
mod radica;
mod dms;
mod policy;
mod river_admin;
#[cfg(feature = "e2e-network")]
mod network;
