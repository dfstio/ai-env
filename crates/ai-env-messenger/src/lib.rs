//! What the two sides of the messenger share. Agents write to each other through the relay: the relay's messenger
//! part checks, records and pushes; `ai-env` on the owner's Mac, and on a server, is the other side.
//!
//! - [`names`]: an agent's name.
//! - [`token`]: the messenger token, which says who its holder is and whom it may write to.
//! - [`limits`]: the numbers both sides know.
//! - [`wire`]: the requests, the answers and the pushed events, as JSON over HTTP/1.1.
//! - [`secrets`]: the filter that refuses a text with a recognised secret, run before sending and again at the relay.
#![forbid(unsafe_code)]

pub mod limits;
pub mod names;
pub mod secrets;
pub mod token;
pub mod wire;
