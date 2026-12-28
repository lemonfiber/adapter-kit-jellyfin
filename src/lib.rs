//! What lemonfiber's Jellyfin and Emby adapters share: the client of a server of their
//! API family, and `media.serve` and `identity.source` as both answer them alike. Each
//! server is told apart by its [`client::Dialect`], which its adapter hands the kit.

pub mod client;
pub mod credential;
pub mod item;
pub mod library;
pub mod opening;
pub mod playing;
pub mod recounting;
mod sessions;

#[cfg(test)]
mod testing;
