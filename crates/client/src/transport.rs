use crate::Error;
use url::Url;

#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(not(target_arch = "wasm32"))]
mod native;

#[cfg(target_arch = "wasm32")]
pub(super) use browser::Client;
#[cfg(not(target_arch = "wasm32"))]
pub(super) use native::Client;

const TIMEOUT_MS: u32 = 10_000;
const JSON: &str = "application/json";

pub(super) enum Request {
    Get,
    Post(String),
}

pub(super) struct Response {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
}

pub(super) trait Transport: Sized {
    fn new() -> Result<Self, Error>;
    async fn send(&self, url: Url, request: Request) -> Result<Response, Error>;
}
