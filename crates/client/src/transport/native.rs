use super::{Error, JSON, Request, Response, TIMEOUT_MS, Transport, Url};
use reqwest::header::{ACCEPT, CONTENT_TYPE, ORIGIN};
use std::time::Duration;

#[derive(Clone)]
pub(crate) struct Client(reqwest::Client);

impl Transport for Client {
    fn new() -> Result<Self, Error> {
        reqwest::Client::builder()
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(TIMEOUT_MS.into()))
            .build()
            .map(Self)
            .map_err(transport_error)
    }

    async fn send(&self, url: Url, request: Request) -> Result<Response, Error> {
        // Better Auth validates Origin on cookie-authenticated writes. Never include
        // the auth mount's path in the origin or manufacture an Authorization header.
        let origin = url.origin().ascii_serialization();
        let builder = match request {
            Request::Get => self.0.get(url),
            Request::Post(body) => self.0.post(url).header(CONTENT_TYPE, JSON).body(body),
        };
        let response = builder
            .header(ACCEPT, JSON)
            .header(ORIGIN, origin)
            .send()
            .await
            .map_err(transport_error)?;
        Ok(Response {
            status: response.status().as_u16(),
            body: response.bytes().await.map_err(transport_error)?.to_vec(),
        })
    }
}

fn transport_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Transport(Box::new(error.without_url()))
    }
}
