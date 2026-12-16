use super::{Error, JSON, Request, Response, TIMEOUT_MS, Transport, Url};
use js_sys::{Array, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortController, AbortSignal, Headers, RequestCache, RequestCredentials, RequestInit,
    RequestRedirect,
};

#[derive(Clone)]
pub(crate) struct Client;

// Dropping a JsFuture alone leaves its Fetch running, including cookie mutations.
struct AbortOnDrop(AbortController);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Transport for Client {
    fn new() -> Result<Self, Error> {
        Ok(Self)
    }

    async fn send(&self, url: Url, request: Request) -> Result<Response, Error> {
        let window = web_sys::window()
            .ok_or_else(|| Error::Transport("browser window unavailable".into()))?;
        let timeout = AbortSignal::timeout_with_u32(TIMEOUT_MS);
        let fetch_error = |_| {
            if timeout.aborted() {
                Error::Timeout
            } else {
                Error::Transport("browser Fetch failed".into())
            }
        };
        let cancel = AbortOnDrop(AbortController::new().map_err(fetch_error)?);
        let signal = AbortSignal::any(&Array::of2(&timeout, &cancel.0.signal()));
        let init = RequestInit::new();
        init.set_signal(Some(&signal));
        init.set_credentials(RequestCredentials::Include);
        init.set_cache(RequestCache::NoStore);
        init.set_redirect(RequestRedirect::Error);
        let headers = Headers::new().map_err(fetch_error)?;
        headers.set("Accept", JSON).map_err(fetch_error)?;
        if let Request::Post(body) = request {
            init.set_method("POST");
            init.set_body_opt_str(Some(&body));
            headers.set("Content-Type", JSON).map_err(fetch_error)?;
        }
        init.set_headers_headers(&headers);
        let response = JsFuture::from(window.fetch_with_str_and_init(url.as_str(), &init))
            .await
            .map_err(fetch_error)?
            .dyn_into::<web_sys::Response>()
            .map_err(fetch_error)?;
        let buffer = JsFuture::from(response.array_buffer().map_err(fetch_error)?)
            .await
            .map_err(fetch_error)?;
        Ok(Response {
            status: response.status(),
            body: Uint8Array::new(&buffer).to_vec(),
        })
    }
}
