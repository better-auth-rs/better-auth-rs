use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    fmt,
    marker::PhantomData,
    sync::Arc,
};

use axum::{
    Router,
    extract::{FromRef, Request},
    response::IntoResponse,
    routing::{MethodRouter, Route, delete, get, patch, post, put},
};
use better_auth_core::{AuthConfig, AuthRoute, AuthSchema, HttpMethod};
use tower::{Layer, Service};

use super::axum::create_plugin_handler;
use crate::BetterAuth;

/// Metadata describing one registered Better Auth HTTP route in an Axum router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxumRoute {
    core: bool,
    plugins: Vec<&'static str>,
    method: HttpMethod,
    path: String,
    operation_id: String,
}

impl AxumRoute {
    /// Plugin names (`AuthPlugin::name`) that declared this `(method, path)` route.
    ///
    /// Empty for routes that are only declared as built-in core endpoints.
    pub fn plugins(&self) -> &[&'static str] {
        &self.plugins
    }

    /// Returns `true` when this route is a built-in core endpoint
    /// (`/ok`, `/error`, `/__test/openapi.json`, `/update-user`).
    pub fn is_core(&self) -> bool {
        self.core
    }

    /// Returns `true` when the named plugin declared this route.
    pub fn belongs_to_plugin(&self, plugin: &str) -> bool {
        self.plugins.contains(&plugin)
    }

    /// HTTP method handled by this route.
    pub fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Base-relative declared route path (for example `"/admin/set-role"`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// OpenAPI operation identifier (for example `"setUserRole"`).
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
}

struct RouteEntry<S> {
    info: AxumRoute,
    method_router: MethodRouter<S>,
}

/// Builder for mounting Better Auth routes in Axum with per-plugin or
/// route-group middleware layers.
///
/// Routes are mounted using base-relative paths (for example `"/admin/set-role"`),
/// matching [`AxumIntegration::axum_router`](super::axum::AxumIntegration::axum_router).
/// Nest the built router under your authentication mount prefix with
/// [`axum::Router::nest`] so route-scoped layers match incoming requests.
///
/// When `AuthConfig.advanced.skip_trailing_slashes` is enabled, trailing-slash
/// aliases share the exact same layered route handlers so clients cannot bypass
/// a route-group layer with a trailing slash.
pub struct AxumRouterBuilder<T: AuthSchema, S = Arc<BetterAuth<T>>> {
    routes: Vec<RouteEntry<S>>,
    skip_trailing_slashes: bool,
    schema: PhantomData<T>,
}

impl<T: AuthSchema, S> fmt::Debug for AxumRouterBuilder<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let routes: Vec<&AxumRoute> = self.routes.iter().map(|entry| &entry.info).collect();
        f.debug_struct("AxumRouterBuilder")
            .field("routes", &routes)
            .field("skip_trailing_slashes", &self.skip_trailing_slashes)
            .finish()
    }
}

impl<T, S> AxumRouterBuilder<T, S>
where
    T: AuthSchema,
    Arc<BetterAuth<T>>: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    pub(super) fn new(auth: &BetterAuth<T>) -> Self {
        let config = auth.config();
        let mut routes: Vec<RouteEntry<S>> = Vec::new();
        let mut index: HashMap<(HttpMethod, String), usize> = HashMap::new();

        for route in crate::core::auth::core_routes() {
            register_route::<T, S>(config, None, route, &mut routes, &mut index);
        }

        for plugin in auth.plugins() {
            let plugin_name = plugin.name();
            for route in plugin.routes() {
                register_route::<T, S>(config, Some(plugin_name), route, &mut routes, &mut index);
            }
        }

        Self {
            routes,
            skip_trailing_slashes: config.advanced.skip_trailing_slashes,
            schema: PhantomData,
        }
    }

    /// Inspect the registered Better Auth routes that this builder will mount.
    pub fn routes(&self) -> impl ExactSizeIterator<Item = &AxumRoute> {
        self.routes.iter().map(|entry| &entry.info)
    }

    /// Apply an Axum/Tower layer to every route declared by the named plugin
    /// (matching [`AuthPlugin::name`](better_auth_core::AuthPlugin::name),
    /// for example `"admin"`, `"oauth"`, or `"email-password"`).
    ///
    /// If the plugin is not registered or all of its routes are disabled, the
    /// builder is returned unchanged.
    pub fn layer_plugin<L>(self, plugin: &str, layer: L) -> Self
    where
        L: Layer<Route> + Clone + Send + Sync + 'static,
        L::Service: Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as Service<Request>>::Error: Into<Infallible> + 'static,
        <L::Service as Service<Request>>::Future: Send + 'static,
    {
        self.layer_routes(|route| route.belongs_to_plugin(plugin), layer)
    }

    /// Apply an Axum/Tower layer to the built-in core routes
    /// (`/ok`, `/error`, `/__test/openapi.json`, `/update-user`).
    pub fn layer_core<L>(self, layer: L) -> Self
    where
        L: Layer<Route> + Clone + Send + Sync + 'static,
        L::Service: Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as Service<Request>>::Error: Into<Infallible> + 'static,
        <L::Service as Service<Request>>::Future: Send + 'static,
    {
        self.layer_routes(AxumRoute::is_core, layer)
    }

    /// Apply an Axum/Tower layer to every registered route matching `predicate`.
    ///
    /// Layers stack in the same order as [`axum::Router::layer`]: a layer added
    /// later wraps layers added earlier, so it runs first on requests and last
    /// on responses.
    ///
    /// Disabled routes, unknown paths, and disallowed HTTP methods are not
    /// wrapped by route-group layers and continue to flow through Better Auth's
    /// fallback handlers.
    pub fn layer_routes<F, L>(mut self, mut predicate: F, layer: L) -> Self
    where
        F: FnMut(&AxumRoute) -> bool,
        L: Layer<Route> + Clone + Send + Sync + 'static,
        L::Service: Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as Service<Request>>::Error: Into<Infallible> + 'static,
        <L::Service as Service<Request>>::Future: Send + 'static,
    {
        for entry in &mut self.routes {
            if predicate(&entry.info) {
                let method_router =
                    std::mem::replace(&mut entry.method_router, MethodRouter::new());
                entry.method_router = method_router.layer(layer.clone());
            }
        }
        self
    }

    /// Finalize the configured routes and fallbacks into an [`axum::Router`].
    pub fn build(self) -> Router<S> {
        let mut router = Router::new();
        let mut mounted: HashSet<(HttpMethod, String)> = HashSet::with_capacity(self.routes.len());
        for entry in &self.routes {
            let _ = mounted.insert((entry.info.method.clone(), entry.info.path.clone()));
        }

        for entry in self.routes {
            let alias = self
                .skip_trailing_slashes
                .then(|| toggle_trailing_slash(&entry.info.path))
                .flatten()
                .filter(|alias| mounted.insert((entry.info.method.clone(), alias.clone())));

            if let Some(alias) = alias {
                router = router.route(&alias, entry.method_router.clone());
            }
            router = router.route(&entry.info.path, entry.method_router);
        }

        router
            .fallback(create_plugin_handler::<T>())
            .method_not_allowed_fallback(create_plugin_handler::<T>())
    }
}

fn register_route<T, S>(
    config: &AuthConfig,
    plugin: Option<&'static str>,
    route: AuthRoute,
    routes: &mut Vec<RouteEntry<S>>,
    index: &mut HashMap<(HttpMethod, String), usize>,
) where
    T: AuthSchema,
    Arc<BetterAuth<T>>: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    if route.server_only || is_route_disabled(config, &route.path) {
        return;
    }

    let key = (route.method.clone(), route.path.clone());
    if let Some(&existing) = index.get(&key) {
        if let Some(entry) = routes.get_mut(existing) {
            match plugin {
                Some(name) => {
                    if !entry.info.plugins.contains(&name) {
                        entry.info.plugins.push(name);
                    }
                }
                None => entry.info.core = true,
            }
        }
        return;
    }

    let Some(method_router) = method_router_for::<T, S>(&route.method) else {
        return;
    };

    let idx = routes.len();
    let _ = index.insert(key, idx);
    routes.push(RouteEntry {
        info: AxumRoute {
            core: plugin.is_none(),
            plugins: plugin.into_iter().collect(),
            method: route.method,
            path: route.path,
            operation_id: route.operation_id,
        },
        method_router,
    });
}

fn method_router_for<T, S>(method: &HttpMethod) -> Option<MethodRouter<S>>
where
    T: AuthSchema,
    Arc<BetterAuth<T>>: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    let handler = create_plugin_handler::<T>();
    match method {
        HttpMethod::Get => Some(get(handler)),
        HttpMethod::Post => Some(post(handler)),
        HttpMethod::Put => Some(put(handler)),
        HttpMethod::Delete => Some(delete(handler)),
        HttpMethod::Patch => Some(patch(handler)),
        _ => None,
    }
}

fn is_route_disabled(config: &AuthConfig, path: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };
    config.is_path_disabled(path) || config.is_path_disabled(normalized)
}

fn toggle_trailing_slash(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    if let Some(stripped) = path.strip_suffix('/') {
        (!stripped.is_empty()).then(|| stripped.to_owned())
    } else {
        Some(format!("{path}/"))
    }
}
