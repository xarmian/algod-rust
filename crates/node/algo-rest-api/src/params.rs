// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// algod-rust is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with algod-rust.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The parameters of a request, found and read as go does it.
//!
//! go's node routes with echo and reads the parameters with the code that
//! `oapi-codegen` generates (`generated/*/*/routes.go`) over
//! `oapi-codegen/runtime`: first those of the path, then those of the query in
//! the order of the API description. The first one that cannot be read is a 400
//! that starts with `Invalid format for parameter <name>: `, before the handler
//! runs. axum's own extractors take other numbers (`+3`), refuse a query with
//! one bad pair and word their errors differently.
//!
//! Every value is a string of bytes, as in go: `%ff` is not an error.
//! `tests/rest_fault_test.rs` compares the answers with go's.

use algo_types::go_strconv::{parse_bool, parse_int, parse_uint};
use algo_types::go_url::{go_path_unescape, go_query_values, go_request_path, QueryPairs};
use algo_types::Address;
use axum::body::Body;
use axum::extract::{FromRequestParts, MatchedPath, Request};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::uri::PathAndQuery;
use axum::http::{Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The path that echo's router sees.
#[derive(Clone)]
struct RoutePath(String);

/// Gives the request the path that go would route it on.
///
/// `middleware.RemoveTrailingSlash` takes one slash off `URL.Path`, but echo
/// routes on `URL.RawPath` when that is set. echo also lets a parameter inside
/// the path be empty (`/v2/blocks//hash`); axum does not, so an empty segment
/// is given a name for the routing.
///
/// A path that go cannot unescape is answered as go's `net/http` server does,
/// which closes the connection without asking a handler.
///
/// go has no route for `HEAD`, which axum would answer as a `GET`: it is routed
/// as a method that no route has, and echo gives the refusal no body.
pub async fn echo_path_layer(mut request: Request, next: Next) -> Response {
    let written = request.uri().path();
    let Some((path, raw_path)) = go_request_path(written) else {
        let headers = [
            ("content-type", "text/plain; charset=utf-8"),
            ("connection", "close"),
        ];
        return (StatusCode::BAD_REQUEST, headers, "400 Bad Request").into_response();
    };
    let mut route = written;
    if !raw_path && path.len() > 1 {
        route = route.strip_suffix('/').unwrap_or(route);
    }
    let segments = route.matches('/').count();
    let named: Vec<&str> = route
        .split('/')
        .enumerate()
        .map(|(i, s)| {
            if s.is_empty() && (1..segments).contains(&i) {
                "-"
            } else {
                s
            }
        })
        .collect();
    let named = named.join("/");
    let route = RoutePath(route.to_string());
    if named != written {
        if let Some(uri) = with_path(request.uri(), &named) {
            *request.uri_mut() = uri;
        }
    }
    request.extensions_mut().insert(route);
    if request.method() != Method::HEAD {
        return next.run(request).await;
    }
    *request.method_mut() = Method::TRACE;
    let (mut parts, _) = next.run(request).await.into_parts();
    parts.headers.remove(CONTENT_TYPE);
    parts.headers.remove(CONTENT_LENGTH);
    Response::from_parts(parts, Body::empty())
}

fn with_path(uri: &Uri, path: &str) -> Option<Uri> {
    let mut parts = uri.clone().into_parts();
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    parts.path_and_query = Some(PathAndQuery::try_from(format!("{path}{query}")).ok()?);
    Uri::from_parts(parts).ok()
}

/// A parameter that go cannot read: the 400 of its generated wrapper.
#[derive(Debug, PartialEq, Eq)]
pub struct BadParam(Vec<u8>);

impl BadParam {
    fn new(name: &str, why: &[u8]) -> Self {
        let mut text = format!("Invalid format for parameter {name}: ").into_bytes();
        text.extend_from_slice(why);
        Self(text)
    }
}

impl IntoResponse for BadParam {
    fn into_response(self) -> Response {
        crate::error::bad_request_bytes(&self.0)
    }
}

/// The parameters as written, unescaped.
pub struct Params {
    path: Vec<(String, Vec<u8>)>,
    query: QueryPairs,
}

impl Params {
    fn of(parts: &Parts) -> Self {
        let written = parts.extensions.get::<RoutePath>();
        let written = written.map_or(parts.uri.path(), |p| p.0.as_str());
        let route = parts.extensions.get::<MatchedPath>();
        let route = route.map_or("", MatchedPath::as_str);
        let path = route
            .split('/')
            .zip(written.split('/'))
            .filter_map(|(name, value)| {
                let name = name.strip_prefix('{')?.strip_suffix('}')?;
                Some((name.to_string(), go_path_unescape(value)?))
            })
            .collect();
        let query = go_query_values(parts.uri.query().unwrap_or_default());
        Self { path, query }
    }

    /// `runtime.BindStyledParameterWithOptions("simple", …)` of a required
    /// parameter.
    pub fn path<T: FromPath>(&self, name: &str) -> Result<T, BadParam> {
        let value = self.path.iter().find(|(n, _)| n == name);
        let value = value.map_or(&[][..], |(_, v)| v);
        if value.is_empty() {
            let why = format!("parameter '{name}' is empty, can't bind its value");
            return Err(BadParam::new(name, why.as_bytes()));
        }
        T::from_path(value).map_err(|why| BadParam::new(name, &why))
    }

    /// `runtime.BindQueryParameterWithOptions("form", …)`.
    pub fn query<T: FromQuery>(&self, name: &str) -> Result<T, BadParam> {
        let values = self.query.iter().filter(|(n, _)| n == name.as_bytes());
        let values: Vec<&[u8]> = values.map(|(_, v)| v.as_slice()).collect();
        T::from_query(name, &values).map_err(|why| BadParam::new(name, why.as_bytes()))
    }
}

/// A value of the path.
pub trait FromPath: Sized {
    fn from_path(value: &[u8]) -> Result<Self, Vec<u8>>;
}

/// One value: `runtime.BindStringToObjectWithOptions`.
pub trait FromText: Sized {
    fn from_text(value: &[u8]) -> Result<Self, String>;
}

fn binding(why: String) -> String {
    format!("error binding string parameter: {why}")
}

impl FromText for u64 {
    fn from_text(value: &[u8]) -> Result<Self, String> {
        parse_uint(value, 64).map_err(binding)
    }
}

impl FromText for i64 {
    fn from_text(value: &[u8]) -> Result<Self, String> {
        parse_int(value).map_err(binding)
    }
}

impl FromText for bool {
    fn from_text(value: &[u8]) -> Result<Self, String> {
        parse_bool(value).map_err(binding)
    }
}

/// A go string, which need not be UTF-8.
pub type GoText = Vec<u8>;

impl FromText for GoText {
    fn from_text(value: &[u8]) -> Result<Self, String> {
        Ok(value.to_vec())
    }
}

impl<T: FromText> FromPath for T {
    fn from_path(value: &[u8]) -> Result<Self, Vec<u8>> {
        T::from_text(value).map_err(String::into_bytes)
    }
}

/// `basics.Address.UnmarshalText`.
impl FromPath for Address {
    fn from_path(value: &[u8]) -> Result<Self, Vec<u8>> {
        algo_codec::go_codec_json::go_unmarshal_checksum_address(value)
            .map(Address)
            .map_err(|why| {
                let context = [
                    b"error unmarshaling '",
                    value,
                    b"' text as *basics.Address: ",
                ];
                [context.concat(), why].concat()
            })
    }
}

/// What the query holds under one name.
pub trait FromQuery: Sized {
    fn from_query(name: &str, values: &[&[u8]]) -> Result<Self, String>;
}

/// An optional parameter with one value.
impl<T: FromText> FromQuery for Option<T> {
    fn from_query(name: &str, values: &[&[u8]]) -> Result<Self, String> {
        match values {
            [] => Ok(None),
            [value] => T::from_text(value).map(Some),
            _ => Err(format!(
                "multiple values for single value parameter '{name}'"
            )),
        }
    }
}

/// A required parameter.
pub struct Required<T>(pub T);

impl<T: FromText> FromQuery for Required<T> {
    fn from_query(name: &str, values: &[&[u8]]) -> Result<Self, String> {
        let value = Option::from_query(name, values)?;
        value
            .map(Required)
            .ok_or_else(|| format!("query parameter '{name}' is required"))
    }
}

/// An optional list, written with commas in one value (`explode: false`).
/// None is the same as an empty list to every handler.
pub struct List(pub Vec<GoText>);

impl FromQuery for List {
    fn from_query(name: &str, values: &[&[u8]]) -> Result<Self, String> {
        match values {
            [] => Ok(Self(Vec::new())),
            [value] => Ok(Self(
                value.split(|&c| c == b',').map(<[u8]>::to_vec).collect(),
            )),
            _ => Err(format!(
                "parameter '{name}' is not exploded, but is specified multiple times"
            )),
        }
    }
}

/// The parameters of one route.
pub trait Bind: Sized {
    fn bind(params: &Params) -> Result<Self, BadParam>;
}

/// Extracts the parameters of a route, or answers go's 400.
pub struct Bound<T>(pub T);

impl<S: Send + Sync, T: Bind> FromRequestParts<S> for Bound<T> {
    type Rejection = BadParam;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, BadParam> {
        T::bind(&Params::of(parts)).map(Bound)
    }
}

/// Defines the parameters of a route, in the order in which go reads them.
macro_rules! route_params {
    ($($(#[$meta:meta])* $name:ident { $($from:ident $field:ident: $ty:ty = $key:literal,)* })*) => {$(
        $(#[$meta])*
        pub struct $name {
            $(pub $field: $ty,)*
        }

        impl $crate::params::Bind for $name {
            fn bind(params: &$crate::params::Params) -> Result<Self, $crate::params::BadParam> {
                $(let $field = params.$from($key)?;)*
                Ok(Self { $($field,)* })
            }
        }
    )*};
}
pub(crate) use route_params;
