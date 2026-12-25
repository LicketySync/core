// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `openapi.json` (section 4, "Versions"), built from the route table and the
//! types it names.

use serde_json::{Map, Value, json};

use crate::error::ApiError;
use crate::limits::{MAX_NUMBER, PAGE_ENTRIES};
use crate::route::{Credential, Listener, ROUTES, Route};
use crate::wire::{Types, Wire};

/// The description of the API, for the program's `version`.
#[must_use]
pub fn describe(version: &str) -> Value {
    let mut types = Types::default();
    let error = ApiError::schema(&mut types);
    let mut paths: Map<String, Value> = Map::new();
    for route in ROUTES {
        let operation = operation(route, &error, &mut types);
        let path = paths
            .entry(route.pattern)
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(path) = path.as_object_mut() {
            path.insert(route.method.as_str().to_ascii_lowercase(), operation);
        }
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "LicketySync local API",
            "version": version,
            "description": "How the command line and the web GUI talk to the service on the same \
                computer. Readers ignore fields and values they do not know.",
        },
        "paths": paths,
        "components": {
            "schemas": types.into_map(),
            "securitySchemes": { "token": { "type": "http", "scheme": "bearer" } },
        },
    })
}

fn operation(route: &Route, error: &Value, types: &mut Types) -> Value {
    let answer_type = if route.stream {
        "application/x-ndjson"
    } else {
        "application/json"
    };
    let listeners: Vec<_> = [
        (Listener::Private, "private"),
        (Listener::Browser, "browser"),
    ]
    .into_iter()
    .filter_map(|(listener, name)| route.is_on(listener).then_some(name))
    .collect();
    let security = match route.credential {
        Credential::Token => json!([{ "token": [] }]),
        Credential::Code | Credential::Refused => json!([]),
    };
    let mut operation = json!({
        "operationId": route.name,
        "summary": route.summary,
        "security": security,
        "parameters": parameters(route),
        "responses": {
            "200": {
                "description": "Done.",
                "content": { answer_type: { "schema": (route.answer)(types) } },
            },
            "default": {
                "description": "An error.",
                "content": { "application/json": { "schema": error } },
            },
        },
        "x-listeners": listeners,
        "x-confirm": route.confirm,
    });
    if let (Some(request), Some(operation)) = (route.request, operation.as_object_mut()) {
        let schema = request(types);
        let body = json!({
            "required": true,
            "content": { "application/json": { "schema": schema } },
        });
        operation.insert("requestBody".to_owned(), body);
    }
    operation
}

/// The parameters that are words; every other is a number.
pub(crate) const WORDS: &[&str] = &["action", "challenge", "setting"];

fn parameters(route: &Route) -> Vec<Value> {
    let in_path = route
        .pattern
        .split('/')
        .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}'))
        .map(|name| (name, "path"));
    let in_query = route.query.iter().map(|name| (*name, "query"));
    in_path
        .chain(in_query)
        .map(|(name, place)| {
            let schema = if WORDS.contains(&name) {
                json!({ "type": "string" })
            } else if name == "top" {
                json!({ "type": "integer", "minimum": 1, "maximum": PAGE_ENTRIES })
            } else {
                json!({ "type": "integer", "minimum": 0, "maximum": MAX_NUMBER })
            };
            json!({ "name": name, "in": place, "required": place == "path", "schema": schema })
        })
        .collect()
}
