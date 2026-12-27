//! MCP messages over HTTP: JSON-RPC parsing, telling the two protocol eras
//! apart, and answers.
//!
//! **Modern** (2026-07-28): every request names its version, method and tool
//! in `_meta` and again in headers, which must agree. **Legacy** (2025-03-26
//! to 2025-11-25): an `initialize` handshake, then requests that carry at
//! most the version header. Both are served statelessly:
//!
//! - `_meta` with a protocol version decides, whatever the method;
//! - otherwise `initialize`, a legacy version header or no version header
//!   mean legacy;
//! - a modern version header without that `_meta` is a malformed modern
//!   request.
//!
//! A request that is malformed as a message or names another version is
//! refused with `400` in either era (modern unknown methods: `404`). Errors
//! about what a well-formed request asks for are JSON-RPC errors with `200`,
//! because clients take a `4xx` as a problem with the connection.

use std::borrow::Cow;

use axum::Json;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::{Map, Value, json};

use crate::http::RawError;

/// The modern version served.
pub(super) const MODERN: &str = "2026-07-28";

/// The legacy versions served, newest first.
pub(super) const LEGACY: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

const VERSION_HEADER: &str = "mcp-protocol-version";
const METHOD_HEADER: &str = "mcp-method";
const NAME_HEADER: &str = "mcp-name";

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
/// Kubeify's own, outside the range JSON-RPC and MCP reserve; the HTTP
/// status and header carry the meaning.
const INSUFFICIENT_SCOPE: i32 = 403;
const HEADER_MISMATCH: i32 = -32020;
const UNSUPPORTED_VERSION: i32 = -32022;

/// Which protocol a request speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Era {
    /// Per-request metadata.
    Modern,
    /// The `initialize` handshake.
    Legacy,
}

/// A JSON-RPC error answer.
#[derive(Debug)]
pub(super) struct RpcError {
    status: StatusCode,
    id: Option<Value>,
    code: i32,
    message: String,
    data: Option<Value>,
    /// `WWW-Authenticate`.
    challenge: Option<Box<str>>,
}

impl RpcError {
    /// A message that is refused (`400`).
    fn refused(code: i32, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            id: None,
            code,
            message: message.into(),
            data: None,
            challenge: None,
        }
    }

    /// A connected app lacks a permission its user could give it: `403`
    /// with the challenge from which clients ask for more access.
    pub(super) fn insufficient_scope(message: impl Into<String>, challenge: String) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            challenge: Some(challenge.into()),
            ..Self::refused(INSUFFICIENT_SCOPE, message)
        }
    }

    fn unsupported(requested: &str) -> Self {
        let supported: Vec<&str> = supported_versions();
        Self {
            data: Some(json!({"supported": supported, "requested": clip(requested, 64)})),
            ..Self::refused(UNSUPPORTED_VERSION, "Unsupported protocol version")
        }
    }

    /// Invalid parameters of a well-formed request.
    pub(super) fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::OK,
            ..Self::refused(INVALID_PARAMS, message)
        }
    }

    /// A method this server does not implement.
    pub(super) fn method_not_found(era: Era) -> Self {
        Self {
            status: match era {
                Era::Modern => StatusCode::NOT_FOUND,
                Era::Legacy => StatusCode::OK,
            },
            ..Self::refused(METHOD_NOT_FOUND, "Method not found")
        }
    }

    /// The same error, answering request `id`.
    pub(super) fn answering(mut self, id: &Value) -> Self {
        self.id = Some(id.clone());
        self
    }
}

impl IntoResponse for RpcError {
    fn into_response(self) -> Response {
        let mut error = json!({"code": self.code, "message": self.message});
        if let Some(data) = self.data {
            error["data"] = data;
        }
        let mut body = json!({"jsonrpc": "2.0", "error": error});
        // Absent when the request's ID could not be read.
        if let Some(id) = self.id {
            body["id"] = id;
        }
        let mut response = (self.status, Json(body)).into_response();
        response.extensions_mut().insert(RawError);
        if let Some(challenge) = self.challenge.and_then(|c| HeaderValue::from_str(&c).ok()) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge);
        }
        response
    }
}

/// Every version served, newest first.
pub(super) fn supported_versions() -> Vec<&'static str> {
    std::iter::once(MODERN).chain(LEGACY).collect()
}

/// The result of request `id`, with what the era requires of every result.
pub(super) fn answer(era: Era, id: &Value, mut result: Map<String, Value>) -> Response {
    if era == Era::Modern {
        result.insert("resultType".to_owned(), json!("complete"));
        result.insert("_meta".to_owned(), json!({META_SERVER: server_info()}));
    }
    Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

/// This server's name and version.
pub(super) fn server_info() -> Value {
    json!({
        "name": "kubeify",
        "title": "Kubeify",
        "version": crate::build_info::VERSION,
    })
}

/// A parsed message.
#[derive(Debug)]
pub(super) enum Message {
    /// A request, to be answered.
    Request(Request),
    /// A notification or response: accepted, nothing to do.
    Accepted,
}

/// A JSON-RPC request.
#[derive(Debug)]
pub(super) struct Request {
    pub(super) era: Era,
    pub(super) id: Value,
    pub(super) method: String,
    pub(super) params: Map<String, Value>,
}

/// Parses and checks one message (see the module docs).
pub(super) fn parse(headers: &HeaderMap, body: &[u8]) -> Result<Message, RpcError> {
    let mut message = match serde_json::from_slice(body) {
        Ok(Value::Object(message)) => message,
        Ok(Value::Array(_)) => {
            return Err(RpcError::refused(
                INVALID_REQUEST,
                "Batches are not supported: send each message in its own request.",
            ));
        }
        Ok(_) => return Err(RpcError::refused(INVALID_REQUEST, "Invalid request")),
        Err(_) => return Err(RpcError::refused(PARSE_ERROR, "Parse error")),
    };
    let id = match message.remove("id") {
        None => None,
        Some(id) if id.is_string() || id.is_i64() || id.is_u64() => Some(id),
        Some(_) => {
            return Err(RpcError::refused(
                INVALID_REQUEST,
                "Invalid request: `id` must be a string or an integer.",
            ));
        }
    };
    check(headers, id.clone(), message).map_err(|e| match &id {
        Some(id) => e.answering(id),
        None => e,
    })
}

fn check(
    headers: &HeaderMap,
    id: Option<Value>,
    mut message: Map<String, Value>,
) -> Result<Message, RpcError> {
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(RpcError::refused(
            INVALID_REQUEST,
            "Invalid request: `jsonrpc` must be \"2.0\".",
        ));
    }
    let method = match message.remove("method") {
        Some(Value::String(method)) => method,
        // An answer to a request this server never sends. Only legacy
        // clients may post one.
        None if message.contains_key("result") || message.contains_key("error") => {
            return if single(headers, VERSION_HEADER)? == Some(MODERN) {
                Err(RpcError::refused(
                    INVALID_REQUEST,
                    "Invalid request: responses are not accepted.",
                ))
            } else {
                Ok(Message::Accepted)
            };
        }
        _ => {
            return Err(RpcError::refused(
                INVALID_REQUEST,
                "Invalid request: `method` must be a string.",
            ));
        }
    };
    let params = match message.remove("params") {
        None => Map::new(),
        Some(Value::Object(params)) => params,
        Some(_) => {
            return Err(RpcError::refused(
                INVALID_PARAMS,
                "Invalid params: `params` must be an object.",
            ));
        }
    };
    let era = era(headers, &method, &params)?;
    let Some(id) = id else {
        return if method.starts_with("notifications/") {
            Ok(Message::Accepted)
        } else {
            Err(RpcError::refused(
                INVALID_REQUEST,
                "Invalid request: a request needs an `id`.",
            ))
        };
    };
    if era == Era::Modern {
        check_modern(headers, &method, &params)?;
    }
    Ok(Message::Request(Request {
        era,
        id,
        method,
        params,
    }))
}

/// Which era a message belongs to, once its version is known to be served.
fn era(headers: &HeaderMap, method: &str, params: &Map<String, Value>) -> Result<Era, RpcError> {
    let header = single(headers, VERSION_HEADER)?;
    if let Some(claimed) = params.get("_meta").and_then(|m| m.get(META_VERSION)) {
        let Some(claimed) = claimed.as_str() else {
            return Err(RpcError::refused(
                INVALID_PARAMS,
                format!("Invalid params: `_meta` `{META_VERSION}` must be a string."),
            ));
        };
        if header != Some(claimed) {
            return Err(mismatch(
                "MCP-Protocol-Version does not match the version in `_meta`",
            ));
        }
        return if claimed == MODERN {
            Ok(Era::Modern)
        } else if LEGACY.contains(&claimed) {
            Ok(Era::Legacy)
        } else {
            Err(RpcError::unsupported(claimed))
        };
    }
    // The handshake negotiates the version in its parameters.
    if method == "initialize" {
        return Ok(Era::Legacy);
    }
    match header {
        Some(version) if LEGACY.contains(&version) => Ok(Era::Legacy),
        Some(version) if version != MODERN => Err(RpcError::unsupported(version)),
        // Clients of 2025-03-26 send no version header.
        None if method != "server/discover" => Ok(Era::Legacy),
        _ => Err(RpcError::refused(
            INVALID_PARAMS,
            format!("Invalid params: `_meta` needs `{META_VERSION}`."),
        )),
    }
}

/// What a modern request must carry besides its version.
fn check_modern(
    headers: &HeaderMap,
    method: &str,
    params: &Map<String, Value>,
) -> Result<(), RpcError> {
    if single(headers, METHOD_HEADER)? != Some(method) {
        return Err(mismatch("Mcp-Method does not match `method`"));
    }
    let capabilities = params.get("_meta").and_then(|m| m.get(META_CAPABILITIES));
    if !capabilities.is_some_and(Value::is_object) {
        return Err(RpcError::refused(
            INVALID_PARAMS,
            format!("Invalid params: `_meta` needs `{META_CAPABILITIES}`."),
        ));
    }
    if method == "tools/call" {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return Err(RpcError::refused(
                INVALID_PARAMS,
                "Invalid params: `name` must be a string.",
            ));
        };
        let header = single(headers, NAME_HEADER)?.and_then(decode_sentinel);
        if header.as_deref() != Some(name) {
            return Err(mismatch("Mcp-Name does not match `params.name`"));
        }
    }
    Ok(())
}

fn mismatch(what: &str) -> RpcError {
    RpcError::refused(HEADER_MISMATCH, format!("Header mismatch: {what}."))
}

/// The value of a header that may appear once at most.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, RpcError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    match value.to_str() {
        Ok(value) if values.next().is_none() => Ok(Some(value)),
        _ => Err(mismatch(&format!("{name} is repeated or malformed"))),
    }
}

/// A header value, decoded if it is wrapped as `=?base64?...?=` (`None`: the
/// wrapped value is not Base64 of UTF-8).
fn decode_sentinel(value: &str) -> Option<Cow<'_, str>> {
    let Some(encoded) = value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    else {
        return Some(Cow::Borrowed(value));
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    String::from_utf8(bytes).ok().map(Cow::Owned)
}

/// The start of `text`, at most `max` bytes, whole characters only.
pub(super) fn clip(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    fn modern_params(extra: Value) -> Value {
        let mut params = json!({"_meta": {META_VERSION: MODERN, META_CAPABILITIES: {}}});
        for (k, v) in extra.as_object().unwrap() {
            params[k] = v.clone();
        }
        params
    }

    fn run(h: &[(&'static str, &str)], body: &Value) -> Result<Message, RpcError> {
        parse(&headers(h), body.to_string().as_bytes())
    }

    fn request(method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
    }

    #[track_caller]
    fn served(result: Result<Message, RpcError>) -> Era {
        match result {
            Ok(Message::Request(r)) => r.era,
            other => panic!("not a request: {other:?}"),
        }
    }

    #[track_caller]
    fn refused(result: Result<Message, RpcError>, code: i32) -> RpcError {
        let e = result.unwrap_err();
        assert_eq!((e.code, e.status), (code, StatusCode::BAD_REQUEST), "{e:?}");
        e
    }

    #[test]
    fn eras() {
        let modern = [(VERSION_HEADER, MODERN), (METHOD_HEADER, "tools/list")];
        let list = request("tools/list", modern_params(json!({})));
        assert_eq!(served(run(&modern, &list)), Era::Modern);
        // Legacy: the handshake (whatever it asks for), a legacy header, none.
        let init = request("initialize", json!({"protocolVersion": MODERN}));
        assert_eq!(served(run(&[], &init)), Era::Legacy);
        assert_eq!(served(run(&[(VERSION_HEADER, MODERN)], &init)), Era::Legacy);
        let plain = request("tools/list", json!({}));
        assert_eq!(served(run(&[], &plain)), Era::Legacy);
        for v in LEGACY {
            assert_eq!(served(run(&[(VERSION_HEADER, v)], &plain)), Era::Legacy);
        }
        // Other `_meta` does not make a request modern.
        let progress = request("tools/list", json!({"_meta": {"progressToken": 1}}));
        assert_eq!(served(run(&[], &progress)), Era::Legacy);
        // A modern header or method without the metadata.
        refused(run(&modern, &plain), INVALID_PARAMS);
        refused(
            run(&[], &request("server/discover", json!({}))),
            INVALID_PARAMS,
        );
    }

    #[test]
    fn unknown_versions_are_told_what_is_served() {
        let plain = request("tools/list", json!({}));
        let e = refused(
            run(&[(VERSION_HEADER, "1900-01-01")], &plain),
            UNSUPPORTED_VERSION,
        );
        let data = e.data.unwrap();
        assert_eq!(data["requested"], "1900-01-01");
        assert_eq!(data["supported"][0], MODERN);
        assert_eq!(data["supported"].as_array().unwrap().len(), 4);
        // Before anything else such a version may do differently.
        let future = request("tools/list", json!({"_meta": {META_VERSION: "2030-01-01"}}));
        refused(
            run(&[(VERSION_HEADER, "2030-01-01")], &future),
            UNSUPPORTED_VERSION,
        );
    }

    #[test]
    fn modern_headers_must_match_the_body() {
        let call = request("tools/call", modern_params(json!({"name": "list_orgs"})));
        let version = (VERSION_HEADER, MODERN);
        let method = (METHOD_HEADER, "tools/call");
        let name = (NAME_HEADER, "list_orgs");
        assert_eq!(served(run(&[version, method, name], &call)), Era::Modern);
        let encoded = (NAME_HEADER, "=?base64?bGlzdF9vcmdz?=");
        assert_eq!(served(run(&[version, method, encoded], &call)), Era::Modern);
        for bad in [
            vec![method, name],
            vec![(VERSION_HEADER, "2025-11-25"), method, name],
            vec![version, version, method, name],
            vec![version, name],
            vec![version, (METHOD_HEADER, "tools/list"), name],
            vec![version, (METHOD_HEADER, "Tools/Call"), name],
            vec![version, method],
            vec![version, method, (NAME_HEADER, "delete_operation")],
            vec![version, method, name, (NAME_HEADER, "delete_operation")],
            vec![version, method, (NAME_HEADER, "=?base64?%%?=")],
        ] {
            let e = refused(run(&bad, &call), HEADER_MISMATCH);
            assert_eq!(e.id, Some(json!(7)));
        }
        // Capabilities are required too.
        let bare = request("tools/list", json!({"_meta": {META_VERSION: MODERN}}));
        refused(
            run(&[version, (METHOD_HEADER, "tools/list")], &bare),
            INVALID_PARAMS,
        );
    }

    #[test]
    fn sentinel_values() {
        assert_eq!(decode_sentinel("plain").as_deref(), Some("plain"));
        assert_eq!(
            decode_sentinel("=?base64?SGVsbG8sIOS4lueVjA==?=").as_deref(),
            Some("Hello, 世界")
        );
        assert_eq!(decode_sentinel("=?base64?/w==?="), None);
        assert_eq!(
            decode_sentinel("=?BASE64?eA==?=").as_deref(),
            Some("=?BASE64?eA==?=")
        );
    }

    #[test]
    fn malformed_messages() {
        let e = parse(&HeaderMap::new(), b"{nope").unwrap_err();
        assert_eq!((e.code, e.id), (PARSE_ERROR, None));
        for bad in [
            json!([request("ping", json!({}))]),
            json!("x"),
            json!({"id": 1, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 1.5, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 1}),
            json!({"jsonrpc": "2.0", "id": 1, "method": 5}),
            // A request without an ID could not be answered.
            json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "x"}}),
        ] {
            refused(run(&[], &bad), INVALID_REQUEST);
        }
        refused(
            run(
                &[],
                &json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []}),
            ),
            INVALID_PARAMS,
        );
    }

    #[test]
    fn notifications_and_responses_are_accepted() {
        let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let response = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        for h in [&[][..], &[(VERSION_HEADER, "2025-06-18")][..]] {
            assert!(matches!(run(h, &initialized), Ok(Message::Accepted)));
            assert!(matches!(run(h, &response), Ok(Message::Accepted)));
        }
        refused(run(&[(VERSION_HEADER, MODERN)], &response), INVALID_REQUEST);
        refused(
            run(&[(VERSION_HEADER, "1900-01-01")], &initialized),
            UNSUPPORTED_VERSION,
        );
    }

    #[test]
    fn errors_keep_their_shape() {
        let r = RpcError::method_not_found(Era::Modern).into_response();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert!(r.extensions().get::<RawError>().is_some());
        assert_eq!(
            RpcError::method_not_found(Era::Legacy)
                .into_response()
                .status(),
            StatusCode::OK
        );
    }

    #[test]
    fn clipping_keeps_characters_whole() {
        assert_eq!(clip("aé", 2), "a");
        assert_eq!(clip("aé", 3), "aé");
        assert_eq!(clip("", 3), "");
    }
}
