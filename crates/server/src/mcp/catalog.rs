//! The operations an MCP client can call, read from the OpenAPI document of
//! the authenticated REST routes ([`crate::api::authenticated_openapi`], the
//! same declarations the router is built from), and what is left out
//! ([`EXCLUDED`]).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use http::Method;
use serde_json::{Map, Value, json};

/// Where the document keeps its schemas.
const REF_PREFIX: &str = "#/components/schemas/";

/// Most `$ref`s followed inside each other.
const MAX_REF_DEPTH: usize = 12;

/// Words that say nothing about which operation is meant.
const STOP_WORDS: &[&str] = &[
    "a", "about", "all", "an", "and", "are", "can", "do", "find", "for", "from", "get", "how", "i",
    "in", "is", "it", "me", "my", "of", "on", "or", "see", "show", "the", "this", "to", "view",
    "what", "which", "with",
];

/// What people call things, and the API's words for them. A word of a query
/// also finds what its counterpart finds.
const SYNONYMS: &[(&str, &str)] = &[
    ("app", "resource"),
    ("application", "resource"),
    ("service", "resource"),
    ("website", "resource"),
    ("new", "create"),
    ("add", "create"),
    ("make", "create"),
    ("remove", "delete"),
    ("env", "variable"),
    ("secret", "variable"),
];

/// Extra score of an operation whose name the query says completely:
/// `createResource` before `createResourceVariable`.
const WHOLE_NAME: u32 = 8;

fn synonym(word: &str) -> Option<&'static str> {
    SYNONYMS.iter().find(|(w, _)| *w == word).map(|(_, s)| *s)
}

/// Most words of a search that count.
const MAX_QUERY_WORDS: usize = 12;

/// Operations left out for one reason.
#[derive(Debug)]
pub(super) struct Exclusion {
    /// Why, as told to a client that asks for one of them.
    pub(super) reason: &'static str,
    /// Their operation IDs.
    pub(super) operations: &'static [&'static str],
}

/// Every operation of the document that MCP clients cannot call, with the
/// reason. (`jobEvents`, sign-in, setup and the webhook receiver are not
/// authenticated REST routes, so they are not in the document at all.)
pub(super) const EXCLUDED: &[Exclusion] = &[
    Exclusion {
        reason: "it is a live WebSocket stream; read the stored logs or poll the object instead",
        operations: &["deploymentEvents", "liveLogs"],
    },
    Exclusion {
        reason: "terminals are interactive WebSocket sessions; use the dashboard",
        operations: &["openTerminal", "openHostShell", "createHostShellTicket"],
    },
    Exclusion {
        reason: "it transfers a file, not JSON; use the dashboard, the API or the `kubeify` command line",
        operations: &[
            "uploadBuildContext",
            // Useless without an uploaded build context.
            "buildFromContext",
            "readFile",
            "writeFile",
            "readClaimFile",
            "getTerminalRecording",
            "exportOrgAudit",
            "exportInstanceAudit",
        ],
    },
    // A `GET` that returns every secret at once with `reveal=true` must not
    // hide behind a tool that clients may approve without asking.
    Exclusion {
        reason: "exports can carry every secret value; list the variables (secrets masked) instead",
        operations: &[
            "exportEnvironmentVariables",
            "exportResourceVariables",
            "exportGroupVariables",
        ],
    },
    Exclusion {
        reason: "account security needs a signed-in browser session; use the dashboard",
        operations: &[
            "updateAccount",
            "sendMyVerification",
            "changePassword",
            "startTotp",
            "confirmTotp",
            "disableTotp",
            "regenerateRecoveryCodes",
            "listPasskeys",
            "reauthPasskeyOptions",
            "passkeyRegistrationOptions",
            "registerPasskey",
            "renamePasskey",
            "deletePasskey",
            "listIdentities",
            "unlinkIdentity",
            "listSessions",
            "revokeSession",
            "revokeAllSessions",
            "listApiTokens",
            "createApiToken",
            "revokeApiToken",
            "acceptInvite",
            "acceptMyInvite",
            "declineMyInvite",
            "checkOauthRequest",
            "approveOauthRequest",
            "denyOauthRequest",
        ],
    },
    // It checks no permission (any signed-in user may), so an app that was
    // given nothing but reading could change it.
    Exclusion {
        reason: "personal notification settings belong to the user; use the dashboard",
        operations: &["setMyNotificationSettings"],
    },
    Exclusion {
        reason: "the AI chat belongs to the dashboard and needs a browser session",
        operations: &[
            "getChatSettings",
            "saveChatSettings",
            "saveChatThinking",
            "listChats",
            "getChat",
            "sendChatMessage",
        ],
    },
];

/// Why an operation is left out, if it is.
pub(super) fn excluded(id: &str) -> Option<&'static str> {
    EXCLUDED
        .iter()
        .find(|e| e.operations.contains(&id))
        .map(|e| e.reason)
}

/// What calling an operation can do, by its method. Each class has its own
/// tool, so a client can approve reads without approving changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    /// `GET`: changes nothing.
    Read,
    /// `POST`, `PUT`, `PATCH`.
    Write,
    /// `DELETE`.
    Delete,
}

impl Class {
    fn of(method: &Method) -> Self {
        if *method == Method::GET {
            Self::Read
        } else if *method == Method::DELETE {
            Self::Delete
        } else {
            Self::Write
        }
    }

    /// The generic tool that calls operations of this class.
    pub(super) fn tool(self) -> &'static str {
        match self {
            Self::Read => "read_operation",
            Self::Write => "write_operation",
            Self::Delete => "delete_operation",
        }
    }
}

/// A path or query parameter.
#[derive(Debug)]
pub(super) struct Param {
    /// Name.
    pub(super) name: String,
    /// Whether it must be given.
    pub(super) required: bool,
    /// Its schema (`$ref`s unresolved).
    schema: Value,
    description: Option<String>,
}

/// A JSON request body.
#[derive(Debug)]
pub(super) struct Body {
    /// Its schema (`$ref`s unresolved).
    pub(super) schema: Value,
    /// Whether it must be sent.
    pub(super) required: bool,
}

/// One REST operation.
#[derive(Debug)]
pub(super) struct Operation {
    /// `operationId`.
    pub(super) id: String,
    /// Method.
    pub(super) method: Method,
    /// Path template (`/api/v1/orgs/{org_id}`).
    pub(super) path: String,
    /// First tag.
    pub(super) tag: String,
    /// One line on what it does.
    pub(super) summary: String,
    description: Option<String>,
    /// Path parameters.
    pub(super) path_params: Vec<Param>,
    /// Query parameters.
    pub(super) query_params: Vec<Param>,
    /// JSON body, if it takes one.
    pub(super) body: Option<Body>,
    responses: Value,
    words: Words,
}

impl Operation {
    /// Its class.
    pub(super) fn class(&self) -> Class {
        Class::of(&self.method)
    }
}

/// The words of an operation, for the search.
#[derive(Debug)]
struct Words {
    id: Vec<String>,
    tag: Vec<String>,
    path: Vec<String>,
    summary: Vec<String>,
    description: Vec<String>,
}

impl Words {
    /// How well one word of a query, or its synonym, fits (0: not at all).
    fn score(&self, word: &str) -> u32 {
        let other = synonym(word).map_or(0, |s| self.score_word(s));
        self.score_word(word).max(other)
    }

    /// Whether `wanted` names every word of the operation's ID.
    fn named_by(&self, wanted: &[String]) -> bool {
        self.id.iter().all(|w| {
            wanted
                .iter()
                .any(|q| q == w || synonym(q) == Some(w.as_str()))
        })
    }

    fn score_word(&self, word: &str) -> u32 {
        let hit = |words: &[String], exact: u32, prefix: u32| {
            if words.iter().any(|w| w == word) {
                exact
            } else if word.len() >= 3 && words.iter().any(|w| w.starts_with(word)) {
                prefix
            } else {
                0
            }
        };
        hit(&self.id, 8, 5)
            + hit(&self.tag, 4, 2)
            + hit(&self.path, 3, 2)
            + hit(&self.summary, 3, 2)
            + hit(&self.description, 1, 1)
    }
}

/// Lower-case words of a text; `camelCase` counts as several and a plural
/// as its singular.
fn words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for c in text.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && previous_lower) {
            out.push(std::mem::take(&mut current));
        }
        if c.is_alphanumeric() {
            current.extend(c.to_lowercase());
        }
        previous_lower = c.is_lowercase();
    }
    out.push(current);
    out.retain(|w| !w.is_empty());
    out.into_iter().map(singular).collect()
}

fn singular(word: String) -> String {
    if word.len() > 4
        && let Some(stem) = word.strip_suffix("ies")
    {
        return format!("{stem}y");
    }
    match word.strip_suffix('s') {
        Some(stem) if word.len() > 3 && !stem.ends_with('s') => stem.to_owned(),
        _ => word,
    }
}

/// The callable operations and the schemas they refer to.
#[derive(Debug)]
pub(super) struct Catalog {
    schemas: Map<String, Value>,
    operations: BTreeMap<String, Operation>,
}

/// The catalogue, built once.
pub(super) fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let document =
            serde_json::to_value(crate::api::authenticated_openapi()).unwrap_or_else(|e| {
                tracing::error!(error = %e, "cannot read the OpenAPI document; MCP offers no operations");
                Value::Null
            });
        Catalog::build(&document)
    })
}

impl Catalog {
    /// Reads an OpenAPI document.
    fn build(document: &Value) -> Self {
        let mut operations = BTreeMap::new();
        for (path, item) in object(&document["paths"]) {
            for (method, spec) in object(item) {
                let method = match method.as_str() {
                    "get" => Method::GET,
                    "post" => Method::POST,
                    "put" => Method::PUT,
                    "patch" => Method::PATCH,
                    "delete" => Method::DELETE,
                    _ => continue,
                };
                let Some(id) = spec["operationId"].as_str() else {
                    continue;
                };
                if excluded(id).is_none() {
                    operations.insert(id.to_owned(), operation(id, method, path, spec));
                }
            }
        }
        Self {
            schemas: object(&document["components"]["schemas"])
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            operations,
        }
    }

    /// An operation by its ID.
    pub(super) fn get(&self, id: &str) -> Option<&Operation> {
        self.operations.get(id)
    }

    /// Every tag, sorted.
    pub(super) fn tags(&self) -> Vec<&str> {
        let mut tags: Vec<&str> = self.operations.values().map(|o| o.tag.as_str()).collect();
        tags.sort_unstable();
        tags.dedup();
        tags
    }

    /// The operations that fit `query` best (all of `tag` for a query
    /// without a meaningful word), best first, and how many fit.
    pub(super) fn search(
        &self,
        query: &str,
        tag: Option<&str>,
        limit: usize,
    ) -> (Vec<&Operation>, usize) {
        let mut wanted = words(query);
        wanted.retain(|w| !STOP_WORDS.contains(&w.as_str()));
        wanted.truncate(MAX_QUERY_WORDS);
        let mut hits: Vec<(usize, u32, &Operation)> = self
            .operations
            .values()
            .filter(|o| tag.is_none_or(|t| o.tag == t))
            .filter_map(|o| {
                let scores: Vec<u32> = wanted.iter().map(|w| o.words.score(w)).collect();
                let matched = scores.iter().filter(|s| **s > 0).count();
                let fits = matched > 0 || (wanted.is_empty() && tag.is_some());
                let whole = matched > 0 && o.words.named_by(&wanted);
                let score = scores.iter().sum::<u32>() + if whole { WHOLE_NAME } else { 0 };
                fits.then_some((matched, score, o))
            })
            .collect();
        // Stable: equal hits stay sorted by ID.
        hits.sort_by_key(|(matched, score, _)| std::cmp::Reverse((*matched, *score)));
        let total = hits.len();
        (
            hits.into_iter().take(limit).map(|(_, _, o)| o).collect(),
            total,
        )
    }

    /// `schema` with every `$ref` replaced by what it points at, in at most
    /// `budget` bytes of JSON: the deepest parts are left out first.
    pub(super) fn inline(&self, schema: &Value, budget: usize) -> Value {
        for depth in (0..=MAX_REF_DEPTH).rev() {
            let out = self.resolve(schema, depth, &mut Vec::new());
            if out.to_string().len() <= budget {
                return out;
            }
        }
        json!({"description": "Left out: too large to show."})
    }

    fn resolve<'a>(&'a self, value: &'a Value, depth: usize, open: &mut Vec<&'a str>) -> Value {
        match value {
            Value::Object(map) => {
                let name = map
                    .get("$ref")
                    .and_then(Value::as_str)
                    .and_then(|r| r.strip_prefix(REF_PREFIX));
                let mut out = match name {
                    Some(name) => self.target(name, depth, open),
                    None => Map::new(),
                };
                // Next to a `$ref`, the document only adds a description.
                for (k, v) in map {
                    if k != "$ref" {
                        out.insert(k.clone(), self.resolve(v, depth, open));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.resolve(v, depth, open)).collect())
            }
            other => other.clone(),
        }
    }

    /// What a `$ref` to `name` becomes.
    fn target<'a>(
        &'a self,
        name: &'a str,
        depth: usize,
        open: &mut Vec<&'a str>,
    ) -> Map<String, Value> {
        let Some(schema) = self.schemas.get(name) else {
            return Map::new();
        };
        let left_out = if open.contains(&name) {
            Some(format!("Nested `{name}`, the same shape as above."))
        } else if depth == 0 {
            Some(format!("`{name}`, left out here for its size."))
        } else {
            None
        };
        if let Some(note) = left_out {
            let mut stub = Map::new();
            if let Some(kind) = schema.get("type") {
                stub.insert("type".to_owned(), kind.clone());
            }
            stub.insert("x-omitted".to_owned(), Value::String(note));
            return stub;
        }
        open.push(name);
        let resolved = self.resolve(schema, depth - 1, open);
        open.pop();
        match resolved {
            Value::Object(map) => map,
            _ => Map::new(),
        }
    }

    /// The JSON Schema of an object holding `params`.
    pub(super) fn params_schema(&self, params: &[Param], budget: usize) -> Map<String, Value> {
        let mut properties = Map::new();
        for p in params {
            let mut schema = self.inline(&p.schema, budget);
            if let (Some(text), Value::Object(map)) = (&p.description, &mut schema) {
                map.insert("description".to_owned(), Value::String(text.clone()));
            }
            properties.insert(p.name.clone(), schema);
        }
        let required: Vec<&str> = params
            .iter()
            .filter(|p| p.required)
            .map(|p| p.name.as_str())
            .collect();
        object_schema(properties, &required)
    }

    /// Everything a client needs to call `op`: its parameters and body as
    /// JSON Schema, what it returns and how it fails.
    pub(super) fn describe(&self, op: &Operation) -> Value {
        /// Budgets in bytes; the largest body (creating a resource) is
        /// about 30 KB in full.
        const BODY: usize = 45_000;
        const PARAM: usize = 2_000;
        const RETURNS: usize = 12_000;
        let mut arguments = Map::new();
        if !op.path_params.is_empty() {
            let schema = self.params_schema(&op.path_params, PARAM);
            arguments.insert("path".to_owned(), Value::Object(schema));
        }
        if !op.query_params.is_empty() {
            let schema = self.params_schema(&op.query_params, PARAM);
            arguments.insert("query".to_owned(), Value::Object(schema));
        }
        if let Some(body) = &op.body {
            arguments.insert("body".to_owned(), self.inline(&body.schema, BODY));
        }
        let mut returns = Vec::new();
        let mut errors = Map::new();
        for (status, response) in object(&op.responses) {
            if status.starts_with('2') {
                let schema = &response["content"]["application/json"]["schema"];
                let mut schema = self.inline(schema, RETURNS);
                if op.id == super::SHORT_LIST {
                    shorten(&mut schema);
                }
                returns.push(json!({
                    "status": status,
                    "description": response["description"],
                    "schema": schema,
                }));
            } else {
                errors.insert(status.clone(), response["description"].clone());
            }
        }
        json!({
            "operation_id": op.id,
            "tool": op.class().tool(),
            "method": op.method.as_str(),
            "path": op.path,
            "summary": op.summary,
            "description": op.description,
            "arguments": arguments,
            "body_required": op.body.as_ref().is_some_and(|b| b.required),
            "returns": returns,
            "errors": errors,
        })
    }
}

/// Leaves in the schema of a resource list what `super::short_list` leaves
/// in the list. Nothing is required: it drops empty fields.
fn shorten(list: &mut Value) {
    let Some(item) = list
        .pointer_mut("/properties/items/items")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    item.remove("required");
    if let Some(fields) = item.get_mut("properties").and_then(Value::as_object_mut) {
        fields.retain(|name, _| super::RESOURCE_SUMMARY.contains(&name.as_str()));
        if let Some(status) = fields.get_mut("status") {
            forget(status, "containers");
        }
    }
}

/// Removes the property `name` from every object schema within `schema`.
fn forget(schema: &mut Value, name: &str) {
    match schema {
        Value::Object(map) => {
            if let Some(fields) = map.get_mut("properties").and_then(Value::as_object_mut) {
                fields.remove(name);
            }
            if let Some(required) = map.get_mut("required").and_then(Value::as_array_mut) {
                required.retain(|field| field.as_str() != Some(name));
            }
            map.values_mut().for_each(|inner| forget(inner, name));
        }
        Value::Array(items) => items.iter_mut().for_each(|inner| forget(inner, name)),
        _ => {}
    }
}

/// A closed JSON Schema object.
pub(super) fn object_schema(
    properties: Map<String, Value>,
    required: &[&str],
) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("type".to_owned(), json!("object"));
    out.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        out.insert("required".to_owned(), json!(required));
    }
    out.insert("additionalProperties".to_owned(), json!(false));
    out
}

/// The members of a JSON object (none for anything else).
fn object(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

fn operation(id: &str, method: Method, path: &str, spec: &Value) -> Operation {
    let text = |key: &str| {
        spec[key]
            .as_str()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|s| !s.is_empty())
    };
    let params = |place: &str| {
        spec["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["in"] == place)
            .filter_map(|p| {
                Some(Param {
                    name: p["name"].as_str()?.to_owned(),
                    required: p["required"].as_bool().unwrap_or(false),
                    schema: p.get("schema").cloned().unwrap_or_else(|| json!({})),
                    description: p["description"].as_str().map(str::to_owned),
                })
            })
            .collect::<Vec<Param>>()
    };
    let request = &spec["requestBody"];
    let body = request["content"]["application/json"]
        .get("schema")
        .map(|schema| Body {
            schema: schema.clone(),
            required: request["required"].as_bool().unwrap_or(false),
        });
    let tag = spec["tags"][0].as_str().unwrap_or_default().to_owned();
    let description = text("description");
    // Some generated routes have no summary: their name says it.
    let summary = text("summary").unwrap_or_else(|| words(id).join(" "));
    Operation {
        words: Words {
            id: words(id),
            tag: words(&tag),
            path: words(path.trim_start_matches("/api/v1")),
            summary: words(&summary),
            description: words(description.as_deref().unwrap_or_default()),
        },
        id: id.to_owned(),
        method,
        path: path.to_owned(),
        tag,
        summary,
        description,
        path_params: params("path"),
        query_params: params("query"),
        body,
        responses: spec["responses"].clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Value {
        serde_json::to_value(crate::api::authenticated_openapi()).unwrap()
    }

    fn specs(document: &Value) -> Vec<(String, Value)> {
        object(&document["paths"])
            .flat_map(|(_, item)| object(item))
            .map(|(_, spec)| {
                (
                    spec["operationId"].as_str().unwrap().to_owned(),
                    spec.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn every_excluded_operation_exists_once() {
        let document = document();
        let known: Vec<String> = specs(&document).into_iter().map(|(id, _)| id).collect();
        let mut seen = Vec::new();
        for e in EXCLUDED {
            for id in e.operations {
                assert!(known.iter().any(|k| k == id), "{id} does not exist");
                assert!(!seen.contains(id), "{id} is listed twice");
                assert!(catalog().get(id).is_none(), "{id} is callable");
                seen.push(*id);
            }
        }
        assert_eq!(known.len(), catalog().operations.len() + seen.len());
    }

    /// A new stream, upload, download or session-only endpoint must be
    /// added to [`EXCLUDED`].
    #[test]
    fn callable_operations_speak_json_and_accept_tokens() {
        for (id, spec) in specs(&document()) {
            if excluded(&id).is_some() {
                continue;
            }
            for p in spec["parameters"].as_array().into_iter().flatten() {
                assert!(p["in"] == "path" || p["in"] == "query", "{id}: {p}");
            }
            if !spec["requestBody"].is_null() {
                let content = &spec["requestBody"]["content"];
                assert!(content.get("application/json").is_some(), "{id}: body");
            }
            for (status, response) in object(&spec["responses"]) {
                assert!(!status.starts_with('1'), "{id} is a stream");
                if status.starts_with('2') && status != "204" {
                    let content = &response["content"];
                    assert!(content.get("application/json").is_some(), "{id}: {status}");
                }
            }
            assert!(
                !spec["responses"].to_string().contains("session_required"),
                "{id} needs a browser session"
            );
        }
    }

    #[test]
    fn account_security_is_not_callable() {
        let callable: Vec<&str> = catalog()
            .operations
            .values()
            .filter(|o| o.tag == "account" || o.tag == "chat")
            .map(|o| o.id.as_str())
            .collect();
        assert_eq!(callable, ["getAccount", "listMyInvites"]);
    }

    #[test]
    fn every_schema_resolves_within_its_budget() {
        fn refs(v: &Value) -> bool {
            match v {
                Value::Object(m) => m.contains_key("$ref") || m.values().any(refs),
                Value::Array(a) => a.iter().any(refs),
                _ => false,
            }
        }
        let c = catalog();
        for op in c.operations.values() {
            let text = c.describe(op).to_string();
            assert!(!refs(&c.describe(op)), "{}", op.id);
            assert!(text.len() < 95_000, "{}: {}", op.id, text.len());
            for p in &op.path_params {
                assert!(op.path.contains(&format!("{{{}}}", p.name)), "{}", op.id);
            }
            assert_eq!(op.path.matches('{').count(), op.path_params.len());
        }
    }

    /// A path value like `export` must not turn a callable route into one
    /// that is left out.
    #[test]
    fn no_path_value_reaches_an_excluded_route() {
        let document = document();
        for (path, item) in object(&document["paths"]) {
            for (method, spec) in object(item) {
                if excluded(spec["operationId"].as_str().unwrap()).is_none() {
                    continue;
                }
                for op in catalog().operations.values() {
                    let (a, b) = (path.split('/'), op.path.split('/'));
                    let reaches = a.clone().count() == b.clone().count()
                        && a.zip(b).all(|(a, b)| a == b || b.starts_with('{'));
                    let same_method = op.method.as_str().eq_ignore_ascii_case(method);
                    assert!(!(reaches && same_method), "{} reaches {path}", op.id);
                }
            }
        }
    }

    #[test]
    fn recursion_and_size_are_bounded() {
        let c = Catalog::build(&json!({"components": {"schemas": {
            "Tree": {"type": "object", "properties": {
                "children": {"type": "array", "items": {"$ref": "#/components/schemas/Tree"}},
                "leaf": {"$ref": "#/components/schemas/Leaf", "description": "The leaf."},
            }},
            "Leaf": {"type": "string", "description": "x".repeat(500)},
        }}}));
        let tree = json!({"$ref": "#/components/schemas/Tree"});
        let full = c.inline(&tree, 10_000);
        assert_eq!(full["properties"]["children"]["items"]["type"], "object");
        assert!(full["properties"]["children"]["items"]["x-omitted"].is_string());
        // What stands next to a `$ref` wins.
        assert_eq!(full["properties"]["leaf"]["description"], "The leaf.");
        let leaf = json!({"items": {"$ref": "#/components/schemas/Leaf"}});
        let small = c.inline(&leaf, 200);
        assert_eq!(small["items"]["type"], "string");
        assert!(small["items"]["x-omitted"].is_string());
        assert!(
            c.inline(&json!({"description": "y".repeat(500)}), 100)["description"]
                .as_str()
                .unwrap()
                .starts_with("Left out")
        );
        // An unknown reference is no constraint.
        assert_eq!(
            c.inline(&json!({"$ref": "#/components/schemas/Nope"}), 100),
            json!({})
        );
    }

    #[test]
    fn the_short_list_is_described_as_it_is() {
        let c = catalog();
        let described = c.describe(c.get(super::super::SHORT_LIST).unwrap());
        let item = &described["returns"][0]["schema"]["properties"]["items"]["items"];
        let fields = item["properties"].as_object().unwrap();
        assert!(fields.contains_key("id") && fields.contains_key("release"));
        assert!(!fields.contains_key("spec") && !fields.contains_key("files"));
        assert!(item.get("required").is_none());
        let status = fields["status"].to_string();
        assert!(status.contains("\"healthy\"") && !status.contains("\"containers\""));
    }

    #[test]
    fn classes_follow_the_method() {
        let class = |id: &str| catalog().get(id).unwrap().class();
        assert_eq!(class("listOrgs"), Class::Read);
        assert_eq!(class("deployResource"), Class::Write);
        assert_eq!(class("updateResource"), Class::Write);
        assert_eq!(class("deleteResource"), Class::Delete);
    }

    #[test]
    fn words_split_names() {
        assert_eq!(
            words("listBackupPolicies /api/{org_id}"),
            ["list", "backup", "policy", "api", "org", "id"]
        );
        assert_eq!(words("DNS access"), ["dns", "access"]);
        assert!(words(" ,").is_empty());
    }

    #[test]
    fn search_ranks_and_bounds() {
        let c = catalog();
        let first = |q: &str| c.search(q, None, 5).0[0].id.clone();
        assert_eq!(first("roll back a resource"), "rollbackResource");
        assert_eq!(first("list the projects"), "listProjects");
        // Apps and services are resources to the API.
        for q in [
            "create app",
            "create application",
            "new app",
            "create a service",
        ] {
            assert_eq!(first(q), "createResource", "{q}");
        }
        assert_eq!(first("restart app"), "restartResource");
        assert_eq!(first("delete app"), "deleteResource");
        assert_eq!(first("import github app"), "importGithubApp");
        let (hits, total) = c.search("resource", None, 3);
        assert_eq!(hits.len(), 3);
        assert!(total > 3);
        assert!(c.search("zzzz", None, 5).0.is_empty());
        assert!(c.search("", None, 5).0.is_empty());
        let (hits, _) = c.search("", Some("cron"), 50);
        assert!(!hits.is_empty() && hits.iter().all(|o| o.tag == "cron"));
        assert!(c.search("cron", Some("nope"), 5).0.is_empty());
    }
}
