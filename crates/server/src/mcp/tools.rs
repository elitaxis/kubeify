//! The tools: a handful for everyday work, one row each in [`COMMON`], and
//! generic ones that find, describe and call every other operation.
//!
//! [`plan`] turns a tool call into an answer or one REST request and does no
//! I/O; running the request is [`super::Mcp`]'s job.

use std::sync::OnceLock;

use serde_json::{Map, Value, json};

use super::catalog::{Catalog, Class, Operation, Param, catalog, excluded, object_schema};
use super::protocol::clip;

/// Tools for everyday work: name, operation, description. The input schema
/// comes from the operation: path and query parameters and, where no name
/// collides, the fields of the body as well.
const COMMON: &[(&str, &str, &str)] = &[
    (
        "get_my_permissions",
        "getMyPermissions",
        "What you may do, in general or in one organization, project or environment. Check it when a call is refused.",
    ),
    (
        "list_orgs",
        "listOrgs",
        "Your organizations. Start here to find IDs.",
    ),
    (
        "list_projects",
        "listProjects",
        "The projects of an organization, with a summary of what their resources are doing.",
    ),
    (
        "list_environments",
        "listEnvironments",
        "The environments of a project.",
    ),
    (
        "list_resources",
        "listResources",
        "The apps, services, databases and volumes of an environment, in short: kind, address, release and status. get_resource has the configuration.",
    ),
    (
        "get_resource",
        "getResource",
        "One resource: configuration, placement and status.",
    ),
    (
        "deploy_resource",
        "deployResource",
        "Deploy a resource's current configuration. Returns the queued deployment, or an approval request in a protected environment.",
    ),
    (
        "redeploy_resource",
        "redeployResource",
        "Run the current release again with fresh containers: same image and configuration.",
    ),
    (
        "rollback_resource",
        "rollbackResource",
        "Go back to an earlier successful deployment (see list_deployments).",
    ),
    (
        "restart_resource",
        "restartResource",
        "Restart a resource's containers one after another.",
    ),
    (
        "stop_resource",
        "stopResource",
        "Stop a resource. It is unavailable until started again; data is kept.",
    ),
    (
        "start_resource",
        "startResource",
        "Start a stopped resource.",
    ),
    (
        "scale_resource",
        "scaleResource",
        "Change how many replicas a resource runs.",
    ),
    (
        "list_deployments",
        "listDeployments",
        "A resource's deployments, newest first.",
    ),
    (
        "get_deployment",
        "getDeployment",
        "One deployment: state, stages, timing and error. Poll it after a deploy.",
    ),
    (
        "get_deployment_logs",
        "deploymentLogs",
        "The build and rollout log of a deployment.",
    ),
    (
        "cancel_deployment",
        "cancelDeployment",
        "Cancel a queued or running deployment.",
    ),
    (
        "search_logs",
        "searchLogs",
        "Search the stored logs of a running resource, newest first. Narrow it with q, level, since and limit.",
    ),
    (
        "list_attention",
        "listAttention",
        "What needs attention in an organization: failures, pending approvals, updates, certificates, backups.",
    ),
    (
        "list_servers",
        "listServers",
        "The servers and their health.",
    ),
    (
        "get_server",
        "getServer",
        "One server: health, facts and capacity.",
    ),
    (
        "list_resource_variables",
        "listResourceVariables",
        "A resource's own environment variables; secret values are masked.",
    ),
    (
        "create_resource_variable",
        "createResourceVariable",
        "Add an environment variable to a resource. It applies from the next deploy.",
    ),
    (
        "update_variable",
        "updateVariable",
        "Change an environment variable. It applies from the next deploy.",
    ),
    ("list_domains", "listDomains", "The domains of a resource."),
    (
        "create_domain",
        "createDomain",
        "Route a domain name to a resource. access: tailscale serves it only to devices on the server's tailnet.",
    ),
    (
        "list_databases",
        "listDatabases",
        "The databases of an environment; passwords are masked.",
    ),
    (
        "create_database",
        "createDatabase",
        "Create a database, and deploy it unless told otherwise.",
    ),
    (
        "list_backups",
        "listResourceBackups",
        "The backups of a resource, newest first.",
    ),
    ("create_backup", "createBackup", "Back up a resource now."),
];

/// Bytes of schema for the body, and for one parameter, of a tool: every
/// client reads the whole tool list, so deep parts are left out
/// (`describe_operation` has them).
const TOOL_BODY_BUDGET: usize = 4_000;
const TOOL_PARAM_BUDGET: usize = 1_000;

/// Operations a search returns, unless asked for another number.
const SEARCH_DEFAULT: usize = 15;
const SEARCH_MAX: usize = 50;

/// How a tool takes the request body.
#[derive(Debug, PartialEq, Eq)]
enum BodyStyle {
    /// It takes none.
    None,
    /// Its fields are arguments of the tool.
    Fields(Vec<String>),
    /// It is the argument `body`.
    Whole,
}

/// A tool for one operation.
#[derive(Debug)]
struct Common {
    name: &'static str,
    description: &'static str,
    operation: &'static Operation,
    body: BodyStyle,
    schema: Value,
}

impl Common {
    fn new(
        catalog: &'static Catalog,
        (name, id, description): (&'static str, &str, &'static str),
    ) -> Option<Self> {
        let operation = catalog.get(id)?;
        let mut properties = Map::new();
        let mut required: Vec<&str> = Vec::new();
        for params in [&operation.path_params, &operation.query_params] {
            let mut schema = catalog.params_schema(params, TOOL_PARAM_BUDGET);
            if let Some(Value::Object(p)) = schema.remove("properties") {
                properties.extend(p);
            }
            required.extend(
                params
                    .iter()
                    .filter(|p| p.required)
                    .map(|p| p.name.as_str()),
            );
        }
        let mut body_fields = Vec::new();
        let body = match &operation.body {
            None => BodyStyle::None,
            Some(body) => {
                let schema = catalog.inline(&body.schema, TOOL_BODY_BUDGET);
                if let Some(fields) = plain_fields(&schema, &properties) {
                    body_fields = schema["required"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    let names = fields.keys().cloned().collect();
                    properties.extend(fields.clone());
                    BodyStyle::Fields(names)
                } else {
                    properties.insert("body".to_owned(), schema);
                    if body.required {
                        required.push("body");
                    }
                    BodyStyle::Whole
                }
            }
        };
        required.extend(body_fields.iter().map(String::as_str));
        let schema = Value::Object(object_schema(properties, &required));
        Some(Self {
            name,
            description,
            operation,
            body,
            schema,
        })
    }

    fn definition(&self) -> Value {
        let annotations = match self.operation.class() {
            Class::Read => json!({"readOnlyHint": true}),
            // Creating only adds; everything else replaces or interrupts
            // something.
            _ => json!({
                "readOnlyHint": false,
                "destructiveHint": !self.operation.id.starts_with("create"),
            }),
        };
        definition(
            self.name,
            self.description,
            self.schema.clone(),
            annotations,
        )
    }

    /// Sorts the arguments into path, query and body.
    fn plan(&self, arguments: Map<String, Value>) -> Plan {
        let op = self.operation;
        let (mut path, mut query, mut fields) = (Map::new(), Map::new(), Map::new());
        let mut body = None;
        let mut unknown = Vec::new();
        for (name, value) in arguments {
            let among = |params: &[Param]| params.iter().any(|p| p.name == name);
            if among(&op.path_params) {
                path.insert(name, value);
            } else if among(&op.query_params) {
                query.insert(name, value);
            } else {
                match &self.body {
                    BodyStyle::Fields(names) if names.contains(&name) => {
                        fields.insert(name, value);
                    }
                    BodyStyle::Whole if name == "body" => body = Some(value),
                    _ => unknown.push(name),
                }
            }
        }
        if !unknown.is_empty() {
            let known: Vec<&String> = self.schema["properties"]
                .as_object()
                .into_iter()
                .flat_map(Map::keys)
                .collect();
            return Plan::refuse(format!(
                "Unknown arguments: {}. `{}` takes: {}.",
                list(&unknown),
                self.name,
                list(&known)
            ));
        }
        if matches!(self.body, BodyStyle::Fields(_)) {
            body = Some(Value::Object(fields));
        }
        Plan::call(op, &path, &query, body)
    }
}

/// The fields of a body schema, if they can stand next to `taken`: a plain
/// closed object with no name in common.
fn plain_fields<'a>(
    schema: &'a Value,
    taken: &Map<String, Value>,
) -> Option<&'a Map<String, Value>> {
    let composed = ["oneOf", "anyOf", "allOf"]
        .iter()
        .any(|k| schema.get(*k).is_some());
    let open = schema
        .get("additionalProperties")
        .is_some_and(|v| *v != Value::Bool(false));
    if schema["type"] != "object" || composed || open {
        return None;
    }
    let fields = schema["properties"].as_object()?;
    let collides = fields.keys().any(|k| k == "body" || taken.contains_key(k));
    (!collides).then_some(fields)
}

fn common() -> &'static [Common] {
    static TOOLS: OnceLock<Vec<Common>> = OnceLock::new();
    TOOLS.get_or_init(|| {
        COMMON
            .iter()
            .filter_map(|row| Common::new(catalog(), *row))
            .collect()
    })
}

/// The tool to call an operation with.
fn tool_for(op: &Operation) -> &'static str {
    common()
        .iter()
        .find(|t| t.operation.id == op.id)
        .map_or(op.class().tool(), |t| t.name)
}

fn definition(name: &str, description: &str, schema: Value, annotations: Value) -> Value {
    let words = name.replace('_', " ");
    let title: String = words
        .chars()
        .enumerate()
        .map(|(i, c)| if i == 0 { c.to_ascii_uppercase() } else { c })
        .collect();
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": schema,
        "annotations": annotations,
    })
}

/// Every tool, as `tools/list` returns them.
pub(super) fn definitions() -> &'static Value {
    static LIST: OnceLock<Value> = OnceLock::new();
    LIST.get_or_init(|| {
        let read = json!({"readOnlyHint": true});
        let write = json!({"readOnlyHint": false, "destructiveHint": true});
        let mut tools: Vec<Value> = common().iter().map(Common::definition).collect();
        tools.push(definition(
            "search_operations",
            &format!(
                "Find API operations by keywords. Use it for anything the other tools do not cover. Returns operation IDs, best match first, and the tool to call each with. Tags: {}.",
                catalog().tags().join(", ")
            ),
            json!({
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Keywords, e.g. `renew certificate`. May be empty with a tag."},
                    "tag": {"type": "string", "description": "Only operations with this tag."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": SEARCH_MAX, "description": format!("Most results (default {SEARCH_DEFAULT}).")},
                },
                "required": ["query"],
                "additionalProperties": false,
            }),
            read.clone(),
        ));
        tools.push(definition(
            "describe_operation",
            "What one operation takes (path, query and body as JSON Schema), returns and refuses. Read it before calling an operation for the first time.",
            json!({
                "type": "object",
                "properties": {
                    "operation_id": {"type": "string", "description": "From search_operations."},
                },
                "required": ["operation_id"],
                "additionalProperties": false,
            }),
            read.clone(),
        ));
        for (class, what, annotations) in [
            (Class::Read, "Call an operation that reads (GET). It changes nothing.", read),
            (
                Class::Write,
                "Call an operation that creates or changes something (POST, PUT, PATCH). Some interrupt services, replace data or reveal secrets: confirm those with the user first.",
                write.clone(),
            ),
            (
                Class::Delete,
                "Call an operation that deletes (DELETE). Confirm with the user first.",
                write,
            ),
        ] {
            tools.push(definition(class.tool(), what, call_schema(class), annotations));
        }
        Value::Array(tools)
    })
}

fn call_schema(class: Class) -> Value {
    let mut properties = Map::new();
    let mut add = |name: &str, schema: Value| properties.insert(name.to_owned(), schema);
    add(
        "operation_id",
        json!({"type": "string", "description": "From search_operations."}),
    );
    add(
        "path",
        json!({"type": "object", "description": "Path parameters by name.", "additionalProperties": true}),
    );
    add(
        "query",
        json!({"type": "object", "description": "Query parameters by name.", "additionalProperties": true}),
    );
    if class != Class::Read {
        add(
            "body",
            json!({"type": "object", "description": "JSON request body, if the operation takes one.", "additionalProperties": true}),
        );
    }
    Value::Object(object_schema(properties, &["operation_id"]))
}

/// What a tool answers.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Output {
    pub(super) text: String,
    pub(super) is_error: bool,
    /// The permission the token lacks although its user has it, when that
    /// is why the call was refused.
    pub(super) missing_scope: Option<String>,
}

impl Output {
    /// An answer, or a refusal, with nothing else to say.
    pub(super) fn new(text: String, is_error: bool) -> Self {
        Self {
            text,
            is_error,
            missing_scope: None,
        }
    }
}

/// What a tool call comes down to.
#[derive(Debug)]
pub(super) enum Plan {
    /// An answer without a request.
    Answer(Output),
    /// One REST request.
    Call {
        operation: &'static Operation,
        /// Path and query.
        uri: String,
        body: Option<Value>,
    },
}

impl Plan {
    fn answer(value: &Value) -> Self {
        Self::Answer(Output::new(value.to_string(), false))
    }

    fn refuse(why: impl Into<String>) -> Self {
        Self::Answer(Output::new(why.into(), true))
    }

    /// The request for `op`, once its parameters check out.
    fn call(
        op: &'static Operation,
        path: &Map<String, Value>,
        query: &Map<String, Value>,
        body: Option<Value>,
    ) -> Self {
        let mut problems = Vec::new();
        let path = collect("path", &op.path_params, path, &mut problems);
        let query = collect("query", &op.query_params, query, &mut problems);
        let body = body.filter(|b| !b.is_null());
        match (&op.body, &body) {
            (None, Some(_)) => problems.push("it takes no `body`".to_owned()),
            (Some(expected), None) if expected.required => {
                problems.push("`body` is missing (send {} to leave every field out)".to_owned())
            }
            _ => {}
        }
        if problems.is_empty() {
            match fill(&op.path, &path) {
                Ok(mut uri) => {
                    if !query.is_empty() {
                        let mut pairs = url::form_urlencoded::Serializer::new(String::new());
                        pairs.extend_pairs(&query);
                        uri.push('?');
                        uri.push_str(&pairs.finish());
                    }
                    return Self::Call {
                        operation: op,
                        uri,
                        body,
                    };
                }
                Err(problem) => problems.push(problem),
            }
        }
        Self::refuse(format!(
            "`{}` was not called: {}. See describe_operation.",
            op.id,
            problems.join("; ")
        ))
    }
}

/// Checks the given values of `params` and returns them as text, in the
/// order of the operation. The API takes no repeated query parameters, so
/// every value is a single one.
fn collect(
    place: &str,
    params: &[Param],
    given: &Map<String, Value>,
    problems: &mut Vec<String>,
) -> Vec<(String, String)> {
    let unknown: Vec<&String> = given
        .keys()
        .filter(|name| !params.iter().any(|p| p.name == **name))
        .collect();
    if !unknown.is_empty() {
        let known: Vec<&String> = params.iter().map(|p| &p.name).collect();
        problems.push(if known.is_empty() {
            format!("it takes no {place} parameters, got {}", list(&unknown))
        } else {
            format!(
                "unknown {place} parameters {}; it takes {}",
                list(&unknown),
                list(&known)
            )
        });
    }
    let mut out = Vec::new();
    for p in params {
        let text = match given.get(&p.name) {
            None | Some(Value::Null) => {
                if p.required {
                    problems.push(format!("the {place} parameter `{}` is missing", p.name));
                }
                continue;
            }
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(_) => {
                problems.push(format!(
                    "the {place} parameter `{}` must be a single value",
                    p.name
                ));
                continue;
            }
        };
        out.push((p.name.clone(), text));
    }
    out
}

/// A path template with every `{name}` replaced by its value, encoded as one
/// path segment.
fn fill(template: &str, values: &[(String, String)]) -> Result<String, String> {
    let mut out = String::with_capacity(template.len() + 64);
    for segment in template.split('/').skip(1) {
        out.push('/');
        let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
            out.push_str(segment);
            continue;
        };
        let value = values
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or_default();
        // Dot segments would address another route once normalized.
        if matches!(value, "" | "." | "..") {
            return Err(format!("the path parameter `{name}` is not valid"));
        }
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    Ok(out)
}

/// Names in backticks, separated by commas (a client's text is cut short).
fn list(names: &[impl AsRef<str>]) -> String {
    names
        .iter()
        .take(40)
        .map(|n| format!("`{}`", clip(n.as_ref(), 80)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The name of a tool, if there is one (never the client's own text).
pub(super) fn known(name: &str) -> Option<&'static str> {
    const GENERIC: [&str; 5] = [
        "search_operations",
        "describe_operation",
        "read_operation",
        "write_operation",
        "delete_operation",
    ];
    GENERIC
        .into_iter()
        .chain(common().iter().map(|t| t.name))
        .find(|n| *n == name)
}

/// Works out what calling the tool `name` (one of [`known`]) means.
pub(super) fn plan(name: &str, mut arguments: Map<String, Value>) -> Plan {
    if let Some(tool) = common().iter().find(|t| t.name == name) {
        return tool.plan(arguments);
    }
    let accepted: &[&str] = match name {
        "search_operations" => &["query", "tag", "limit"],
        "describe_operation" => &["operation_id"],
        "read_operation" => &["operation_id", "path", "query"],
        _ => &["operation_id", "path", "query", "body"],
    };
    let unknown: Vec<&String> = arguments
        .keys()
        .filter(|k| !accepted.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        return Plan::refuse(format!(
            "Unknown arguments: {}. `{name}` takes: {}.",
            list(&unknown),
            list(accepted)
        ));
    }
    if name == "search_operations" {
        return search(&arguments);
    }
    let Some(id) = arguments.get("operation_id").and_then(Value::as_str) else {
        return Plan::refuse("`operation_id` is missing; find it with search_operations.");
    };
    let Some(op) = catalog().get(id) else {
        return Plan::refuse(match excluded(id) {
            Some(reason) => format!("`{id}` is not available here: {reason}."),
            None => format!(
                "There is no operation `{}`; find it with search_operations.",
                clip(id, 80)
            ),
        });
    };
    if name == "describe_operation" {
        return Plan::answer(&catalog().describe(op));
    }
    if op.class().tool() != name {
        return Plan::refuse(format!(
            "`{id}` is a {} operation; call it with `{}`.",
            op.method,
            op.class().tool()
        ));
    }
    let body = arguments.remove("body");
    let mut object = |key: &str| match arguments.remove(key) {
        None | Some(Value::Null) => Some(Map::new()),
        Some(Value::Object(map)) => Some(map),
        Some(_) => None,
    };
    let (Some(path), Some(query)) = (object("path"), object("query")) else {
        return Plan::refuse("`path` and `query` must be objects of parameters by name.");
    };
    Plan::call(op, &path, &query, body)
}

fn search(arguments: &Map<String, Value>) -> Plan {
    let text = |key: &str| arguments.get(key).and_then(Value::as_str);
    let query = text("query").unwrap_or_default();
    let tag = text("tag").filter(|t| !t.is_empty());
    let limit = arguments
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(SEARCH_DEFAULT)
        .clamp(1, SEARCH_MAX);
    let (hits, total) = catalog().search(clip(query, 500), tag, limit);
    if hits.is_empty() {
        return Plan::refuse(format!(
            "No operation matches. Use a few plain keywords, or an empty query with one of these tags: {}.",
            catalog().tags().join(", ")
        ));
    }
    let operations: Vec<Value> = hits
        .iter()
        .map(|op| {
            json!({
                "operation_id": op.id,
                "method": op.method.as_str(),
                "tag": op.tag,
                "summary": clip(&op.summary, 240),
                "tool": tool_for(op),
            })
        })
        .collect();
    Plan::answer(&json!({"operations": operations, "matches": total}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0190c0de-0000-7000-8000-000000000000";

    fn args(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("not an object: {other}"),
        }
    }

    #[track_caller]
    fn called(name: &str, arguments: Value) -> (&'static str, String, Option<Value>) {
        match plan(name, args(arguments)) {
            Plan::Call {
                operation,
                uri,
                body,
            } => (operation.id.as_str(), uri, body),
            Plan::Answer(o) => panic!("not called: {}", o.text),
        }
    }

    #[track_caller]
    fn refused(name: &str, arguments: Value) -> String {
        match plan(name, args(arguments)) {
            Plan::Answer(o) if o.is_error => o.text,
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn every_common_tool_exists_and_names_are_unique() {
        for (name, id, _) in COMMON {
            assert!(catalog().get(id).is_some(), "{name}: no operation {id}");
        }
        assert_eq!(common().len(), COMMON.len());
        let list = definitions().as_array().unwrap();
        let mut names: Vec<&str> = list.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names.len(), COMMON.len() + 5);
        assert!(names.iter().all(|n| known(n) == Some(*n)));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), list.len());
        assert_eq!(known("nope"), None);
        // The whole list goes into the context of every model.
        let size = definitions().to_string().len();
        assert!(size < 60_000, "{size} bytes");
    }

    #[test]
    fn schemas_are_closed_objects() {
        for tool in definitions().as_array().unwrap() {
            let schema = &tool["inputSchema"];
            assert_eq!(schema["type"], "object", "{tool}");
            assert_eq!(schema["additionalProperties"], false, "{tool}");
            for name in schema["required"].as_array().into_iter().flatten() {
                let name = name.as_str().unwrap();
                assert!(schema["properties"].get(name).is_some(), "{tool}: {name}");
            }
            assert!(!schema.to_string().contains("\"$ref\""), "{tool}");
        }
    }

    #[test]
    fn annotations_are_honest() {
        for tool in definitions().as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            let read_only = tool["annotations"]["readOnlyHint"] == true;
            if let Some(t) = common().iter().find(|t| t.name == name) {
                assert_eq!(read_only, t.operation.class() == Class::Read, "{name}");
            }
            if !read_only {
                let destructive = tool["annotations"]["destructiveHint"] == true;
                assert_eq!(destructive, !name.starts_with("create_"), "{name}");
            }
        }
    }

    #[test]
    fn arguments_go_where_they_belong() {
        assert_eq!(
            called("list_orgs", json!({})),
            ("listOrgs", "/api/v1/orgs".to_owned(), None)
        );
        let (_, uri, body) = called(
            "search_logs",
            json!({"resource_id": ID, "q": "a&b=c d", "limit": 5, "regex": true, "level": null}),
        );
        assert_eq!(
            uri,
            format!("/api/v1/resources/{ID}/logs?q=a%26b%3Dc+d&regex=true&limit=5")
        );
        assert_eq!(body, None);
        // Body fields stand next to the path parameters.
        let (_, uri, body) = called("scale_resource", json!({"resource_id": ID, "replicas": 2}));
        assert_eq!(uri, format!("/api/v1/resources/{ID}/scale"));
        assert_eq!(body, Some(json!({"replicas": 2})));
        assert_eq!(
            called("restart_resource", json!({"resource_id": ID})).2,
            Some(json!({}))
        );
        // A composed body stays whole.
        let (_, _, body) = called(
            "create_domain",
            json!({"resource_id": ID, "body": {"hostname": "a.example"}}),
        );
        assert_eq!(body, Some(json!({"hostname": "a.example"})));
        let (id, _, body) = called(
            "write_operation",
            json!({"operation_id": "stopResource", "path": {"resource_id": ID}, "body": {}}),
        );
        assert_eq!((id, body), ("stopResource", Some(json!({}))));
    }

    #[test]
    fn wrong_arguments_are_named() {
        let e = refused("get_resource", json!({"id": ID}));
        assert!(e.contains("`id`") && e.contains("`resource_id`"), "{e}");
        let e = refused("get_resource", json!({}));
        assert!(e.contains("`resource_id` is missing"), "{e}");
        let e = refused("get_resource", json!({"resource_id": [ID]}));
        assert!(e.contains("single value"), "{e}");
        let e = refused(
            "read_operation",
            json!({"operation_id": "listOrgs", "query": {"page": 2}}),
        );
        assert!(e.contains("`page`"), "{e}");
        let e = refused(
            "read_operation",
            json!({"operation_id": "listOrgs", "path": "x"}),
        );
        assert!(e.contains("objects"), "{e}");
        let e = refused(
            "write_operation",
            json!({"operation_id": "stopResource", "path": {"resource_id": ID}}),
        );
        assert!(e.contains("`body` is missing"), "{e}");
        let e = refused(
            "write_operation",
            json!({"operation_id": "cancelDeployment", "path": {"deployment_id": ID}, "body": {"a": 1}}),
        );
        assert!(e.contains("takes no `body`"), "{e}");
        assert!(refused("read_operation", json!({})).contains("operation_id"));
        assert!(
            refused("read_operation", json!({"operation_id": "nope"})).contains("no operation")
        );
    }

    #[test]
    fn classes_do_not_mix() {
        let id = |id: &str| json!({"operation_id": id, "path": {"resource_id": ID}});
        for (tool, operation, right) in [
            ("read_operation", "deleteResource", "delete_operation"),
            ("read_operation", "stopResource", "write_operation"),
            ("write_operation", "deleteResource", "delete_operation"),
            ("write_operation", "getResource", "read_operation"),
            ("delete_operation", "getResource", "read_operation"),
        ] {
            let e = refused(tool, id(operation));
            assert!(e.contains(&format!("`{right}`")), "{tool} {operation}: {e}");
        }
    }

    #[test]
    fn excluded_operations_say_why() {
        for id in ["createApiToken", "openHostShell", "exportResourceVariables"] {
            for tool in ["read_operation", "write_operation", "describe_operation"] {
                let e = refused(tool, json!({"operation_id": id}));
                assert!(e.contains("not available here"), "{e}");
            }
        }
    }

    #[test]
    fn path_values_stay_one_segment() {
        let values = |v: &str| vec![("id".to_owned(), v.to_owned())];
        let fill = |v: &str| fill("/api/v1/orgs/{id}/projects", &values(v));
        assert_eq!(fill("abc").unwrap(), "/api/v1/orgs/abc/projects");
        for (raw, encoded) in [
            ("../me", "..%2Fme"),
            ("a/b", "a%2Fb"),
            ("a?x=1#y", "a%3Fx%3D1%23y"),
            ("%2e%2e", "%252e%252e"),
            ("é \n", "%C3%A9%20%0A"),
            ("...", "..."),
        ] {
            assert_eq!(
                fill(raw).unwrap(),
                format!("/api/v1/orgs/{encoded}/projects")
            );
        }
        for bad in ["", ".", ".."] {
            assert!(fill(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn search_names_the_tool() {
        let Plan::Answer(o) = plan(
            "search_operations",
            args(json!({"query": "rollback resource"})),
        ) else {
            panic!("search does not call the API");
        };
        let found: Value = serde_json::from_str(&o.text).unwrap();
        assert_eq!(found["operations"][0]["operation_id"], "rollbackResource");
        assert_eq!(found["operations"][0]["tool"], "rollback_resource");
        let e = refused("search_operations", json!({"query": "zzzz"}));
        assert!(e.contains("deployments"), "{e}");
    }
}
