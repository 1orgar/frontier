use serde_json::{Value, json};

use crate::intelligence::{
    execute_tool, get_prompt, list_prompts, list_resources, list_tool_definitions, read_resource,
};
use crate::upstream::ReadOnlyUpstream;

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
pub const DEFAULT_NEGOTIATED_VERSION: &str = "2025-11-25";

pub enum McpOutcome {
    /// JSON-RPC response object (or batch array) to return (`HTTP 200` or `stdio` line).
    Response {
        payload: Value,
        is_initialize: bool,
        negotiated_version: Option<String>,
    },
    /// Valid JSON-RPC notification requiring no response payload (`HTTP 202 Accepted` / no `stdio` line).
    NotificationAccepted,
}

pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested.map(str::trim) {
        for &v in SUPPORTED_PROTOCOL_VERSIONS {
            if v == req {
                return v;
            }
        }
    }
    DEFAULT_NEGOTIATED_VERSION
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

/// Processes a raw JSON-RPC 2.0 request (single object or batch array) against `ReadOnlyUpstream`.
pub fn handle_jsonrpc_bytes(upstream: &ReadOnlyUpstream, raw: &[u8]) -> McpOutcome {
    let parsed: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => {
            return McpOutcome::Response {
                payload: jsonrpc_err(Value::Null, -32700, format!("Parse error: {e}")),
                is_initialize: false,
                negotiated_version: None,
            };
        }
    };

    match parsed {
        Value::Object(_) => handle_single_message(upstream, &parsed),
        Value::Array(items) => {
            if items.is_empty() {
                return McpOutcome::Response {
                    payload: jsonrpc_err(Value::Null, -32600, "Invalid Request: empty batch"),
                    is_initialize: false,
                    negotiated_version: None,
                };
            }
            let mut responses = Vec::new();
            let mut saw_init = false;
            let mut neg_ver = None;
            for item in &items {
                if !item.is_object() {
                    responses.push(jsonrpc_err(
                        Value::Null,
                        -32600,
                        "Invalid Request: batch item must be an object",
                    ));
                    continue;
                }
                match handle_single_message(upstream, item) {
                    McpOutcome::Response {
                        payload,
                        is_initialize,
                        negotiated_version,
                    } => {
                        if is_initialize {
                            saw_init = true;
                            neg_ver = negotiated_version;
                        }
                        responses.push(payload);
                    }
                    McpOutcome::NotificationAccepted => {}
                }
            }
            if responses.is_empty() {
                McpOutcome::NotificationAccepted
            } else {
                McpOutcome::Response {
                    payload: Value::Array(responses),
                    is_initialize: saw_init,
                    negotiated_version: neg_ver,
                }
            }
        }
        _ => McpOutcome::Response {
            payload: jsonrpc_err(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC message must be an object or array",
            ),
            is_initialize: false,
            negotiated_version: None,
        },
    }
}

fn handle_single_message(upstream: &ReadOnlyUpstream, msg: &Value) -> McpOutcome {
    let jsonrpc_ver = msg.get("jsonrpc").and_then(Value::as_str);
    let has_id = msg.get("id").is_some();
    let id = msg.get("id").cloned().unwrap_or(Value::Null);

    if jsonrpc_ver != Some("2.0") {
        return McpOutcome::Response {
            payload: jsonrpc_err(id, -32600, "Invalid Request: jsonrpc must be '2.0'"),
            is_initialize: false,
            negotiated_version: None,
        };
    }

    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return McpOutcome::Response {
            payload: jsonrpc_err(id, -32600, "Invalid Request: missing string `method`"),
            is_initialize: false,
            negotiated_version: None,
        };
    };

    // Notifications carry no `id` and never produce a JSON-RPC reply object
    if !has_id || method.starts_with("notifications/") {
        return McpOutcome::NotificationAccepted;
    }

    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let req_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .or_else(|| {
                    params
                        .pointer("/_meta/io.modelcontextprotocol~1protocolVersion")
                        .and_then(Value::as_str)
                });
            let negotiated = negotiate_protocol_version(req_ver);
            let res = json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "prompts": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "logging": {}
                },
                "serverInfo": {
                    "name": "frontier-mcp",
                    "title": "Frontier Read-Only Telemetry & Intelligence MCP",
                    "version": env!("CARGO_PKG_VERSION"),
                    "description": "Strictly read-only MCP observability server for Frontier L3/L4 perimeter defense, 32-profile Top-5 hybrid ensembles (4 anchors + 16 generative slots), Int8 NeuralEngine, and ClickHouse carrier analytics."
                },
                "instructions": "Use `frontier_status_briefing` first for an executive health check separating subscriber carrier Win-Rate from external scanner probes. All tools on this server are strictly read-only."
            });
            McpOutcome::Response {
                payload: jsonrpc_ok(id, res),
                is_initialize: true,
                negotiated_version: Some(negotiated.to_string()),
            }
        }
        "ping" | "logging/setLevel" => McpOutcome::Response {
            payload: jsonrpc_ok(id, json!({})),
            is_initialize: false,
            negotiated_version: None,
        },
        "tools/list" => McpOutcome::Response {
            payload: jsonrpc_ok(id, json!({ "tools": list_tool_definitions() })),
            is_initialize: false,
            negotiated_version: None,
        },
        "tools/call" => {
            let Some(tool_name) = params
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return McpOutcome::Response {
                    payload: jsonrpc_err(id, -32602, "Invalid params: missing tool `name`"),
                    is_initialize: false,
                    negotiated_version: None,
                };
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return McpOutcome::Response {
                    payload: jsonrpc_err(
                        id,
                        -32602,
                        "Invalid params: tool `arguments` must be a JSON object",
                    ),
                    is_initialize: false,
                    negotiated_version: None,
                };
            }
            match execute_tool(upstream, tool_name, &args) {
                Ok(out) => McpOutcome::Response {
                    payload: jsonrpc_ok(
                        id,
                        json!({
                            "content": [
                                {
                                    "type": "text",
                                    "text": out.markdown
                                }
                            ],
                            "structuredContent": out.structured,
                            "isError": false
                        }),
                    ),
                    is_initialize: false,
                    negotiated_version: None,
                },
                Err(err_msg) if err_msg.starts_with("unknown read-only tool") => {
                    McpOutcome::Response {
                        payload: jsonrpc_err(id, -32602, err_msg),
                        is_initialize: false,
                        negotiated_version: None,
                    }
                }
                Err(err_msg) => McpOutcome::Response {
                    payload: jsonrpc_ok(
                        id,
                        json!({
                            "content": [
                                {
                                    "type": "text",
                                    "text": format!("Tool execution error: {err_msg}")
                                }
                            ],
                            "isError": true
                        }),
                    ),
                    is_initialize: false,
                    negotiated_version: None,
                },
            }
        }
        "prompts/list" => McpOutcome::Response {
            payload: jsonrpc_ok(id, json!({ "prompts": list_prompts() })),
            is_initialize: false,
            negotiated_version: None,
        },
        "prompts/get" => {
            let Some(prompt_name) = params
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return McpOutcome::Response {
                    payload: jsonrpc_err(id, -32602, "Invalid params: missing prompt `name`"),
                    is_initialize: false,
                    negotiated_version: None,
                };
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match get_prompt(prompt_name, &args) {
                Ok(res) => McpOutcome::Response {
                    payload: jsonrpc_ok(id, res),
                    is_initialize: false,
                    negotiated_version: None,
                },
                Err(e) => McpOutcome::Response {
                    payload: jsonrpc_err(id, -32602, e),
                    is_initialize: false,
                    negotiated_version: None,
                },
            }
        }
        "resources/list" => McpOutcome::Response {
            payload: jsonrpc_ok(id, json!({ "resources": list_resources() })),
            is_initialize: false,
            negotiated_version: None,
        },
        "resources/templates/list" => McpOutcome::Response {
            payload: jsonrpc_ok(id, json!({ "resourceTemplates": [] })),
            is_initialize: false,
            negotiated_version: None,
        },
        "resources/read" => {
            let Some(uri) = params
                .get("uri")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return McpOutcome::Response {
                    payload: jsonrpc_err(id, -32602, "Invalid params: missing resource `uri`"),
                    is_initialize: false,
                    negotiated_version: None,
                };
            };
            match read_resource(upstream, uri) {
                Ok(res) => McpOutcome::Response {
                    payload: jsonrpc_ok(id, res),
                    is_initialize: false,
                    negotiated_version: None,
                },
                Err(e) => McpOutcome::Response {
                    payload: jsonrpc_err(id, -32602, e),
                    is_initialize: false,
                    negotiated_version: None,
                },
            }
        }
        other => McpOutcome::Response {
            payload: jsonrpc_err(id, -32601, format!("Method not found: {other}")),
            is_initialize: false,
            negotiated_version: None,
        },
    }
}
