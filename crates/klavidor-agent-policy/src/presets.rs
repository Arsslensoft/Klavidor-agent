//! Built-in curated service presets (`docs/agent-access.md` §7.4).

use serde_json::json;

use crate::{
    ApprovalMode, AuthInjection, GrantPolicy, HttpPolicy, RestRule, SecurityClass, SessionBudgets,
    body::{BodyConstraintRule, BodyConstraints, BodyEncoding, ConstraintOp},
    graphql::{GraphQlMode, GraphQlPolicy},
};

/// Returns all built-in curated preset IDs.
pub const PRESET_IDS: &[&str] = &[
    "github-releases-v1",
    "github-read-v1",
    "linear-triage-v1",
    "stripe-refund-capped-v1",
    "npm-publish-v1",
];

/// Builds a curated `GrantPolicy` template by preset ID.
pub fn builtin_preset(preset_id: &str, handle: &str) -> Option<GrantPolicy> {
    match preset_id {
        "github-releases-v1" => Some(GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: handle.into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Task,
            request_ttl_sec: 300,
            max_duration_sec: 3600,
            idle_timeout_sec: 1200,
            wipe_on_lock: true,
            preset_id: Some(preset_id.into()),
            budgets: SessionBudgets::default(),
            http: Some(HttpPolicy {
                hosts: vec!["api.github.com".into()],
                follow_unauthenticated_redirects: vec!["objects.githubusercontent.com".into()],
                pinned_local: None,
                auth_injection: AuthInjection::Bearer {
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
                rest_rules: vec![
                    RestRule {
                        methods: vec!["GET".into()],
                        path_template: "/repos/**".into(),
                        max_body_bytes: 0,
                        require_wysiwys: false,
                        summary_fields: vec![],
                        body_constraints: None,
                        allow_query_params: false,
                    },
                    RestRule {
                        methods: vec!["POST".into()],
                        path_template: "/repos/*/*/releases".into(),
                        max_body_bytes: 65_536,
                        require_wysiwys: true,
                        summary_fields: vec![
                            "tag_name".into(),
                            "target_commitish".into(),
                            "draft".into(),
                            "prerelease".into(),
                        ],
                        body_constraints: Some(BodyConstraints {
                            encoding: BodyEncoding::Json,
                            allowed_plus_json_types: vec![],
                            rules: vec![BodyConstraintRule {
                                pointer: "/target_commitish".into(),
                                op: ConstraintOp::Eq,
                                value: json!("main"),
                            }],
                        }),
                        allow_query_params: false,
                    },
                ],
                blocked_paths: vec![
                    "/user/keys/**".into(),
                    "/user/gpg_keys/**".into(),
                    "/settings/**".into(),
                    "/authorizations/**".into(),
                ],
                graphql: Some(GraphQlPolicy {
                    endpoint_path: "/graphql".into(),
                    mode: GraphQlMode::Allowlist,
                    allow_queries: true,
                    allowed_mutations: vec!["addComment".into(), "createIssue".into()],
                    max_depth: 8,
                    max_aliases: 10,
                    max_expanded_nodes: 1024,
                    block_introspection: true,
                }),
            }),
            browser: None,
        }),
        "github-read-v1" => Some(GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: handle.into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Task,
            request_ttl_sec: 300,
            max_duration_sec: 3600,
            idle_timeout_sec: 1800,
            wipe_on_lock: true,
            preset_id: Some(preset_id.into()),
            budgets: SessionBudgets {
                max_calls: 100,
                max_writes: 0,
                ..SessionBudgets::default()
            },
            http: Some(HttpPolicy {
                hosts: vec!["api.github.com".into()],
                follow_unauthenticated_redirects: vec!["objects.githubusercontent.com".into()],
                pinned_local: None,
                auth_injection: AuthInjection::Bearer {
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
                rest_rules: vec![RestRule {
                    methods: vec!["GET".into(), "HEAD".into()],
                    path_template: "/repos/**".into(),
                    max_body_bytes: 0,
                    require_wysiwys: false,
                    summary_fields: vec![],
                    body_constraints: None,
                    allow_query_params: false,
                }],
                blocked_paths: vec!["/user/keys/**".into(), "/settings/**".into()],
                graphql: Some(GraphQlPolicy {
                    endpoint_path: "/graphql".into(),
                    mode: GraphQlMode::ReadOnly,
                    allow_queries: true,
                    allowed_mutations: vec![],
                    max_depth: 8,
                    max_aliases: 10,
                    max_expanded_nodes: 1024,
                    block_introspection: true,
                }),
            }),
            browser: None,
        }),
        "linear-triage-v1" => Some(GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: handle.into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Task,
            request_ttl_sec: 300,
            max_duration_sec: 3600,
            idle_timeout_sec: 1800,
            wipe_on_lock: true,
            preset_id: Some(preset_id.into()),
            budgets: SessionBudgets::default(),
            http: Some(HttpPolicy {
                hosts: vec!["api.linear.app".into()],
                follow_unauthenticated_redirects: vec![],
                pinned_local: None,
                auth_injection: AuthInjection::Header {
                    header: "authorization".into(),
                },
                rest_rules: vec![],
                blocked_paths: vec![],
                graphql: Some(GraphQlPolicy {
                    endpoint_path: "/graphql".into(),
                    mode: GraphQlMode::Allowlist,
                    allow_queries: true,
                    allowed_mutations: vec![
                        "issueCreate".into(),
                        "commentCreate".into(),
                        "issueUpdate".into(),
                    ],
                    max_depth: 8,
                    max_aliases: 10,
                    max_expanded_nodes: 1024,
                    block_introspection: true,
                }),
            }),
            browser: None,
        }),
        "stripe-refund-capped-v1" => Some(GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: handle.into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Once,
            request_ttl_sec: 300,
            max_duration_sec: 300,
            idle_timeout_sec: 300,
            wipe_on_lock: true,
            preset_id: Some(preset_id.into()),
            budgets: SessionBudgets {
                max_calls: 5,
                max_writes: 1,
                ..SessionBudgets::default()
            },
            http: Some(HttpPolicy {
                hosts: vec!["api.stripe.com".into()],
                follow_unauthenticated_redirects: vec![],
                pinned_local: None,
                auth_injection: AuthInjection::Bearer {
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
                rest_rules: vec![RestRule {
                    methods: vec!["POST".into()],
                    path_template: "/v1/refunds".into(),
                    max_body_bytes: 16_384,
                    require_wysiwys: true,
                    summary_fields: vec!["charge".into(), "amount".into(), "currency".into()],
                    body_constraints: Some(BodyConstraints {
                        encoding: BodyEncoding::FormUrlencoded,
                        allowed_plus_json_types: vec![],
                        rules: vec![
                            BodyConstraintRule {
                                pointer: "amount".into(),
                                op: ConstraintOp::Lte,
                                value: json!(5000),
                            },
                            BodyConstraintRule {
                                pointer: "amount".into(),
                                op: ConstraintOp::Gte,
                                value: json!(1),
                            },
                            BodyConstraintRule {
                                pointer: "currency".into(),
                                op: ConstraintOp::Eq,
                                value: json!("usd"),
                            },
                        ],
                    }),
                    allow_query_params: false,
                }],
                blocked_paths: vec!["/v1/account/**".into(), "/v1/payouts/**".into()],
                graphql: None,
            }),
            browser: None,
        }),
        "npm-publish-v1" => Some(GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: handle.into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Once,
            request_ttl_sec: 300,
            max_duration_sec: 600,
            idle_timeout_sec: 600,
            wipe_on_lock: true,
            preset_id: Some(preset_id.into()),
            budgets: SessionBudgets {
                max_calls: 20,
                max_writes: 2,
                max_upload_bytes: 52_428_800,
                ..SessionBudgets::default()
            },
            http: Some(HttpPolicy {
                hosts: vec!["registry.npmjs.org".into()],
                follow_unauthenticated_redirects: vec![],
                pinned_local: None,
                auth_injection: AuthInjection::Bearer {
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
                rest_rules: vec![
                    RestRule {
                        methods: vec!["GET".into()],
                        path_template: "/**".into(),
                        max_body_bytes: 0,
                        require_wysiwys: false,
                        summary_fields: vec![],
                        body_constraints: None,
                        allow_query_params: false,
                    },
                    RestRule {
                        methods: vec!["PUT".into()],
                        path_template: "/**".into(),
                        max_body_bytes: 52_428_800,
                        require_wysiwys: false,
                        summary_fields: vec![],
                        body_constraints: None,
                        allow_query_params: false,
                    },
                ],
                blocked_paths: vec!["/-/npm/v1/tokens/**".into(), "/-/user/**".into()],
                graphql: None,
            }),
            browser: None,
        }),
        _ => None,
    }
}
