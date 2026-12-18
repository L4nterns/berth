use super::*;

#[tokio::test]
async fn setup_and_login_require_an_explicit_username() {
    let store = Store::open_in_memory(MasterKey::from_bytes([7u8; 32])).unwrap();
    let (app, _cache) = test_router(store, NodeHub::new());
    for route in ["/api/v1/setup", "/api/v1/auth/login"] {
        let mut body = json!({ "password": "owner-password-123" });
        if route == "/api/v1/setup" {
            body["hub_public_url"] = json!("https://console.example.com");
        }
        let resp = app
            .clone()
            .oneshot(
                Request::post(route)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!resp.headers().contains_key(header::SET_COOKIE));
    }
}

#[tokio::test]
async fn first_run_web_setup_and_password_change_revokes_old_sessions() {
    let store = Store::open_in_memory(MasterKey::from_bytes([7u8; 32])).unwrap();
    let (app, _cache) = test_router(store, NodeHub::new());

    let h1 = app
        .clone()
        .oneshot(Request::get("/api/v1/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(json_body(h1).await["initialized"], false);

    let setup_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "admin",
                        "password": "initial-strong-pass",
                        "hub_public_url": "HTTPS://Console.Example.COM:443/"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::CREATED);
    assert!(setup_resp.headers().contains_key(header::SET_COOKIE));
    assert!(setup_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let first_cookie = setup_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let setup_json = json_body(setup_resp).await;
    assert_eq!(
        setup_json["gateway"]["hub_public_url"],
        "https://console.example.com"
    );

    let dup_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "admin",
                        "password": "another-strong-pass",
                        "hub_public_url": "https://console.example.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    let gw_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/gateway")
                .header(header::COOKIE, &first_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gw_resp.status(), StatusCode::OK);
    assert_eq!(
        json_body(gw_resp).await["hub_public_url"],
        "https://console.example.com"
    );

    // Wrong current password rejected
    let bad_pw = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/password")
                .header(header::COOKIE, &first_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "current_password": "wrong-password-123",
                        "new_password": "brand-new-strong-pass"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_pw.status(), StatusCode::UNAUTHORIZED);

    // Correct password change revokes old session and issues a new working session
    let ok_pw = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/password")
                .header(header::COOKIE, &first_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "current_password": "initial-strong-pass",
                        "new_password": "brand-new-strong-pass"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_pw.status(), StatusCode::NO_CONTENT);
    let next_cookie = ok_pw
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Old cookie must now be rejected
    let old_me = app
        .clone()
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::COOKIE, &first_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_me.status(), StatusCode::UNAUTHORIZED);

    // New cookie works
    let new_me = app
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::COOKIE, &next_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_me.status(), StatusCode::OK);
}

#[tokio::test]
async fn setup_requires_non_empty_hub_public_url_and_persists_normalized_url() {
    let store = Store::open_in_memory(MasterKey::from_bytes([42u8; 32])).unwrap();
    let (app, _cache) = test_router(store.clone(), NodeHub::new());

    for empty in ["", "   "] {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "username": "admin",
                            "password": "setup-password-123",
                            "hub_public_url": empty
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(!store.has_owner().unwrap());
        assert_eq!(store.gateway_settings().unwrap().hub_public_url, "");
    }

    let ok = app
        .oneshot(
            Request::post("/api/v1/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "admin",
                        "password": "setup-password-123",
                        "hub_public_url": "http://127.0.0.1:8081/"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);
    assert!(store.has_owner().unwrap());
    assert_eq!(
        json_body(ok).await["gateway"]["hub_public_url"],
        "http://127.0.0.1:8081"
    );
    assert_eq!(
        store.gateway_settings().unwrap().hub_public_url,
        "http://127.0.0.1:8081"
    );
}

#[tokio::test]
async fn owner_agent_key_and_node_flow() {
    let (app, _cache) = setup_app_initialized();

    let idx = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(idx.status(), StatusCode::OK);
    assert_eq!(idx.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(
        idx.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    let csp = idx
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-eval"));

    let cookie = login_cookie(&app, "owner-password-123").await;

    let gw_resp = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "apps.example.test",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gw_resp.status(), StatusCode::OK);
    let gw_body = json_body(gw_resp).await;
    assert_eq!(gw_body["domain_pattern"], "{app}.apps.example.test");
    assert_eq!(gw_body["wildcard_domain"], "*.apps.example.test");
    assert_eq!(gw_body["hub_listen"], "127.0.0.1:8081");

    let key_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "claude-code",
                        "access": "full",
                        "shared_apps": ["preview-app"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(key_resp.status(), StatusCode::CREATED);
    assert!(key_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let key_json = json_body(key_resp).await;
    assert_eq!(key_json["agent"]["shared_apps"], json!(["preview-app"]));
    assert_eq!(key_json["agent"]["guardrails"]["max_apps"], 5);
    let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

    let me_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json = json_body(me_resp).await;
    assert_eq!(me_json["access"], "full");
    assert_eq!(
        me_json["gateway"]["domain_pattern"],
        "{app}.apps.example.test"
    );
    assert_eq!(me_json["shared_apps"], json!(["preview-app"]));

    let node_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "node-sg-01",
                        "region": "ap-southeast"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(node_resp.status(), StatusCode::CREATED);
    assert!(node_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let node_json = json_body(node_resp).await;
    assert!(node_json["join_token"].as_str().unwrap().starts_with("bn_"));

    let dup_node = app
        .oneshot(
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "node-sg-01",
                        "region": "ap-southeast"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_node.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn owner_apps_are_strictly_isolated_and_shared_delete_cannot_escalate() {
    let store = Store::open_in_memory(MasterKey::from_bytes([31u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-sec", "sg").unwrap();

    let hub = NodeHub::new();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
    let pending_bg = pending_map.clone();
    let worker = tokio::spawn(async move {
        while let Some(msg) = ctrl_rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let outcome = match *command {
                    NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                        image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                        container_ip: "172.18.0.20".into(),
                        health_ms: 5,
                        pruned_image_tags: Vec::new(),
                    },
                    NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                    NodeCommand::Stop { .. } => NodeCommandResult::Stopped,
                    _ => NodeCommandResult::LogsComplete,
                };
                if let Some(req) = pending_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });

    let now = now_iso();
    // Owner deploys two apps: `owner-secret` (unshared) and `owner-shared` (shared with a max_apps=0 key).
    for name in ["owner-secret", "owner-shared"] {
        store
            .upsert_app(&AppDbRecord {
                id: format!("id-{name}"),
                name: name.into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: Some("rel-1".into()),
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.5,
                pids_limit: 128,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.2".into()),
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();
    }

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie = login_cookie(&app, "owner-password-123").await;

    // 1. Default agent key (max_apps=5, shared_apps=[]) MUST NOT access Owner's unshared app!
    let default_key = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "untrusted-agent",
                        "access": "full"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let default_bearer = format!(
        "Bearer {}",
        json_body(default_key).await["plaintext"].as_str().unwrap()
    );

    assert_eq!(
        app.clone()
            .oneshot(
                Request::get("/api/v1/apps/owner-secret")
                    .header(header::AUTHORIZATION, &default_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/owner-secret/deploy")
                    .header(header::AUTHORIZATION, &default_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"node": "node-sec", "image": "nginxinc/nginx-unprivileged:alpine"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::delete("/api/v1/apps/owner-secret")
                    .header(header::AUTHORIZATION, &default_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Shared-only agent key (`max_apps: 0`, `shared_apps: ["owner-shared"]`):
    //    - Can redeploy `owner-shared`, and ownership stays Owner (`agent_key_id == None`).
    //    - Cannot create a new app (`403`).
    //    - After deleting `owner-shared`, STILL cannot create any new app or access `owner-secret` (`403`).
    let shared_key = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "shared-only",
                        "access": "full",
                        "shared_apps": ["owner-shared"],
                        "guardrails": {
                            "max_apps": 0,
                            "max_memory_mb": 256,
                            "max_total_memory_mb": 512,
                            "max_cpus": 1.0
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shared_key.status(), StatusCode::CREATED);
    let shared_bearer = format!(
        "Bearer {}",
        json_body(shared_key).await["plaintext"].as_str().unwrap()
    );

    // Cannot create new app when max_apps == 0
    assert_eq!(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/brand-new/deploy")
                    .header(header::AUTHORIZATION, &shared_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"node": "node-sec", "image": "nginxinc/nginx-unprivileged:alpine"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Can redeploy `owner-shared`, preserving `agent_key_id = None` (immutable Owner ownership)
    let redeploy_shared = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/owner-shared/deploy")
                .header(header::AUTHORIZATION, &shared_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"node": "node-sec", "image": "nginxinc/nginx-unprivileged:alpine"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redeploy_shared.status(), StatusCode::OK);
    let done = ndjson_done_app(redeploy_shared).await;
    assert!(done["agent_key_id"].is_null());

    // Delete `owner-shared` -> strips from shared_apps, zero privilege escalation!
    let del_shared = app
        .clone()
        .oneshot(
            Request::delete("/api/v1/apps/owner-shared")
                .header(header::AUTHORIZATION, &shared_bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_shared.status(), StatusCode::NO_CONTENT);

    // Still cannot create a new app OR touch `owner-secret`
    assert_eq!(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/escalated-app/deploy")
                    .header(header::AUTHORIZATION, &shared_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"node": "node-sec", "image": "nginxinc/nginx-unprivileged:alpine"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.oneshot(
            Request::get("/api/v1/apps/owner-secret")
                .header(header::AUTHORIZATION, &shared_bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn auth_rate_limiter_and_concurrent_guardrail_reservation() {
    let store = Store::open_in_memory(MasterKey::from_bytes([11u8; 32])).unwrap();
    let _admin = store.ensure_test_admin();
    let guardrails = AgentGuardrails {
        max_apps: 1,
        max_memory_mb: 256,
        max_total_memory_mb: 256,
        ..AgentGuardrails::default()
    };
    let (agent, _) = store
        .create_agent_key("codex", AccessLevel::Full, &[], &[], &guardrails, None)
        .unwrap();

    let inflight = InFlightQuotas::default();
    let first = inflight.reserve(
        &store,
        &QuotaReserveRequest {
            agent_key_id: Some(&agent.id),
            shared_apps: &[],
            guardrails: &guardrails,
            existing_app_id: None,
            existing_owner_key_id: None,
            existing_memory_mb: 0,
            req_mem_mb: 256,
        },
    );
    assert!(first.is_ok());
    let second = inflight.reserve(
        &store,
        &QuotaReserveRequest {
            agent_key_id: Some(&agent.id),
            shared_apps: &[],
            guardrails: &guardrails,
            existing_app_id: None,
            existing_owner_key_id: None,
            existing_memory_mb: 0,
            req_mem_mb: 128,
        },
    );
    assert!(second.is_err());
    drop(first);
    assert!(inflight
        .reserve(
            &store,
            &QuotaReserveRequest {
                agent_key_id: Some(&agent.id),
                shared_apps: &[],
                guardrails: &guardrails,
                existing_app_id: None,
                existing_owner_key_id: None,
                existing_memory_mb: 0,
                req_mem_mb: 256,
            },
        )
        .is_ok());

    let limiter = AuthRateLimiter::default();
    for _ in 0..5 {
        assert!(limiter.check_and_record("login:1.2.3.4", 5, Duration::from_secs(60)));
    }
    assert!(!limiter.check_and_record("login:1.2.3.4", 5, Duration::from_secs(60)));
}

#[tokio::test]
async fn agent_key_server_scoping_enforced() {
    let (app, _cache) = setup_app_initialized();
    let cookie = login_cookie(&app, "owner-password-123").await;

    for name in ["node-dev", "node-prod"] {
        let r = app
            .clone()
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "name": name, "region": "test" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    let key_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "dev-agent",
                        "access": "full",
                        "allowed_nodes": ["node-dev"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(key_resp.status(), StatusCode::CREATED);
    let key_json = json_body(key_resp).await;
    let agent_id = key_json["agent"]["id"].as_str().unwrap().to_string();
    let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

    let rule_gw = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "apps.example.test",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rule_gw.status(), StatusCode::OK);

    let forbidden_deploy = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/preview-1/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-prod",
                        "image": "nginxinc/nginx-unprivileged:alpine"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_deploy.status(), StatusCode::FORBIDDEN);

    // Keys are immutable after creation; changing allowed servers requires issuing a new key.
    let upd = app
        .clone()
        .oneshot(
            Request::put(format!("/api/v1/agents/{agent_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::METHOD_NOT_ALLOWED);

    let prod_key = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "prod-agent",
                        "access": "full",
                        "allowed_nodes": ["node-prod"],
                        "guardrails": AgentGuardrails::default()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod_key.status(), StatusCode::CREATED);
    let prod_bearer = format!(
        "Bearer {}",
        json_body(prod_key).await["plaintext"].as_str().unwrap()
    );

    let nodes_after = app
        .oneshot(
            Request::get("/api/v1/nodes")
                .header(header::AUTHORIZATION, &prod_bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let after_json = json_body(nodes_after).await;
    let names_after: Vec<&str> = after_json
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(names_after, vec!["node-prod"]);
}

#[tokio::test]
async fn token_rotation_midflight_revocation_and_logs_error_sse_enforced() {
    let store = Store::open_in_memory(MasterKey::from_bytes([91u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-live-2", "sg").unwrap();

    let hub = NodeHub::new();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
    let pending_bg = pending_map.clone();

    let deploy_started = Arc::new(tokio::sync::Notify::new());
    let deploy_started_w = deploy_started.clone();
    let deploy_release = Arc::new(tokio::sync::Notify::new());
    let deploy_release_w = deploy_release.clone();
    let cleanup_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cleanup_w = cleanup_count.clone();

    let worker = tokio::spawn(async move {
        while let Some(msg) = ctrl_rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let pending = pending_bg.clone();
                let started = deploy_started_w.clone();
                let release = deploy_release_w.clone();
                let cleanups = cleanup_w.clone();
                tokio::spawn(async move {
                    match *command {
                        NodeCommand::Deploy { spec, .. } => {
                            started.notify_one();
                            release.notified().await;
                            if let Some(req) = pending.write().await.remove(&request_id) {
                                let _ = req.result_tx.send(NodeCommandResult::Deployed {
                                    image_tag: format!(
                                        "berth/{}:{}",
                                        spec.app_name, spec.release_id
                                    ),
                                    container_ip: "172.18.0.40".into(),
                                    health_ms: 5,
                                    pruned_image_tags: Vec::new(),
                                });
                            }
                        }
                        NodeCommand::Remove { .. } | NodeCommand::CleanupRelease { .. } => {
                            cleanups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if let Some(req) = pending.write().await.remove(&request_id) {
                                let _ = req.result_tx.send(NodeCommandResult::Removed);
                            }
                        }
                        NodeCommand::Logs { .. } => {
                            // Drop `log_tx` BEFORE sending `NodeCommandResult::Error` to
                            // deterministically exercise the `log_rx.recv() == None` branch!
                            if let Some(req) = pending.write().await.remove(&request_id) {
                                let crate::hub::PendingRequest { log_tx, result_tx } = req;
                                let _ = log_tx.try_send("line before failure".into());
                                drop(log_tx);
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let _ = result_tx.send(NodeCommandResult::Error {
                                    message: "docker daemon log stream error".into(),
                                });
                            }
                        }
                        _ => {
                            if let Some(req) = pending.write().await.remove(&request_id) {
                                let _ = req.result_tx.send(NodeCommandResult::Stopped);
                            }
                        }
                    }
                });
            }
        }
    });

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie = login_cookie(&app, "owner-password-123").await;

    let (agent, tok1) = store
        .create_agent_key(
            "rot-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails {
                max_apps: 2,
                max_memory_mb: 256,
                max_total_memory_mb: 512,
                ..AgentGuardrails::default()
            },
            None,
        )
        .unwrap();
    let bearer1 = format!("Bearer {tok1}");

    // 1. Open SSE /api/v1/events with tok1, then rotate token -> SSE closes immediately!
    let sse_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/events")
                .header(header::AUTHORIZATION, &bearer1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();

    let rot_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/agents/{}/rotate", agent.id))
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let tok2 = json_body(rot_resp).await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let bearer2 = format!("Bearer {tok2}");

    let ended = tokio::time::timeout(Duration::from_secs(2), async {
        while sse_body.frame().await.is_some() {}
    })
    .await;
    assert!(
        ended.is_ok(),
        "SSE /api/v1/events must close immediately upon agent token rotation"
    );

    // 2. Start deploy with tok2, rotate token mid-flight -> commit aborted + container cleaned up!
    let d_rot = tokio::spawn({
        let a = app.clone();
        let b = bearer2.clone();
        async move {
            a.oneshot(
                Request::post("/api/v1/apps/midflight-rot/deploy")
                    .header(header::AUTHORIZATION, b)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"node": "node-live-2", "image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    });
    deploy_started.notified().await;
    let rot2 = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/agents/{}/rotate", agent.id))
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot2.status(), StatusCode::OK);
    let tok3 = json_body(rot2).await["token"].as_str().unwrap().to_string();
    let bearer3 = format!("Bearer {tok3}");
    deploy_release.notify_one();

    let rot_deploy_resp = d_rot.await.unwrap();
    let rot_text = String::from_utf8(
        rot_deploy_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        rot_text.contains("\"event\":\"error\"") && rot_text.contains("rotated"),
        "expected rotation abort error, got: {rot_text}"
    );
    assert!(store.get_app_by_name("midflight-rot").unwrap().is_none());
    assert_eq!(cleanup_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 3. Start deploy with tok3, revoke key mid-flight -> commit aborted + cleaned up!
    let d_rev = tokio::spawn({
        let a = app.clone();
        let b = bearer3.clone();
        async move {
            a.oneshot(
                Request::post("/api/v1/apps/midflight-rev/deploy")
                    .header(header::AUTHORIZATION, b)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"node": "node-live-2", "image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    });
    deploy_started.notified().await;
    let revoke = app
        .clone()
        .oneshot(
            Request::delete(format!("/api/v1/agents/{}", agent.id))
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);
    deploy_release.notify_one();

    let rev_deploy_resp = d_rev.await.unwrap();
    let rev_text = String::from_utf8(
        rev_deploy_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        rev_text.contains("\"event\":\"error\""),
        "expected revocation abort error, got: {rev_text}"
    );
    assert!(store.get_app_by_name("midflight-rev").unwrap().is_none());
    assert_eq!(cleanup_count.load(std::sync::atomic::Ordering::SeqCst), 2);

    // 4. Logs SSE emits `event: error` even when `log_tx` drops before `cmd_handle` returns!
    let now = now_iso();
    store
        .upsert_app(&AppDbRecord {
            id: "id-log-err".into(),
            name: "log-err-app".into(),
            agent_key_id: None,
            deployed_by: "admin".into(),
            node_id: node.id.clone(),
            status: "running".into(),
            active_release: Some("rel-1".into()),
            previous_release: None,
            port: 8080,
            health_mode: HealthMode::Http,
            health_path: "/".into(),
            health_timeout: 30,
            memory_mb: 128,
            cpus: 0.5,
            pids_limit: 128,
            readonly_rootfs: true,
            egress_disabled: true,
            persistent_data: false,
            upstream_ip: Some("172.18.0.2".into()),
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();
    let logs_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/apps/log-err-app/logs?tail=10&follow=false")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logs_resp.status(), StatusCode::OK);
    let logs_text = String::from_utf8(
        logs_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        logs_text.contains("data: line before failure"),
        "missing log line: {logs_text}"
    );
    assert!(
        logs_text.contains("event: error") && logs_text.contains("docker daemon log stream error"),
        "missing SSE error event: {logs_text}"
    );

    hub.kick(&node.id).await;
    worker.abort();
}

#[test]
fn auth_rate_limiter_cap_and_ipv6_prefix_normalization() {
    let limiter = AuthRateLimiter::default();
    for i in 0..4_500 {
        let key = format!("login:198.51.100.{}", i);
        assert!(limiter.check_and_record(&key, 5, Duration::from_secs(60)));
    }
    assert!(
        limiter.len() <= 4_096,
        "rate limiter must enforce hard entry cap, got {}",
        limiter.len()
    );

    let k1 = AuthRateLimiter::normalize_ip("2001:db8:abcd:1234::1");
    let k2 = AuthRateLimiter::normalize_ip("2001:db8:abcd:1234:ffff:eeee:dddd:99");
    let k3 = AuthRateLimiter::normalize_ip("2001:db8:abcd:1235::1");
    assert_eq!(k1, "2001:db8:abcd:1234::/64");
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
    assert_eq!(
        AuthRateLimiter::normalize_ip("::ffff:203.0.113.5"),
        "203.0.113.5"
    );

    let ipv6_limiter = AuthRateLimiter::default();
    for i in 0..3 {
        let ip = format!("2001:db8:abcd:1234::{i:x}");
        let bucket = format!("login:{}", AuthRateLimiter::normalize_ip(&ip));
        assert!(ipv6_limiter.check_and_record(&bucket, 3, Duration::from_secs(60)));
    }
    let fourth = format!(
        "login:{}",
        AuthRateLimiter::normalize_ip("2001:db8:abcd:1234:dead:beef::1")
    );
    assert!(!ipv6_limiter.check_and_record(&fourth, 3, Duration::from_secs(60)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_login_and_change_password_reverify_under_commit_mutex() {
    let store = Store::open_in_memory(MasterKey::from_bytes([133u8; 32])).unwrap();
    let orig_pw = "owner-original-123";
    let owner = store
        .init_admin_if_empty("admin", orig_pw, "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (state, _cache) = test_state(store.clone(), NodeHub::new());
    let app = build_hub_router(state.clone());

    // 1. Login post-Argon2 TOCTOU: concurrent password reset invalidates in-flight login.
    let reset_pw = "owner-reset-override-456";
    let reset_hash = crate::crypto::hash_password(reset_pw).unwrap();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let state_bg = state.clone();
    let store_bg = store.clone();
    let owner_id = owner.id.clone();
    let reset_hash_c = reset_hash.clone();
    let holder = std::thread::spawn(move || {
        let _guard = state_bg.commit_mutex.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        store_bg
            .set_owner_password_hash(&owner_id, &reset_hash_c)
            .unwrap();
    });
    locked_rx.recv().unwrap();

    let app_c = app.clone();
    let login_task = tokio::spawn(async move {
        app_c
            .oneshot(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "username": "admin", "password": orig_pw }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    release_tx.send(()).unwrap();
    holder.join().unwrap();

    let login_resp = login_task.await.unwrap();
    assert_eq!(login_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(login_resp.headers().get(header::SET_COOKIE).is_none());

    // 2. change_password post-Argon2 TOCTOU: concurrent reset revokes session and survives.
    let owner_cookie = login_cookie(&app, reset_pw).await;
    let second_reset_pw = "owner-second-reset-789";
    let second_reset_hash = crate::crypto::hash_password(second_reset_pw).unwrap();
    let (locked_tx2, locked_rx2) = std::sync::mpsc::channel();
    let (release_tx2, release_rx2) = std::sync::mpsc::channel();
    let state_bg2 = state.clone();
    let store_bg2 = store.clone();
    let owner_id2 = owner.id.clone();
    let holder2 = std::thread::spawn(move || {
        let _guard = state_bg2.commit_mutex.lock().unwrap();
        locked_tx2.send(()).unwrap();
        release_rx2.recv().unwrap();
        store_bg2
            .set_owner_password_hash(&owner_id2, &second_reset_hash)
            .unwrap();
    });
    locked_rx2.recv().unwrap();

    let app_c2 = app.clone();
    let cookie_c2 = owner_cookie.clone();
    let chpw_task = tokio::spawn(async move {
        app_c2
            .oneshot(
                Request::post("/api/v1/auth/password")
                    .header(header::COOKIE, cookie_c2)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "current_password": reset_pw,
                            "new_password": "attacker-hijack-password-999"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    release_tx2.send(()).unwrap();
    holder2.join().unwrap();

    let chpw_resp = chpw_task.await.unwrap();
    assert_eq!(chpw_resp.status(), StatusCode::UNAUTHORIZED);
    let _verified = login_cookie(&app, second_reset_pw).await;
}
