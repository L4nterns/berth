use super::*;

#[tokio::test]
async fn gateway_domain_validation_and_worker_allowed_ports_empty() {
    let store = Store::open_in_memory(MasterKey::from_bytes([18u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (node, _) = store.create_node("edge-1", "sg").unwrap();
    let now = now_iso();
    store
        .upsert_app(&AppDbRecord {
            id: "app-worker".into(),
            name: "bg-worker".into(),
            agent_key_id: None,
            deployed_by: "admin".into(),
            node_id: node.id.clone(),
            status: "running".into(),
            active_release: Some("r1".into()),
            previous_release: None,
            port: 8080,
            health_mode: HealthMode::None,
            health_path: String::new(),
            health_timeout: 30,
            memory_mb: 128,
            cpus: 0.25,
            pids_limit: 64,
            readonly_rootfs: true,
            egress_disabled: true,
            persistent_data: false,
            upstream_ip: Some("172.18.0.6".into()),
            created_at: now.clone(),
            updated_at: now.clone(),
        })
        .unwrap();
    store
        .upsert_app(&AppDbRecord {
            id: "app-web".into(),
            name: "web-svc".into(),
            agent_key_id: None,
            deployed_by: "admin".into(),
            node_id: node.id.clone(),
            status: "running".into(),
            active_release: None,
            previous_release: None,
            port: 8080,
            health_mode: HealthMode::Http,
            health_path: "/".into(),
            health_timeout: 30,
            memory_mb: 256,
            cpus: 0.5,
            pids_limit: 128,
            readonly_rootfs: false,
            egress_disabled: true,
            persistent_data: false,
            upstream_ip: Some("172.18.0.5".into()),
            created_at: now.clone(),
            updated_at: now.clone(),
        })
        .unwrap();
    store
        .replace_app_routes(
            "app-web",
            &[AppRouteDbRecord {
                id: "r1".into(),
                app_id: "app-web".into(),
                domain: "web-svc.example.test".into(),
                container_port: 8080,
                created_at: now.clone(),
            }],
        )
        .unwrap();
    assert!(
        store
            .create_route(&AppRouteDbRecord {
                id: "r2".into(),
                app_id: "app-web".into(),
                domain: "web-svc-3000.example.test".into(),
                container_port: 3000,
                created_at: now,
            })
            .is_err(),
        "single HTTP route per app must be enforced at the DB level"
    );

    let node_routes = store.routes_for_node(&node.id).unwrap();
    let worker_route = node_routes
        .iter()
        .find(|r| r.app_name == "bg-worker")
        .unwrap();
    assert!(worker_route.allowed_ports.is_empty());
    let web_route = node_routes
        .iter()
        .find(|r| r.app_name == "web-svc")
        .unwrap();
    assert_eq!(web_route.allowed_ports, vec![8080]);

    let (app, _cache) = test_router(store, NodeHub::new());
    let cookie = login_cookie(&app, "owner-password-123").await;

    // Clearing the template is rejected with 400 while apps have active domain routes.
    let gw_empty = app
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gw_empty.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn gateway_template_mixed_health_pids_and_env_validation() {
    let store = Store::open_in_memory(MasterKey::from_bytes([101u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (node, _) = store.create_node("node-plan", "sg").unwrap();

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
                        container_ip: "172.18.0.50".into(),
                        health_ms: 4,
                        pruned_image_tags: Vec::new(),
                    },
                    NodeCommand::ActivateRelease { image_tag, .. } => NodeCommandResult::Deployed {
                        image_tag,
                        container_ip: "172.18.0.51".into(),
                        health_ms: 3,
                        pruned_image_tags: Vec::new(),
                    },
                    _ => NodeCommandResult::Stopped,
                };
                if let Some(req) = pending_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie = login_cookie(&app, "owner-password-123").await;

    // 1. Strict app URL template validation (400) & valid domain_pattern accepted.
    let bad_template = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "ftp://apps.example.test",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_template.status(), StatusCode::BAD_REQUEST);

    let ok_gw = app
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
    assert_eq!(ok_gw.status(), StatusCode::OK);
    let gw_view = json_body(ok_gw).await;
    assert_eq!(gw_view["domain_pattern"], "{app}.apps.example.test");
    assert_eq!(gw_view["gateway_public_scheme"], "https");
    assert_eq!(gw_view["gateway_public_port"], 0);
    assert_eq!(gw_view["hub_listen"], "127.0.0.1:8081");

    // 2. Owner deploy gets DEFAULT_OWNER_PIDS_LIMIT (256), single HTTP domain route, and default shared Agent can restart it without 403.
    let owner_dep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/mixed-svc/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-plan",
                        "image": "ghcr.io/org/mixed:v1",
                        "manifest": {
                            "routes": [
                                { "container_port": 8080 }
                            ]
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_dep.status(), StatusCode::OK);
    let mixed_done = ndjson_done_app(owner_dep).await;
    assert_eq!(mixed_done["port"], 8080);
    assert_eq!(mixed_done["health_mode"], "http");
    assert_eq!(mixed_done["pids_limit"], DEFAULT_CONTAINER_PIDS);
    assert_eq!(mixed_done["routes"].as_array().unwrap().len(), 1);
    assert_eq!(
        mixed_done["routes"][0]["domain"],
        "mixed-svc.apps.example.test"
    );

    let shared_guardrails = AgentGuardrails {
        max_cpus: 1.0,
        ..AgentGuardrails::default()
    };
    let (_, shared_tok) = store
        .create_agent_key(
            "default-shared",
            AccessLevel::Full,
            &["mixed-svc".into()],
            &[],
            &shared_guardrails,
            None,
        )
        .unwrap();
    let restart_shared = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/mixed-svc/restart")
                .header(header::AUTHORIZATION, format!("Bearer {shared_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restart_shared.status(), StatusCode::OK);

    // 3. Empty env_set `{}` rejected with 400.
    let empty_env = app
        .clone()
        .oneshot(
            Request::put("/api/v1/apps/mixed-svc/env")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "set": {} }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_env.status(), StatusCode::BAD_REQUEST);

    // 5. Explicit `pids_limit` is preserved across redeploys when omitted, raises cleanly within
    //    platform agent cap (`MAX_AGENT_PIDS`), and rejects values above `MAX_AGENT_PIDS`.
    let (_pids_agent, pids_tok) = store
        .create_agent_key(
            "pids-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let pids_bearer = format!("Bearer {pids_tok}");
    let p1 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/pids-app/deploy")
                .header(header::AUTHORIZATION, &pids_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-plan", "image": "ghcr.io/org/p:1", "manifest": { "pids_limit": 64 } })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ndjson_done_app(p1).await["pids_limit"], 64);
    // Omitting pids_limit on redeploy preserves existing app's pids_limit (64), no surprise mutation.
    let p2_keep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/pids-app/deploy")
                .header(header::AUTHORIZATION, &pids_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/p:2" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ndjson_done_app(p2_keep).await["pids_limit"], 64);
    // Explicitly requesting pids_limit=320 raises it cleanly within MAX_AGENT_PIDS.
    let p3_raise = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/pids-app/deploy")
                .header(header::AUTHORIZATION, &pids_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/p:3", "manifest": { "pids_limit": 320 } })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ndjson_done_app(p3_raise).await["pids_limit"], 320);
    // Exceeding platform MAX_AGENT_PIDS is rejected with 400.
    let p4_over = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/pids-app/deploy")
                .header(header::AUTHORIZATION, &pids_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "image": "ghcr.io/org/p:4",
                        "manifest": { "pids_limit": MAX_AGENT_PIDS + 1 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p4_over.status(), StatusCode::BAD_REQUEST);

    // 6. Fail-fast node image policy check returns 403 when image is disallowed by node capabilities.
    store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: true,
                host_drained: false,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 512,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: vec!["ghcr.io/allowed-org".into()],
                max_image_size_mb: 1024,
            },
        )
        .unwrap();
    let denied_img = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/policy-app/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-plan", "image": "docker.io/library/redis:alpine" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_img.status(), StatusCode::FORBIDDEN);

    let allowed_img = app
        .oneshot(
            Request::post("/api/v1/apps/policy-app/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-plan", "image": "ghcr.io/allowed-org/svc:v1" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_img.status(), StatusCode::OK);

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn skill_md_serves_embedded_portable_doc() {
    let store = Store::open_in_memory(MasterKey::from_bytes([104u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();

    let (app, _cache) = test_router(store, NodeHub::new());

    for (uri, needle) in [
        ("/api/v1/skill/SKILL.md", "references/lifecycle.md"),
        ("/api/v1/skill/references/lifecycle.md", "SHA256SUMS.txt"),
        ("/api/v1/skill/references/runtime-and-api.md", "berth.json"),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {uri} should return 200");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/markdown; charset=utf-8"
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(needle) && text.len() > 200,
            "unexpected body for {uri}"
        );
    }
}

#[tokio::test]
async fn flexible_domain_pattern_and_pids_limit() {
    let store = Store::open_in_memory(MasterKey::from_bytes([140u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (node, _) = store.create_node("srv-flex", "sg").unwrap();
    store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: true,
                host_drained: false,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 512,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .unwrap();

    let hub = NodeHub::new();
    let last_pids = Arc::new(std::sync::Mutex::new(0u32));
    let last_pids_w = last_pids.clone();
    let (tx, mut rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending, _) = hub.register(node.id.clone(), tx).await;
    let pending_bg = pending.clone();
    let worker = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let outcome = match *command {
                    NodeCommand::Deploy { spec, .. } => {
                        *last_pids_w.lock().unwrap() = spec.pids_limit;
                        NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.201".into(),
                            health_ms: 5,
                            pruned_image_tags: Vec::new(),
                        }
                    }
                    _ => NodeCommandResult::Stopped,
                };
                if let Some(req) = pending_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let owner_cookie = login_cookie(&app, "owner-password-123").await;

    // 1. Configure single-level prefix domain template: `app-{app}.example.test`
    let gw_resp = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &owner_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "app-{app}.example.test",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gw_resp.status(), StatusCode::OK);
    let gw_json = json_body(gw_resp).await;
    assert_eq!(gw_json["domain_pattern"], "app-{app}.example.test");
    assert_eq!(gw_json["wildcard_domain"], "*.example.test");
    assert_eq!(
        gw_json["gateway_timeout_secs"],
        DEFAULT_GATEWAY_TIMEOUT_SECS
    );

    // 2. Deploy HTTP-routed app with explicit pids_limit -> domain follows template.
    let dep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/demo/deploy")
                .header(header::COOKIE, &owner_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "srv-flex",
                        "image": "ghcr.io/org/demo:v1",
                        "manifest": {
                            "pids_limit": 192,
                            "routes": [
                                { "container_port": 8080 }
                            ]
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep.status(), StatusCode::OK);
    let app_json = ndjson_done_app(dep).await;
    assert_eq!(*last_pids.lock().unwrap(), 192);
    assert_eq!(app_json["routes"].as_array().unwrap().len(), 1);
    assert_eq!(app_json["routes"][0]["domain"], "app-demo.example.test");

    // 3. Switch template to suffix style `{app}-app.example.test` -> existing route rewritten!
    let gw_resp2 = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &owner_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "{app}-app.example.test",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gw_resp2.status(), StatusCode::OK);
    let demo_view = store.get_app_view("demo").unwrap().unwrap();
    assert_eq!(demo_view.routes.len(), 1);
    assert_eq!(demo_view.routes[0].domain, "demo-app.example.test");

    // 4. Harness key cannot exceed platform `MAX_AGENT_PIDS` via `manifest.pids_limit`.
    let (_, k_tok) = store
        .create_agent_key(
            "pids-k",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bad_pids = app
        .oneshot(
            Request::post("/api/v1/apps/over-pids/deploy")
                .header(header::AUTHORIZATION, format!("Bearer {k_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "srv-flex",
                        "image": "ghcr.io/org/demo:v1",
                        "manifest": { "pids_limit": MAX_AGENT_PIDS + 1 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_pids.status(), StatusCode::BAD_REQUEST);

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn logout_all_hub_drain_orphan_volumes_and_audit_pagination() {
    let store = Store::open_in_memory(MasterKey::from_bytes([141u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (node, _) = store.create_node("srv-ops", "sg").unwrap();
    let hub = NodeHub::new();
    let seen_known_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_known_ids_w = seen_known_ids.clone();
    let (tx, mut rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending, _) = hub.register(node.id.clone(), tx).await;
    let pending_bg = pending.clone();
    let worker = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let outcome = match *command {
                    NodeCommand::SetAcceptingDeploys { accepting } => {
                        NodeCommandResult::DrainUpdated {
                            accepting_deploys: accepting,
                        }
                    }
                    NodeCommand::ListOrphanVolumes { known_app_ids } => {
                        *seen_known_ids_w.lock().unwrap() = known_app_ids;
                        NodeCommandResult::OrphanVolumes {
                            volumes: vec![berth_common::OrphanVolumeView {
                                name: "berth-vol-deadbeef".into(),
                                app_id: "deadbeef".into(),
                                app_name: "old-app".into(),
                                size_bytes: Some(4096),
                                created_at: "2026-01-01T00:00:00Z".into(),
                            }],
                        }
                    }
                    NodeCommand::PruneOrphanVolumes {
                        volume_names, all, ..
                    } => {
                        let removed = if all {
                            vec!["berth-vol-deadbeef".into()]
                        } else {
                            volume_names
                        };
                        NodeCommandResult::PrunedVolumes {
                            removed,
                            failed: Vec::new(),
                        }
                    }
                    _ => NodeCommandResult::Stopped,
                };
                if let Some(req) = pending_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie1 = login_cookie(&app, "owner-password-123").await;
    let cookie2 = login_cookie(&app, "owner-password-123").await;

    // 1. Hub-driven drain pause & resume.
    let drain_off = app
        .clone()
        .oneshot(
            Request::put(format!("/api/v1/nodes/{}/drain", node.id))
                .header(header::COOKIE, &cookie1)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "accepting_deploys": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drain_off.status(), StatusCode::OK);
    assert_eq!(json_body(drain_off).await["accepting_deploys"], false);
    assert!(
        !store
            .get_node_by_id(&node.id)
            .unwrap()
            .unwrap()
            .accepting_deploys
    );
    // Stale in-flight heartbeat advertising accepting_deploys=true must NOT clear Hub drain.
    let (hb_changed, _) = store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: true,
                host_drained: false,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 256,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
    assert!(
        !store
            .get_node_by_id(&node.id)
            .unwrap()
            .unwrap()
            .accepting_deploys,
        "stale heartbeat must never overwrite Hub-persisted drain (changed={hb_changed})"
    );

    let drain_on = app
        .clone()
        .oneshot(
            Request::put(format!("/api/v1/nodes/{}/drain", node.id))
                .header(header::COOKIE, &cookie1)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "accepting_deploys": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drain_on.status(), StatusCode::OK);
    assert_eq!(json_body(drain_on).await["accepting_deploys"], true);

    // Stale in-flight heartbeat captured before Hub Resume (accepting_deploys=false, host_drained=false)
    // must NEVER revert Hub Resume back to drained!
    let _ = store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: false,
                host_drained: false,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 256,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
    let after_stale_hb = store.get_node_by_id(&node.id).unwrap().unwrap();
    assert!(
        after_stale_hb.accepting_deploys && !after_stale_hb.hub_drained,
        "stale heartbeat must never revert Hub Resume"
    );

    // Host `--drain` sets host_drained=true without poisoning hub_drained, so restarting without
    // `--drain` (host_drained=false) immediately recovers accepting_deploys=true.
    let (host_drain_changed, _) = store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: false,
                host_drained: true,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 256,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
    assert!(host_drain_changed);
    let while_host_drained = store.get_node_by_id(&node.id).unwrap().unwrap();
    assert!(
        !while_host_drained.accepting_deploys
            && !while_host_drained.hub_drained
            && while_host_drained.host_drained
    );

    // Offline server started with `--drain` (`host_drained=true`) must also reject Hub Resume
    // with 409 Conflict instead of returning 200 and logging a false `server.resume`.
    let (off_node, _) = store.create_node("srv-host-drained-offline", "sg").unwrap();
    store
        .update_node_heartbeat(
            &off_node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: false,
                host_drained: true,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 0,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
    let off_resume = app
        .clone()
        .oneshot(
            Request::put(format!("/api/v1/nodes/{}/drain", off_node.id))
                .header(header::COOKIE, &cookie1)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "accepting_deploys": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(off_resume.status(), StatusCode::CONFLICT);
    assert!(
        store
            .list_audit_logs_page(20, None, Some("servers"), Some("srv-host-drained-offline"))
            .unwrap()
            .items
            .is_empty(),
        "rejected offline resume must not emit a false server.resume audit entry"
    );
    let (host_resume_changed, _) = store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: true,
                host_drained: false,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 256,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
    assert!(host_resume_changed);
    assert!(
        store
            .get_node_by_id(&node.id)
            .unwrap()
            .unwrap()
            .accepting_deploys,
        "restarting without --drain must cleanly recover accepting_deploys"
    );

    // Verify GET /api/v1/me exposes gateway.gateway_timeout_secs matching SKILL.md.
    let me_json = json_body(
        app.clone()
            .oneshot(
                Request::get("/api/v1/me")
                    .header(header::COOKIE, &cookie1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(me_json["gateway"]["gateway_timeout_secs"], 120);

    // 2. Orphan volume listing & pruning (plus 400 when neither volume_names nor all=true).
    let vols = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/nodes/{}/volumes", node.id))
                .header(header::COOKIE, &cookie1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vols.status(), StatusCode::OK);
    let vols_json = json_body(vols).await;
    assert_eq!(vols_json.as_array().unwrap().len(), 1);
    assert_eq!(vols_json[0]["name"], "berth-vol-deadbeef");

    let bad_prune = app
        .clone()
        .oneshot(
            Request::delete(format!("/api/v1/nodes/{}/volumes", node.id))
                .header(header::COOKIE, &cookie1)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "volume_names": [], "all": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_prune.status(), StatusCode::BAD_REQUEST);

    let pruned = app
        .clone()
        .oneshot(
            Request::delete(format!("/api/v1/nodes/{}/volumes", node.id))
                .header(header::COOKIE, &cookie1)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "volume_names": ["berth-vol-deadbeef"], "all": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pruned.status(), StatusCode::OK);
    assert_eq!(
        json_body(pruned).await["removed"],
        json!(["berth-vol-deadbeef"])
    );

    // 3. Server-side cursor pagination & filtering on GET /api/v1/activity.
    let p1 = json_body(
        app.clone()
            .oneshot(
                Request::get("/api/v1/activity?limit=2&category=servers")
                    .header(header::COOKIE, &cookie1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    for item in p1["items"].as_array().unwrap() {
        assert!(item["action"].as_str().unwrap().starts_with("server."));
    }
    assert_eq!(p1["has_more"], true);
    let cursor = p1["next_before_id"].as_i64().unwrap();
    let p2 = json_body(
        app.clone()
            .oneshot(
                Request::get(format!(
                    "/api/v1/activity?limit=2&category=servers&before_id={cursor}"
                ))
                .header(header::COOKIE, &cookie1)
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(!p2["items"].as_array().unwrap().is_empty());
    assert!(p2["items"][0]["id"].as_i64().unwrap() < cursor);
    for item in p2["items"].as_array().unwrap() {
        assert!(item["action"].as_str().unwrap().starts_with("server."));
    }

    // Search filter `q=volumes_prune` finds exact entry.
    let searched = json_body(
        app.clone()
            .oneshot(
                Request::get("/api/v1/activity?q=volumes_prune")
                    .header(header::COOKIE, &cookie1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(searched["total"], 1);
    assert_eq!(searched["items"][0]["action"], "server.volumes_prune");

    // Agent key rejected from /api/v1/activity with 403.
    let (_, key_tok) = store
        .create_agent_key(
            "audit-blocked",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    assert_eq!(
        app.clone()
            .oneshot(
                Request::get("/api/v1/activity")
                    .header(header::AUTHORIZATION, format!("Bearer {key_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. POST /api/v1/auth/logout-all revokes BOTH cookie1 and cookie2.
    let lo_all = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/logout-all")
                .header(header::COOKIE, &cookie1)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lo_all.status(), StatusCode::NO_CONTENT);
    for c in [&cookie1, &cookie2] {
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/me")
                        .header(header::COOKIE, c)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn assets_html_blocked_and_revoked_waiter_on_app_lock_rejected() {
    let store = Store::open_in_memory(MasterKey::from_bytes([144u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let pattern = validate_domain_pattern("{app}.apps.example.test").unwrap();
    store
        .update_gateway_settings(&pattern, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("srv-r4", "sg").unwrap();
    let hub = NodeHub::new();
    let (tx, mut rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending, _) = hub.register(node.id.clone(), tx).await;
    let pending_bg = pending.clone();
    let worker = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let outcome = match *command {
                    NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                        image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                        container_ip: "172.18.0.44".into(),
                        health_ms: 4,
                        pruned_image_tags: Vec::new(),
                    },
                    NodeCommand::Stop { .. } => NodeCommandResult::Stopped,
                    NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                    _ => NodeCommandResult::Stopped,
                };
                if let Some(req) = pending_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });

    let (state, _cache) = test_state(store.clone(), hub.clone());
    let app = build_hub_router(state.clone());

    // 1. `/assets/index.html` and versioned `/assets/v/<hash>/index.html` must return 404
    //    so the Web Console HTML can only be loaded via `/` with strict CSP.
    let idx_resp = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(idx_resp.status(), StatusCode::OK);
    assert!(idx_resp
        .headers()
        .contains_key(header::CONTENT_SECURITY_POLICY));

    for blocked in [
        "/assets/index.html".to_string(),
        "/assets/app.js".to_string(),
        "/assets/v/invalid/app.js".to_string(),
        format!("/assets/v/{}/index.html", bundle_hash()),
    ] {
        let r = app
            .clone()
            .oneshot(Request::get(&blocked).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{blocked} must be 404");
    }

    // 2. Agent Key queued on `app_lock` that gets revoked before lock release must be
    //    rejected with 401 and must NOT delete, stop, or mutate env vars on the app.
    let (agent, tok) = store
        .create_agent_key(
            "waiter-key",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");
    let dep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/locked-app/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-r4", "image": "ghcr.io/org/app:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep.status(), StatusCode::OK);
    let _ = ndjson_done_app(dep).await;

    // Hold `app_lock`, spawn DELETE + PUT /env requests with the active key, revoke key, then release lock.
    let lock = state.lock_app("locked-app").await;
    let held = lock.lock().await;

    let app_del = app.clone();
    let bearer_del = bearer.clone();
    let del_task = tokio::spawn(async move {
        app_del
            .oneshot(
                Request::delete("/api/v1/apps/locked-app")
                    .header(header::AUTHORIZATION, &bearer_del)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "purge_data": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    let app_env = app.clone();
    let bearer_env = bearer.clone();
    let env_task = tokio::spawn(async move {
        app_env
            .oneshot(
                Request::put("/api/v1/apps/locked-app/env")
                    .header(header::AUTHORIZATION, &bearer_env)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "set": { "STOLEN": "1" }, "restart": false }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });

    // Yield so both requests authenticate and queue behind `held`.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    store.revoke_agent_key(&agent.id).unwrap();
    drop(held);

    let del_res = del_task.await.unwrap();
    let env_res = env_task.await.unwrap();
    assert_eq!(del_res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(env_res.status(), StatusCode::UNAUTHORIZED);

    // App must still exist, remain running, and have zero env vars written.
    let surviving = store.get_app_by_name("locked-app").unwrap().unwrap();
    assert_eq!(surviving.status, "running");
    assert!(store.list_env_entries(&surviving.id).unwrap().is_empty());

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn agent_key_expiry_and_independent_hub_public_url_work() {
    let (app, _cache) = setup_app_initialized();
    let cookie = login_cookie(&app, "owner-password-123").await;

    // Omitted or null expires_in_days creates an unlimited key (expires_at = null).
    let unlim_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "中文测试密钥",
                        "access": "read",
                        "expires_in_days": null
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlim_resp.status(), StatusCode::CREATED);
    let unlim_json = json_body(unlim_resp).await;
    assert!(unlim_json["agent"]["expires_at"].is_null());

    for ok_days in [7u64, 30u64, 90u64] {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": format!("ok-exp-{ok_days}"),
                            "access": "read",
                            "expires_in_days": ok_days
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = json_body(resp).await;
        assert!(body["agent"]["expires_at"].is_string());
    }

    for bad_days in [0u64, 3_651u64] {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": format!("bad-exp-{bad_days}"),
                            "access": "read",
                            "expires_in_days": bad_days
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Console card saves only `hub_public_url` and keeps the empty app template at defaults.
    let hub_only_gw = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "hub_public_url": "HTTPS://Panel.Ops-A.Net/"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hub_only_gw.status(), StatusCode::OK);
    let hub_only_json = json_body(hub_only_gw).await;
    assert_eq!(hub_only_json["hub_public_url"], "https://panel.ops-a.net");
    assert_eq!(hub_only_json["domain_pattern"], "");
    assert_eq!(hub_only_json["gateway_public_scheme"], "https");
    assert_eq!(hub_only_json["gateway_public_port"], 0);

    // Apps card saves one URL template; omitting hub_public_url keeps the saved console URL.
    let app_template = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "http://app-{app}.example.com:8080"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app_template.status(), StatusCode::OK);
    let app_template_json = json_body(app_template).await;
    assert_eq!(app_template_json["domain_pattern"], "app-{app}.example.com");
    assert_eq!(app_template_json["gateway_public_scheme"], "http");
    assert_eq!(app_template_json["gateway_public_port"], 8080);
    assert_eq!(
        app_template_json["hub_public_url"],
        "https://panel.ops-a.net"
    );

    // Saving only the console URL again preserves the template, scheme, and port.
    let hub_resave = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "hub_public_url": "https://panel-2.ops-a.net"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hub_resave.status(), StatusCode::OK);
    let hub_resave_json = json_body(hub_resave).await;
    assert_eq!(
        hub_resave_json["hub_public_url"],
        "https://panel-2.ops-a.net"
    );
    assert_eq!(hub_resave_json["domain_pattern"], "app-{app}.example.com");
    assert_eq!(hub_resave_json["gateway_public_scheme"], "http");
    assert_eq!(hub_resave_json["gateway_public_port"], 8080);

    // Omitting the scheme defaults to https with the default port, keeping the saved URL.
    let implicit_scheme = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "{app}.apps.example.test"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(implicit_scheme.status(), StatusCode::OK);
    let implicit_scheme_json = json_body(implicit_scheme).await;
    assert_eq!(
        implicit_scheme_json["domain_pattern"],
        "{app}.apps.example.test"
    );
    assert_eq!(implicit_scheme_json["gateway_public_scheme"], "https");
    assert_eq!(implicit_scheme_json["gateway_public_port"], 0);
    assert_eq!(
        implicit_scheme_json["hub_public_url"],
        "https://panel-2.ops-a.net"
    );

    // Explicitly sending an empty hub_public_url is rejected with 400 and changes nothing.
    let empty_hub = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "hub_public_url": ""
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_hub.status(), StatusCode::BAD_REQUEST);
    let after_empty = app
        .clone()
        .oneshot(
            Request::get("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let after_empty_json = json_body(after_empty).await;
    assert_eq!(
        after_empty_json["hub_public_url"],
        "https://panel-2.ops-a.net"
    );
    assert_eq!(
        after_empty_json["domain_pattern"],
        "{app}.apps.example.test"
    );
    assert_eq!(after_empty_json["gateway_public_scheme"], "https");
    assert_eq!(after_empty_json["gateway_public_port"], 0);

    // Gateway hub_public_url rejects paths/queries.
    let bad_gw = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "app-{app}.example.com",
                        "hub_public_url": "https://berth.example.com/bad-path"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_gw.status(), StatusCode::BAD_REQUEST);

    // Hub and App domains can live under completely separate root domains.
    let ok_gw = app
        .clone()
        .oneshot(
            Request::put("/api/v1/gateway")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain_pattern": "app-{app}.apps-b.io",
                        "hub_public_url": "HTTPS://Berth.Ops-A.Net/"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_gw.status(), StatusCode::OK);
    let ok_gw_json = json_body(ok_gw).await;
    assert_eq!(ok_gw_json["hub_public_url"], "https://berth.ops-a.net");
    assert_eq!(ok_gw_json["domain_pattern"], "app-{app}.apps-b.io");
}
