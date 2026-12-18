use super::*;

#[tokio::test]
async fn concurrent_deploys_and_failed_rollback_rejected() {
    let store = Store::open_in_memory(MasterKey::from_bytes([61u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-live", "sg").unwrap();

    let hub = NodeHub::new();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending_map, _conn_id) = hub.register(node.id.clone(), ctrl_tx).await;

    let barrier = Arc::new(Barrier::new(2));
    let barrier_for_node = barrier.clone();
    let pending_for_node = pending_map.clone();
    let activated_specs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let activated_for_node = activated_specs.clone();

    let node_worker = tokio::spawn(async move {
        let mut concurrent_tcp_deploys = 0usize;
        while let Some(msg) = ctrl_rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let pending = pending_for_node.clone();
                let b = barrier_for_node.clone();
                let act_specs = activated_for_node.clone();
                let wait_barrier = matches!(
                    *command,
                    NodeCommand::Deploy { ref spec, .. }
                        if spec.app_name == "conc-one" || spec.app_name == "conc-two"
                ) && {
                    concurrent_tcp_deploys += 1;
                    concurrent_tcp_deploys <= 2
                };
                tokio::spawn(async move {
                    if wait_barrier {
                        b.wait().await;
                    }
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.10".into(),
                            health_ms: 12,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::ActivateRelease {
                            spec, image_tag, ..
                        } => {
                            act_specs.lock().unwrap().push(spec);
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.11".into(),
                                health_ms: 8,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        NodeCommand::Stop { .. } | NodeCommand::CleanupRelease { .. } => {
                            NodeCommandResult::Stopped
                        }
                        NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                        NodeCommand::Logs { .. } => NodeCommandResult::LogsComplete,
                        NodeCommand::SetAcceptingDeploys { accepting } => {
                            NodeCommandResult::DrainUpdated {
                                accepting_deploys: accepting,
                            }
                        }
                        NodeCommand::ListOrphanVolumes { .. } => NodeCommandResult::OrphanVolumes {
                            volumes: Vec::new(),
                        },
                        NodeCommand::PruneOrphanVolumes { .. } => {
                            NodeCommandResult::PrunedVolumes {
                                removed: Vec::new(),
                                failed: Vec::new(),
                            }
                        }
                    };
                    if let Some(req) = pending.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                });
            }
        }
    });

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie = login_cookie(&app, "owner-password-123").await;

    let key_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/agents")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "port-tenant",
                        "access": "full",
                        "guardrails": {
                            "max_apps": 5,
                            "max_memory_mb": 512,
                            "max_total_memory_mb": 2048,
                            "max_cpus": 2.0
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let key_json = json_body(key_resp).await;
    let _agent_id = key_json["agent"]["id"].as_str().unwrap().to_string();
    let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

    // 1. Two concurrent stateful deploys with egress enabled allocate distinct domains
    let deploy_payload = json!({
        "node": "node-live",
        "image": "docker.io/library/redis:alpine",
        "manifest": {
            "persistent_data": true,
            "egress_disabled": false,
            "routes": [{ "container_port": 6379 }]
        }
    })
    .to_string();

    let d1 = tokio::spawn({
        let a = app.clone();
        let b = bearer.clone();
        let p = deploy_payload.clone();
        async move {
            let r = a
                .oneshot(
                    Request::post("/api/v1/apps/conc-one/deploy")
                        .header(header::AUTHORIZATION, b)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(p))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            ndjson_done_app(r).await
        }
    });
    let d2 = tokio::spawn({
        let a = app.clone();
        let b = bearer.clone();
        let p = deploy_payload;
        async move {
            let r = a
                .oneshot(
                    Request::post("/api/v1/apps/conc-two/deploy")
                        .header(header::AUTHORIZATION, b)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(p))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            ndjson_done_app(r).await
        }
    });
    let (done1, done2) = tokio::join!(d1, d2);
    let done1 = done1.unwrap();
    let done2 = done2.unwrap();
    let mut domains = vec![
        done1["routes"][0]["domain"].as_str().unwrap().to_string(),
        done2["routes"][0]["domain"].as_str().unwrap().to_string(),
    ];
    domains.sort();
    assert_eq!(
        domains,
        vec!["conc-one.apps.example.test", "conc-two.apps.example.test"]
    );
    assert_eq!(done1["persistent_data"], true);
    assert_eq!(done1["egress_disabled"], false);

    // 2. Exceeding MAX_ROUTES_PER_APP (more than 1 route) rejected with 400
    let too_many_routes = vec![
        json!({"container_port": 8080}),
        json!({"container_port": 3000}),
    ];
    let too_many = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/many-routes/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-live",
                        "image": "docker.io/library/redis:alpine",
                        "manifest": { "routes": too_many_routes }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);

    // 3. Rollback to a failed release rejected with 400
    let app_rec = store.get_app_by_name("conc-one").unwrap().unwrap();
    store
        .record_release(&ReleaseView {
            id: "rel-failed-001".into(),
            app_id: app_rec.id.clone(),
            kind: "deploy".into(),
            image: "docker.io/library/redis:alpine".into(),
            image_tag: String::new(),
            image_cached: false,
            status: "failed".into(),
            duration_ms: 100,
            deploy_log: "boom".into(),
            created_at: now_iso(),
        })
        .unwrap();
    let bad_rb = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/conc-one/rollback")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "release_id": "rel-failed-001" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_rb.status(), StatusCode::BAD_REQUEST);

    hub.kick(&node.id).await;
    node_worker.abort();
}

#[tokio::test]
async fn offline_server_apps_can_be_deleted_and_cookie_tossing_resisted() {
    let store = Store::open_in_memory(MasterKey::from_bytes([77u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (node, _) = store.create_node("dead-vps", "eu").unwrap();
    let now = now_iso();
    store
        .upsert_app(&AppDbRecord {
            id: "dead-app-id".into(),
            name: "stranded-app".into(),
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
            cpus: 0.25,
            pids_limit: 64,
            readonly_rootfs: true,
            egress_disabled: true,
            persistent_data: false,
            upstream_ip: Some("172.18.0.9".into()),
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();

    let (app, _cache) = test_router(store.clone(), NodeHub::new());
    let valid_cookie = login_cookie(&app, "owner-password-123").await;

    let tossed = format!("berth_session=bs_tossed_by_tenant_subdomain; {valid_cookie}");
    let me_ok = app
        .clone()
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::COOKIE, &tossed)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_ok.status(), StatusCode::OK);

    let logout_no_csrf = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/logout")
                .header(header::COOKIE, &valid_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_no_csrf.status(), StatusCode::FORBIDDEN);

    let del_app = app
        .clone()
        .oneshot(
            Request::delete("/api/v1/apps/stranded-app")
                .header(header::COOKIE, &valid_cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_app.status(), StatusCode::NO_CONTENT);

    let del_node = app
        .oneshot(
            Request::delete(format!("/api/v1/nodes/{}", node.id))
                .header(header::COOKIE, &valid_cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_node.status(), StatusCode::NO_CONTENT);

    let logs = store.list_audit_logs(10).unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "app.remove" && l.detail.contains("node_offline=true")));
}

#[tokio::test]
async fn owner_scales_agent_app_and_shared_escalation_and_revoked_owner_limits_enforced() {
    let store = Store::open_in_memory(MasterKey::from_bytes([83u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-q", "sg").unwrap();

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
                        container_ip: "172.18.0.30".into(),
                        health_ms: 4,
                        pruned_image_tags: Vec::new(),
                    },
                    NodeCommand::Remove { .. } => NodeCommandResult::Removed,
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
    let now = now_iso();

    // 1. Agent A with 256 MB pool owns `agent-owned` (128 MB).
    let (agent_a, _) = store
        .create_agent_key(
            "agent-a",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails {
                max_apps: 2,
                max_memory_mb: 256,
                max_total_memory_mb: 256,
                ..AgentGuardrails::default()
            },
            None,
        )
        .unwrap();
    store
        .upsert_app(&AppDbRecord {
            id: "id-agent-owned".into(),
            name: "agent-owned".into(),
            agent_key_id: Some(agent_a.id.clone()),
            deployed_by: "agent-a".into(),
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

    // Hub Owner MUST be able to scale `agent-owned` to 16384 MB / 16 CPUs (above Agent A's
    // 256 MB pool).
    let owner_scale = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/agent-owned/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-q",
                        "image": "nginxinc/nginx-unprivileged:alpine",
                        "manifest": { "memory_mb": 16384, "cpus": 16.0 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_scale.status(), StatusCode::OK);
    assert!(owner_scale
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let done_owner = ndjson_done_app(owner_scale).await;
    assert_eq!(done_owner["memory_mb"], 16384);
    assert_eq!(done_owner["cpus"], 16.0);

    // Harness keys are immutable once created (`PUT /api/v1/agents/{id}` is disallowed).
    assert_eq!(
        app.clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{}", agent_a.id))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 2. Collaborator cannot sequentially escalate memory across Owner-owned shared apps.
    for name in ["owner-m1", "owner-m2"] {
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
    let (_, mem_tok) = store
        .create_agent_key(
            "mem-collab",
            AccessLevel::Full,
            &["owner-m1".into(), "owner-m2".into()],
            &[],
            &AgentGuardrails {
                max_apps: 0,
                max_memory_mb: 256,
                max_total_memory_mb: 384,
                ..AgentGuardrails::default()
            },
            None,
        )
        .unwrap();
    let mem_bearer = format!("Bearer {mem_tok}");

    // First increase: owner-m1 128 -> 256 (total accessible = 256 + 128 = 384 <= 384) succeeds
    let r1 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/owner-m1/deploy")
                .header(header::AUTHORIZATION, &mem_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-q",
                        "image": "nginxinc/nginx-unprivileged:alpine",
                        "manifest": { "memory_mb": 256 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let _ = ndjson_done_app(r1).await;

    // Second increase: owner-m2 128 -> 256 (total accessible = 256 + 256 = 512 > 384) REJECTED!
    let r2 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/owner-m2/deploy")
                .header(header::AUTHORIZATION, &mem_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-q",
                        "image": "nginxinc/nginx-unprivileged:alpine",
                        "manifest": { "memory_mb": 256 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);

    // 3. Collaborator cannot sequentially escalate public ports across Owner-owned shared apps.
    // 3. Revoked owning agent key's memory pool STILL restricts collaborating agent!
    let (revoked_owner, _) = store
        .create_agent_key(
            "revoked-owner",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails {
                max_apps: 2,
                max_memory_mb: 256,
                max_total_memory_mb: 256,
                ..AgentGuardrails::default()
            },
            None,
        )
        .unwrap();
    for name in ["rev-app-1", "rev-app-2"] {
        store
            .upsert_app(&AppDbRecord {
                id: format!("id-{name}"),
                name: name.into(),
                agent_key_id: Some(revoked_owner.id.clone()),
                deployed_by: "revoked-owner".into(),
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
    store.revoke_agent_key(&revoked_owner.id).unwrap();

    let (_, big_collab_tok) = store
        .create_agent_key(
            "big-collab",
            AccessLevel::Full,
            &["rev-app-1".into()],
            &[],
            &AgentGuardrails {
                max_apps: 0,
                max_memory_mb: 512,
                max_total_memory_mb: 2048,
                ..AgentGuardrails::default()
            },
            None,
        )
        .unwrap();
    let rev_inflate = app
        .oneshot(
            Request::post("/api/v1/apps/rev-app-1/deploy")
                .header(header::AUTHORIZATION, format!("Bearer {big_collab_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "node": "node-q",
                        "image": "nginxinc/nginx-unprivileged:alpine",
                        "manifest": { "memory_mb": 256 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_inflate.status(), StatusCode::FORBIDDEN);

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn release_history_previous_preservation_pruning_and_image_not_found_conflict() {
    let store = Store::open_in_memory(MasterKey::from_bytes([102u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-rel", "sg").unwrap();

    let hub = NodeHub::new();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
    let pending_bg = pending_map.clone();

    let pruned_on_next = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let missing_tags = Arc::new(std::sync::Mutex::new(
        std::collections::HashSet::<String>::new(),
    ));
    let pruned_w = pruned_on_next.clone();
    let missing_w = missing_tags.clone();

    let worker = tokio::spawn(async move {
        while let Some(msg) = ctrl_rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let outcome = match *command {
                    NodeCommand::Deploy { spec, .. } => {
                        let pruned = std::mem::take(&mut *pruned_w.lock().unwrap());
                        NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.60".into(),
                            health_ms: 5,
                            pruned_image_tags: pruned,
                        }
                    }
                    NodeCommand::ActivateRelease { image_tag, .. } => {
                        if missing_w.lock().unwrap().contains(&image_tag) {
                            NodeCommandResult::ImageNotFound {
                                message: format!("Local image '{image_tag}' not found on node."),
                            }
                        } else {
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.61".into(),
                                health_ms: 4,
                                pruned_image_tags: Vec::new(),
                            }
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
    let cookie = login_cookie(&app, "owner-password-123").await;

    // Deploy v1 then v2
    let r1 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/rel-app/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-rel", "image": "ghcr.io/org/rel:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let rel1_id = ndjson_done_app(r1).await["active_release"]
        .as_str()
        .unwrap()
        .to_string();

    let r2 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/rel-app/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/rel:v2" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let done2 = ndjson_done_app(r2).await;
    let rel2_id = done2["active_release"].as_str().unwrap().to_string();
    assert_eq!(done2["previous_release"], rel1_id);

    // Restart + env set with restart MUST NOT clobber `previous_release`!
    let rest = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/rel-app/restart")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rest.status(), StatusCode::OK);
    assert_eq!(json_body(rest).await["previous_release"], rel1_id);

    let env_up = app
        .clone()
        .oneshot(
            Request::put("/api/v1/apps/rel-app/env")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "set": { "FOO": "bar" }, "restart": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(env_up.status(), StatusCode::OK);
    assert_eq!(
        store
            .get_app_by_name("rel-app")
            .unwrap()
            .unwrap()
            .previous_release
            .as_deref(),
        Some(rel1_id.as_str())
    );

    // Rollback with whitespace-only release_id rolls back cleanly to rel1's image!
    let rb_default = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/rel-app/rollback")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "release_id": "   " }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rb_default.status(), StatusCode::OK);
    let rb_app = json_body(rb_default).await;
    let active_after_rb = rb_app["active_release"].as_str().unwrap().to_string();
    let app_rec = store.get_app_by_name("rel-app").unwrap().unwrap();
    let rel1_tag = store
        .get_release(&app_rec.id, &rel1_id)
        .unwrap()
        .unwrap()
        .image_tag;
    let rel2_tag = store
        .get_release(&app_rec.id, &rel2_id)
        .unwrap()
        .unwrap()
        .image_tag;
    assert_eq!(
        store
            .get_release(&app_rec.id, &active_after_rb)
            .unwrap()
            .unwrap()
            .image_tag,
        rel1_tag
    );

    // Deploy v3 with `pruned_image_tags: [rel1_tag]` -> marks rel1 `image_cached = false`.
    pruned_on_next.lock().unwrap().push(rel1_tag.clone());
    let r3 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/rel-app/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/rel:v3" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    let _ = ndjson_done_app(r3).await;
    assert!(
        !store
            .get_release(&app_rec.id, &rel1_id)
            .unwrap()
            .unwrap()
            .image_cached
    );

    // Explicit rollback to pruned rel1 returns 409 Conflict with Redeploy guidance.
    let rb_pruned = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/rel-app/rollback")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "release_id": rel1_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rb_pruned.status(), StatusCode::CONFLICT);
    let pruned_err = json_body(rb_pruned).await;
    assert!(pruned_err["error"]
        .as_str()
        .unwrap()
        .contains("Redeploy 'ghcr.io/org/rel:v1'"));

    // Node returns ImageNotFound for rel2 -> returns 409 Conflict AND persists `image_cached = false`.
    missing_tags.lock().unwrap().insert(rel2_tag);
    let rb_missing = app
        .oneshot(
            Request::post("/api/v1/apps/rel-app/rollback")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "release_id": rel2_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rb_missing.status(), StatusCode::CONFLICT);
    let missing_err = json_body(rb_missing).await;
    assert!(missing_err["error"]
        .as_str()
        .unwrap()
        .contains("Redeploy 'ghcr.io/org/rel:v2'"));
    assert!(
        !store
            .get_release(&app_rec.id, &rel2_id)
            .unwrap()
            .unwrap()
            .image_cached
    );

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn offline_purge_tombstone_sse_visibility_and_read_only_access_level() {
    let store = Store::open_in_memory(MasterKey::from_bytes([103u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (online_node, _) = store.create_node("node-sse-on", "sg").unwrap();
    let (offline_node, _) = store.create_node("node-sse-off", "eu").unwrap();

    let hub = NodeHub::new();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending_map, _) = hub.register(online_node.id.clone(), ctrl_tx).await;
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
                        container_ip: "172.18.0.70".into(),
                        health_ms: 5,
                        pruned_image_tags: Vec::new(),
                    },
                    _ => NodeCommandResult::Removed,
                };
                if let Some(req) = pending_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });

    let now = now_iso();
    store
        .upsert_app(&AppDbRecord {
            id: "off-shared-id".into(),
            name: "off-shared-app".into(),
            agent_key_id: None,
            deployed_by: "admin".into(),
            node_id: offline_node.id.clone(),
            status: "running".into(),
            active_release: Some("rel-1".into()),
            previous_release: None,
            port: 8080,
            health_mode: HealthMode::Http,
            health_path: "/".into(),
            health_timeout: 30,
            memory_mb: 128,
            cpus: 0.5,
            pids_limit: 256,
            readonly_rootfs: true,
            egress_disabled: true,
            persistent_data: true,
            upstream_ip: Some("172.18.0.71".into()),
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();

    let (_, tok_owner_agent) = store
        .create_agent_key(
            "agent-deployer",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (_, tok_shared) = store
        .create_agent_key(
            "agent-shared",
            AccessLevel::Read,
            &["off-shared-app".into()],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (_, tok_unauth) = store
        .create_agent_key(
            "agent-unauth",
            AccessLevel::Read,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie = login_cookie(&app, "owner-password-123").await;

    // Read-only access checks: GET /me returns access="read", GET /apps works, write routes return 403.
    let ro_me = app
        .clone()
        .oneshot(
            Request::get("/api/v1/me")
                .header(header::AUTHORIZATION, format!("Bearer {tok_shared}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_me.status(), StatusCode::OK);
    assert_eq!(json_body(ro_me).await["access"], "read");

    let ro_write = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/off-shared-app/stop")
                .header(header::AUTHORIZATION, format!("Bearer {tok_shared}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_write.status(), StatusCode::FORBIDDEN);

    // Open SSE streams for all three agents.
    let mut sse_deployer = app
        .clone()
        .oneshot(
            Request::get("/api/v1/events")
                .header(header::AUTHORIZATION, format!("Bearer {tok_owner_agent}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body();
    let mut sse_shared = app
        .clone()
        .oneshot(
            Request::get("/api/v1/events")
                .header(header::AUTHORIZATION, format!("Bearer {tok_shared}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body();
    let mut sse_unauth = app
        .clone()
        .oneshot(
            Request::get("/api/v1/events")
                .header(header::AUTHORIZATION, format!("Bearer {tok_unauth}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body();

    // 1. First deploy of brand-new app by `agent-deployer`: MUST deliver DeployProgress to deployer!
    let dep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/fresh-sse-app/deploy")
                .header(header::AUTHORIZATION, format!("Bearer {tok_owner_agent}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-sse-on", "image": "ghcr.io/org/fresh:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep.status(), StatusCode::OK);
    let _ = ndjson_done_app(dep).await;

    let mut deployer_events = String::new();
    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(2), sse_deployer.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(bytes) = frame.data_ref() {
            deployer_events.push_str(std::str::from_utf8(bytes).unwrap());
        }
    }
    assert!(
        deployer_events.contains("deploy_progress") && deployer_events.contains("fresh-sse-app"),
        "owning agent must see first-deploy progress event, got: {deployer_events}"
    );

    // 2. Delete `off-shared-app` while its node is offline with `purge_data: true`:
    //    - Enqueues `pending_volume_purges` tombstone.
    //    - Delivers `AppUpdated { status: "removed" }` to `agent-shared`!
    let del = app
        .clone()
        .oneshot(
            Request::delete("/api/v1/apps/off-shared-app")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "purge_data": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    assert_eq!(
        store.list_pending_volume_purges(&offline_node.id).unwrap(),
        vec!["off-shared-id".to_string()]
    );
    store
        .clear_pending_volume_purges(&offline_node.id, &["off-shared-id".into()])
        .unwrap();
    assert!(store
        .list_pending_volume_purges(&offline_node.id)
        .unwrap()
        .is_empty());

    let shared_frame = tokio::time::timeout(Duration::from_secs(2), sse_shared.frame())
        .await
        .expect("shared agent must receive removed SSE event")
        .unwrap()
        .unwrap();
    let shared_text = std::str::from_utf8(shared_frame.data_ref().unwrap()).unwrap();
    assert!(
        shared_text.contains("off-shared-app") && shared_text.contains("\"status\":\"removed\""),
        "expected removed SSE event for shared agent, got: {shared_text}"
    );

    // Unauthorized agent must NOT receive either event.
    assert!(
        tokio::time::timeout(Duration::from_millis(120), sse_unauth.frame())
            .await
            .is_err(),
        "unauthorized agent must not receive private deploy or delete events"
    );

    hub.kick(&online_node.id).await;
    worker.abort();
}

#[tokio::test]
async fn immutable_keys_and_live_app_egress_lifecycle() {
    let store = Store::open_in_memory(MasterKey::from_bytes([128u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let pattern = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&pattern, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("srv-egress", "sg").unwrap();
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
    let last_egress = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let last_egress_w = last_egress.clone();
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
                        last_egress_w.lock().unwrap().push(spec.egress_disabled);
                        NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.140".into(),
                            health_ms: 3,
                            pruned_image_tags: Vec::new(),
                        }
                    }
                    NodeCommand::ActivateRelease {
                        spec, image_tag, ..
                    } => {
                        last_egress_w.lock().unwrap().push(spec.egress_disabled);
                        NodeCommandResult::Deployed {
                            image_tag,
                            container_ip: "172.18.0.141".into(),
                            health_ms: 3,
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
    let (key, tok) = store
        .create_agent_key(
            "harness-k",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");

    // 1. Immutable key: PUT /api/v1/agents/{id} is rejected (405)
    assert_eq!(
        app.clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{}", key.id))
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 2. Harness key deploys default air-gapped app without any key-level allow_egress flag
    let dep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/egress-app/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-egress", "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep.status(), StatusCode::OK);
    let done = ndjson_done_app(dep).await;
    assert_eq!(done["egress_disabled"], true);

    // 3. Harness redeploys with explicit egress_disabled=false (declarative per-app egress)
    let dep2 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/egress-app/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "image": "ghcr.io/org/svc:v2",
                        "manifest": { "egress_disabled": false }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep2.status(), StatusCode::OK);
    let done2 = ndjson_done_app(dep2).await;
    assert_eq!(done2["egress_disabled"], false);

    // 4. Subsequent redeploy omitting egress_disabled preserves existing app setting (false)
    let dep3 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/egress-app/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/svc:v3" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep3.status(), StatusCode::OK);
    let done3 = ndjson_done_app(dep3).await;
    assert_eq!(done3["egress_disabled"], false);
    assert_eq!(*last_egress.lock().unwrap(), vec![true, false, false]);

    // 5. Egress policy is declared in deploy manifests; standalone /egress route returns 404
    assert_eq!(
        app.clone()
            .oneshot(
                Request::put("/api/v1/apps/egress-app/egress")
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "egress_disabled": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // 6. Revoked key cannot reveal or rotate token (409)
    assert_eq!(
        app.clone()
            .oneshot(
                Request::delete(format!("/api/v1/agents/{}", key.id))
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::get(format!("/api/v1/agents/{}/token", key.id))
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.oneshot(
            Request::post(format!("/api/v1/agents/{}/rotate", key.id))
                .header(header::COOKIE, &owner_cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::CONFLICT
    );

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn start_app_records_app_start_audit_and_release_kind_and_static_assets_use_utf8() {
    let store = Store::open_in_memory(MasterKey::from_bytes([145u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let pattern = validate_domain_pattern("{app}.apps.example.test").unwrap();
    store
        .update_gateway_settings(&pattern, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("srv-start", "sg").unwrap();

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
                        container_ip: "172.18.0.70".into(),
                        health_ms: 4,
                        pruned_image_tags: Vec::new(),
                    },
                    NodeCommand::ActivateRelease { image_tag, .. } => NodeCommandResult::Deployed {
                        image_tag,
                        container_ip: "172.18.0.71".into(),
                        health_ms: 3,
                        pruned_image_tags: Vec::new(),
                    },
                    NodeCommand::Stop { .. } => NodeCommandResult::Stopped,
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
    let (_, agent_tok) = store
        .create_agent_key(
            "ops-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {agent_tok}");

    // 1. Static JS/CSS assets include explicit UTF-8 charset.
    for (path, expected_ct) in [
        (
            format!("/assets/v/{}/app.js", bundle_hash()),
            "text/javascript; charset=utf-8",
        ),
        (
            format!("/assets/v/{}/app.css", bundle_hash()),
            "text/css; charset=utf-8",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(expected_ct)
        );
    }

    // 2. Deploy, stop, start via REST, and restart via REST.
    let dep = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/web-start/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-start", "image": "ghcr.io/org/web:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep.status(), StatusCode::OK);
    let _ = ndjson_done_app(dep).await;

    let stop_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/web-start/stop")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stop_resp.status(), StatusCode::OK);

    // Attach a ConnectInfo from an untrusted IP + spoofed `x-berth-peer` + spoofed XFF;
    // `record_peer_address` must record the real TCP peer IP via typed `PeerAddr` extension.
    let mut start_req = Request::post("/api/v1/apps/web-start/start")
        .header(header::AUTHORIZATION, &bearer)
        .header("x-berth-peer", "127.0.0.1")
        .header("x-forwarded-for", "198.51.100.77")
        .body(Body::empty())
        .unwrap();
    start_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
            "203.0.113.55:44321".parse().unwrap(),
        ));
    let start_resp = app.clone().oneshot(start_req).await.unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);

    let restart_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/web-start/restart")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restart_resp.status(), StatusCode::OK);

    // Verify release kinds distinguish `app.start` vs `app.restart`.
    let rel_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/apps/web-start/releases")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rel_resp.status(), StatusCode::OK);
    let rels = json_body(rel_resp).await;
    let kinds: Vec<&str> = rels
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["app.restart", "app.start", "deploy"]);

    // Verify audit log records `app.start` (matching category=apps) with unspoofed peer IP.
    let audit_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/activity?category=apps")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit = json_body(audit_resp).await;
    let items = audit["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|row| row["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, vec!["app.restart", "app.start", "app.stop"]);
    assert_eq!(items[1]["remote_ip"], "203.0.113.55");

    hub.kick(&node.id).await;
    worker.abort();
}
