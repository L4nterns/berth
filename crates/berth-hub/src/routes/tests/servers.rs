use super::*;

#[tokio::test]
async fn new_deploys_require_a_target_and_updates_stay_pinned_during_drain() {
    let store = Store::open_in_memory(MasterKey::from_bytes([122u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node_drain, _) = store.create_node("node-drain", "sg").unwrap();
    let (node_active, _) = store.create_node("node-active", "eu").unwrap();

    let make_caps = |accepting_deploys: bool| NodeCapabilities {
        docker_version: "27.0".into(),
        configured_runtime: "runsc".into(),
        gvisor_available: true,
        runtime_enforced_sandbox: true,
        accepting_deploys,
        host_drained: !accepting_deploys,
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
    };
    store
        .update_node_heartbeat(&node_drain.id, &make_caps(false))
        .unwrap();
    store
        .update_node_heartbeat(&node_active.id, &make_caps(true))
        .unwrap();

    let hub = NodeHub::new();
    let mut workers = Vec::new();
    for n in [&node_drain, &node_active] {
        let (tx, mut rx) = mpsc::channel::<ControlToAgent>(128);
        let (pending, _) = hub.register(n.id.clone(), tx).await;
        let pending_bg = pending.clone();
        workers.push(tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.102".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::ActivateRelease { image_tag, .. } => {
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.103".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        }));
    }

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let cookie = login_cookie(&app, "owner-password-123").await;

    // 1. GET /api/v1/nodes reflects `accepting_deploys`.
    let nodes = json_body(
        app.clone()
            .oneshot(
                Request::get("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let drain_view = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "node-drain")
        .unwrap();
    let active_view = nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "node-active")
        .unwrap();
    assert_eq!(drain_view["accepting_deploys"], false);
    assert_eq!(active_view["accepting_deploys"], true);

    // 2. Explicit deploy to draining node -> 409 Conflict!
    let explicit_drain = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/drain-explicit/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-drain", "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(explicit_drain.status(), StatusCode::CONFLICT);
    assert!(json_body(explicit_drain).await["error"]
        .as_str()
        .unwrap()
        .contains("drain mode"));

    // A single eligible server is still a placement decision for the caller.
    let missing = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/drain-pinned/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    assert!(json_body(missing).await["error"]
        .as_str()
        .unwrap()
        .contains("--node"));
    assert!(store.get_app_by_name("drain-pinned").unwrap().is_none());

    let targeted = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/drain-pinned/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-active", "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(targeted.status(), StatusCode::OK);
    assert_eq!(ndjson_done_app(targeted).await["node_name"], "node-active");

    // Switching the target of an existing app must fail before contacting that server.
    let moved = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/drain-pinned/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-drain", "image": "ghcr.io/org/svc:v2" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(moved.status(), StatusCode::BAD_REQUEST);
    assert!(json_body(moved).await["error"]
        .as_str()
        .unwrap()
        .contains("pinned"));

    // The selected server then enters drain mode.
    let (changed, _) = store
        .update_node_heartbeat(&node_active.id, &make_caps(false))
        .unwrap();
    assert!(changed);

    // Reject the explicit target if its availability changed after the choice.
    let all_draining = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/drain-all/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-active", "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(all_draining.status(), StatusCode::CONFLICT);

    // Redeploy of existing app pinned to draining node -> 409 Conflict!
    let redeploy_draining = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/drain-pinned/deploy")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "image": "ghcr.io/org/svc:v2" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redeploy_draining.status(), StatusCode::CONFLICT);

    // Existing app lifecycle ops (stop / restart / delete) remain operational during drain!
    assert_eq!(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/drain-pinned/stop")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/drain-pinned/restart")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.oneshot(
            Request::delete("/api/v1/apps/drain-pinned")
                .header(header::COOKIE, &cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::NO_CONTENT
    );

    hub.kick(&node_drain.id).await;
    hub.kick(&node_active.id).await;
    for w in workers {
        w.abort();
    }
}

#[tokio::test]
async fn node_ws_upgrade_serialized_against_enrollment_and_delete() {
    let store = Store::open_in_memory(MasterKey::from_bytes([134u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (srv, orig_join_token) = store.create_node("srv-race", "local").unwrap();
    let join_hash = crate::crypto::sha256_hex(&orig_join_token);

    let hub = NodeHub::new();
    let (state, _cache) = test_state(store.clone(), hub.clone());
    let app = build_hub_router(state.clone());
    let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;

    // 1. An unconsumed join token hash cannot authenticate control or tunnel WS directly.
    let (pre_ctrl_tx, _pre_ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    assert!(
        nodes::register_verified_node_control(&state, &srv, &join_hash, pre_ctrl_tx)
            .await
            .is_none(),
        "unenrolled join token hash must be rejected on control WS upgrade"
    );
    let (pre_mux, _pre_out_rx) = berth_common::TunnelMux::new(true);
    assert!(
        nodes::register_verified_node_tunnel(&state, &srv, &join_hash, pre_mux)
            .await
            .is_none(),
        "unenrolled join token hash must be rejected on tunnel WS upgrade"
    );

    // 2. Enroll once via /api/v1/node/enroll to obtain persistent machine-bound credential.
    let enroll_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/node/enroll")
                .header(header::AUTHORIZATION, format!("Bearer {orig_join_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enrolled_json = json_body(enroll_resp).await;
    let node_token = enrolled_json["node_token"].as_str().unwrap().to_string();
    assert!(node_token.starts_with("bns_"));
    let auth_hash = crate::crypto::sha256_hex(&node_token);

    // Second enrollment attempt with the same join token must fail immediately.
    let replay_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/node/enroll")
                .header(header::AUTHORIZATION, format!("Bearer {orig_join_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid persistent credential registers both control (Welcome at index 0) and tunnel.
    let (ctrl_tx1, mut ctrl_rx1) = mpsc::channel::<ControlToAgent>(128);
    assert!(
        nodes::register_verified_node_control(&state, &srv, &auth_hash, ctrl_tx1)
            .await
            .is_some()
    );
    assert!(
        matches!(
            ctrl_rx1.try_recv(),
            Ok(ControlToAgent::Welcome {
                accepting_deploys: true,
                ..
            })
        ),
        "Welcome must be queued at index 0 before hub.register exposes ctrl_tx"
    );
    let (mux1, _out_rx1) = berth_common::TunnelMux::new(true);
    assert!(
        nodes::register_verified_node_tunnel(&state, &srv, &auth_hash, mux1)
            .await
            .is_some()
    );
    assert!(hub.is_online(&srv.id).await);
    assert!(hub.is_tunnel_connected(&srv.id).await);

    // 4. Enrolled node rejects join token rotation with 409 Conflict without kicking live session.
    let rotate_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/nodes/{}/token", srv.id))
                .header(header::COOKIE, &admin_cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::CONFLICT);
    assert!(hub.is_online(&srv.id).await);
    assert!(hub.is_tunnel_connected(&srv.id).await);

    // 5. Deleting the node immediately kicks active sessions and blocks subsequent WS upgrades.
    let del_resp = app
        .oneshot(
            Request::delete(format!("/api/v1/nodes/{}", srv.id))
                .header(header::COOKIE, &admin_cookie)
                .header("X-Berth-Csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert!(!hub.is_online(&srv.id).await);
    assert!(!hub.is_tunnel_connected(&srv.id).await);

    let (post_del_ctrl_tx, _post_del_ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    assert!(
        nodes::register_verified_node_control(&state, &srv, &auth_hash, post_del_ctrl_tx)
            .await
            .is_none(),
        "deleted node credential hash must be rejected on control WS upgrade"
    );
    let (post_del_mux, _post_del_out_rx) = berth_common::TunnelMux::new(true);
    assert!(
        nodes::register_verified_node_tunnel(&state, &srv, &auth_hash, post_del_mux)
            .await
            .is_none(),
        "deleted node credential hash must be rejected on tunnel WS upgrade"
    );
    assert!(!hub.is_online(&srv.id).await);
    assert!(!hub.is_tunnel_connected(&srv.id).await);
}

#[tokio::test]
async fn live_node_id_reverify_handles_rename_and_blocks_rename_swap() {
    let store = Store::open_in_memory(MasterKey::from_bytes([127u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let pattern = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&pattern, "https", 0, "")
        .unwrap();
    let (node1, _) = store.create_node("srv-a", "sg").unwrap();
    let (node2, _) = store.create_node("srv-b", "eu").unwrap();
    let caps = NodeCapabilities {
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
    };
    store.update_node_heartbeat(&node1.id, &caps).unwrap();
    store.update_node_heartbeat(&node2.id, &caps).unwrap();

    let hub = NodeHub::new();
    let deploy_entered = Arc::new(tokio::sync::Notify::new());
    let deploy_entered_w = deploy_entered.clone();
    let deploy_release = Arc::new(tokio::sync::Notify::new());
    let deploy_release_w = deploy_release.clone();

    let (tx1, mut rx1) = mpsc::channel::<ControlToAgent>(128);
    let (pending1, _) = hub.register(node1.id.clone(), tx1).await;
    let pending1_bg = pending1.clone();
    let w1 = tokio::spawn(async move {
        while let Some(msg) = rx1.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                let outcome = match *command {
                    NodeCommand::Deploy { spec, .. } => {
                        deploy_entered_w.notify_one();
                        deploy_release_w.notified().await;
                        NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.130".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        }
                    }
                    NodeCommand::ActivateRelease { image_tag, .. } => {
                        deploy_entered_w.notify_one();
                        deploy_release_w.notified().await;
                        NodeCommandResult::Deployed {
                            image_tag,
                            container_ip: "172.18.0.131".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        }
                    }
                    NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                    _ => NodeCommandResult::Stopped,
                };
                if let Some(req) = pending1_bg.write().await.remove(&request_id) {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    });
    let (tx2, mut rx2) = mpsc::channel::<ControlToAgent>(128);
    let _ = hub.register(node2.id.clone(), tx2).await;
    let w2 = tokio::spawn(async move { while rx2.recv().await.is_some() {} });

    let (app, _cache) = test_router(store.clone(), hub.clone());
    let owner_cookie = login_cookie(&app, "owner-password-123").await;
    let (key, tok) = store
        .create_agent_key(
            "rename-k",
            AccessLevel::Full,
            &[],
            &["srv-a".to_string()],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");

    // 1. Mid-deploy rename (`srv-a` -> `srv-prod`) propagates cleanly and succeeds.
    let app_c = app.clone();
    let bearer_c = bearer.clone();
    let dep1 = tokio::spawn(async move {
        let r = app_c
            .oneshot(
                Request::post("/api/v1/apps/rename-ok/deploy")
                    .header(header::AUTHORIZATION, bearer_c)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-a", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        ndjson_done_app(r).await
    });
    deploy_entered.notified().await;
    assert_eq!(
        app.clone()
            .oneshot(
                Request::put(format!("/api/v1/nodes/{}", node1.id))
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "name": "srv-prod", "region": "sg" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    deploy_release.notify_one();
    let done_app = dep1.await.unwrap();
    assert_eq!(done_app["node_name"], "srv-prod");

    // 2. Rename-swap keeps key scoped to node1 (`srv-old`), never granting access to node2 (`srv-prod`).
    let app_c2 = app.clone();
    let bearer_c2 = bearer.clone();
    let dep2 = tokio::spawn(async move {
        let r = app_c2
            .oneshot(
                Request::post("/api/v1/apps/rename-swap/deploy")
                    .header(header::AUTHORIZATION, bearer_c2)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-prod", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        ndjson_done_app(r).await
    });
    deploy_entered.notified().await;
    for (nid, new_name, region) in [(&node1.id, "srv-old", "sg"), (&node2.id, "srv-prod", "eu")] {
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/nodes/{nid}"))
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": new_name, "region": region }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    deploy_release.notify_one();
    let done_swap = dep2.await.unwrap();
    assert_eq!(done_swap["node_name"], "srv-old");

    let cross_node = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/wrong-node/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-prod", "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_node.status(), StatusCode::FORBIDDEN);
    let _ = key.id;

    hub.kick(&node1.id).await;
    hub.kick(&node2.id).await;
    w1.abort();
    w2.abort();
}

#[tokio::test]
async fn delete_node_prunes_agent_allowlists_and_prevents_name_resurrection() {
    let store = Store::open_in_memory(MasterKey::from_bytes([129u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let pattern = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&pattern, "https", 0, "")
        .unwrap();

    let (_srv1, _) = store.create_node("srv-1", "sg").unwrap();
    let (srv2, _) = store.create_node("srv-2", "eu").unwrap();
    let (k_multi, _) = store
        .create_agent_key(
            "k-multi",
            AccessLevel::Full,
            &[],
            &["srv-1".into(), "srv-2".into()],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (k_only, k_only_tok) = store
        .create_agent_key(
            "k-only",
            AccessLevel::Full,
            &[],
            &["srv-2".into()],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (k_wild, _) = store
        .create_agent_key(
            "k-wild",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();

    let (app, _cache) = test_router(store.clone(), NodeHub::new());
    let owner_cookie = login_cookie(&app, "owner-password-123").await;

    // Reserved `(none)` server name rejected.
    for bad in ["(none)", "(NONE)"] {
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/nodes")
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": bad, "region": "sg" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    // Delete srv-2 -> prunes k-multi to ["srv-1"], collapses k-only to ["(none)"], leaves k-wild [].
    assert_eq!(
        app.clone()
            .oneshot(
                Request::delete(format!("/api/v1/nodes/{}", srv2.id))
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
        store
            .get_agent_key_by_id(&k_multi.id)
            .unwrap()
            .unwrap()
            .allowed_nodes,
        vec!["srv-1".to_string()]
    );
    assert_eq!(
        store
            .get_agent_key_by_id(&k_only.id)
            .unwrap()
            .unwrap()
            .allowed_nodes,
        vec!["(none)".to_string()]
    );
    assert!(store
        .get_agent_key_by_id(&k_wild.id)
        .unwrap()
        .unwrap()
        .allowed_nodes
        .is_empty());

    // Recreate srv-2 -> k-only MUST NOT resurrect access!
    let _ = store.create_node("srv-2", "ap").unwrap();
    let bearer = format!("Bearer {k_only_tok}");
    let nodes_visible = json_body(
        app.clone()
            .oneshot(
                Request::get("/api/v1/nodes")
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(nodes_visible.as_array().unwrap().is_empty());

    let dep_attempt = app
        .oneshot(
            Request::post("/api/v1/apps/resurrect/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-2", "image": "ghcr.io/org/svc:v1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dep_attempt.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn server_one_time_join_token_enroll_and_pre_enroll_rotation() {
    let store = Store::open_in_memory(MasterKey::from_bytes([146u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (app, _cache) = test_router(store.clone(), NodeHub::new());
    let cookie = login_cookie(&app, "owner-password-123").await;
    let (_, harness_tok) = store
        .create_agent_key(
            "harness-readonly",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();

    let create_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "srv-reveal", "region": "Tokyo" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = json_body(create_resp).await;
    let node_id = created["node"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["node"]["enrolled"], false);
    let initial_token = created["join_token"].as_str().unwrap().to_string();
    assert!(initial_token.starts_with("bn_"));

    // Owner can re-view the unused join token before enrollment.
    let reveal_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/nodes/{node_id}/token"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reveal_resp.status(), StatusCode::OK);
    let revealed = json_body(reveal_resp).await;
    assert_eq!(revealed["join_token"], initial_token);

    // Harness key cannot reveal a server join token.
    let forbidden = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/nodes/{node_id}/token"))
                .header(header::AUTHORIZATION, format!("Bearer {harness_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Rotating an unused join token invalidates the previous token before enrollment.
    let rotate_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/nodes/{node_id}/token"))
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::OK);
    let rotated = json_body(rotate_resp).await;
    let next_token = rotated["join_token"].as_str().unwrap().to_string();
    assert_ne!(next_token, initial_token);

    let old_enroll = app
        .clone()
        .oneshot(
            Request::post("/api/v1/node/enroll")
                .header(header::AUTHORIZATION, format!("Bearer {initial_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_enroll.status(), StatusCode::UNAUTHORIZED);

    let reveal_after = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/nodes/{node_id}/token"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reveal_after.status(), StatusCode::OK);
    let revealed2 = json_body(reveal_after).await;
    assert_eq!(revealed2["join_token"], next_token);

    // Enrolling consumes the one-time join token and returns a persistent bns_ credential.
    let enroll_ok = app
        .clone()
        .oneshot(
            Request::post("/api/v1/node/enroll")
                .header(header::AUTHORIZATION, format!("Bearer {next_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enroll_ok.status(), StatusCode::OK);
    let enrolled_body = json_body(enroll_ok).await;
    assert_eq!(enrolled_body["node_id"], node_id);
    let node_token = enrolled_body["node_token"].as_str().unwrap().to_string();
    assert!(node_token.starts_with("bns_"));

    // Reusing the same join token on another machine is rejected with 401.
    let enroll_again = app
        .clone()
        .oneshot(
            Request::post("/api/v1/node/enroll")
                .header(header::AUTHORIZATION, format!("Bearer {next_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enroll_again.status(), StatusCode::UNAUTHORIZED);

    // Once enrolled, reveal and rotate both return 409 Conflict, and list_nodes reports enrolled=true.
    let reveal_post = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/nodes/{node_id}/token"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reveal_post.status(), StatusCode::CONFLICT);

    let rotate_post = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/nodes/{node_id}/token"))
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotate_post.status(), StatusCode::CONFLICT);

    let list_resp = app
        .clone()
        .oneshot(
            Request::get("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = json_body(list_resp).await;
    assert_eq!(list_json[0]["enrolled"], true);

    // Runtime authentication accepts ONLY the persistent node credential, never the join token.
    assert!(store
        .authenticate_node_token(&next_token)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .authenticate_node_token(&node_token)
            .unwrap()
            .unwrap()
            .id,
        node_id
    );
}

#[tokio::test]
async fn create_node_persists_custom_image_policy_and_rejects_invalid_rules() {
    let store = Store::open_in_memory(MasterKey::from_bytes([147u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (app, _cache) = test_router(store.clone(), NodeHub::new());
    let cookie = login_cookie(&app, "owner-password-123").await;

    let custom = app
        .clone()
        .oneshot(
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "srv-custom",
                        "region": "东京家庭机房",
                        "allowed_images": ["docker.io", "registry.internal.local:5000/org"],
                        "max_image_size_mb": 4096,
                        "colocated": true,
                        "require_gvisor": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(custom.status(), StatusCode::CREATED);
    let custom_json = json_body(custom).await;
    assert_eq!(
        custom_json["node"]["allowed_images"],
        json!(["docker.io", "registry.internal.local:5000/org"])
    );
    assert_eq!(custom_json["node"]["max_image_size_mb"], 4096);
    assert_eq!(custom_json["node"]["colocated"], true);
    assert_eq!(custom_json["node"]["require_gvisor"], true);

    let local_only = app
        .clone()
        .oneshot(
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "srv-local",
                        "region": "Lab",
                        "allowed_images": [],
                        "max_image_size_mb": 0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(local_only.status(), StatusCode::CREATED);
    let local_json = json_body(local_only).await;
    assert_eq!(local_json["node"]["allowed_images"], json!([]));
    assert_eq!(local_json["node"]["max_image_size_mb"], 0);

    let bad_rule = app
        .clone()
        .oneshot(
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &cookie)
                .header("x-berth-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "srv-bad",
                        "region": "Lab",
                        "allowed_images": ["docker.io;rm -rf /"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_rule.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn node_view_reports_live_cpu_and_zeroes_stale_telemetry_when_offline() {
    let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
    let (node, _tok) = store
        .create_node("srv-telemetry", "Tokyo")
        .expect("create node");
    store
        .update_node_heartbeat(
            &node.id,
            &NodeCapabilities {
                docker_version: "27.0.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: true,
                host_drained: false,
                os: "linux".into(),
                arch: "amd64".into(),
                total_memory_mb: 8192,
                used_memory_mb: 1024,
                cpu_cores: 4,
                used_cpu_percent: 42.5,
                allowed_images: DEFAULT_ALLOWED_IMAGES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                max_image_size_mb: 2048,
            },
        )
        .expect("heartbeat");
    let rec = store
        .get_node_by_id(&node.id)
        .expect("get node")
        .expect("exists");
    let online_view = store.node_to_view(&rec, 2, true, true);
    assert_eq!(online_view.used_memory_mb, 1024);
    assert!((online_view.used_cpu_percent - 42.5).abs() < 1e-6);

    let offline_view = store.node_to_view(&rec, 2, false, false);
    assert_eq!(offline_view.total_memory_mb, 8192);
    assert_eq!(offline_view.cpu_cores, 4);
    assert_eq!(offline_view.used_memory_mb, 0);
    assert_eq!(offline_view.used_cpu_percent, 0.0);
}
