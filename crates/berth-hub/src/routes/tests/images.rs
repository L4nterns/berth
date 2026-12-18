use super::*;

#[tokio::test]
async fn local_image_chunked_upload_pop_isolation_node_fetch_and_local_only_deploy() {
    let store = Store::open_in_memory(MasterKey::from_bytes([111u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node_a, join_tok_a) = store.create_node("node-push-a", "sg").unwrap();
    let (node_b, join_tok_b) = store.create_node("node-push-b", "eu").unwrap();
    let (_, tok_node_a) = store
        .enroll_node_with_join_token(&join_tok_a)
        .unwrap()
        .expect("node_a enroll");
    let (_, tok_node_b) = store
        .enroll_node_with_join_token(&join_tok_b)
        .unwrap()
        .expect("node_b enroll");
    // Configure node_a as local-push-only (`allowed_images: []`) linux/amd64.
    store
        .update_node_heartbeat(
            &node_a.id,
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
                allowed_images: vec![],
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
    store
        .update_node_heartbeat(
            &node_b.id,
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
                allowed_images: vec![],
                max_image_size_mb: 2048,
            },
        )
        .unwrap();

    let hub = NodeHub::new();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let (pending_map, _) = hub.register(node_a.id.clone(), ctrl_tx).await;
    let pending_bg = pending_map.clone();
    let deploy_started = Arc::new(tokio::sync::Notify::new());
    let deploy_started_w = deploy_started.clone();
    let deploy_release = Arc::new(tokio::sync::Notify::new());
    let deploy_release_w = deploy_release.clone();
    let worker = tokio::spawn(async move {
        while let Some(msg) = ctrl_rx.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                if let NodeCommand::Deploy { spec, .. } = *command {
                    deploy_started_w.notify_one();
                    deploy_release_w.notified().await;
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.90".into(),
                            health_ms: 5,
                            pruned_image_tags: Vec::new(),
                        });
                    }
                }
            }
        }
    });

    let (state, _cache) = test_state_with_cache(store.clone(), hub.clone(), 64 * 1024 * 1024);
    let app = build_hub_router(state);

    let (_, tok_a) = store
        .create_agent_key(
            "agent-a",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (_, tok_b) = store
        .create_agent_key(
            "agent-b",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (_, tok_ro) = store
        .create_agent_key(
            "agent-ro",
            AccessLevel::Read,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer_a = format!("Bearer {tok_a}");
    let bearer_b = format!("Bearer {tok_b}");
    let bearer_ro = format!("Bearer {tok_ro}");

    // Generate a >2.1 MiB pseudo-random (incompressible) layer to prove per-route >2 MiB chunk
    // body limit overrides the global 2 MiB DefaultBodyLimit cleanly!
    let mut raw_layer = vec![0u8; 2_300_000];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut raw_layer {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (x >> 56) as u8;
    }
    let diff_id = sha256_prefixed(&raw_layer);
    let gz_layer = gzip_bytes(&raw_layer);
    assert!(gz_layer.len() > 2 * 1024 * 1024);
    let layer_digest = sha256_prefixed(&gz_layer);
    let config_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
    let config_digest = sha256_prefixed(&config_bytes);

    // 1. Read-only agent is rejected (403) even on blobs/check (no existence oracle!).
    let ro_check = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/blobs/check")
                .header(header::AUTHORIZATION, &bearer_ro)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "digests": [layer_digest] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_check.status(), StatusCode::FORBIDDEN);

    // 2. Agent A uploads config + >2.1 MiB single chunk + second chunk (testing offset mismatch 409 first).
    let (cfg_st, _) =
        upload_blob_via_api(&app, &bearer_a, BlobKind::Config, &config_bytes, 64 * 1024).await;
    assert_eq!(cfg_st, StatusCode::OK);

    let start_l = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/uploads")
                .header(header::AUTHORIZATION, &bearer_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "digest": layer_digest,
                        "kind": "layer",
                        "total_size": gz_layer.len()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_l.status(), StatusCode::CREATED);
    let uid = json_body(start_l).await["upload_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wrong offset -> 409 Conflict
    let bad_off = app
        .clone()
        .oneshot(
            Request::patch(format!("/api/v1/images/uploads/{uid}"))
                .header(header::AUTHORIZATION, &bearer_a)
                .header("X-Berth-Offset", "123")
                .body(Body::from(vec![1u8; 16]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_off.status(), StatusCode::CONFLICT);

    // Chunk 1: 2.15 MiB (> global 2 MiB limit!) -> 200 OK
    let split_at = 2_250_000usize;
    let p1 = app
        .clone()
        .oneshot(
            Request::patch(format!("/api/v1/images/uploads/{uid}"))
                .header(header::AUTHORIZATION, &bearer_a)
                .header("X-Berth-Offset", "0")
                .body(Body::from(gz_layer[..split_at].to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    assert_eq!(json_body(p1).await["offset"], split_at as u64);

    // Chunk 2: remainder -> 200 OK
    let p2 = app
        .clone()
        .oneshot(
            Request::patch(format!("/api/v1/images/uploads/{uid}"))
                .header(header::AUTHORIZATION, &bearer_a)
                .header("X-Berth-Offset", split_at.to_string())
                .body(Body::from(gz_layer[split_at..].to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p2.status(), StatusCode::OK);

    // Complete upload -> returns verified diff_id and uncompressed_size!
    let done_l = app
        .clone()
        .oneshot(
            Request::put(format!("/api/v1/images/uploads/{uid}"))
                .header(header::AUTHORIZATION, &bearer_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(done_l.status(), StatusCode::OK);
    let done_l_json = json_body(done_l).await;
    assert_eq!(done_l_json["diff_id"], diff_id);
    assert_eq!(done_l_json["uncompressed_size"], raw_layer.len() as u64);

    // 3. Agent A creates manifest -> receives berth://my-api@sha256:...
    let m_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/manifests")
                .header(header::AUTHORIZATION, &bearer_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "my-api",
                        "config_digest": config_digest,
                        "layers": [layer_digest]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::CREATED);
    let m_json = json_body(m_resp).await;
    let image_ref = m_json["image_ref"].as_str().unwrap().to_string();
    let manifest_digest = m_json["digest"].as_str().unwrap().to_string();
    assert!(image_ref.starts_with("berth://my-api@sha256:"));

    // Agent A check_blobs hits `existing_manifest`!
    let check_a = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/blobs/check")
                .header(header::AUTHORIZATION, &bearer_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "digests": [config_digest, layer_digest],
                        "config_digest": config_digest
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let check_a_json = json_body(check_a).await;
    assert_eq!(check_a_json["present"].as_array().unwrap().len(), 2);
    assert!(check_a_json["missing"].as_array().unwrap().is_empty());
    assert_eq!(check_a_json["existing_manifest"]["image_ref"], image_ref);

    // 4. Cross-tenant Proof-of-Possession: Agent B sees ALL of Agent A's blobs as missing,
    //    cannot create a manifest referencing them (403), and cannot deploy Agent A's image_ref (403)!
    let check_b = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/blobs/check")
                .header(header::AUTHORIZATION, &bearer_b)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "digests": [config_digest, layer_digest],
                        "config_digest": config_digest
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let check_b_json = json_body(check_b).await;
    assert!(check_b_json["present"].as_array().unwrap().is_empty());
    assert_eq!(check_b_json["missing"].as_array().unwrap().len(), 2);
    assert!(check_b_json.get("existing_manifest").is_none());

    let steal_manifest = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/manifests")
                .header(header::AUTHORIZATION, &bearer_b)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "stolen",
                        "config_digest": config_digest,
                        "layers": [layer_digest]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(steal_manifest.status(), StatusCode::FORBIDDEN);

    let steal_deploy = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/stolen-app/deploy")
                .header(header::AUTHORIZATION, &bearer_b)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-push-a", "image": image_ref }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(steal_deploy.status(), StatusCode::FORBIDDEN);

    // 5. Local-push-only node rejects remote pulls (403), and unpinned nodes get 404 on fetch!
    let remote_denied = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/remote-blocked/deploy")
                .header(header::AUTHORIZATION, &bearer_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-push-a", "image": "alpine:3.20" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(remote_denied.status(), StatusCode::FORBIDDEN);

    let pre_pin_a = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/node/images/manifests/{manifest_digest}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_node_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pre_pin_a.status(), StatusCode::NOT_FOUND);

    // 6. Agent A deploys `berth://` image to local-push-only `node_a`:
    //    - While deploy is in flight (pinned), `node_a` fetches manifest + blob (200 OK),
    //      while `node_b` STILL gets 404 Not Found!
    let dep_task = tokio::spawn({
        let a = app.clone();
        let b = bearer_a.clone();
        let img = image_ref.clone();
        async move {
            a.oneshot(
                Request::post("/api/v1/apps/local-push-app/deploy")
                    .header(header::AUTHORIZATION, b)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "node-push-a", "image": img }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    });
    deploy_started.notified().await;

    let node_a_manifest = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/node/images/manifests/{manifest_digest}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_node_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(node_a_manifest.status(), StatusCode::OK);
    let nm_json = json_body(node_a_manifest).await;
    assert_eq!(nm_json["config_digest"], config_digest);
    assert_eq!(nm_json["layers"][0]["diff_id"], diff_id);

    let node_a_blob = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/node/images/blobs/{layer_digest}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_node_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(node_a_blob.status(), StatusCode::OK);
    let downloaded = node_a_blob.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(downloaded.as_ref(), gz_layer.as_slice());

    // Compromised Node B MUST NOT see Node A's pinned manifest or blob!
    let node_b_manifest = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/node/images/manifests/{manifest_digest}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_node_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(node_b_manifest.status(), StatusCode::NOT_FOUND);

    let node_b_blob = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/node/images/blobs/{layer_digest}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_node_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(node_b_blob.status(), StatusCode::NOT_FOUND);

    deploy_release.notify_one();
    let dep_resp = dep_task.await.unwrap();
    assert_eq!(dep_resp.status(), StatusCode::OK);
    let done_app = ndjson_done_app(dep_resp).await;
    assert_eq!(done_app["name"], "local-push-app");

    hub.kick(&node_a.id).await;
    worker.abort();
}

#[tokio::test]
async fn local_image_gzip_bomb_413_and_arch_mismatch_400() {
    let store = Store::open_in_memory(MasterKey::from_bytes([112u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node_amd, _) = store.create_node("node-amd64", "sg").unwrap();
    let (node_arm, _) = store.create_node("node-arm64", "eu").unwrap();
    store
        .update_node_heartbeat(
            &node_amd.id,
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
                allowed_images: vec![],
                max_image_size_mb: 1,
            },
        )
        .unwrap();
    store
        .update_node_heartbeat(
            &node_arm.id,
            &NodeCapabilities {
                docker_version: "27.0".into(),
                configured_runtime: "runsc".into(),
                gvisor_available: true,
                runtime_enforced_sandbox: true,
                accepting_deploys: true,
                host_drained: false,
                os: "linux".into(),
                arch: "arm64".into(),
                total_memory_mb: 4096,
                used_memory_mb: 512,
                cpu_cores: 4,
                used_cpu_percent: 0.0,
                allowed_images: vec![],
                max_image_size_mb: 2048,
            },
        )
        .unwrap();

    let hub = NodeHub::new();
    let (tx1, _rx1) = mpsc::channel::<ControlToAgent>(128);
    let (tx2, mut rx2) = mpsc::channel::<ControlToAgent>(128);
    let _ = hub.register(node_amd.id.clone(), tx1).await;
    let (pending_arm, _) = hub.register(node_arm.id.clone(), tx2).await;
    let pending_arm_bg = pending_arm.clone();
    let worker = tokio::spawn(async move {
        while let Some(msg) = rx2.recv().await {
            if let ControlToAgent::Execute {
                request_id,
                command,
            } = msg
            {
                if let NodeCommand::Deploy { spec, .. } = *command {
                    if let Some(req) = pending_arm_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.95".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        });
                    }
                }
            }
        }
    });

    let (mut state, cache) = test_state_with_cache(store.clone(), hub.clone(), 16 * 1024 * 1024);
    // Set uncompressed single-image limit to 512 KiB to exercise the exact gzip-bomb 413 path quickly!
    state.max_uploaded_image_bytes = 512 * 1024;
    let app = build_hub_router(state);

    let (_, tok) = store
        .create_agent_key(
            "dev-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");

    // 1. Gzip bomb (~2 KiB compressed -> 1 MiB decompressed > 512 KiB cap) rejected mid-chunk with 413!
    let bomb_raw = vec![0u8; 1024 * 1024];
    let bomb_gz = gzip_bytes(&bomb_raw);
    assert!(bomb_gz.len() < 16 * 1024);
    let (bomb_st, bomb_body) =
        upload_blob_via_api(&app, &bearer, BlobKind::Layer, &bomb_gz, 64 * 1024).await;
    assert_eq!(bomb_st, StatusCode::PAYLOAD_TOO_LARGE, "got: {bomb_body}");
    // Verify `.part` temp file was cleaned up!
    assert_eq!(
        std::fs::read_dir(cache.path().join("tmp")).unwrap().count(),
        0
    );

    // 2. Upload valid linux/arm64 image (64 KiB uncompressed) -> explicit deploy to amd64 fails with 400!
    let ok_raw = vec![b'x'; 64 * 1024];
    let ok_diff = sha256_prefixed(&ok_raw);
    let ok_gz = gzip_bytes(&ok_raw);
    let ok_layer_digest = sha256_prefixed(&ok_gz);
    let arm_cfg = make_oci_config("linux", "arm64", &[&ok_diff]);
    let arm_cfg_digest = sha256_prefixed(&arm_cfg);

    assert_eq!(
        upload_blob_via_api(&app, &bearer, BlobKind::Config, &arm_cfg, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        upload_blob_via_api(&app, &bearer, BlobKind::Layer, &ok_gz, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    let m_arm = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/manifests")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "arm-svc",
                        "config_digest": arm_cfg_digest,
                        "layers": [ok_layer_digest]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_arm.status(), StatusCode::CREATED);
    let arm_ref = json_body(m_arm).await["image_ref"]
        .as_str()
        .unwrap()
        .to_string();

    // Targeted deploy to amd64 fails fast with 400 + exact docker build --platform linux/amd64 hint!
    let arch_err = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/arch-bad/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-amd64", "image": arm_ref }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(arch_err.status(), StatusCode::BAD_REQUEST);
    let arch_msg = json_body(arch_err).await["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        arch_msg.contains("docker build --platform linux/amd64"),
        "expected platform rebuild hint, got: {arch_msg}"
    );

    // Explicit deployment succeeds on the matching ARM64 server.
    let target_arm = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/target-arm-app/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-arm64", "image": arm_ref }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(target_arm.status(), StatusCode::OK);
    assert_eq!(ndjson_done_app(target_arm).await["node_name"], "node-arm64");

    // 3. `--image-cache-mb=0` returns 503 Service Unavailable on image endpoints.
    let (disabled, _disabled_cache) = test_state_with_cache(store, NodeHub::new(), 0);
    let disabled_app = build_hub_router(disabled);
    let off_resp = disabled_app
        .oneshot(
            Request::post("/api/v1/images/blobs/check")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "digests": [] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(off_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    hub.kick(&node_amd.id).await;
    hub.kick(&node_arm.id).await;
    worker.abort();
}

#[tokio::test]
async fn local_image_lru_eviction_active_pin_protection_and_revoke_cleanup() {
    let store = Store::open_in_memory(MasterKey::from_bytes([113u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-lru", "sg").unwrap();

    // Tight cache budget: 2,500 bytes (fits 1 image ~1,200B, NOT 2 images ~2,800B!).
    let (state, cache) = test_state_with_cache(store.clone(), NodeHub::new(), 2_500);
    let app = build_hub_router(state.clone());

    let (agent, tok) = store
        .create_agent_key(
            "lru-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");

    // Build Image 1 (incompressible ~1,000B layer + ~150B config)
    let mut raw1 = vec![0u8; 1_000];
    let mut s: u64 = 1;
    for b in &mut raw1 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (s >> 56) as u8;
    }
    let diff1 = sha256_prefixed(&raw1);
    let gz1 = gzip_bytes(&raw1);
    let d_gz1 = sha256_prefixed(&gz1);
    let cfg1 = make_oci_config("linux", "amd64", &[&diff1]);
    let d_cfg1 = sha256_prefixed(&cfg1);

    assert_eq!(
        upload_blob_via_api(&app, &bearer, BlobKind::Config, &cfg1, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz1, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    let m1 = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/manifests")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "img-one",
                        "config_digest": d_cfg1,
                        "layers": [d_gz1]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m1.status(), StatusCode::CREATED);
    let m1_json = json_body(m1).await;
    let m1_ref = m1_json["image_ref"].as_str().unwrap().to_string();
    let m1_digest = m1_json["digest"].as_str().unwrap().to_string();

    // Build Image 2 (incompressible ~1,500B layer -> Image1 + Image2 > 2,500B cache!)
    let mut raw2 = vec![0u8; 1_500];
    for b in &mut raw2 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(3);
        *b = (s >> 56) as u8;
    }
    let diff2 = sha256_prefixed(&raw2);
    let gz2 = gzip_bytes(&raw2);
    let d_gz2 = sha256_prefixed(&gz2);
    let cfg2 = make_oci_config("linux", "amd64", &[&diff2]);
    let d_cfg2 = sha256_prefixed(&cfg2);

    // 1. Pin Image 1 (simulating active deploy): uploading Image 2's layer MUST fail with 507
    //    and MUST NOT evict Image 1!
    let pin = state.in_flight_image_pins.pin(
        node.id.clone(),
        m1_digest.clone(),
        vec![d_cfg1.clone(), d_gz1.clone()],
    );
    let (st_pinned, _) = upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz2, 64 * 1024).await;
    assert_eq!(st_pinned, StatusCode::INSUFFICIENT_STORAGE);
    assert!(crate::state::blob_file_path(cache.path(), &d_gz1)
        .unwrap()
        .is_file());
    assert!(store.get_image_manifest(&m1_digest).unwrap().is_some());

    // 2. Release pin -> uploading Image 2 now SUCCEEDS and evicts Image 1 from DB & disk!
    drop(pin);
    assert_eq!(
        upload_blob_via_api(&app, &bearer, BlobKind::Config, &cfg2, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz2, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    assert!(!crate::state::blob_file_path(cache.path(), &d_gz1)
        .unwrap()
        .is_file());
    assert!(store.get_image_manifest(&m1_digest).unwrap().is_none());

    // Trying to deploy evicted Image 1 as a non-admin AgentKey fails fast with 403 Forbidden
    // using the uniform non-oracle error message (indistinguishable from another tenant's digest).
    let evicted_deploy = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/evicted-app/deploy")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "node-lru", "image": m1_ref }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evicted_deploy.status(), StatusCode::FORBIDDEN);
    let evicted_msg = json_body(evicted_deploy).await["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        evicted_msg.contains("is not available to this credential or is no longer cached on Hub")
    );

    // 3. Revoking agent key removes its blob ownership rows so its uncommitted blobs become
    //    immediately evictable by LRU GC (ignoring the 10-minute uncommitted grace window)!
    let key_scope = format!("key:{}", agent.id);
    assert!(store.owner_has_blob(&d_gz2, &key_scope).unwrap());
    assert!(store.revoke_agent_key(&agent.id).unwrap());
    assert!(!store.owner_has_blob(&d_gz2, &key_scope).unwrap());
    let (evicted, remaining) = store
        .evict_lru_image_blobs(0, &std::collections::HashSet::new(), 600)
        .unwrap();
    assert!(evicted.contains(&d_gz2));
    assert!(evicted.contains(&d_cfg2));
    assert_eq!(remaining, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn image_gc_toctou_manifest_commit_and_deploy_pin_return_409() {
    let store = Store::open_in_memory(MasterKey::from_bytes([123u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let base = validate_domain_pattern("apps.example.test").unwrap();
    store
        .update_gateway_settings(&base, "https", 0, "")
        .unwrap();
    let (node, _) = store.create_node("node-gc-race", "sg").unwrap();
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
                allowed_images: vec![],
                max_image_size_mb: 2048,
            },
        )
        .unwrap();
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
                if let NodeCommand::Deploy { spec, .. } = *command {
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.111".into(),
                            health_ms: 3,
                            pruned_image_tags: Vec::new(),
                        });
                    }
                }
            }
        }
    });

    let (_, tok) = store
        .create_agent_key(
            "gc-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::owner_defaults(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");

    let (state, cache) = test_state_with_cache(store.clone(), hub.clone(), 64 * 1024 * 1024);
    let app = build_hub_router(state.clone());

    let raw_layer = b"gc-race-layer-payload-0123456789";
    let diff_id = sha256_prefixed(raw_layer);
    let gz_layer = gzip_bytes(raw_layer);
    let layer_digest = sha256_prefixed(&gz_layer);
    let cfg_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
    let cfg_digest = sha256_prefixed(&cfg_bytes);

    let (st1, _) = upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz_layer, 65536).await;
    assert_eq!(st1, StatusCode::OK);
    let (st2, _) = upload_blob_via_api(&app, &bearer, BlobKind::Config, &cfg_bytes, 65536).await;
    assert_eq!(st2, StatusCode::OK);

    // 1. Simulate concurrent GC evicting the layer blob right while create_manifest waits on gc_mutex:
    //    holding gc_mutex on a dedicated OS thread lets create_manifest pass its pre-lock validation,
    //    then we evict the blob before releasing gc_mutex — inside gc_mutex, create_manifest MUST
    //    return 409 (never 500 FK error!).
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let state_gc = state.clone();
    let store_gc = store.clone();
    let blobs_gc = cache.path().to_path_buf();
    let lay_gc = layer_digest.clone();
    let holder = std::thread::spawn(move || {
        let _gc_guard = state_gc.gc_mutex.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        store_gc.remove_image_blob_by_digest(&lay_gc).unwrap();
        let _ = std::fs::remove_file(crate::state::blob_file_path(&blobs_gc, &lay_gc).unwrap());
    });
    locked_rx.recv().unwrap();
    let app_clone = app.clone();
    let bearer_clone = bearer.clone();
    let cfg_d = cfg_digest.clone();
    let lay_d = layer_digest.clone();
    let commit_task = tokio::spawn(async move {
        app_clone
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, bearer_clone)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "gc-race-img",
                            "config_digest": cfg_d,
                            "layers": [lay_d]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    release_tx.send(()).unwrap();
    holder.join().unwrap();

    let commit_resp = commit_task.await.unwrap();
    assert_eq!(
        commit_resp.status(),
        StatusCode::CONFLICT,
        "evicted blob during manifest commit must return 409 Conflict instead of SQLite FK 500"
    );

    // 2. Re-upload layer + commit manifest cleanly, then simulate concurrent GC evicting the
    //    manifest right before start_deploy_stream pins it inside gc_mutex -> MUST return 409!
    let (st3, _) = upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz_layer, 65536).await;
    assert_eq!(st3, StatusCode::OK);
    let mk_ok = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/manifests")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "gc-race-img",
                        "config_digest": cfg_digest,
                        "layers": [layer_digest]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mk_ok.status(), StatusCode::CREATED);
    let image_ref = json_body(mk_ok).await["image_ref"]
        .as_str()
        .unwrap()
        .to_string();

    let (locked_tx2, locked_rx2) = std::sync::mpsc::channel();
    let (release_tx2, release_rx2) = std::sync::mpsc::channel();
    let state_gc2 = state.clone();
    let store_gc2 = store.clone();
    let blobs_gc2 = cache.path().to_path_buf();
    let lay_gc2 = layer_digest.clone();
    let holder2 = std::thread::spawn(move || {
        let _gc_guard = state_gc2.gc_mutex.lock().unwrap();
        locked_tx2.send(()).unwrap();
        release_rx2.recv().unwrap();
        // Evict the layer blob (cascading manifest deletion) before start_deploy_stream acquires gc_mutex.
        store_gc2.remove_image_blob_by_digest(&lay_gc2).unwrap();
        let _ = std::fs::remove_file(crate::state::blob_file_path(&blobs_gc2, &lay_gc2).unwrap());
    });
    locked_rx2.recv().unwrap();
    let app_clone2 = app.clone();
    let bearer_clone2 = bearer.clone();
    let image_ref_clone = image_ref.clone();
    let deploy_task = tokio::spawn(async move {
        app_clone2
            .oneshot(
                Request::post("/api/v1/apps/gc-race-app/deploy")
                    .header(header::AUTHORIZATION, bearer_clone2)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "node-gc-race", "image": image_ref_clone }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    release_tx2.send(()).unwrap();
    holder2.join().unwrap();

    let dep_resp = deploy_task.await.unwrap();
    assert_eq!(
        dep_resp.status(),
        StatusCode::CONFLICT,
        "deploy must re-verify manifest/blobs inside gc_mutex and return 409 if evicted"
    );
    assert!(
        state
            .in_flight_image_pins
            .all_pinned_blob_digests()
            .is_empty(),
        "failed deploy must not leak image pins"
    );

    hub.kick(&node.id).await;
    worker.abort();
}

#[tokio::test]
async fn upload_chunk_rejects_unauth_before_body_read_and_oversize_413() {
    let store = Store::open_in_memory(MasterKey::from_bytes([125u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (_, tok) = store
        .create_agent_key(
            "chunk-agent",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::owner_defaults(),
            None,
        )
        .unwrap();
    let bearer = format!("Bearer {tok}");

    let (state, _cache) = test_state_with_cache(store, NodeHub::new(), 64 * 1024 * 1024);
    let app = build_hub_router(state);

    // 1. Unauthenticated PATCH with a NEVER-ENDING body stream MUST return 401 immediately
    //    (if Axum buffered `body: Bytes` before auth, this would hang until timeout!).
    let hanging_body = Body::from_stream(futures_util::stream::pending::<
        Result<bytes::Bytes, std::io::Error>,
    >());
    let unauth = tokio::time::timeout(
        Duration::from_secs(2),
        app.clone().oneshot(
            Request::patch("/api/v1/images/uploads/nonexistent-id")
                .header("X-Berth-Offset", "0")
                .body(hanging_body)
                .unwrap(),
        ),
    )
    .await
    .expect("unauthenticated upload_chunk must reject BEFORE reading request body")
    .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Start a valid session; verify wrong offset ALSO rejects immediately without reading body.
    let start = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/uploads")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "digest": sha256_prefixed(b"oversize-test"),
                        "kind": "layer",
                        "total_size": (berth_common::IMAGE_UPLOAD_CHUNK_BYTES as u64) + 1024
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::CREATED);
    let upload_id = json_body(start).await["upload_id"]
        .as_str()
        .unwrap()
        .to_string();

    let hanging_body2 = Body::from_stream(futures_util::stream::pending::<
        Result<bytes::Bytes, std::io::Error>,
    >());
    let wrong_off = tokio::time::timeout(
        Duration::from_secs(2),
        app.clone().oneshot(
            Request::patch(format!("/api/v1/images/uploads/{upload_id}"))
                .header(header::AUTHORIZATION, &bearer)
                .header("X-Berth-Offset", "123")
                .body(hanging_body2)
                .unwrap(),
        ),
    )
    .await
    .expect("offset mismatch must reject BEFORE reading request body")
    .unwrap();
    assert_eq!(wrong_off.status(), StatusCode::CONFLICT);

    // 3. Authenticated streaming chunk exceeding IMAGE_UPLOAD_CHUNK_BYTES (without Content-Length)
    //    must return 413 Payload Too Large cleanly.
    let chunk_1mb = bytes::Bytes::from(vec![b'x'; 1024 * 1024]);
    let chunks: Vec<Result<bytes::Bytes, std::io::Error>> =
        (0..17).map(|_| Ok(chunk_1mb.clone())).collect();
    let oversize = app
        .clone()
        .oneshot(
            Request::patch(format!("/api/v1/images/uploads/{upload_id}"))
                .header(header::AUTHORIZATION, &bearer)
                .header("X-Berth-Offset", "0")
                .body(Body::from_stream(futures_util::stream::iter(chunks)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversize.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn check_blobs_accepts_config_plus_max_manifest_layers_digests() {
    let store = Store::open_in_memory(MasterKey::from_bytes([67u8; 32])).unwrap();
    let _admin = store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (app, _cache) = test_router(store, NodeHub::new());
    let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;

    let make_digests =
        |count: usize| -> Vec<String> { (0..count).map(|i| format!("sha256:{i:064x}")).collect() };

    // 1 config + 128 unique layers = 129 digests must be accepted in one request.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/blobs/check")
                .header(header::COOKIE, &admin_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "digests": make_digests(129) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body = json_body(ok_resp).await;
    assert_eq!(ok_body["missing"].as_array().unwrap().len(), 129);

    // 130 digests exceeds 1 + MAX_IMAGE_LAYERS and must be rejected with 400.
    let too_many_resp = app
        .oneshot(
            Request::post("/api/v1/images/blobs/check")
                .header(header::COOKIE, &admin_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "digests": make_digests(130) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_many_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn atomic_upload_admission_pop_isolation_and_fallback_lru() {
    let store = Store::open_in_memory(MasterKey::from_bytes([124u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (_, k1_tok) = store
        .create_agent_key(
            "k1",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (_, k2_tok) = store
        .create_agent_key(
            "k2",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let b_k1 = format!("Bearer {k1_tok}");
    let b_k2 = format!("Bearer {k2_tok}");

    let (state, _cache) = test_state_with_cache(store.clone(), NodeHub::new(), 4 * 1024);
    let app = build_hub_router(state.clone());

    // 1. Per-key upload session cap (MAX_OWNER_UPLOAD_SESSIONS = 4): 5th session returns 429.
    let mut opened_ids = Vec::new();
    for i in 0..4 {
        let fake_d = sha256_prefixed(format!("pending-session-{i}").as_bytes());
        let r = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/uploads")
                    .header(header::AUTHORIZATION, &b_k1)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digest": fake_d,
                            "kind": "layer",
                            "total_size": 512
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        opened_ids.push(
            json_body(r).await["upload_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let fifth = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/uploads")
                .header(header::AUTHORIZATION, &b_k1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "digest": sha256_prefixed(b"fifth-session"),
                        "kind": "layer",
                        "total_size": 512
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fifth.status(), StatusCode::TOO_MANY_REQUESTS);

    for uid in opened_ids {
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete(format!("/api/v1/images/uploads/{uid}"))
                        .header(header::AUTHORIZATION, &b_k1)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
    }

    // Verify RAII rollback on ReservedUploadSlot when dropped without activate().
    {
        let reserved = state
            .upload_sessions
            .try_reserve_slot(
                crate::state::UploadReserveRequest {
                    upload_id: "rollback-slot".into(),
                    owner_key_id: "key:temp",
                    total_size: 128,
                    max_global_sessions: 8,
                    max_owner_sessions: 4,
                    max_dangling_bytes: 1024 * 1024,
                },
                || Ok(0),
            )
            .ok()
            .unwrap();
        assert!(state.upload_sessions.get("rollback-slot").is_some());
        drop(reserved);
        assert!(state.upload_sessions.get("rollback-slot").is_none());
    }

    // 2. Fallback LRU eviction prevents 507 cache lockout while keeping PoP isolation.
    let make_incompressible_layer = |seed: u8| {
        let mut raw = vec![0u8; 2500];
        let mut x: u32 = 0x1234_5678 ^ ((seed as u32) << 16);
        for b in &mut raw {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }
        gzip_bytes(&raw)
    };
    let blob1 = make_incompressible_layer(1);
    let blob2 = make_incompressible_layer(2);
    let blob3 = make_incompressible_layer(3);
    let d1 = sha256_prefixed(&blob1);
    let d3 = sha256_prefixed(&blob3);

    assert_eq!(
        upload_blob_via_api(&app, &b_k1, BlobKind::Layer, &blob1, 65536)
            .await
            .0,
        StatusCode::OK
    );
    let check_k2 = json_body(
        app.clone()
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::AUTHORIZATION, &b_k2)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "digests": [d1] }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(check_k2["present"].as_array().unwrap().is_empty());

    assert_eq!(
        upload_blob_via_api(&app, &b_k1, BlobKind::Layer, &blob2, 65536)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        upload_blob_via_api(&app, &b_k2, BlobKind::Layer, &blob3, 65536)
            .await
            .0,
        StatusCode::OK
    );
    assert!(store.get_image_blob(&d1).unwrap().is_none());
    assert!(store.get_image_blob(&d3).unwrap().is_some());
}

#[tokio::test]
async fn berth_manifest_has_no_existence_oracle_across_agent_keys() {
    let store = Store::open_in_memory(MasterKey::from_bytes([135u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let (k1, k1_tok) = store
        .create_agent_key(
            "k1",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let (_, k2_tok) = store
        .create_agent_key(
            "k2",
            AccessLevel::Full,
            &[],
            &[],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();
    let b1 = format!("Bearer {k1_tok}");
    let b2 = format!("Bearer {k2_tok}");

    let (srv, _) = store.create_node("srv-oracle", "local").unwrap();
    let hub = NodeHub::new();
    let (tx, _rx) = mpsc::channel(128);
    hub.register(srv.id.clone(), tx).await;
    let (app, _cache) = test_router(store.clone(), hub);
    let owner_cookie = login_cookie(&app, "owner-password-123").await;

    let now = now_iso();
    store
        .upsert_app(&AppDbRecord {
            id: "id-k1-priv".into(),
            name: "k1-priv".into(),
            agent_key_id: Some(k1.id.clone()),
            deployed_by: "k1".into(),
            node_id: srv.id.clone(),
            status: "running".into(),
            active_release: Some("rel-1".into()),
            previous_release: None,
            port: 80,
            health_mode: HealthMode::Http,
            health_path: "/".into(),
            health_timeout: 30,
            memory_mb: 128,
            cpus: 0.5,
            pids_limit: 128,
            readonly_rootfs: false,
            egress_disabled: true,
            persistent_data: false,
            upstream_ip: Some("172.18.0.2".into()),
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();

    let raw_layer = vec![b's'; 4096];
    let diff_id = sha256_prefixed(&raw_layer);
    let gz_layer = gzip_bytes(&raw_layer);
    let layer_digest = sha256_prefixed(&gz_layer);
    let cfg_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
    let cfg_digest = sha256_prefixed(&cfg_bytes);
    assert_eq!(
        upload_blob_via_api(&app, &b1, BlobKind::Config, &cfg_bytes, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        upload_blob_via_api(&app, &b1, BlobKind::Layer, &gz_layer, 64 * 1024)
            .await
            .0,
        StatusCode::OK
    );
    let m_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/images/manifests")
                .header(header::AUTHORIZATION, &b1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "probe-img",
                        "config_digest": cfg_digest,
                        "layers": [layer_digest]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::CREATED);
    let k1_ref = json_body(m_resp).await["image_ref"]
        .as_str()
        .unwrap()
        .to_string();
    let k1_digest = k1_ref.split('@').nth(1).unwrap().to_string();
    let missing_digest = format!("sha256:{}", "f".repeat(64));
    let missing_ref = format!("berth://probe-img@{missing_digest}");

    // 1. Unauthorized app check runs before berth:// manifest lookup.
    let unauth_app = app
        .clone()
        .oneshot(
            Request::post("/api/v1/apps/k1-priv/deploy")
                .header(header::AUTHORIZATION, &b2)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-oracle", "image": missing_ref }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_app.status(), StatusCode::FORBIDDEN);
    assert!(!json_body(unauth_app).await["error"]
        .as_str()
        .unwrap()
        .contains("Local image"));

    // 2. k2 gets identical 403 shape for k1's cached manifest and nonexistent manifest.
    let other_msg = json_body(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/k2-probe/deploy")
                    .header(header::AUTHORIZATION, &b2)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-oracle", "image": k1_ref }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["error"]
        .as_str()
        .unwrap()
        .to_string();
    let missing_msg = json_body(
        app.clone()
            .oneshot(
                Request::post("/api/v1/apps/k2-probe/deploy")
                    .header(header::AUTHORIZATION, &b2)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-oracle", "image": missing_ref }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        other_msg.replace(&k1_digest, "<D>"),
        missing_msg.replace(&missing_digest, "<D>")
    );

    // 3. Owner receives 409 Conflict for missing manifest.
    let owner_missing = app
        .oneshot(
            Request::post("/api/v1/apps/owner-probe/deploy")
                .header(header::COOKIE, &owner_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "node": "srv-oracle", "image": missing_ref }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_missing.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn shared_berth_manifest_cannot_clone_across_apps_or_bypass_allowed_nodes() {
    let store = Store::open_in_memory(MasterKey::from_bytes([155u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    let pattern = validate_domain_pattern("{app}.apps.example.test").unwrap();
    store
        .update_gateway_settings(&pattern, "https", 0, "")
        .unwrap();
    let (node_a, _) = store.create_node("srv-a", "sg").unwrap();
    let (node_b, _) = store.create_node("srv-b", "eu").unwrap();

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
        used_memory_mb: 0,
        cpu_cores: 4,
        used_cpu_percent: 0.0,
        allowed_images: vec![],
        max_image_size_mb: 2048,
    };
    store.update_node_heartbeat(&node_a.id, &caps).unwrap();
    store.update_node_heartbeat(&node_b.id, &caps).unwrap();

    // Owner stores a private local `berth://` manifest and deploys it onto `shared-app` on `srv-a`.
    let cfg_digest = format!("sha256:{}", "a".repeat(64));
    let layer_digest = format!("sha256:{}", "b".repeat(64));
    let manifest_digest = format!("sha256:{}", "c".repeat(64));
    let image_ref = format!("berth://secret-img@{manifest_digest}");
    let now = crate::db::now_iso();
    let diff_id = format!("sha256:{}", "d".repeat(64));
    store
        .upsert_image_blob_and_owner(
            &crate::db::ImageBlobRecord {
                digest: cfg_digest.clone(),
                kind: BlobKind::Config,
                size_bytes: 128,
                diff_id: None,
                uncompressed_size: 128,
                created_at: now.clone(),
            },
            "owner",
        )
        .unwrap();
    store
        .upsert_image_blob_and_owner(
            &crate::db::ImageBlobRecord {
                digest: layer_digest.clone(),
                kind: BlobKind::Layer,
                size_bytes: 256,
                diff_id: Some(diff_id.clone()),
                uncompressed_size: 512,
                created_at: now.clone(),
            },
            "owner",
        )
        .unwrap();
    store
        .upsert_image_manifest_and_owner(
            &crate::db::ImageManifestRecord {
                digest: manifest_digest.clone(),
                name: "secret-img".into(),
                config_digest: cfg_digest,
                config_size: 128,
                os: "linux".into(),
                arch: "amd64".into(),
                compressed_size_bytes: 384,
                uncompressed_size_bytes: 640,
                layers: vec![berth_common::NodeImageLayer {
                    digest: layer_digest,
                    size_bytes: 256,
                    diff_id,
                    uncompressed_size: 512,
                    media_type: "application/vnd.docker.image.rootfs.diff.tar.gzip".into(),
                }],
                created_at: now.clone(),
            },
            "owner",
        )
        .unwrap();

    let shared_app_rec = crate::db::AppDbRecord {
        id: "app-shared-r5".into(),
        name: "shared-app".into(),
        agent_key_id: None,
        deployed_by: "admin".into(),
        node_id: node_a.id.clone(),
        status: "running".into(),
        active_release: Some("rel-1".into()),
        previous_release: None,
        upstream_ip: Some("172.18.0.55".into()),
        port: 8080,
        health_mode: HealthMode::Http,
        health_path: "/".into(),
        health_timeout: 30,
        memory_mb: 128,
        cpus: 0.5,
        pids_limit: 128,
        readonly_rootfs: false,
        egress_disabled: true,
        persistent_data: false,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    store.upsert_app(&shared_app_rec).unwrap();
    store
        .record_release(&berth_common::ReleaseView {
            id: "rel-1".into(),
            app_id: shared_app_rec.id.clone(),
            kind: "image".into(),
            image: image_ref.clone(),
            image_tag: "berth/shared-app:rel-1".into(),
            image_cached: true,
            status: "active".into(),
            deploy_log: String::new(),
            duration_ms: 10,
            created_at: now,
        })
        .unwrap();

    let (key, _) = store
        .create_agent_key(
            "limited-key",
            AccessLevel::Full,
            &["shared-app".into()],
            &["srv-a".into()],
            &AgentGuardrails::default(),
            None,
        )
        .unwrap();

    // 1. Key CAN reuse the manifest to redeploy `shared-app` itself when `srv-a` is allowed.
    assert!(store
        .principal_can_use_manifest(
            &manifest_digest,
            false,
            Some(&key.id),
            "shared-app",
            &["shared-app".into()],
            |n| n == "srv-a",
        )
        .unwrap());

    // 2. Key MUST NOT clone `shared-app`'s private manifest into an unrelated app `cloned-app`.
    assert!(!store
        .principal_can_use_manifest(
            &manifest_digest,
            false,
            Some(&key.id),
            "cloned-app",
            &["shared-app".into()],
            |n| n == "srv-a",
        )
        .unwrap());

    // 3. If `allowed_nodes` excludes `srv-a` (only allows `srv-b`), key MUST NOT authorize
    //    the manifest via `shared-app` on `srv-a`.
    assert!(!store
        .principal_can_use_manifest(
            &manifest_digest,
            false,
            Some(&key.id),
            "shared-app",
            &["shared-app".into()],
            |n| n == "srv-b",
        )
        .unwrap());
}
