//! Live configuration uses the same immutable graphs and publication as providers.
use super::*;
use crate::resource::config_apply::{ApplyError, ApplyRequest, ConfigUpdate};

impl ProviderRuntime {
    async fn refresh_geodata(&self, cancel: &CancellationToken) -> Result<(), ApplyError> {
        let current = self.current.load_full();
        let Some(config) = &current.config.geodata_update else {
            return Ok(());
        };
        let service = GeoDataUpdateService::new(
            self.manager.clone(),
            current.dispatcher.clone(),
            self.lease.clone(),
            config.urls.clone(),
            config.geodata_mode,
            current.config.global_ua.clone(),
            current.config.etag_support,
            false,
            self.security.clone(),
        );
        service.refresh_active(cancel.clone()).await.map_err(|_| {
            if cancel.is_cancelled() {
                ApplyError::Stopped
            } else {
                ApplyError::PreparationFailed
            }
        })
    }

    async fn flush_fake_ip(&self, cancel: &CancellationToken) -> Result<(), ApplyError> {
        if cancel.is_cancelled() {
            return Err(ApplyError::Stopped);
        }
        let current = self.current.load_full();
        if let Some(dns) = &current.dns {
            // The worker joins this future even if its caller/Stop cancels it;
            // never detach the already-started durable database transaction.
            dns.flush_fake_ip()
                .await
                .map_err(|_| ApplyError::PreparationFailed)?;
        }
        if cancel.is_cancelled() {
            Err(ApplyError::Stopped)
        } else {
            Ok(())
        }
    }

    pub(super) async fn apply_request(&self, mut request: ApplyRequest) {
        let cancellation = request.cancellation();
        let update = request.take_update();
        let result = self.apply_update(update, cancellation).await;
        request.complete(result);
    }
    async fn apply_update(
        &self,
        update: ConfigUpdate,
        cancel: CancellationToken,
    ) -> Result<(), ApplyError> {
        if cancel.is_cancelled() {
            return Err(ApplyError::Stopped);
        }
        match &update {
            ConfigUpdate::ReconnectInputs(reply) => {
                // Both values are immutable and come from the same publication.
                let current = self.current.load();
                let inputs = crate::resource::config_apply::ReconnectInputs {
                    paths: current
                        .config
                        .providers
                        .as_ref()
                        .map(|p| p.resource_paths.clone()),
                    policy: current.config.http_policy(),
                };
                return reply.send(inputs).map_err(|_| ApplyError::Stopped);
            }
            ConfigUpdate::RecoverySnapshot(reply) => {
                let cache = self.cache.lock().await.clone();
                let _publication = self.publication.lock().unwrap();
                if cancel.is_cancelled() || self.cancellation.is_cancelled() {
                    return Err(ApplyError::Stopped);
                }
                let current = self.current.load_full();
                let mut config = current.config.clone();
                // Controller mutations take the same publication lock. Changes
                // after this cut belong only to the retiring session.
                let mut forced_groups = Vec::new();
                for (index, group) in config.proxy_groups.iter_mut().enumerate() {
                    if group.kind == crate::config::GroupKind::LoadBalance {
                        continue;
                    }
                    let selection = current.groups.selection(index);
                    group.initial_member = selection.load(std::sync::atomic::Ordering::Acquire);
                    if let Some(member) = selection.forced() {
                        forced_groups.push((index, RestoredForced::Active(member)));
                    } else if let Some(name) = selection.pending_forced() {
                        forced_groups.push((index, RestoredForced::Pending(name)));
                    }
                }
                let snapshot = Box::new(ResolvedConfig {
                    config,
                    resources: ResolvedResources {
                        provider_cache: Some(cache),
                        recovery: Some(RecoveredRouting {
                            rules: current.rules.for_recovery(),
                            requirements: current.requirements.clone(),
                            forced_groups,
                        }),
                    },
                });
                return reply.send(snapshot).map_err(|_| ApplyError::Stopped);
            }
            // Implementations are supplied by the shared maintenance adapter;
            // these commands occupy the same admission and worker as reloads.
            ConfigUpdate::RefreshGeoData => return self.refresh_geodata(&cancel).await,
            ConfigUpdate::FlushFakeIp => return self.flush_fake_ip(&cancel).await,
            _ => {}
        }
        if matches!(&update,ConfigUpdate::Patch(patch) if patch.is_empty()) {
            return Ok(());
        }
        let current = self.current.load_full();
        let previous = current.clone();
        let directory = self
            .manager
            .store_dir()
            .parent()
            .ok_or(ApplyError::PreparationFailed)?
            .to_path_buf();
        let dialer = self.dialer.clone();
        let limits = self.limits;
        let geo = self.geo.clone();
        let security = self.security.clone();
        let blocking_cancel = cancel.clone();
        // The provider worker owns and awaits every started blocking task. No
        // response/adapter cancellation can detach parsing or graph preparation.
        let prepared = tokio::task::spawn_blocking(move || {
            if blocking_cancel.is_cancelled() {
                return Err(ApplyError::Stopped);
            }
            let patch = matches!(&update, ConfigUpdate::Patch(_));
            let mut template = match update {
                ConfigUpdate::Replace(yaml) => {
                    crate::config::providers::ProviderTemplate::update_yaml(
                        yaml.as_bytes(),
                        &directory,
                    )
                    .map(|mut next| {
                        Arc::make_mut(&mut next).http_policy = previous.config.http_policy();
                        next
                    })
                }
                ConfigUpdate::ReplaceWithMode { yaml, mode } => {
                    crate::config::providers::ProviderTemplate::update_yaml(
                        yaml.as_bytes(),
                        &directory,
                    )
                    .and_then(|mut next| {
                        let next_mut = Arc::make_mut(&mut next);
                        next_mut.http_policy = previous.config.http_policy();
                        next_mut.set_mode(&mode)?;
                        Ok(next)
                    })
                }
                ConfigUpdate::ReplaceTemplate(mut next) => {
                    Arc::make_mut(&mut next).http_policy = previous.config.http_policy();
                    Ok(next)
                }
                ConfigUpdate::ReplaceWithHttp {
                    yaml,
                    documents,
                    settings,
                } => {
                    let document = if documents.is_empty() {
                        None
                    } else {
                        Some(
                            crate::http_processing::config::Document::parse_documents(&documents)
                                .map_err(|_| ApplyError::InvalidConfig)?,
                        )
                    };
                    let same = match (&previous.config.http_policy(), document) {
                        (None, None) => settings.is_none(),
                        (Some(active), Some(document)) => {
                            active.document().identity() == document.identity()
                                && settings
                                    .as_ref()
                                    .is_none_or(|settings| active.settings() == settings)
                        }
                        _ => false,
                    };
                    if !same {
                        return Err(ApplyError::RestartRequired);
                    }
                    crate::config::providers::ProviderTemplate::update_yaml(
                        yaml.as_bytes(),
                        &directory,
                    )
                    .map(|mut next| {
                        Arc::make_mut(&mut next).http_policy = previous.config.http_policy();
                        next
                    })
                }
                ConfigUpdate::Patch(patch) => previous
                    .config
                    .providers
                    .as_ref()
                    .ok_or(ApplyError::PreparationFailed)?
                    .patched(&patch),
                ConfigUpdate::RefreshGeoData
                | ConfigUpdate::FlushFakeIp
                | ConfigUpdate::ReconnectInputs(_)
                | ConfigUpdate::RecoverySnapshot(_) => {
                    unreachable!("maintenance handled before candidate construction")
                }
            }
            .map_err(|_| ApplyError::InvalidConfig)?;
            if let Some(previous_template) = &previous.config.providers {
                let template_mut = Arc::make_mut(&mut template);
                template_mut.resource_paths = previous_template.resource_paths.clone();
                if template_mut.global_age_identities.is_none() {
                    template_mut.global_age_identities =
                        previous_template.global_age_identities.clone();
                }
                if !patch && let Some(overrides) = &previous_template.runtime_overrides {
                    template_mut
                        .apply_runtime_overrides(overrides, false)
                        .map_err(|_| ApplyError::InvalidConfig)?;
                }
            }
            let cache = ProviderCache::open_candidate(&directory, template, &blocking_cancel)
                .map_err(|_| {
                    if blocking_cancel.is_cancelled() {
                        ApplyError::Stopped
                    } else {
                        ApplyError::PreparationFailed
                    }
                })?;
            let mut config = cache
                .template
                .materialize_with_cancel(&cache.contents, Some(&blocking_cancel))
                .map_err(|_| {
                    if blocking_cancel.is_cancelled() {
                        ApplyError::Stopped
                    } else {
                        ApplyError::InvalidConfig
                    }
                })?;
            if !crate::config::live_update::startup_compatible(&previous.config, &config) {
                return Err(ApplyError::RestartRequired);
            }
            if patch {
                config.dns.hosts = previous.config.dns.hosts.clone();
            } else {
                crate::dns::hosts::materialize_lan(&mut config.dns.hosts)
                    .map_err(|_| ApplyError::PreparationFailed)?;
            }
            let requirements =
                GeoRequirements::for_config(&config).map_err(|_| ApplyError::InvalidConfig)?;
            let rules =
                RuleSet::compile_config(&mut config).map_err(|_| ApplyError::InvalidConfig)?;
            if blocking_cancel.is_cancelled() {
                return Err(ApplyError::Stopped);
            }
            let parts = GraphBuilder {
                security,
                connections: previous.connections.clone(),
                config: config.clone(),
                limits,
                rules,
                geo_matcher: geo,
                previous_dns: previous.dns.clone(),
                data_dir: Some(directory),
            }
            .build(dialer)
            .map_err(|_| ApplyError::PreparationFailed)?;
            Ok((cache, config, parts, requirements))
        })
        .await
        .map_err(|_| ApplyError::PreparationFailed)??;
        let (cache, config, parts, requirements) = prepared;
        let next = Arc::new(Generation::from_parts(config, &parts, requirements.clone()));
        drop(parts);
        // The validated graph is ready before confined cache directories are
        // created. This joined task never writes a resource body or metadata.
        let directory = self
            .manager
            .store_dir()
            .parent()
            .ok_or(ApplyError::PreparationFailed)?
            .to_owned();
        let paths_cancel = cancel.clone();
        let prepared_cache = tokio::task::spawn_blocking(move || {
            cache
                .prepare_paths(&directory, &paths_cancel)
                .map(|()| cache)
        })
        .await;
        let cache = match prepared_cache {
            Ok(Ok(cache)) => cache,
            _ => {
                next.graph.begin_shutdown();
                next.graph.shutdown().await;
                return Err(if cancel.is_cancelled() {
                    ApplyError::Stopped
                } else {
                    ApplyError::PreparationFailed
                });
            }
        };
        if cancel.is_cancelled() {
            next.graph.begin_shutdown();
            next.graph.shutdown().await;
            return Err(ApplyError::Stopped);
        }
        let combined = match self.combined_requirements(&requirements) {
            Ok(value) => value,
            Err(_) => {
                next.graph.begin_shutdown();
                next.graph.shutdown().await;
                return Err(ApplyError::PreparationFailed);
            }
        };
        let manager = self.manager.clone();
        let lease = self.lease.clone();
        let blocking_cancel = cancel.clone();
        let registered = tokio::task::spawn_blocking(move || {
            manager.replace_requirements(&lease, combined, &blocking_cancel)
        })
        .await;
        if !matches!(registered, Ok(Ok(()))) {
            next.graph.begin_shutdown();
            next.graph.shutdown().await;
            self.restore_requirements().await;
            return Err(if cancel.is_cancelled() {
                ApplyError::Stopped
            } else {
                ApplyError::PreparationFailed
            });
        }
        // Acquire asynchronous locks before the short publication mutex. New
        // cache admissions and old results cannot cross this shared DNS epoch.
        let mut active_cache = self.cache.lock().await;
        let dns_boundary = match next.dns.as_ref().or(current.dns.as_ref()) {
            Some(dns) => Some(dns.configuration_publication().await),
            None => None,
        };
        // Config updates and provider refreshes use the same serial worker.
        let result = {
            let _publication = self.publication.lock().unwrap();
            if cancel.is_cancelled() || self.cancellation.is_cancelled() {
                Err(ApplyError::Stopped)
            } else {
                next.groups.inherit_from(&current.groups);
                if let Some(dns) = &current.dns {
                    dns.retire_configuration_hints();
                }
                for generation in self.retired.lock().unwrap().iter() {
                    if let Some(dns) = &generation.dns {
                        dns.retire_configuration_hints();
                    }
                }
                self.publish_generation(&next);
                *active_cache = cache;
                self.record_states(&active_cache);
                if let Some(logs) = &self.logs {
                    logs.set_level(next.config.log_level);
                }
                Ok(())
            }
        };
        drop(dns_boundary);
        drop(active_cache);
        if result.is_err() {
            next.graph.begin_shutdown();
            next.graph.shutdown().await;
            self.restore_requirements().await;
        }
        result
    }
    async fn restore_requirements(&self) {
        let current = self.current.load_full();
        let Ok(requirements) = self.combined_requirements(&current.requirements) else {
            return;
        };
        let manager = self.manager.clone();
        let lease = self.lease.clone();
        // Restoration is a local registration operation. It must complete even
        // after Stop/caller cancellation to keep the still-live lease valid.
        let cancel = CancellationToken::new();
        let _ = tokio::task::spawn_blocking(move || {
            manager.replace_requirements(&lease, requirements, &cancel)
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::config_apply::ConfigPatch;

    struct MemoryPeer(mpsc::Sender<tokio::io::DuplexStream>);
    #[async_trait]
    impl Dispatcher for MemoryPeer {
        async fn connect_tcp(&self, session: StreamSession) -> Result<BoxStream, DispatchError> {
            assert_eq!(
                session.destination,
                Destination::domain("geo.example", 443).unwrap()
            );
            let (client, peer) = tokio::io::duplex(16 * 1024);
            self.0.try_send(peer).unwrap();
            Ok(Box::new(client))
        }
        async fn open_datagram(
            &self,
            _: DatagramSession,
        ) -> Result<Box<dyn DatagramTransport>, DispatchError> {
            panic!("unexpected datagram")
        }
    }

    struct GeoSession {
        running: RunningCore,
        server: tokio_rustls::TlsAcceptor,
        rx: mpsc::Receiver<tokio::io::DuplexStream>,
    }

    impl GeoSession {
        async fn start(root: &std::path::Path, yaml: &str) -> Self {
            let manager =
                GeoDataManager::open(&root.join("geodata"), Duration::from_secs(86400)).unwrap();
            let prepared = PreparedCore::prepare_config(
                Config::parse_yaml(yaml.as_bytes()).unwrap(),
                manager,
                ResourceLimits::default(),
            )
            .await
            .unwrap();
            let mut parts = prepared.build_dispatcher(Dialer::default()).unwrap();
            // Exercise the real scheduler, HTTPS client and publication against an
            // in-memory peer. Neither the listener nor the network is needed.
            let certificate =
                rcgen::generate_simple_self_signed(vec!["geo.example".into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(certificate.cert.der().clone()).unwrap();
            let server = rustls::ServerConfig::builder_with_provider(Arc::new(
                crate::security::ring_crypto_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    certificate.signing_key.serialize_der().into(),
                ),
            )
            .unwrap();
            let (tx, rx) = mpsc::channel(1);
            parts.geodata_updater.as_mut().unwrap().set_test_transport(
                Arc::new(MemoryPeer(tx)),
                SecurityContext::with_tls_roots(roots),
            );
            let running = RunningCore::start_components(
                &[],
                parts.dispatcher,
                None,
                None,
                None,
                None,
                parts.geodata_updater,
                prepared.geodata_registration,
                parts.proxy_graph,
                parts.resources,
            )
            .await
            .unwrap();
            Self {
                running,
                server: tokio_rustls::TlsAcceptor::from(Arc::new(server)),
                rx,
            }
        }

        fn live(&self) -> &ProviderRuntime {
            self.running.resources.as_ref().unwrap()
        }

        async fn serve(&mut self, domain: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            tokio::time::timeout(Duration::from_secs(5), async {
                let peer = self.rx.recv().await.unwrap();
                let mut stream = self.server.accept(peer).await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                    assert!(head.len() < 16 * 1024);
                }
                let head = String::from_utf8(head).unwrap();
                assert!(!head.to_ascii_lowercase().contains("if-none-match:"));
                // GeoSite CN with one domain suffix.
                assert_eq!(domain.len(), 11);
                let mut data = b"\x0a\x15\x0a\x02cn\x12\x0f\x08\x02\x12\x0b".to_vec();
                data.extend_from_slice(domain.as_bytes());
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: \"{domain}\"\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                stream.write_all(&data).await.unwrap();
                stream.flush().await.unwrap();
                while !self.live().geo.matches_geosite("cn", domain) {
                    tokio::task::yield_now().await;
                }
                head.lines().next().unwrap().to_owned()
            })
            .await
            .expect("missing GeoSite must trigger an immediate download")
        }

        async fn stop(mut self) {
            self.running.stop().await.unwrap();
            assert!(self.rx.try_recv().is_err(), "unexpected extra download");
        }
    }

    #[tokio::test]
    async fn first_live_geo_rule_wakes_idle_downloader_and_activates_the_asset() {
        let root = tempfile::tempdir().unwrap();
        let yaml = |rules: &str| {
            format!(
                "geox-url: {{geosite: https://geo.example/site.dat}}\ngeo-auto-update: false\nrules: [{rules}'MATCH,REJECT']\n"
            )
        };
        let mut session = GeoSession::start(root.path(), &yaml("")).await;
        let demand = session.live().geo_demand();
        assert!(!*demand.borrow());
        let handle = session.running.config_apply_handle().unwrap();
        let replace = |rules: &str| {
            handle
                .try_admit()
                .unwrap()
                .submit(ConfigUpdate::Replace(yaml(rules)))
                .unwrap()
                .wait()
        };

        assert_eq!(
            replace("'GEOSITE,cn,missing',").await,
            Err(ApplyError::InvalidConfig)
        );
        assert!(!*demand.borrow());
        assert!(session.rx.try_recv().is_err());
        replace("'GEOSITE,cn,DIRECT',").await.unwrap();
        assert!(*demand.borrow());
        assert_eq!(session.serve("old.example").await, "GET /site.dat HTTP/1.1");
        assert!(session.live().manager.status().unwrap().geosite.available);
        replace("").await.unwrap();
        assert!(!*demand.borrow());
        session.stop().await;
    }

    #[tokio::test]
    async fn geosite_cache_reuses_each_source_across_profile_restarts() {
        for policy in ["", "geo-auto-update: true\n"] {
            let root = tempfile::tempdir().unwrap();
            let mut requests = Vec::new();
            // Only the token distinguishes A and B. Each restart reopens the
            // same data directory with a different configuration.
            for (profile, token) in ["a", "a", "b", "a"].into_iter().enumerate() {
                let url = format!("https://geo.example/site.dat?token={token}");
                let yaml = format!(
                    "{policy}geox-url: {{geosite: '{url}'}}\nrules: ['DOMAIN,profile-{profile}.example,DIRECT', 'GEOSITE,cn,DIRECT', 'MATCH,REJECT']\n"
                );
                let mut session = GeoSession::start(root.path(), &yaml).await;
                let (expected, other) = if token == "a" {
                    ("old.example", "new.example")
                } else {
                    ("new.example", "old.example")
                };
                let hit = matches!(profile, 1 | 3);
                assert_eq!(session.live().geo.geosite_available("cn"), hit);
                assert!(!session.live().geo.matches_geosite("cn", other));
                if hit {
                    assert!(session.live().geo.matches_geosite("cn", expected));
                    assert!(
                        tokio::time::timeout(Duration::from_millis(100), session.rx.recv())
                            .await
                            .is_err(),
                        "cache hit started a download"
                    );
                } else {
                    requests.push(session.serve(expected).await);
                }
                assert!(session.live().geo.matches_geosite("cn", expected));
                assert!(!session.live().geo.matches_geosite("cn", other));
                session.stop().await;
            }
            assert_eq!(
                requests,
                [
                    "GET /site.dat?token=a HTTP/1.1",
                    "GET /site.dat?token=b HTTP/1.1"
                ]
            );
        }
    }

    #[tokio::test]
    async fn recovery_isolates_rule_switches_and_manual_choices_from_retiring_session() {
        use crate::routing::{RoutingContext, RuleEvaluation};
        let root = tempfile::tempdir().unwrap();
        let yaml = r"
external-controller: 127.0.0.1:9090
profile: {store-selected: false}
proxy-groups:
  - {name: chosen, type: select, proxies: [DIRECT, REJECT]}
  - {name: fastest, type: url-test, proxies: [DIRECT, REJECT]}
  - {name: backup, type: fallback, proxies: [DIRECT, REJECT]}
rules: ['DOMAIN,disabled.test,DIRECT', 'SUB-RULE,(NETWORK,TCP),child', 'MATCH,REJECT']
sub-rules: {child: ['DOMAIN,via.test,chosen', 'MATCH,REJECT']}
";
        let config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        let manager =
            GeoDataManager::open(&root.path().join("geodata"), Duration::from_secs(86400)).unwrap();
        let prepared =
            PreparedCore::prepare_config(config, manager.clone(), ResourceLimits::default())
                .await
                .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        let live = parts.resources.as_ref().unwrap();
        let action = |rules: &RuleSet, host: &str| {
            let destination = Destination::domain(host, 443).unwrap();
            let context = RoutingContext::new(crate::config::Network::Tcp, &destination).unwrap();
            let RuleEvaluation::Matched(result) = rules.evaluate(&context) else {
                panic!("missing route for {host}")
            };
            result.action
        };
        async fn verify_dispatch(parts: &BuiltRuntimeParts) {
            for host in ["disabled.test", "via.test"] {
                let session = StreamSession {
                    inbound: crate::session::InboundKind::Http,
                    metadata: Default::default(),
                    source: "127.0.0.1:18081".parse().unwrap(),
                    destination: Destination::domain(host, 443).unwrap(),
                    sniffed_domain: None,
                };
                assert!(
                    matches!(
                        parts.dispatcher.connect_tcp(session).await,
                        Err(DispatchError::NotAllowed)
                    ),
                    "{host}"
                );
            }
        }
        let names = ["chosen", "fastest", "backup"];
        for group in names {
            live.select(group, "REJECT").unwrap();
        }
        live.disable_rules(&[(0, true)]).unwrap();
        let before = action(&parts.rules, "via.test");
        assert!(matches!(
            before,
            RuleAction::Route(crate::config::RouteTargetId::Group(_))
        ));
        assert_eq!(action(&parts.rules, "disabled.test"), RuleAction::Reject);
        verify_dispatch(&parts).await;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        live.apply_update(
            ConfigUpdate::RecoverySnapshot(send),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let snapshot = receive.recv().unwrap();
        live.disable_rules(&[(0, false)]).unwrap();
        assert_eq!(action(&parts.rules, "disabled.test"), RuleAction::Direct);
        for group in names {
            live.select(group, "DIRECT").unwrap();
        }
        live.shutdown().await;
        drop(parts);
        drop(prepared);
        let security = PreparedCore::load_security(&snapshot.config);
        let restored = PreparedCore::prepare_resolved_with_security(
            snapshot.config,
            snapshot.resources,
            manager,
            ResourceLimits::default(),
            security,
        )
        .await
        .unwrap();
        let parts = restored.build_dispatcher(Dialer::default()).unwrap();
        assert_eq!(action(&parts.rules, "disabled.test"), RuleAction::Reject);
        assert_eq!(action(&parts.rules, "via.test"), before);
        for (index, name) in names.into_iter().enumerate() {
            parts.proxy_groups.apply_health(index, &[Some(1), Some(99)]);
            assert_eq!(
                parts.proxy_groups.state(name).unwrap().now,
                "REJECT",
                "{name}"
            );
        }
        verify_dispatch(&parts).await;
        let live = parts.resources.as_ref().unwrap();
        for (candidate, expected) in [
            ("invalid: [", RuleAction::Reject),
            (yaml, RuleAction::Direct),
        ] {
            let published = live
                .apply_update(
                    ConfigUpdate::Replace(candidate.to_owned()),
                    CancellationToken::new(),
                )
                .await;
            assert_eq!(published.is_ok(), candidate == yaml);
            assert_eq!(
                action(&live.current.load().rules, "disabled.test"),
                expected
            );
        }
        live.shutdown().await;
    }

    #[tokio::test]
    async fn config_candidates_preserve_old_generation_and_latest_provider_template() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("nodes.yaml");
        std::fs::write(&file, b"proxies: [{name: old, type: direct}]\n").unwrap();
        let yaml = |extra: &str| {
            format!(
                "{extra}\nproxy-providers: {{remote: {{type: file, path: nodes.yaml}}}}\nproxy-groups: [{{name: chosen, type: select, use: [remote]}}]\nrules: ['MATCH,chosen']\n"
            )
        };
        let manager =
            GeoDataManager::open(&root.path().join("geodata"), Duration::from_secs(86400)).unwrap();
        let prepared = PreparedCore::prepare_config(
            Config::parse_yaml(yaml("").as_bytes()).unwrap(),
            manager,
            ResourceLimits::default(),
        )
        .await
        .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        let live = parts.resources.clone().unwrap();
        let old = live.current.load_full();
        assert!(matches!(
            live.apply_update(
                ConfigUpdate::Replace("rules: ['MATCH,missing']\n".into()),
                CancellationToken::new()
            )
            .await,
            Err(ApplyError::InvalidConfig)
        ));
        assert!(Arc::ptr_eq(&old, &live.current.load_full()));
        let resource_change = yaml("mixed-port: 1080");
        assert_eq!(
            live.apply_update(
                ConfigUpdate::Replace(resource_change),
                CancellationToken::new()
            )
            .await,
            Err(ApplyError::RestartRequired)
        );
        assert!(Arc::ptr_eq(&old, &live.current.load_full()));
        live.apply_update(
            ConfigUpdate::Patch(ConfigPatch {
                tcp_concurrent: Some(true),
                ..Default::default()
            }),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(live.current.load().config.connections.tcp_concurrent);
        assert!(!old.config.connections.tcp_concurrent);
        assert!(Arc::ptr_eq(
            &old.connections,
            &live.current.load().connections
        ));
        let next = yaml("mode: direct\nlog-level: warning\ntcp-concurrent: true");
        live.apply_update(ConfigUpdate::Replace(next), CancellationToken::new())
            .await
            .unwrap();
        std::fs::write(&file, b"proxies: [{name: fresh, type: direct}]\n").unwrap();
        live.update(0).await.unwrap();
        assert_eq!(live.current.load().config.mode, crate::config::Mode::Direct);
        assert!(live.current.load().config.connections.tcp_concurrent);
        assert_eq!(live.groups().state("chosen").unwrap().now, "fresh");
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            live.apply_update(
                ConfigUpdate::Patch(ConfigPatch {
                    mode: Some("rule".into()),
                    ..Default::default()
                }),
                cancelled
            )
            .await,
            Err(ApplyError::Stopped)
        );
        assert_eq!(live.current.load().config.mode, crate::config::Mode::Direct);
        live.shutdown().await;
    }
}

#[cfg(all(test, feature = "inbound-http"))]
mod http_tests {
    use super::*;

    #[tokio::test]
    async fn routing_updates_keep_active_http_and_changed_http_requires_reconnect() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nodes.yaml");
        std::fs::write(&path, "proxies: [{name: first, type: direct}]").unwrap();
        let yaml = "proxy-providers: {fixture: {type: file, path: nodes.yaml}}\nproxy-groups: [{name: chosen, type: select, use: [fixture]}]\nrules: ['MATCH,chosen']\n";
        let mut config = Config::parse_yaml(yaml.as_bytes()).unwrap();
        let plugin = "rewrites: [{match: '^http://example\\.com/', action: reject}]";
        let policy = crate::http_processing::config::Document::parse(plugin)
            .unwrap()
            .static_policy()
            .unwrap();
        config.set_http_policy(Some(policy)).unwrap();
        let policy = config.http_policy().unwrap();
        let manager =
            GeoDataManager::open(&root.path().join("geodata"), Duration::from_secs(86400)).unwrap();
        let prepared = PreparedCore::prepare_config(config, manager, ResourceLimits::default())
            .await
            .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        let live = parts.resources.clone().unwrap();
        let pinned = live.http_context().unwrap();
        live.apply_update(ConfigUpdate::Replace(yaml.into()), CancellationToken::new())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &policy,
            &live.current.load().config.http_policy().unwrap()
        ));
        let provider_paths = live
            .current
            .load()
            .config
            .providers
            .as_ref()
            .unwrap()
            .resource_paths
            .clone();
        // The foreground input form takes the same worker and active HTTP snapshot.
        let template =
            crate::config::providers::ProviderTemplate::update_yaml(yaml.as_bytes(), root.path())
                .unwrap();
        live.apply_update(
            ConfigUpdate::ReplaceTemplate(template),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(Arc::ptr_eq(
            &policy,
            &live.current.load().config.http_policy().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &provider_paths,
            &live
                .current
                .load()
                .config
                .providers
                .as_ref()
                .unwrap()
                .resource_paths
        ));
        let invalid = crate::config::providers::ProviderTemplate::update_yaml(
            b"rules: ['MATCH,missing']",
            root.path(),
        )
        .unwrap();
        assert!(matches!(
            live.apply_update(
                ConfigUpdate::ReplaceTemplate(invalid),
                CancellationToken::new()
            )
            .await,
            Err(ApplyError::InvalidConfig)
        ));
        let reconnect = format!("external-controller: 127.0.0.1:9999\n{yaml}");
        let reconnect = crate::config::providers::ProviderTemplate::update_yaml(
            reconnect.as_bytes(),
            root.path(),
        )
        .unwrap();
        assert!(matches!(
            live.apply_update(
                ConfigUpdate::ReplaceTemplate(reconnect),
                CancellationToken::new()
            )
            .await,
            Err(ApplyError::RestartRequired)
        ));
        assert!(Arc::ptr_eq(
            &policy,
            &live.current.load().config.http_policy().unwrap()
        ));
        std::fs::write(&path, "proxies: [{name: fresh, type: direct}]").unwrap();
        live.update(0).await.unwrap();
        assert!(Arc::ptr_eq(
            &policy,
            &live.current.load().config.http_policy().unwrap()
        ));
        assert!(
            live.apply_update(
                ConfigUpdate::ReplaceWithHttp {
                    yaml: yaml.into(),
                    documents: vec!["private-bad: private-value".into()],
                    settings: None
                },
                CancellationToken::new()
            )
            .await
            .is_err()
        );
        assert!(Arc::ptr_eq(
            &policy,
            &live.current.load().config.http_policy().unwrap()
        ));
        let result = live
            .apply_update(
                ConfigUpdate::ReplaceWithHttp {
                    yaml: yaml.into(),
                    documents: Vec::new(),
                    settings: None,
                },
                CancellationToken::new(),
            )
            .await;
        assert!(matches!(result, Err(ApplyError::RestartRequired)));
        assert!(Arc::ptr_eq(
            &policy,
            &live.current.load().config.http_policy().unwrap()
        ));
        assert!(pinned.candidate_port(80));
        drop(pinned);
        live.shutdown().await;
    }

    #[tokio::test]
    async fn live_replace_replays_runtime_overrides_updates_digest_and_exposes_geodata() {
        use crate::config::live_update::{
            ControllerRuntimeOverrides, RuntimeOverrides, TunRuntimeOverrides, config_digest,
        };
        let root = tempfile::tempdir().unwrap();
        let manager =
            GeoDataManager::open(&root.path().join("geodata"), Duration::from_secs(86400)).unwrap();
        let initial = "mode: rule\nipv6: true\nrules: ['MATCH,DIRECT']\n";
        let overrides = RuntimeOverrides {
            mode: Some("rule".into()),
            ipv6: Some(false),
            tun: Some(TunRuntimeOverrides {
                enable: Some(true),
                file_descriptor: Some(23),
                mtu: Some(1500),
                auto_route: Some(false),
                ..Default::default()
            }),
            controller: Some(ControllerRuntimeOverrides {
                http: Some("127.0.0.1:26790".into()),
                tls: Some(String::new()),
                unix: Some(String::new()),
                secret: Some(zeroize::Zeroizing::new("session-secret".into())),
                routing_mark: None,
            }),
        };
        let config = Config::parse_yaml_with_overrides(
            initial.as_bytes(),
            Some(root.path()),
            Some(&overrides),
        )
        .unwrap();
        let prepared = PreparedCore::prepare_config(config, manager, ResourceLimits::default())
            .await
            .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        let live = parts.resources.clone().unwrap();
        assert_eq!(
            live.configs()["config-digest"],
            config_digest(initial.as_bytes())
        );
        let geo = live
            .geodata_state(&CancellationToken::new())
            .expect("geodata_state present");
        assert!(
            geo.get("geosite").is_some() && geo.get("geoip").is_some() && geo.get("asn").is_some()
        );

        // Replace with a clean YAML (no tun/controller fields) and explicit mode override.
        let updated = "mode: rule\nipv6: true\nrules: ['MATCH,REJECT']\n";
        live.apply_update(
            ConfigUpdate::ReplaceWithMode {
                yaml: updated.into(),
                mode: "global".into(),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            live.configs()["config-digest"],
            config_digest(updated.as_bytes())
        );
        assert_eq!(live.configs()["mode"], "global");
        assert_eq!(live.configs()["ipv6"], false);
        assert_eq!(live.configs()["tun"]["file-descriptor"], 23);
        assert_eq!(live.configs()["tun"]["mtu"], 1500);

        // Changing requested tun.mtu in raw YAML must require reconnect despite host override.
        let changed_mtu = "mode: rule\nipv6: true\ntun: {mtu: 1400}\nrules: ['MATCH,REJECT']\n";
        assert!(matches!(
            live.apply_update(
                ConfigUpdate::Replace(changed_mtu.into()),
                CancellationToken::new()
            )
            .await,
            Err(ApplyError::RestartRequired)
        ));
        live.shutdown().await;
    }

    #[tokio::test]
    async fn live_replace_replays_foreground_controller_overrides() {
        use crate::config::live_update::config_digest;
        let root = tempfile::tempdir().unwrap();
        let manager =
            GeoDataManager::open(&root.path().join("geodata"), Duration::from_secs(86400)).unwrap();
        let initial = "mode: rule\nrules: ['MATCH,DIRECT']\n";
        let mut config = Config::parse_yaml(initial.as_bytes()).unwrap();
        let controller_addr: std::net::SocketAddr = "127.0.0.1:26791".parse().unwrap();
        Arc::make_mut(config.providers.as_mut().unwrap()).override_controller(
            Some(controller_addr),
            None,
            None,
            Some(42),
            Some("cli-secret"),
        );
        let config = config
            .providers
            .as_ref()
            .unwrap()
            .materialize(&crate::config::providers::ProviderContents::new())
            .unwrap();
        let prepared = PreparedCore::prepare_config(config, manager, ResourceLimits::default())
            .await
            .unwrap();
        let parts = prepared.build_dispatcher(Dialer::default()).unwrap();
        let live = parts.resources.clone().unwrap();

        let updated = "mode: rule\nrules: ['MATCH,REJECT']\n";
        live.apply_update(
            ConfigUpdate::Replace(updated.into()),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            live.configs()["config-digest"],
            config_digest(updated.as_bytes())
        );
        live.shutdown().await;
    }
}
