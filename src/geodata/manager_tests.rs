use std::net::Ipv4Addr;

use tempfile::tempdir;

use super::super::GeoDataError;
use super::*;
use crate::config::{DnsNameserverPolicy, RuleAction, RuleKind, RuleSpec};

#[test]
fn source_identity_is_private_and_changes_invalidate_update_scheduling() {
    let first = "https://user:first@asset.example/data?token=private";
    let second = "https://user:second@asset.example/data?token=private";
    let resource = PersistentResourceState {
        available: true,
        last_success: Some(10),
        source_url: crate::resource::http::source_origin(first),
        source_identity: Some(crate::resource::http::source_identity(first)),
        asset_identity: Some("same-asset".into()),
        ..Default::default()
    };
    let stored = serde_json::to_string(&resource).unwrap();
    assert!(!stored.contains("user"));
    assert!(!stored.contains("first"));
    assert!(!stored.contains("private"));
    let view = resource.with_required(true, None);
    assert_eq!(view.source_url.as_deref(), Some("https://asset.example"));
    assert!(!resource_due(&view, first, "same-asset", 11, 3600));
    assert!(resource_due(&view, second, "same-asset", 11, 3600));
}

fn varint(mut value: u64) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            return output;
        }
    }
}

fn field_varint(field: u32, value: u64) -> Vec<u8> {
    let mut output = varint(u64::from(field) << 3);
    output.extend(varint(value));
    output
}

fn field_bytes(field: u32, value: &[u8]) -> Vec<u8> {
    let mut output = varint((u64::from(field) << 3) | 2);
    output.extend(varint(value.len() as u64));
    output.extend(value);
    output
}

fn site_file(code: &str, suffix: &str) -> Vec<u8> {
    let mut domain = field_varint(1, 2);
    domain.extend(field_bytes(2, suffix.as_bytes()));
    let mut site = field_bytes(1, code.as_bytes());
    site.extend(field_bytes(2, &domain));
    field_bytes(1, &site)
}

fn ip_file(code: &str, address: [u8; 4], prefix: u64) -> Vec<u8> {
    let mut cidr = field_bytes(1, &address);
    cidr.extend(field_varint(2, prefix));
    let mut geoip = field_bytes(1, code.as_bytes());
    geoip.extend(field_bytes(2, &cidr));
    field_bytes(1, &geoip)
}

fn rule(kind: RuleKind) -> RuleSpec {
    RuleSpec {
        kind,
        action: RuleAction::Route(crate::config::RouteTargetId::Proxy(
            crate::config::ProxyId::new(0).unwrap(),
        )),
        no_resolve: false,
    }
}

#[test]
fn asn_update_verifies_before_retiring_and_preserves_healthy_siblings() {
    let dir = tempdir().unwrap();
    let fixture = super::super::asn_tests::FIXTURE;
    let asn_path = dir.path().join(super::super::ASN_FILE_NAME);
    fs::write(&asn_path, fixture).unwrap();
    fs::write(
        dir.path().join(super::super::GEOSITE_FILE_NAME),
        site_file("cn", "example.test"),
    )
    .unwrap();
    fs::write(
        dir.path().join(super::super::GEOIP_FILE_NAME),
        ip_file("cn", [10, 0, 0, 0], 8),
    )
    .unwrap();
    let manager = GeoDataManager::open(dir.path(), Duration::from_secs(3600)).unwrap();
    let registration = manager
        .register(requirements(&[
            rule(RuleKind::IpAsn("15169".into())),
            rule(RuleKind::GeoSite("cn".into())),
            rule(RuleKind::GeoIp("cn".into())),
        ]))
        .unwrap();
    let matcher = registration.matcher();
    let before = matcher.snapshot();
    assert!(registration.initial_report().asn.available);
    for malformed in [b"broken".to_vec(), {
        let mut bytes = fixture.to_vec();
        bytes[..6].fill(255);
        bytes
    }] {
        let update = manager.begin_update(GeoDataKind::Asn).unwrap();
        fs::write(update.temporary_path(), &malformed).unwrap();
        assert!(
            update
                .commit(
                    None,
                    Sha256::digest(&malformed).into(),
                    malformed.len() as u64
                )
                .is_err()
        );
        assert!(Arc::ptr_eq(&before, &matcher.snapshot()));
        assert_eq!(fs::read(&asn_path).unwrap(), fixture);
        assert!(matcher.matches_asn("15169", "1.0.0.1".parse().unwrap()));
        assert!(manager.status().unwrap().asn.last_error.is_some());
    }
    let released = before.release.as_ref().unwrap().0.clone();
    drop(before);
    let update = manager.begin_update(GeoDataKind::Asn).unwrap();
    fs::write(update.temporary_path(), fixture).unwrap();
    let report = update
        .commit(
            Some("asn-v1".into()),
            Sha256::digest(fixture).into(),
            fixture.len() as u64,
        )
        .unwrap();
    assert!(*lock(&released.released));
    assert!(report.asn_available && report.geosite_available && report.geoip_available);
    assert!(matcher.matches_geosite("cn", "www.example.test"));
    assert!(matcher.matches_geoip("cn", "10.0.0.1".parse().unwrap()));
    let status = manager.status().unwrap();
    assert_eq!(status.asn.etag.as_deref(), Some("asn-v1"));
    assert!(status.asn.hash.is_some() && status.asn.last_success.is_some());
    let current = matcher.snapshot();
    manager
        .begin_update(GeoDataKind::Asn)
        .unwrap()
        .not_modified(Some("asn-v1".into()))
        .unwrap();
    assert!(Arc::ptr_eq(&current, &matcher.snapshot()));
    let lease = registration.updater_lease();
    assert_eq!(
        manager
            .due_resources_for_active_registration(
                &lease,
                [(GeoDataKind::Asn, "https://assets.example.test/ASN.mmdb")],
                SystemTime::now()
            )
            .unwrap(),
        [GeoDataKind::Asn]
    );
}

#[test]
fn asn_state_io_failure_restores_old_file_and_matcher() {
    let dir = tempdir().unwrap();
    let fixture = super::super::asn_tests::FIXTURE;
    let asn_path = dir.path().join(super::super::ASN_FILE_NAME);
    fs::write(&asn_path, fixture).unwrap();
    let manager = GeoDataManager::open(dir.path(), Duration::from_secs(3600)).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::IpAsn("15169".into()))]))
        .unwrap();
    let matcher = registration.matcher();
    let old = matcher.snapshot();
    let update = manager.begin_update(GeoDataKind::Asn).unwrap();
    fs::write(update.temporary_path(), fixture).unwrap();
    let worker = std::thread::spawn(move || {
        update.commit(None, Sha256::digest(fixture).into(), fixture.len() as u64)
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while matcher.asn_available() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!matcher.asn_available());
    // The commit has verified the candidate and is waiting for this old
    // reader. Turn only the state destination into an actual I/O error.
    let state_path = dir.path().join(STATE_FILE);
    fs::remove_file(&state_path).unwrap();
    fs::create_dir(&state_path).unwrap();
    drop(old);
    assert!(worker.join().unwrap().is_err());
    assert_eq!(fs::read(&asn_path).unwrap(), fixture);
    assert!(matcher.matches_asn("15169", "1.0.0.1".parse().unwrap()));
    fs::remove_dir(&state_path).unwrap();
    assert!(manager.status().unwrap().asn.available);
}

#[test]
fn asn_retirement_cancellation_restores_previous_snapshot() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(super::super::ASN_FILE_NAME),
        super::super::asn_tests::FIXTURE,
    )
    .unwrap();
    let manager = GeoDataManager::open(dir.path(), Duration::from_secs(3600)).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::IpAsn("15169".into()))]))
        .unwrap();
    let matcher = registration.matcher();
    let old = matcher.snapshot();
    let cancellation = CancellationToken::new();
    let worker_token = cancellation.clone();
    let worker_manager = manager.clone();
    let worker = std::thread::spawn(move || {
        let mut registration = lock(&worker_manager.registration);
        registration
            .as_mut()
            .unwrap()
            .unload_verified_database(&worker_token)
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while matcher.asn_available() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!matcher.asn_available());
    cancellation.cancel();
    assert!(matches!(
        worker.join().unwrap(),
        Err(GeoDataManagerError::Cancelled)
    ));
    assert!(Arc::ptr_eq(&old, &matcher.snapshot()));
    assert!(matcher.matches_asn("15169", "1.0.0.1".parse().unwrap()));
    assert!(manager.status().unwrap().asn.available);
}

fn requirements(rules: &[RuleSpec]) -> GeoRequirements {
    GeoRequirements::collect(rules, &[])
        .unwrap()
        .with_geodata_mode(true)
}

fn stage_candidate(session: &GeoUpdateSession, contents: &[u8]) -> ([u8; 32], u64) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(session.temporary_path())
        .unwrap();
    file.write_all(contents).unwrap();
    file.sync_all().unwrap();
    let hash = Sha256::digest(contents).into();
    (hash, contents.len() as u64)
}

fn sourced(rules: &[RuleSpec], url: &str) -> GeoRequirements {
    let mut req = requirements(rules);
    req.sources = Some(Arc::new(crate::config::GeoDataUrls {
        geosite: url.into(),
        geoip: url.into(),
        asn: url.into(),
        ..Default::default()
    }));
    req
}

#[test]
fn managed_sources_share_only_the_unchanged_siblings_and_ignore_local_seeds() {
    let root = tempdir().unwrap();
    let store = root.path();
    let a = "https://geo.example/main";
    let b = "https://geo.example/mirror";
    let site = GeoDataKind::GeoSite;
    let ip = GeoDataKind::GeoIp;
    let asn = GeoDataKind::Asn;
    let rules = [
        rule(RuleKind::GeoSite("cn".into())),
        rule(RuleKind::GeoIp("cn".into())),
        rule(RuleKind::IpAsn("15169".into())),
    ];
    fs::write(
        store.join(site.file_name()),
        site_file("cn", "seed.example"),
    )
    .unwrap();
    let manager = GeoDataManager::open(store, Duration::from_secs(3600)).unwrap();
    let original = sourced(&rules, a);
    let active = manager.register(original.clone()).unwrap();
    assert!(!active.initial_report().geosite.available);
    let publish = |owner: &Arc<GeoDataManager>,
                   reg: &GeoDataRegistration,
                   kind,
                   url: &str,
                   body: &[u8],
                   tag: &str| {
        let update = owner
            .begin_update_for_active_registration(
                &reg.updater_lease(),
                kind,
                url,
                SystemTime::now(),
            )
            .unwrap()
            .unwrap();
        let (hash, size) = stage_candidate(&update, body);
        update.commit(Some(tag.into()), hash, size).unwrap();
    };
    publish(
        &manager,
        &active,
        site,
        a,
        &site_file("cn", "a.example"),
        "site-a",
    );
    publish(
        &manager,
        &active,
        ip,
        a,
        &ip_file("cn", [10, 0, 0, 0], 8),
        "ip-a",
    );
    publish(
        &manager,
        &active,
        asn,
        a,
        super::super::asn_tests::FIXTURE,
        "asn-a",
    );
    assert!(active.matcher().matches_geosite("cn", "a.example"));
    let original_snapshot = Arc::downgrade(&active.matcher().snapshot());

    let peer = GeoDataManager::open(store, Duration::from_secs(3600)).unwrap();
    let mut other = original.clone();
    Arc::make_mut(other.sources.as_mut().unwrap()).geosite = b.into();
    let second = peer.register(other).unwrap();
    let status = peer.status().unwrap();
    assert!(!status.geosite.available);
    assert_eq!(status.geosite.etag, None);
    assert_eq!(status.geoip.etag.as_deref(), Some("ip-a"));
    assert_eq!(status.asn.etag.as_deref(), Some("asn-a"));
    publish(
        &peer,
        &second,
        site,
        b,
        &site_file("cn", "b.example"),
        "site-b",
    );
    let matcher = second.matcher();
    assert!(matcher.matches_geosite("cn", "b.example"));
    assert!(matcher.matches_geoip("cn", "10.2.3.4".parse().unwrap()));
    assert!(matcher.matches_asn("15169", "1.0.0.1".parse().unwrap()));
    assert_eq!(
        manager.status().unwrap().geosite.etag.as_deref(),
        Some("site-a")
    );
    assert!(original_snapshot.ptr_eq(&Arc::downgrade(&active.matcher().snapshot())));
    assert!(!active.matcher().matches_geosite("cn", "b.example"));
    assert_eq!(
        fs::read(store.join(site.file_name())).unwrap(),
        site_file("cn", "seed.example")
    );
}

#[test]
fn live_demand_change_during_download_uses_the_current_sibling_cache() {
    let dir = tempdir().unwrap();
    let manager = GeoDataManager::open(dir.path(), Duration::from_secs(3600)).unwrap();
    let url = "https://geo.example/shared";
    let rules = [
        rule(RuleKind::GeoSite("cn".into())),
        rule(RuleKind::GeoIp("cn".into())),
    ];
    let original = manager.register(sourced(&rules[1..], url)).unwrap();
    let ip = manager.begin_update(GeoDataKind::GeoIp).unwrap();
    let (hash, size) = stage_candidate(&ip, &ip_file("cn", [10, 0, 0, 0], 8));
    ip.commit(None, hash, size).unwrap();
    drop(original);
    let reg = manager.register(sourced(&rules[..1], url)).unwrap();
    assert!(manager.begin_update(GeoDataKind::GeoIp).is_err());
    let site = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    let (hash, size) = stage_candidate(&site, &site_file("cn", "site.example"));
    manager
        .replace_requirements(
            &reg.updater_lease(),
            sourced(&rules, url),
            &CancellationToken::new(),
        )
        .unwrap();
    site.commit(None, hash, size).unwrap();
    assert!(reg.matcher().matches_geosite("cn", "site.example"));
    assert!(
        reg.matcher()
            .matches_geoip("cn", "10.2.3.4".parse().unwrap())
    );
}

#[test]
fn temporarily_busy_cache_recovers_without_restarting_or_retiring_healthy_siblings() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3600)).unwrap();
    let url = "https://geo.example/site";
    let req = sourced(&[rule(RuleKind::GeoSite("cn".into()))], url);
    let reg = manager.register(req.clone()).unwrap();
    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    let marker = update
        .temporary_path()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("use.lock");
    let (hash, size) = stage_candidate(&update, &site_file("cn", "cache.example"));
    update.commit(None, hash, size).unwrap();
    drop(reg);
    let exclusive = open_lock_file(&marker).unwrap();
    exclusive.try_lock().unwrap();
    let reg = manager.register(req).unwrap();
    let snapshot = Arc::downgrade(&reg.matcher().snapshot());
    assert!(!manager.status().unwrap().geosite.available);
    assert!(snapshot.ptr_eq(&Arc::downgrade(&reg.matcher().snapshot())));
    drop(exclusive);
    assert!(manager.status().unwrap().geosite.available);
    assert!(reg.matcher().matches_geosite("cn", "cache.example"));
}

#[test]
fn requirements_validate_and_deduplicate_across_dns_and_rules() {
    let policy = DnsNameserverPolicy {
        selector: crate::config::DnsPolicySelector::GeoSite(
            vec!["CN".to_owned(), "private".to_owned()].into_boxed_slice(),
        ),
        nameservers: Vec::new().into_boxed_slice(),
    };
    let requirements = GeoRequirements::collect(
        &[
            rule(RuleKind::GeoSite("cn".to_owned())),
            rule(RuleKind::GeoIp("PRIVATE".to_owned())),
        ],
        &[policy],
    )
    .unwrap();
    assert_eq!(requirements.total_codes(), 3);
    assert_eq!(
        requirements.codes(GeoDataKind::GeoSite).collect::<Vec<_>>(),
        ["cn", "private"]
    );
    assert_eq!(
        requirements.codes(GeoDataKind::GeoIp).collect::<Vec<_>>(),
        ["private"]
    );

    let invalid =
        GeoRequirements::collect(&[rule(RuleKind::GeoSite(" bad".to_owned()))], &[]).unwrap_err();
    assert!(matches!(invalid, GeoDataError::InvalidCode { .. }));
}

#[test]
fn resources_degrade_independently_and_missing_code_is_dormant() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    fs::write(
        manager.store_dir().join(super::super::GEOSITE_FILE_NAME),
        site_file("cn", "example.cn"),
    )
    .unwrap();
    let registration = manager
        .register(requirements(&[
            rule(RuleKind::GeoSite("cn".to_owned())),
            rule(RuleKind::GeoIp("private".to_owned())),
        ]))
        .unwrap();
    assert!(registration.initial_report().geosite.available);
    assert!(!registration.initial_report().geoip.available);
    assert!(
        registration
            .matcher()
            .matches_geosite("cn", "www.example.cn")
    );
    assert!(
        !registration
            .matcher()
            .matches_geoip("private", Ipv4Addr::new(10, 0, 0, 1).into())
    );

    fs::write(
        manager.store_dir().join(super::super::GEOIP_FILE_NAME),
        ip_file("other", [10, 0, 0, 0], 8),
    )
    .unwrap();
    let report = manager.reload();
    assert!(report.geosite_available);
    assert!(!report.geoip_available);
    let status = manager.status().unwrap();
    assert!(status.geoip.last_error.unwrap().contains("missing"));
}

#[test]
fn dynamic_snapshot_activates_without_replacing_matcher() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let path = manager.store_dir().join(super::super::GEOSITE_FILE_NAME);
    fs::write(&path, site_file("cn", "old.example")).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let matcher = registration.matcher();
    assert!(matcher.matches_geosite("cn", "www.old.example"));
    assert!(!matcher.matches_geosite("cn", "www.new.example"));

    fs::write(&path, site_file("cn", "new.example")).unwrap();
    manager.reload();
    assert!(!matcher.matches_geosite("cn", "www.old.example"));
    assert!(matcher.matches_geosite("cn", "www.new.example"));
}

#[test]
fn reload_skips_geo_rules_until_the_old_reader_releases_its_snapshot() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let path = root.path().join(super::super::GEOSITE_FILE_NAME);
    fs::write(&path, site_file("cn", "old.example")).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let matcher = registration.matcher();
    let old = matcher.snapshot();
    fs::write(path, site_file("cn", "new.example")).unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || send.send(manager.reload()).unwrap());

    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while matcher.geosite_available("cn") && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!matcher.geosite_available("cn"));
    assert!(old.matches_geosite("cn", "www.old.example"));
    assert!(receive.try_recv().is_err());
    let rules = crate::routing::RuleSet::compile(vec![
        rule(RuleKind::GeoSite("cn".to_owned())),
        RuleSpec {
            kind: RuleKind::DomainSuffix("example".to_owned()),
            action: RuleAction::Direct,
            no_resolve: false,
        },
        rule(RuleKind::Match),
    ])
    .unwrap();
    let destination = crate::session::Destination::domain("www.old.example", 443).unwrap();
    let context =
        crate::routing::RoutingContext::new(crate::config::Network::Tcp, &destination).unwrap();
    assert!(matches!(
        rules.evaluate_with_geo(&context, matcher.as_ref()),
        crate::routing::RuleEvaluation::Matched(crate::routing::RuleMatch {
            action: RuleAction::Direct,
            ..
        })
    ));
    drop(old);
    assert!(
        receive
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .geosite_available
    );
    worker.join().unwrap();
    assert!(matcher.matches_geosite("cn", "www.new.example"));
}

#[test]
fn status_recovers_external_generation_cancelled_before_unload() {
    let root = tempdir().unwrap();
    fs::write(
        root.path().join(super::super::GEOSITE_FILE_NAME),
        site_file("cn", "old.example"),
    )
    .unwrap();
    let updater = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let consumer = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let registration = consumer
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let matcher = registration.matcher();
    let lease = registration.updater_lease();
    let update = updater.begin_update(GeoDataKind::GeoSite).unwrap();
    let candidate = site_file("cn", "new.example");
    let (hash, size) = stage_candidate(&update, &candidate);
    update.commit(None, hash, size).unwrap();
    let published_hash = updater.status().unwrap().geosite.hash.unwrap();

    // Delay reload at its management lock, then cancel only after the
    // production scheduler has observed the external disk generation.
    let gate = lock(&consumer.registration);
    let cancellation = CancellationToken::new();
    let worker_manager = consumer.clone();
    let worker_token = cancellation.clone();
    let worker = std::thread::spawn(move || {
        worker_manager.due_resources_for_active_registration_with_cancellation(
            &lease,
            [
                (
                    GeoDataKind::GeoSite,
                    "https://rules.example.test/geosite.dat",
                ),
                (GeoDataKind::GeoIp, "https://rules.example.test/geoip.dat"),
            ],
            SystemTime::now(),
            &worker_token,
        )
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let observed = loop {
        if lock(&consumer.state).geosite.hash.as_deref() == Some(published_hash.as_str()) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::yield_now();
    };
    cancellation.cancel();
    drop(gate);
    let result = worker.join().unwrap();
    assert!(observed, "scheduler must observe the external generation");
    assert!(matches!(result, Err(GeoDataManagerError::Cancelled)));
    assert!(matcher.matches_geosite("cn", "www.old.example"));
    assert!(!matcher.matches_geosite("cn", "www.new.example"));

    // No second update or new registration: public status must retry the
    // same generation and make its rules available through the matcher.
    assert!(consumer.status().unwrap().geosite.available);
    assert!(matcher.matches_geosite("cn", "www.new.example"));
    assert!(!matcher.matches_geosite("cn", "www.old.example"));
}

#[test]
fn status_recovers_a_cancelled_reload_without_a_new_disk_generation() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let path = root.path().join(super::super::GEOSITE_FILE_NAME);
    fs::write(&path, site_file("cn", "old.example")).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let matcher = registration.matcher();
    let old = matcher.snapshot();
    fs::write(path, site_file("cn", "new.example")).unwrap();
    let cancellation = CancellationToken::new();
    let worker_manager = manager.clone();
    let worker_token = cancellation.clone();
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(worker_manager.reload_with_cancellation(&worker_token))
            .unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while matcher.geosite_available("cn") && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!matcher.geosite_available("cn"));
    cancellation.cancel();
    assert!(matches!(
        receive.recv_timeout(Duration::from_secs(1)).unwrap(),
        Err(GeoDataManagerError::Cancelled)
    ));
    worker.join().unwrap();
    drop(old);
    assert!(manager.status().unwrap().geosite.available);
    assert!(matcher.matches_geosite("cn", "www.new.example"));
}

#[test]
fn preexisting_asset_is_available_and_due_when_state_is_missing() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    fs::write(
        manager.store_dir().join(super::super::GEOSITE_FILE_NAME),
        site_file("cn", "example.cn"),
    )
    .unwrap();
    let _registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();

    let status = manager.status().unwrap();
    assert!(status.geosite.required);
    assert!(status.geosite.available);
    assert_eq!(status.geosite.last_success, None);
    assert_eq!(status.geosite.next_check, None);
    assert_eq!(
        manager.due_resources(SystemTime::now()).unwrap(),
        [GeoDataKind::GeoSite]
    );
}

#[test]
fn invalid_scheduling_state_does_not_block_manager_initialization() {
    let root = tempdir().unwrap();
    fs::write(root.path().join(STATE_FILE), b"{not-json").unwrap();

    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let status = manager.status().unwrap();
    assert!(!status.geosite.available);
    assert!(!status.geoip.available);
    let persisted: serde_json::Value =
        serde_json::from_slice(&fs::read(root.path().join(STATE_FILE)).unwrap()).unwrap();
    assert_eq!(persisted["version"], STATE_VERSION);
}

#[test]
fn status_recovers_an_interrupted_cross_process_update() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let mut state = read_state(root.path()).unwrap();
    state.geosite.updating = true;
    persist_state(root.path(), &state).unwrap();

    let status = manager.status().unwrap();
    assert!(!status.geosite.updating);
    assert!(
        status
            .geosite
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("interrupted"))
    );
}

#[test]
fn update_is_cross_process_locked_validated_and_atomically_committed() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let peer = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let registration = manager
        .register_with_interval(
            requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]),
            Duration::from_secs(6 * 3600),
        )
        .unwrap();
    let matcher = registration.matcher();

    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    assert!(manager.status().unwrap().geosite.updating);
    assert!(matches!(
        peer.begin_update(GeoDataKind::GeoIp),
        Err(GeoDataManagerError::UpdateBusy)
    ));
    let candidate = site_file("cn", "updated.example");
    let (hash, size) = stage_candidate(&update, &candidate);
    let reload = update
        .commit(Some("\"v1\"".to_owned()), hash, size)
        .unwrap();
    assert!(reload.active_registration);
    assert!(reload.geosite_available);
    assert!(matcher.matches_geosite("cn", "www.updated.example"));

    let status = manager.status().unwrap();
    assert!(status.geosite.available);
    assert!(!status.geosite.updating);
    assert_eq!(status.geosite.etag.as_deref(), Some("\"v1\""));
    assert_eq!(status.geosite.hash.as_deref().map(str::len), Some(64));
    assert!(status.geosite.last_success.is_some());
    assert_eq!(
        status.geosite.next_check.unwrap() - status.geosite.last_success.unwrap(),
        6 * 3600
    );
    assert!(manager.due_resources(SystemTime::now()).unwrap().is_empty());
    let peer_status = peer.status().unwrap();
    assert!(peer_status.geosite.available);
    assert_eq!(peer_status.geosite.etag.as_deref(), Some("\"v1\""));
}

#[test]
fn update_drains_existing_readers_before_rebuilding_both_kinds() {
    let root = tempdir().unwrap();
    fs::write(
        root.path().join(super::super::GEOSITE_FILE_NAME),
        site_file("cn", "old.example"),
    )
    .unwrap();
    fs::write(
        root.path().join(super::super::GEOIP_FILE_NAME),
        ip_file("private", [10, 0, 0, 0], 8),
    )
    .unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let registration = manager
        .register(requirements(&[
            rule(RuleKind::GeoSite("cn".to_owned())),
            rule(RuleKind::GeoIp("private".to_owned())),
        ]))
        .unwrap();
    let matcher = registration.matcher();
    let old_snapshot = matcher.snapshot();
    let old_weak = Arc::downgrade(&old_snapshot);

    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    let (hash, size) = stage_candidate(&update, &site_file("cn", "new.example"));
    // Poll across the handoff from the durable state to the live snapshot.
    let observer = manager.clone();
    let (phase_tx, phases) = std::sync::mpsc::channel();
    let poll = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut previous = None;
        while Instant::now() < deadline {
            let status = observer.status().unwrap().geosite;
            let Some(progress) = status.progress else {
                break;
            };
            if previous != Some(progress.phase) {
                phase_tx.send(progress.phase).unwrap();
                previous = Some(progress.phase);
            }
            if progress.phase == GeoDownloadPhase::Saving {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    assert_eq!(
        phases.recv_timeout(Duration::from_secs(1)).unwrap(),
        GeoDownloadPhase::Downloading
    );
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || send.send(update.commit(None, hash, size)).unwrap());
    let deadline = Instant::now() + Duration::from_secs(1);
    while matcher.geosite_available("cn") && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!matcher.geosite_available("cn"));
    let address = Ipv4Addr::new(10, 0, 0, 1).into();
    assert!(!matcher.geoip_available("private"));
    assert!(receive.try_recv().is_err());
    assert!(old_snapshot.matches_geosite("cn", "www.old.example"));
    assert!(!old_snapshot.matches_geosite("cn", "www.new.example"));
    assert!(old_snapshot.matches_geoip("private", address));

    // Hold the final publication after releasing the reader so even a
    // fast filesystem exposes the saving phase to a concurrent observer.
    let publication = lock(&manager.state);
    let verifying = phases.recv_timeout(Duration::from_secs(1));
    drop(old_snapshot);
    let saving = phases.recv_timeout(Duration::from_secs(1));
    drop(publication);
    poll.join().unwrap();
    assert_eq!(verifying.unwrap(), GeoDownloadPhase::Verifying);
    assert_eq!(saving.unwrap(), GeoDownloadPhase::Saving);
    let report = receive
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    worker.join().unwrap();
    assert!(old_weak.upgrade().is_none());
    assert!(report.geosite_available && report.geoip_available);
    assert!(matcher.matches_geosite("cn", "www.new.example"));
    assert!(!matcher.matches_geosite("cn", "www.old.example"));
    assert!(matcher.matches_geoip("private", address));
}

#[test]
fn cancelled_update_drain_never_publishes_and_304_recovers_local_assets() {
    let root = tempdir().unwrap();
    let path = root.path().join(super::super::GEOSITE_FILE_NAME);
    let original = site_file("cn", "old.example");
    fs::write(&path, &original).unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let matcher = registration.matcher();
    let old = matcher.snapshot();
    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    let (hash, size) = stage_candidate(&update, &site_file("cn", "new.example"));
    let cancellation = CancellationToken::new();
    let worker_token = cancellation.clone();
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(update.commit_with_cancellation(None, hash, size, &worker_token))
            .unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while matcher.geosite_available("cn") && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(!matcher.geosite_available("cn"));
    cancellation.cancel();
    assert!(matches!(
        receive.recv_timeout(Duration::from_secs(1)).unwrap(),
        Err(GeoDataManagerError::Cancelled)
    ));
    worker.join().unwrap();
    drop(old);
    assert!(!matcher.geosite_available("cn"));
    assert_eq!(fs::read(path).unwrap(), original);

    // A 304 can recover a valid local asset even if a previous load was
    // interrupted; it must not merely advance next_check while empty.
    manager
        .begin_update(GeoDataKind::GeoSite)
        .unwrap()
        .not_modified(None)
        .unwrap();
    assert!(matcher.matches_geosite("cn", "www.old.example"));
    assert!(!matcher.matches_geosite("cn", "www.new.example"));
}

#[test]
fn same_source_peer_skips_download_after_the_cross_process_winner_commits() {
    let root = tempdir().unwrap();
    let first = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let second = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let first_registration = first
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let second_registration = second
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let first_lease = first_registration.updater_lease();
    let second_lease = second_registration.updater_lease();
    let source = "https://rules.example.test/geosite.dat";
    let geoip_source = "https://rules.example.test/geoip.dat";
    let now = SystemTime::now();

    let update = first
        .begin_update_for_active_registration(&first_lease, GeoDataKind::GeoSite, source, now)
        .unwrap()
        .expect("the first manager owns the due update");
    assert!(matches!(
        second.begin_update_for_active_registration(
            &second_lease,
            GeoDataKind::GeoSite,
            source,
            now,
        ),
        Err(GeoDataManagerError::UpdateBusy)
    ));

    let candidate = site_file("cn", "winner.example");
    let (hash, size) = stage_candidate(&update, &candidate);
    update
        .commit(Some("\"winner\"".to_owned()), hash, size)
        .unwrap();

    assert!(
        second
            .begin_update_for_active_registration(&second_lease, GeoDataKind::GeoSite, source, now,)
            .unwrap()
            .is_none(),
        "the peer must observe the durable next-check state instead of downloading again"
    );
    assert!(
        second_registration
            .matcher()
            .matches_geosite("cn", "www.winner.example")
    );
    assert!(
        second
            .due_resources_for_active_registration(
                &second_lease,
                [
                    (GeoDataKind::GeoSite, source),
                    (GeoDataKind::GeoIp, geoip_source),
                ],
                now,
            )
            .unwrap()
            .is_empty()
    );
}

#[test]
fn not_modified_preserves_asset_metadata_and_advances_next_check() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let _registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();

    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    assert!(!update.temporary_path().exists());
    let candidate = site_file("cn", "example.cn");
    let (hash, size) = stage_candidate(&update, &candidate);
    update
        .commit(Some("\"v1\"".to_owned()), hash, size)
        .unwrap();
    let before = manager.status().unwrap().geosite;

    let check = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    assert!(!check.temporary_path().exists());
    check.not_modified(None).unwrap();
    let after = manager.status().unwrap().geosite;

    assert!(after.available);
    assert!(!after.updating);
    assert_eq!(after.last_success, before.last_success);
    assert_eq!(after.etag, before.etag);
    assert_eq!(after.hash, before.hash);
    assert!(after.next_check > Some(unix_seconds(SystemTime::now())));
}

#[test]
fn status_hot_reloads_an_update_committed_by_another_manager() {
    let root = tempdir().unwrap();
    let updater = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let consumer = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let registration = consumer
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    let matcher = registration.matcher();
    assert!(!matcher.geosite_available("cn"));

    let update = updater.begin_update(GeoDataKind::GeoSite).unwrap();
    let candidate = site_file("cn", "example.cn");
    let (hash, size) = stage_candidate(&update, &candidate);
    update.commit(None, hash, size).unwrap();

    assert!(consumer.status().unwrap().geosite.available);
    assert!(matcher.geosite_available("cn"));
    assert!(matcher.matches_geosite("cn", "www.example.cn"));
}

#[test]
fn external_update_skips_missing_code_until_a_compatible_asset_arrives() {
    let root = tempdir().unwrap();
    let mut initial = site_file("a", "a.example");
    initial.extend(site_file("b", "old-b.example"));
    fs::write(root.path().join(super::super::GEOSITE_FILE_NAME), initial).unwrap();

    let updater = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let _updater_registration = updater
        .register(requirements(&[rule(RuleKind::GeoSite("a".to_owned()))]))
        .unwrap();
    let consumer = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let consumer_registration = consumer
        .register(requirements(&[rule(RuleKind::GeoSite("b".to_owned()))]))
        .unwrap();
    let matcher = consumer_registration.matcher();
    assert!(matcher.matches_geosite("b", "www.old-b.example"));

    let update = updater.begin_update(GeoDataKind::GeoSite).unwrap();
    let only_a = site_file("a", "new-a.example");
    let (hash, size) = stage_candidate(&update, &only_a);
    update.commit(None, hash, size).unwrap();

    let status = consumer.status().unwrap();
    assert!(!status.geosite.available);
    assert!(!matcher.geosite_available("b"));
    assert!(!matcher.matches_geosite("b", "www.old-b.example"));

    let update = updater.begin_update(GeoDataKind::GeoSite).unwrap();
    let mut compatible = site_file("a", "newer-a.example");
    compatible.extend(site_file("b", "new-b.example"));
    let (hash, size) = stage_candidate(&update, &compatible);
    update.commit(None, hash, size).unwrap();

    let status = consumer.status().unwrap();
    assert!(status.geosite.available);
    assert!(!matcher.matches_geosite("b", "www.old-b.example"));
    assert!(matcher.matches_geosite("b", "www.new-b.example"));
}

#[test]
fn invalid_candidate_preserves_old_resource_and_records_error() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let path = manager.store_dir().join(super::super::GEOSITE_FILE_NAME);
    fs::write(&path, site_file("cn", "old.example")).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();

    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    let (hash, size) = stage_candidate(&update, b"not protobuf");
    assert!(matches!(
        update.commit(None, hash, size),
        Err(GeoDataManagerError::Validation(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), site_file("cn", "old.example"));
    assert!(
        registration
            .matcher()
            .matches_geosite("cn", "www.old.example")
    );
    let status = manager.status().unwrap();
    assert!(!status.geosite.updating);
    assert!(status.geosite.last_error.is_some());
}

#[test]
fn manager_rejects_a_second_registration_until_the_active_one_is_dropped() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoIp("private".to_owned()))]))
        .unwrap();
    assert!(manager.status().unwrap().geoip.required);
    assert!(matches!(
        manager.register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))])),
        Err(GeoDataManagerError::RegistrationActive)
    ));

    drop(registration);
    assert!(!manager.status().unwrap().geoip.required);
    let replacement = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    assert!(manager.status().unwrap().geosite.required);
    drop(replacement);
}

#[test]
fn cancelled_requirement_change_restores_the_old_matcher_and_registration() {
    let root = tempdir().unwrap();
    fs::write(
        root.path().join(super::super::GEOSITE_FILE_NAME),
        site_file("a", "a.example"),
    )
    .unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3600)).unwrap();
    let original = requirements(&[rule(RuleKind::GeoSite("a".into()))]);
    let registration = manager.register(original.clone()).unwrap();
    let matcher = registration.matcher();
    let reader = matcher.snapshot();
    assert!(reader.matches_geosite("a", "www.a.example"));
    let lease = registration.updater_lease();
    let cancel = CancellationToken::new();
    let worker_manager = manager.clone();
    let worker_cancel = cancel.clone();
    let worker = std::thread::spawn(move || {
        worker_manager.replace_requirements(
            &lease,
            requirements(&[rule(RuleKind::GeoSite("b".into()))]),
            &worker_cancel,
        )
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while matcher.geosite_available("a") {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    cancel.cancel();
    assert!(worker.join().unwrap().is_err());
    assert!(matcher.matches_geosite("a", "www.a.example"));
    assert_eq!(
        lock(&manager.registration).as_ref().unwrap().requirements,
        original
    );
    assert!(!lock(&manager.registration).as_ref().unwrap().reload_pending);
    drop(reader);
}

#[test]
fn explicit_refresh_keeps_source_validators_but_bypasses_only_the_schedule() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3600)).unwrap();
    let source = "https://assets.example.test/geosite.dat";
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("a".into()))]))
        .unwrap();
    let lease = registration.updater_lease();
    let update = manager
        .begin_update_for_active_registration(
            &lease,
            GeoDataKind::GeoSite,
            source,
            SystemTime::now(),
        )
        .unwrap()
        .unwrap();
    let (hash, size) = stage_candidate(&update, &site_file("a", "a.example"));
    update
        .commit(Some("\"same-source\"".into()), hash, size)
        .unwrap();
    assert!(
        manager
            .begin_update_for_active_registration(
                &lease,
                GeoDataKind::GeoSite,
                source,
                SystemTime::now()
            )
            .unwrap()
            .is_none()
    );
    let cancel = CancellationToken::new();
    let forced = manager
        .force_update_for_active_registration_with_cancellation(
            &lease,
            GeoDataKind::GeoSite,
            source,
            &cancel,
        )
        .unwrap()
        .unwrap();
    assert_eq!(forced.request_etag(), Some("\"same-source\""));
    forced.not_modified(Some("\"same-source\"".into())).unwrap();
    assert!(
        manager
            .force_update_for_active_registration_with_cancellation(
                &lease,
                GeoDataKind::GeoIp,
                source,
                &cancel
            )
            .unwrap()
            .is_none()
    );
    cancel.cancel();
    assert!(
        manager
            .force_update_for_active_registration_with_cancellation(
                &lease,
                GeoDataKind::GeoSite,
                source,
                &cancel
            )
            .is_err()
    );
}

#[test]
fn due_and_etag_are_bound_to_the_active_registration_and_source() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let source_a = "https://a.example.test/geosite.dat";
    let source_b = "https://b.example.test/geosite.dat";
    let geoip_source = "https://a.example.test/geoip.dat";
    let now = SystemTime::now();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("a".to_owned()))]))
        .unwrap();
    let lease = registration.updater_lease();

    let update = manager
        .begin_update_for_active_registration(&lease, GeoDataKind::GeoSite, source_a, now)
        .unwrap()
        .expect("first source check is due");
    assert_eq!(update.request_etag(), None);
    let candidate = site_file("a", "a.example");
    let (hash, size) = stage_candidate(&update, &candidate);
    update
        .commit(Some("\"source-a\"".to_owned()), hash, size)
        .unwrap();

    assert!(registration.initial_report().geosite.required);
    assert!(
        manager
            .due_resources_for_active_registration(
                &lease,
                [
                    (GeoDataKind::GeoSite, source_a),
                    (GeoDataKind::GeoIp, geoip_source),
                ],
                now,
            )
            .unwrap()
            .is_empty(),
        "the current source is not due again before its interval"
    );
    assert_eq!(
        manager
            .due_resources_for_active_registration(
                &lease,
                [
                    (GeoDataKind::GeoSite, source_b),
                    (GeoDataKind::GeoIp, geoip_source),
                ],
                now,
            )
            .unwrap(),
        [GeoDataKind::GeoSite],
        "a source change is immediately due"
    );

    let future = now + Duration::from_secs(7_200);
    let same_source = manager
        .begin_update_for_active_registration(&lease, GeoDataKind::GeoSite, source_a, future)
        .unwrap()
        .expect("same source is due after its interval");
    assert_eq!(same_source.request_etag(), Some("\"source-a\""));
    same_source.fail("test cleanup").unwrap();

    let asset_path = manager.store_dir().join(super::super::GEOSITE_FILE_NAME);
    fs::remove_file(&asset_path).unwrap();
    let missing_asset = manager
        .begin_update_for_active_registration(&lease, GeoDataKind::GeoSite, source_a, future)
        .unwrap()
        .expect("missing asset remains due");
    assert_eq!(
        missing_asset.request_etag(),
        None,
        "a missing asset must not receive a 304 through a stale ETag"
    );
    missing_asset.fail("test cleanup").unwrap();

    fs::write(&asset_path, b"damaged").unwrap();
    let damaged_asset = manager
        .begin_update_for_active_registration(&lease, GeoDataKind::GeoSite, source_a, future)
        .unwrap()
        .expect("damaged asset remains due");
    assert_eq!(
        damaged_asset.request_etag(),
        None,
        "a damaged asset must not receive a 304 through a stale ETag"
    );
    damaged_asset.fail("test cleanup").unwrap();

    let changed_source = manager
        .begin_update_for_active_registration(&lease, GeoDataKind::GeoSite, source_b, now)
        .unwrap()
        .expect("changed source remains immediately due");
    assert_eq!(
        changed_source.request_etag(),
        None,
        "an ETag from a different source must never be reused"
    );
    changed_source.fail("test cleanup").unwrap();
}

#[test]
fn source_bound_commit_validates_the_active_registration() {
    let root = tempdir().unwrap();
    let initial = site_file("a", "old-a.example");
    fs::write(root.path().join(super::super::GEOSITE_FILE_NAME), initial).unwrap();
    fs::write(
        root.path().join(super::super::GEOIP_FILE_NAME),
        ip_file("private", [10, 0, 0, 0], 8),
    )
    .unwrap();

    let manager = GeoDataManager::open(root.path(), Duration::from_secs(3_600)).unwrap();
    let registration = manager
        .register(requirements(&[
            rule(RuleKind::GeoSite("a".to_owned())),
            rule(RuleKind::GeoIp("private".to_owned())),
        ]))
        .unwrap();
    let lease = registration.updater_lease();
    let matcher = registration.matcher();
    assert!(matcher.matches_geosite("a", "www.old-a.example"));

    let update = manager
        .begin_update_for_active_registration(
            &lease,
            GeoDataKind::GeoSite,
            "https://a.example.test/geosite.dat",
            SystemTime::now(),
        )
        .unwrap()
        .expect("owner source is initially due");
    let only_a = site_file("a", "new-a.example");
    let (hash, size) = stage_candidate(&update, &only_a);
    update.commit(None, hash, size).unwrap();

    assert!(!matcher.matches_geosite("a", "www.old-a.example"));
    assert!(matcher.matches_geosite("a", "www.new-a.example"));

    let incompatible = manager
        .begin_update_for_active_registration(
            &lease,
            GeoDataKind::GeoSite,
            "https://b.example.test/geosite.dat",
            SystemTime::now(),
        )
        .unwrap()
        .expect("a source change is immediately due");
    let only_b = site_file("b", "new-b.example");
    let (hash, size) = stage_candidate(&incompatible, &only_b);
    assert!(matches!(
        incompatible.commit(None, hash, size),
        Err(GeoDataManagerError::Validation(_))
    ));
    assert!(!matcher.geosite_available("a"));
    assert!(matcher.matches_geoip("private", Ipv4Addr::new(10, 0, 0, 1).into()));
    assert_eq!(
        fs::read(root.path().join(super::super::GEOSITE_FILE_NAME)).unwrap(),
        only_a
    );
    assert!(
        manager
            .due_resources_for_active_registration(
                &lease,
                [
                    (GeoDataKind::GeoSite, "https://a.example.test/geosite.dat"),
                    (GeoDataKind::GeoIp, "https://a.example.test/geoip.dat")
                ],
                SystemTime::now(),
            )
            .unwrap()
            .contains(&GeoDataKind::GeoSite)
    );
}

#[test]
fn stale_update_lease_cannot_replace_the_new_registration_or_asset() {
    let root = tempdir().unwrap();
    let mut initial = site_file("a", "old-a.example");
    initial.extend(site_file("b", "old-b.example"));
    let path = root.path().join(super::super::GEOSITE_FILE_NAME);
    fs::write(&path, &initial).unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("a".to_owned()))]))
        .unwrap();
    let update = manager
        .begin_update_for_active_registration(
            &registration.updater_lease(),
            GeoDataKind::GeoSite,
            "https://assets.example.test/geosite.dat",
            SystemTime::now(),
        )
        .unwrap()
        .unwrap();
    let (hash, size) = stage_candidate(&update, &site_file("a", "new-a.example"));
    drop(registration);
    let replacement = manager
        .register(requirements(&[rule(RuleKind::GeoSite("b".to_owned()))]))
        .unwrap();

    assert!(matches!(
        update.commit(None, hash, size),
        Err(GeoDataManagerError::Validation(_))
    ));
    assert!(
        replacement
            .matcher()
            .matches_geosite("b", "www.old-b.example")
    );
    assert_eq!(fs::read(path).unwrap(), initial);
    assert!(manager.status().unwrap().geosite.required);
}

#[test]
fn empty_registration_stays_inside_zero_allocation_snapshot() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let registration = manager
        .register(GeoRequirements::collect(&[], &[]).unwrap())
        .unwrap();
    assert_eq!(registration.initial_report().allocation_capacity, 0);
    assert_eq!(registration.initial_report().peak_allocation_capacity, 0);
}

#[test]
fn update_session_exposes_live_download_progress_and_clears_on_completion() {
    let root = tempdir().unwrap();
    let manager = GeoDataManager::open(root.path(), Duration::from_secs(60)).unwrap();
    let _registration = manager
        .register(requirements(&[rule(RuleKind::GeoSite("cn".to_owned()))]))
        .unwrap();
    assert!(manager.status().unwrap().geosite.progress.is_none());
    assert!(
        manager.status().unwrap().to_json()["geosite"]
            .get("progress")
            .is_none()
    );

    let update = manager.begin_update(GeoDataKind::GeoSite).unwrap();
    let transfer = update.transfer_progress();
    transfer.set_total(Some(1024));
    transfer.add_downloaded(256);

    let mid = manager.status().unwrap();
    assert!(mid.geosite.updating);
    let progress = mid.geosite.progress.as_ref().unwrap();
    assert_eq!(progress.phase, GeoDownloadPhase::Downloading);
    assert_eq!(progress.downloaded_bytes, 256);
    assert_eq!(progress.total_bytes, Some(1024));
    let json = mid.to_json();
    assert_eq!(json["geosite"]["progress"]["phase"], "downloading");
    assert_eq!(json["geosite"]["progress"]["downloadedBytes"], 256);
    assert_eq!(json["geosite"]["progress"]["totalBytes"], 1024);

    let (hash, size) = stage_candidate(&update, &site_file("cn", "example.cn"));
    update
        .commit(Some("\"v1\"".to_owned()), hash, size)
        .unwrap();

    let done = manager.status().unwrap();
    assert!(!done.geosite.updating);
    assert!(done.geosite.progress.is_none());
    assert!(done.to_json()["geosite"].get("progress").is_none());
}
