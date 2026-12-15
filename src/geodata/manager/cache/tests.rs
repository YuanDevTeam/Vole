use super::*;

const DAY: Duration = Duration::from_secs(86400);

fn seed(
    root: &Path,
    state: &mut PersistentState,
    slot: (&str, &str),
    url: &str,
    modified: SystemTime,
) -> CacheEntry {
    let entry = CacheEntry::open(root, slot, url).unwrap();
    fs::write(&entry.path, b"asset").unwrap();
    marker(&root.join(&entry.key), false)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    state.cache.entry(entry.key.clone()).or_default().available = true;
    entry
}

#[test]
fn prune_keeps_four_most_recently_used_sources_per_slot() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let now = SystemTime::now();
    let mut state = read_state(root).unwrap();
    let mut entries = Vec::new();
    for slot in SLOTS {
        for age in 1..=5 {
            let url = format!("https://geo.example/{age}");
            let entry = seed(root, &mut state, slot, &url, now - DAY * age);
            entries.push((entry.key, entry.path, age != 4));
        }
        // Reopening the oldest source must spare it without downloading again.
        drop(CacheEntry::open(root, slot, "https://geo.example/5").unwrap());
    }
    assert!(prune(root, &mut state, now));
    persist_state(root, &state).unwrap();
    let mut state = read_state(root).unwrap();
    for (key, path, kept) in entries {
        assert_eq!(path.is_file(), kept, "{key}");
        assert_eq!(state.cache.contains_key(&key), kept, "{key}");
    }
    assert!(!prune(root, &mut state, now));
}

#[test]
fn prune_expires_idle_sources_at_thirty_days_only_after_release() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut state = read_state(root).unwrap();
    let entry = seed(
        root,
        &mut state,
        SLOTS[0],
        "https://geo.example/a",
        now - DAY * 30,
    );
    let key = entry.key.clone();
    assert!(!prune(root, &mut state, now));
    assert!(entry.path.is_file());
    assert!(state.cache.contains_key(&key));
    drop(entry);
    assert!(!prune(root, &mut state, now - DAY));
    assert!(prune(root, &mut state, now));
    assert!(!root.join(&key).exists());
    assert!(!state.cache.contains_key(&key));
}

#[test]
fn prune_preserves_foreign_files_and_directories() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut state = read_state(root).unwrap();
    let slot = SLOTS[0];
    let entry = seed(root, &mut state, slot, "https://geo.example/a", UNIX_EPOCH);
    let user_file = root.join(&entry.key).join("notes.txt");
    fs::write(&user_file, b"mine").unwrap();
    drop(entry);
    let foreign = root.join(slot.0).join("manual");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join(slot.1), b"manual").unwrap();
    marker(&foreign, true)
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    let unmarked = root.join(slot.0).join("a".repeat(64));
    fs::create_dir(&unmarked).unwrap();
    fs::write(unmarked.join(slot.1), b"unmarked").unwrap();

    assert!(prune(root, &mut state, SystemTime::now()));
    assert_eq!(fs::read(user_file).unwrap(), b"mine");
    assert_eq!(fs::read(foreign.join(slot.1)).unwrap(), b"manual");
    assert_eq!(fs::read(unmarked.join(slot.1)).unwrap(), b"unmarked");
}
