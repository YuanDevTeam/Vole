// Tests only: the real Transaction::begin_shared selector and original ledger.
use super::*;

fn shared_selector_meta(length: Option<u64>, fields: &Fields) -> WireBodyMeta {
    let meta = OriginalRequestMeta::new("POST", fields);
    WireBodyMeta::new(fields, &meta, Phase::Request, None, length, false)
}

#[cfg(target_vendor = "apple")]
#[test]
#[ignore = "physical Apple map fixture only; legal mmap fallback is not a semantic failure"]
fn apple_shared_collector_mapping_path_fixture() {
    for length in [65536, 65537, MAX_BODY] {
        let budget = Budget::default();
        let control = BudgetedBytes::new_fixed_output(&budget, length).unwrap();
        assert!(
            control.is_mapped_for_test(),
            "physical map fixture unavailable"
        );
        drop(control);
        let wire = shared_selector_meta(Some(length as u64), &vec![]);
        let transaction = Transaction::begin_shared(&budget, &wire, true).unwrap();
        let raw = transaction.into_raw();
        let actual = raw.is_mapped_for_test();
        drop(raw);
        assert_eq!(budget.used(), 0);
        // Failure is meaningful only after the owner confirms mmap did
        // not legitimately fail between the control and selector calls.
        assert!(
            actual,
            "shared selector unmapped: inspect legal fallback vs old wiring"
        );
    }
}

#[test]
fn shared_unknown_sentinel_keeps_vector_and_original_limit() {
    let budget = Budget::default();
    let wire = shared_selector_meta(Some(65536), &vec![]);
    let unknown = shared_selector_meta(None, &vec![]);
    let mut transaction = Transaction::begin_shared(&budget, &unknown, true).unwrap();
    assert!(!transaction.raw.is_mapped_for_test());
    if cfg!(target_os = "android") {
        assert_eq!(budget.used(), BudgetedBytes::allocation_cost(0).unwrap());
        assert_eq!(
            transaction.reserve_collection(MAX_BODY + 1),
            Ok(MAX_BODY + 1)
        );
    }
    assert_eq!(transaction.remaining(), MAX_BODY + 1);
    let cost = BudgetedBytes::allocation_cost(MAX_BODY + 1).unwrap();
    assert_eq!(budget.used(), cost);
    assert_eq!(
        transaction.push(&vec![b'a'; MAX_BODY + 1]),
        Err(Bypass::Size)
    );
    let raw = transaction.into_raw();
    assert_eq!(raw.as_ref().len(), MAX_BODY + 1);
    assert_eq!(raw.remaining(), 0);
    assert!(!raw.is_mapped_for_test());
    drop(raw);
    let oversized = shared_selector_meta(Some(MAX_BODY as u64 + 1), &vec![]);
    assert!(matches!(
        Transaction::begin_shared(&budget, &oversized, true),
        Err(Bypass::Size)
    ));
    assert!(matches!(
        Transaction::begin_shared(&budget, &wire, false),
        Err(Bypass::ForbiddenBody)
    ));
    assert_eq!(budget.used(), 0);
}

#[test]
fn shared_growth_keeps_the_original_prefix_when_replacement_cannot_be_paid() {
    const CHUNK: usize = 16 * 1024;
    let budget = Budget::default();
    let unknown = shared_selector_meta(None, &vec![]);
    let mut transaction = Transaction::begin_shared(&budget, &unknown, true).unwrap();
    transaction.grow = true;
    transaction.raw = BudgetedBytes::new(&budget, 0).unwrap();

    assert_eq!(transaction.reserve_collection(CHUNK), Ok(CHUNK));
    let prefix = vec![b'a'; CHUNK];
    transaction.push(&prefix).unwrap();
    let amount = BudgetedBytes::allocation_cost(2 * CHUNK).unwrap();
    let blocker = budget
        .reserve(budget::WORKSPACE - budget.used() - amount + 1)
        .unwrap();
    assert_eq!(transaction.reserve_collection(CHUNK), Err(Bypass::Budget));
    assert_eq!(transaction.raw.as_ref(), prefix);
    drop(blocker);

    assert_eq!(transaction.reserve_collection(CHUNK), Ok(CHUNK));
    assert_eq!(budget.used(), amount);
    let bytes = transaction.into_raw().into_bytes();
    let sender = bytes.clone();
    drop(bytes);
    assert_eq!(sender.as_ref(), prefix);
    assert_eq!(budget.used(), amount);
    drop(sender);
    assert_eq!(budget.used(), 0);
}

#[test]
fn large_shared_finish_and_replace_keep_ledger_exact() {
    let original = vec![b'a'; 65536];
    let budget = Budget::default();
    let fields: Fields = vec![
        ("Content-Length".into(), "65536".into()),
        ("Content-Type".into(), "text/plain".into()),
    ];
    let wire = shared_selector_meta(Some(original.len() as u64), &fields);

    // Trailers bypass decoding while keeping the original collected wire buffer.
    let mut with_trailers = Transaction::begin_shared(&budget, &wire, true).unwrap();
    with_trailers.push(&original).unwrap();
    let ptr = with_trailers.raw.as_ref().as_ptr();
    let entity = with_trailers.finish_shared(true);
    assert!(!entity.changed());
    assert_eq!(entity.bypass, Some(Bypass::Trailers));
    assert_eq!(entity.wire().as_ptr(), ptr);
    assert!(entity.logical_bytes().is_none());
    let last = entity.wire().slice(65535..);
    drop(entity);
    assert_eq!(last.as_ref(), b"a");
    assert_eq!(
        budget.used(),
        BudgetedBytes::allocation_cost(65536).unwrap()
    );
    drop(last);
    assert_eq!(budget.used(), 0);

    // Clean finish followed by replace releases the original allocation and charges the replacement.
    let mut clean = Transaction::begin_shared(&budget, &wire, true).unwrap();
    clean.push(&original).unwrap();
    let mut entity = clean.finish_shared(false);
    assert!(entity.bypass.is_none());
    assert_eq!(entity.logical_bytes().unwrap().as_ref(), original.as_slice());
    let replacement = BudgetedBytes::copy(&budget, b"short").unwrap();
    entity
        .replace(replacement)
        .ok()
        .expect("same-ledger replacement");
    assert!(entity.changed());
    assert_eq!(entity.wire().as_ref(), b"short");
    assert_eq!(budget.used(), BudgetedBytes::allocation_cost(5).unwrap());
    drop(entity);
    assert_eq!(budget.used(), 0);
}
