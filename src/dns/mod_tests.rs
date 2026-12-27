use super::*;

fn response_for(name: &str, query_type: QueryType, answer_count: u16) -> Vec<u8> {
    let mut response = build_query(0x1234, name, query_type).unwrap();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    response[6..8].copy_from_slice(&answer_count.to_be_bytes());
    response
}

fn append_record(message: &mut Vec<u8>, owner: &[u8], record_type: u16, ttl: u32, data: &[u8]) {
    message.extend_from_slice(owner);
    message.extend_from_slice(&record_type.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    message.extend_from_slice(&ttl.to_be_bytes());
    message.extend_from_slice(&(data.len() as u16).to_be_bytes());
    message.extend_from_slice(data);
}

fn wire_query(id: u16, name: &str, query_type: u16) -> Vec<u8> {
    let mut query = build_query(id, name, QueryType::A).unwrap();
    let type_offset = query.len() - 4;
    query[type_offset..type_offset + 2].copy_from_slice(&query_type.to_be_bytes());
    query
}

fn opaque_response(query: &[u8], rcode: u8, truncated: bool) -> Vec<u8> {
    let query = classify_query(query).unwrap();
    let mut response = synthesize_empty_response(&query, rcode).unwrap();
    if truncated {
        let flags = u16::from_be_bytes([response[2], response[3]]) | 0x0200;
        response[2..4].copy_from_slice(&flags.to_be_bytes());
    }
    response
}

fn append_wire_record(
    message: &mut Vec<u8>,
    owner: &[u8],
    record_type: u16,
    class: u16,
    ttl: u32,
    data: &[u8],
) -> usize {
    message.extend_from_slice(owner);
    message.extend_from_slice(&record_type.to_be_bytes());
    message.extend_from_slice(&class.to_be_bytes());
    let ttl_offset = message.len();
    message.extend_from_slice(&ttl.to_be_bytes());
    message.extend_from_slice(&(data.len() as u16).to_be_bytes());
    message.extend_from_slice(data);
    ttl_offset
}

fn set_counts(message: &mut [u8], answers: u16, authority: u16, additional: u16) {
    message[6..8].copy_from_slice(&answers.to_be_bytes());
    message[8..10].copy_from_slice(&authority.to_be_bytes());
    message[10..12].copy_from_slice(&additional.to_be_bytes());
}

#[test]
fn query_builder_canonicalizes_and_parses_one_question() {
    let query = build_query(7, "WWW.Example.COM.", QueryType::Aaaa).unwrap();
    let parsed = parse_query(&query).unwrap();
    assert_eq!(parsed.id, 7);
    assert!(!parsed.is_response);
    assert!(parsed.recursion_desired);
    assert_eq!(parsed.question.name, "www.example.com");
    assert_eq!(parsed.question.query_type, QueryType::Aaaa);
    assert_eq!(parsed.answer_count, 0);
}

#[test]
fn parses_compressed_a_and_aaaa_answers() {
    let mut a_response = response_for("example.com", QueryType::A, 1);
    append_record(&mut a_response, &[0xc0, 0x0c], 1, 90, &[192, 0, 2, 1]);
    let parsed = parse_response(&a_response).unwrap();
    assert_eq!(
        parsed.answers,
        vec![DnsRecord {
            name: "example.com".to_owned(),
            ttl: 90,
            data: RecordData::A(Ipv4Addr::new(192, 0, 2, 1)),
        }]
    );

    let mut aaaa_response = response_for("example.com", QueryType::Aaaa, 1);
    let address = Ipv6Addr::LOCALHOST;
    append_record(
        &mut aaaa_response,
        &[0xc0, 0x0c],
        28,
        120,
        &address.octets(),
    );
    let parsed = parse_response(&aaaa_response).unwrap();
    assert_eq!(parsed.answers[0].data, RecordData::Aaaa(address));
}

#[test]
fn parses_cname_with_a_compressed_suffix() {
    let mut response = response_for("alias.example.com", QueryType::A, 1);
    // "example" starts after the query's one-byte `alias` length and label.
    let cname = [4, b'r', b'e', b'a', b'l', 0xc0, 0x12];
    append_record(&mut response, &[0xc0, 0x0c], TYPE_CNAME, 45, &cname);
    let parsed = parse_response(&response).unwrap();
    assert_eq!(
        parsed.answers[0],
        DnsRecord {
            name: "alias.example.com".to_owned(),
            ttl: 45,
            data: RecordData::Cname("real.example.com".to_owned()),
        }
    );
}

#[test]
fn rejects_tc_responses_without_reinterpreting_them_as_nodata() {
    let mut response = response_for("example.com", QueryType::A, 0);
    response[2..4].copy_from_slice(&0x8383_u16.to_be_bytes());
    assert_eq!(parse_response(&response), Err(DnsError::TruncatedResponse));
}

#[test]
fn rejects_malformed_records_and_oversize_messages() {
    let mut response = response_for("example.com", QueryType::A, 1);
    append_record(&mut response, &[0xc0, 0x0c], 1, 60, &[1, 2, 3]);
    assert_eq!(parse_response(&response), Err(DnsError::InvalidRecord));

    assert_eq!(
        parse_response(&vec![0; MAX_MESSAGE_SIZE + 1]),
        Err(DnsError::MessageTooLarge)
    );

    let mut too_many = response_for(
        "example.com",
        QueryType::A,
        (MAX_RESPONSE_RECORDS + 1) as u16,
    );
    for index in 0..=MAX_RESPONSE_RECORDS {
        append_record(
            &mut too_many,
            &[0xc0, 0x0c],
            1,
            60,
            &[192, 0, 2, index as u8],
        );
    }
    assert_eq!(parse_response(&too_many), Err(DnsError::TooManyAnswers));
}

#[test]
fn typed_response_scans_sixty_four_records_and_rejects_sixty_five() {
    let mut maximum = response_for("many.example", QueryType::A, MAX_RESPONSE_RECORDS as u16);
    for index in 0..MAX_RESPONSE_RECORDS {
        append_record(
            &mut maximum,
            &[0xc0, 0x0c],
            1,
            60,
            &[192, 0, index as u8, 1],
        );
    }
    let parsed = parse_response(&maximum).unwrap();
    assert_eq!(usize::from(parsed.answer_count), MAX_RESPONSE_RECORDS);
    assert_eq!(parsed.answers.len(), MAX_RESPONSE_RECORDS);

    let mut excessive = maximum;
    excessive[6..8].copy_from_slice(&((MAX_RESPONSE_RECORDS + 1) as u16).to_be_bytes());
    append_record(&mut excessive, &[0xc0, 0x0c], 1, 60, &[192, 0, 64, 1]);
    assert_eq!(parse_response(&excessive), Err(DnsError::TooManyAnswers));
}

#[test]
fn rejects_compression_loops_out_of_bounds_and_excessive_depth() {
    assert_eq!(
        decode_name(&[0xc0, 0x00], 0),
        Err(DnsError::CompressionPointerLoop)
    );
    assert_eq!(decode_name(&[0xc0, 0xff], 0), Err(DnsError::Truncated));

    let mut chain = vec![0_u8; (MAX_COMPRESSION_JUMPS + 1) * 2 + 1];
    for jump in 0..=MAX_COMPRESSION_JUMPS {
        let target = (jump + 1) * 2;
        chain[jump * 2] = 0xc0 | ((target >> 8) as u8 & 0x3f);
        chain[jump * 2 + 1] = target as u8;
    }
    assert_eq!(
        decode_name(&chain, 0),
        Err(DnsError::TooManyCompressionJumps)
    );
}

#[test]
fn rejects_multiple_questions_and_trailing_data() {
    let mut query = build_query(1, "example.com", QueryType::A).unwrap();
    query[4..6].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(parse_query(&query), Err(DnsError::InvalidQuestionCount));

    let mut query = build_query(1, "example.com", QueryType::A).unwrap();
    query.push(0);
    assert_eq!(parse_query(&query), Err(DnsError::TrailingData));
}

#[test]
fn cache_clamps_positive_and_negative_ttls() {
    let now = Instant::now();
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let mut cache = DnsCache::new();

    cache
        .insert_positive("MIN.example", QueryType::A, &[address], 1, now)
        .unwrap();
    assert!(
        cache
            .get(
                "min.example",
                QueryType::A,
                now + Duration::from_secs(MIN_TTL_SECS.into()) - Duration::from_millis(1)
            )
            .is_some()
    );
    assert_eq!(
        cache.get(
            "min.example",
            QueryType::A,
            now + Duration::from_secs(MIN_TTL_SECS.into())
        ),
        None
    );

    cache
        .insert_positive("max.example", QueryType::A, &[address], u32::MAX, now)
        .unwrap();
    assert!(
        cache
            .get(
                "max.example",
                QueryType::A,
                now + Duration::from_secs(u64::from(MAX_TTL_SECS - 1))
            )
            .is_some()
    );
    assert_eq!(
        cache.get(
            "max.example",
            QueryType::A,
            now + Duration::from_secs(MAX_TTL_SECS.into())
        ),
        None
    );

    cache
        .insert_negative("missing.example", QueryType::A, 3, now)
        .unwrap();
    assert_eq!(
        cache.get(
            "missing.example",
            QueryType::A,
            now + Duration::from_secs(NEGATIVE_TTL_SECS.into())
        ),
        None
    );
}

#[test]
fn cache_is_fixed_capacity_and_evicts_the_least_recent_entry() {
    let now = Instant::now();
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut cache = DnsCache::new();
    for index in 0..MAX_CACHE_ENTRIES {
        cache
            .insert_positive(
                &format!("host{index}.example"),
                QueryType::A,
                &[address],
                60,
                now,
            )
            .unwrap();
    }
    cache
        .insert_positive("new.example", QueryType::A, &[address], 60, now)
        .unwrap();

    assert_eq!(cache.len(), MAX_CACHE_ENTRIES);
    assert_eq!(cache.get("host0.example", QueryType::A, now), None);
    assert!(cache.get("new.example", QueryType::A, now).is_some());
}

#[test]
fn cache_uses_runtime_capacity_and_allocates_on_first_insert() {
    let now = Instant::now();
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut cache = DnsCache::with_max_entries(2);
    assert_eq!(cache.store.allocated_slots(), 0);

    for name in ["first.example", "second.example", "third.example"] {
        cache
            .insert_positive(name, QueryType::A, &[address], 60, now)
            .unwrap();
    }

    assert_eq!(cache.len(), 2);
    assert_eq!(cache.get("first.example", QueryType::A, now), None);
    assert!(cache.get("third.example", QueryType::A, now).is_some());
}

#[test]
fn cache_lru_hits_and_replacements_preserve_ttl_and_promote_entries() {
    let now = Instant::now();
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut cache = DnsCache::with_max_entries(2);
    cache
        .insert_positive("short.example", QueryType::A, &[address], 30, now)
        .unwrap();
    cache
        .insert_negative("negative.example", QueryType::Aaaa, 3, now)
        .unwrap();
    assert_eq!(
        cache.get_with_ttl(
            "SHORT.example.",
            QueryType::A,
            now + Duration::from_secs(10)
        ),
        Some((CacheValue::Positive(vec![address]), 20))
    );
    cache
        .insert_positive("long.example", QueryType::A, &[address], 3600, now)
        .unwrap();
    assert_eq!(cache.get("negative.example", QueryType::Aaaa, now), None);
    // Updating the short entry is also a use, independent of its expiry.
    cache
        .insert_negative("short.example", QueryType::A, 0, now)
        .unwrap();
    cache
        .insert_negative("other.example", QueryType::A, 3, now)
        .unwrap();
    assert_eq!(cache.get("long.example", QueryType::A, now), None);
    assert_eq!(
        cache.get("short.example", QueryType::A, now),
        Some(CacheValue::Negative { rcode: 0 })
    );
    assert_eq!(
        cache.get("short.example", QueryType::A, now + Duration::from_secs(30)),
        None
    );
    // Freed slots are reused, and clear releases all retained allocation.
    for index in 0..100 {
        cache
            .insert_negative(&format!("cycle{index}.example"), QueryType::A, 3, now)
            .unwrap();
    }
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.store.allocated_slots(), 2);
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.store.allocated_slots(), 0);
}

#[test]
fn cache_shares_typed_and_opaque_capacity_and_reclaims_opaque_bytes() {
    let now = Instant::now();
    let mut cache = DnsCache::with_max_entries(2);
    let query_wire = wire_query(1, "opaque.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 1, 0, 0);
    append_wire_record(&mut response, &[0xc0, 0x0c], 16, CLASS_IN, 60, &[]);
    let response = validate_opaque_response(&query, &response).unwrap();
    cache
        .insert_negative("typed.example", QueryType::A, 3, now)
        .unwrap();
    assert!(cache.insert_opaque(&response, now));
    assert!(cache.store.opaque_bytes() > 0);
    assert!(cache.get("typed.example", QueryType::A, now).is_some());
    cache
        .insert_negative("next.example", QueryType::A, 3, now)
        .unwrap();
    assert_eq!(cache.get_opaque(&query, now), None);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.store.opaque_bytes(), 0);
    assert!(cache.insert_opaque(&response, now));
    assert_eq!(
        cache.get_opaque(&query, now + Duration::from_secs(60)),
        None
    );
    assert_eq!(cache.store.opaque_bytes(), 0);
}

#[test]
fn cache_rejects_unbounded_or_mismatched_values() {
    let now = Instant::now();
    let mut cache = DnsCache::new();
    let oversized = vec![IpAddr::V4(Ipv4Addr::LOCALHOST); MAX_ANSWERS + 1];
    assert_eq!(
        cache.insert_positive("example.com", QueryType::A, &oversized, 60, now),
        Err(DnsError::TooManyCacheAddresses)
    );
    assert_eq!(
        cache.insert_positive(
            "example.com",
            QueryType::A,
            &[IpAddr::V6(Ipv6Addr::LOCALHOST)],
            60,
            now
        ),
        Err(DnsError::AddressFamilyMismatch)
    );
}

#[test]
fn redir_host_hints_are_ttl_bounded_and_fixed_capacity() {
    let now = Instant::now();
    let mut hints = RedirHostHints::new();
    for index in 0..MAX_REDIR_HOST_ENTRIES {
        let address = IpAddr::V6(Ipv6Addr::from(index as u128 + 1));
        hints
            .insert(address, &format!("host{index}.example"), 1, now)
            .unwrap();
    }
    let new_address = IpAddr::V6(Ipv6Addr::from(1_000_u128));
    hints.insert(new_address, "New.Example.", 1, now).unwrap();

    assert_eq!(hints.len(), MAX_REDIR_HOST_ENTRIES);
    assert_eq!(hints.get(IpAddr::V6(Ipv6Addr::from(1_u128)), now), None);
    assert_eq!(hints.get(new_address, now), Some("new.example".to_owned()));
    assert_eq!(
        hints.get(new_address, now + Duration::from_secs(MIN_TTL_SECS.into())),
        None
    );
}

#[test]
fn redir_host_hints_use_runtime_capacity_and_allocate_lazily() {
    let now = Instant::now();
    let mut hints = RedirHostHints::with_max_entries(2);
    assert_eq!(hints.entries.capacity(), 0);

    for index in 1..=3 {
        hints
            .insert(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, index)),
                &format!("host{index}.example"),
                60,
                now,
            )
            .unwrap();
    }

    assert_eq!(hints.len(), 2);
    assert_eq!(
        hints.get(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), now),
        None
    );
    assert_eq!(
        hints.get(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), now),
        Some("host3.example".to_owned())
    );
}

#[test]
fn redir_host_lookup_checks_only_the_matching_expiration() {
    let now = Instant::now();
    let first = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let second = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let replacement = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
    let mut hints = RedirHostHints::with_max_entries(2);
    hints.insert(first, "first.example", 1, now).unwrap();
    hints.insert(second, "second.example", 1, now).unwrap();

    let expired = now + Duration::from_secs(MIN_TTL_SECS.into());
    assert_eq!(hints.get(first, expired), None);
    assert_eq!(
        hints.len(),
        1,
        "lookup must not scan and retain-filter unrelated entries"
    );

    hints
        .insert(replacement, "replacement.example", 60, expired)
        .unwrap();
    assert_eq!(
        hints.len(),
        1,
        "insertion remains responsible for the full expiration sweep"
    );
    assert_eq!(
        hints.get(replacement, expired),
        Some("replacement.example".to_owned())
    );
}

#[test]
fn classifier_preserves_every_wire_qtype_and_keeps_address_types_typed() {
    for query_type in [0, 2, 5, 6, 12, 15, 16, 33, 43, 46, 48, 64, 65, 255, 65_535] {
        let query = wire_query(7, "Service.Example.", query_type);
        let classified = classify_query(&query).unwrap();
        assert_eq!(classified.id, 7);
        assert_eq!(classified.question.name, "service.example");
        assert_eq!(classified.question.query_type, query_type);
        assert_eq!(classified.question.query_class, CLASS_IN);
        assert_eq!(classified.kind, DnsQueryKind::Opaque);
        assert_eq!(parse_query(&query), Err(DnsError::UnsupportedQuestionType));
    }

    let a = classify_query(&wire_query(1, "a.example", 1)).unwrap();
    assert_eq!(a.kind, DnsQueryKind::Address(QueryType::A));
    let aaaa = classify_query(&wire_query(2, "aaaa.example", 28)).unwrap();
    assert_eq!(aaaa.kind, DnsQueryKind::Address(QueryType::Aaaa));
}

#[test]
fn classifier_accepts_one_edns_record_and_rejects_invalid_query_sections() {
    let mut edns = wire_query(1, "example.com", 16);
    edns[10..12].copy_from_slice(&1_u16.to_be_bytes());
    append_wire_record(&mut edns, &[0], TYPE_OPT, 1232, 0x0000_8000, &[]);
    let classified = classify_query(&edns).unwrap();
    assert_eq!(classified.question_wire(), &edns[DNS_HEADER_LEN..29]);

    let mut answer = wire_query(1, "example.com", 16);
    answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
    assert_eq!(classify_query(&answer), Err(DnsError::QueryContainsAnswers));

    let mut authority = wire_query(1, "example.com", 16);
    authority[8..10].copy_from_slice(&1_u16.to_be_bytes());
    assert_eq!(
        classify_query(&authority),
        Err(DnsError::QueryContainsAuthorityRecords)
    );

    let mut non_in = wire_query(1, "example.com", 16);
    let class_offset = non_in.len() - 2;
    non_in[class_offset..].copy_from_slice(&3_u16.to_be_bytes());
    assert_eq!(
        classify_query(&non_in),
        Err(DnsError::UnsupportedQuestionClass)
    );

    let mut non_opt = wire_query(1, "example.com", 16);
    non_opt[10..12].copy_from_slice(&1_u16.to_be_bytes());
    append_wire_record(&mut non_opt, &[0], 16, CLASS_IN, 0, &[]);
    assert_eq!(classify_query(&non_opt), Err(DnsError::InvalidRecord));

    let mut malformed_edns = wire_query(1, "example.com", 16);
    malformed_edns[10..12].copy_from_slice(&1_u16.to_be_bytes());
    append_wire_record(
        &mut malformed_edns,
        &[0],
        TYPE_OPT,
        1232,
        0,
        &[0, 1, 0, 2, 0],
    );
    assert_eq!(
        classify_query(&malformed_edns),
        Err(DnsError::InvalidRecord)
    );

    let mut trailing = wire_query(1, "example.com", 16);
    trailing.push(0);
    assert_eq!(classify_query(&trailing), Err(DnsError::TrailingData));
}

#[test]
fn synthetic_response_reencodes_a_question_that_points_into_edns() {
    let mut query = Vec::new();
    query.extend_from_slice(&7_u16.to_be_bytes());
    query.extend_from_slice(&0x0100_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&[0xc0, 33]); // EDNS option data starts at offset 33.
    query.extend_from_slice(&16_u16.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    let mut option = vec![0, 1, 0, 13];
    encode_name("example.com", &mut option);
    append_wire_record(&mut query, &[0], TYPE_OPT, 1232, 0, &option);

    let classified = classify_query(&query).unwrap();
    assert_eq!(classified.question.name, "example.com");
    assert_ne!(classified.question_wire()[0] & 0xc0, 0xc0);

    let response = synthesize_servfail_response(&classified);
    assert_eq!(response.len(), DNS_HEADER_LEN + 17);
    assert_eq!(&response[DNS_HEADER_LEN..], classified.question_wire());
    assert_eq!(
        validate_opaque_response(&classified, &response)
            .unwrap()
            .rcode(),
        2
    );
}

#[test]
fn opaque_response_scanner_validates_identity_counts_lengths_and_compression() {
    let query_wire = wire_query(0x1234, "example.com", 65);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 1, 1, 1);
    append_wire_record(&mut response, &[0xc0, 0x0c], 65, CLASS_IN, 120, &[1, 2]);
    append_wire_record(&mut response, &[0xc0, 0x0c], 6, CLASS_IN, 40, &[]);
    append_wire_record(&mut response, &[0], TYPE_OPT, 1232, 0x0000_8000, &[]);

    let validated = validate_opaque_response(&query, &response).unwrap();
    assert_eq!(validated.wire(), response);
    assert_eq!(
        validated.cache_policy(),
        OpaqueCachePolicy::Positive { lifetime_secs: 40 }
    );

    let mut wrong_id = response.clone();
    wrong_id[..2].copy_from_slice(&0x4321_u16.to_be_bytes());
    assert_eq!(
        validate_opaque_response(&query, &wrong_id),
        Err(DnsError::ResponseMismatch)
    );

    let mut query_flag = response.clone();
    query_flag[2] &= 0x7f;
    assert_eq!(
        validate_opaque_response(&query, &query_flag),
        Err(DnsError::NotAResponse)
    );

    let mut trailing = response.clone();
    trailing.push(0);
    assert_eq!(
        validate_opaque_response(&query, &trailing),
        Err(DnsError::TrailingData)
    );

    let mut too_many = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut too_many, (MAX_OPAQUE_RECORDS + 1) as u16, 0, 0);
    assert_eq!(
        validate_opaque_response(&query, &too_many),
        Err(DnsError::TooManyRecords)
    );

    let mut compression_loop = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut compression_loop, 1, 0, 0);
    let owner_offset = compression_loop.len();
    let pointer = [
        0xc0 | ((owner_offset >> 8) as u8 & 0x3f),
        owner_offset as u8,
    ];
    append_wire_record(&mut compression_loop, &pointer, 65, CLASS_IN, 60, &[]);
    assert_eq!(
        validate_opaque_response(&query, &compression_loop),
        Err(DnsError::CompressionPointerLoop)
    );

    let mut opt_in_answer = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut opt_in_answer, 1, 0, 0);
    append_wire_record(&mut opt_in_answer, &[0], TYPE_OPT, 1232, 0, &[]);
    assert_eq!(
        validate_opaque_response(&query, &opt_in_answer),
        Err(DnsError::InvalidRecord)
    );
}

#[test]
fn opaque_extended_rcode_is_effective_and_never_negative_cached() {
    let query_wire = wire_query(1, "badvers.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 0, 0, 1);
    append_wire_record(&mut response, &[0], TYPE_OPT, 1232, 1_u32 << 24, &[]);

    let validated = validate_opaque_response(&query, &response).unwrap();
    assert_eq!(validated.rcode(), 16); // BADVERS
    assert_eq!(validated.cache_policy(), OpaqueCachePolicy::NotCacheable);
    assert!(!OpaqueDnsCache::new().insert(&validated, Instant::now()));
}

#[test]
fn empty_responses_cover_servfail_and_reject_invalid_rcode() {
    let query_wire = wire_query(0xabcd, "txt.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let servfail = synthesize_servfail_response(&query);
    assert_eq!(
        validate_opaque_response(&query, &servfail).unwrap().rcode(),
        2
    );
    assert_eq!(&servfail[DNS_HEADER_LEN..], query.question_wire());
    assert_eq!(
        synthesize_empty_response(&query, 16),
        Err(DnsError::InvalidRcode)
    );
}

#[test]
fn typed_stale_lookup_keeps_public_getters_fresh_only_and_excludes_negative_or_zero_ttl() {
    let now = Instant::now();
    let expired = now + Duration::from_secs(30);
    let address = "192.0.2.1".parse().unwrap();
    let mut cache = DnsCache::new();
    cache
        .insert_positive("positive.test", QueryType::A, &[address], 30, now)
        .unwrap();
    assert_eq!(
        cache.lookup_with_ttl("positive.test", QueryType::A, expired, true),
        CacheLookup::Stale((CacheValue::Positive(vec![address]), 1))
    );
    assert_eq!(cache.len(), 1);
    // This stage does not enable stale answers in an existing runtime.
    assert_eq!(cache.get("positive.test", QueryType::A, expired), None);
    assert!(cache.is_empty());
    cache
        .insert_negative("negative.test", QueryType::A, RCODE_NXDOMAIN, now)
        .unwrap();
    cache
        .insert_positive("zero.test", QueryType::A, &[address], 0, now)
        .unwrap();
    for name in ["negative.test", "zero.test"] {
        assert_eq!(
            cache.lookup_with_ttl(name, QueryType::A, expired, true),
            CacheLookup::Miss
        );
    }
    assert!(cache.is_empty());
}

#[test]
fn stale_wire_lookup_restores_id_and_limits_record_ttls_without_rewriting_opt() {
    let now = Instant::now();
    let query_wire = wire_query(1, "txt.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 1, 1, 1);
    let answer_ttl =
        append_wire_record(&mut response, &[0xc0, 0x0c], 16, CLASS_IN, 30, b"\x05value");
    let authority_ttl = append_wire_record(&mut response, &[0xc0, 0x0c], 2, CLASS_IN, 60, &[0]);
    let opt_ttl = append_wire_record(&mut response, &[0], TYPE_OPT, 1232, 0, &[]);
    let validated = validate_opaque_response(&query, &response).unwrap();
    let mut cache = DnsCache::new();
    assert!(cache.insert_opaque(&validated, now));
    let hit_query = classify_query(&wire_query(2, "txt.example", 16)).unwrap();
    let CacheLookup::Stale(hit) =
        cache.lookup_wire(&hit_query, now + Duration::from_secs(30), true)
    else {
        panic!("validated positive should retain a bounded stale answer");
    };
    assert_eq!(read_u16(&hit, 0).unwrap(), 2);
    assert_eq!(read_u32(&hit, answer_ttl).unwrap(), 1);
    assert_eq!(read_u32(&hit, authority_ttl).unwrap(), 1);
    assert_eq!(read_u32(&hit, opt_ttl).unwrap(), 0);
    assert_eq!(cache.len(), 1);
    assert!(cache.store.opaque_bytes() <= MAX_OPAQUE_CACHE_BYTES);
    assert_eq!(
        cache.get_opaque(&hit_query, now + Duration::from_secs(30)),
        None
    );
    assert_eq!(cache.store.opaque_bytes(), 0);
}

#[test]
fn stale_wire_lookup_excludes_dnssec_context_and_negative_answers() {
    let now = Instant::now();
    for (name, qtype, query_flags, query_do, response_flags, record_type, response_do, rcode) in [
        ("plain", 16, 0x0100, false, 0, 16, false, RCODE_NOERROR),
        ("query-do", 16, 0x0100, true, 0, 16, false, RCODE_NOERROR),
        ("query-cd", 16, 0x0110, false, 0, 16, false, RCODE_NOERROR),
        (
            "answer-ad",
            16,
            0x0100,
            false,
            0x0020,
            16,
            false,
            RCODE_NOERROR,
        ),
        ("answer-do", 16, 0x0100, false, 0, 16, true, RCODE_NOERROR),
        ("signature", 16, 0x0100, false, 0, 46, false, RCODE_NOERROR),
        ("dnskey", 48, 0x0100, false, 0, 48, false, RCODE_NOERROR),
        ("negative", 16, 0x0100, false, 0, 16, false, RCODE_NXDOMAIN),
    ] {
        let mut wire = wire_query(1, &format!("{name}.test"), qtype);
        wire[2..4].copy_from_slice(&u16::to_be_bytes(query_flags));
        if query_do {
            wire[10..12].copy_from_slice(&1_u16.to_be_bytes());
            append_wire_record(&mut wire, &[0], TYPE_OPT, 1232, 0x8000, &[]);
        }
        let query = classify_query(&wire).unwrap();
        let mut response = opaque_response(&wire, rcode, false);
        let flags = read_u16(&response, 2).unwrap() | response_flags;
        response[2..4].copy_from_slice(&flags.to_be_bytes());
        set_counts(&mut response, 1, 0, u16::from(response_do));
        append_wire_record(
            &mut response,
            &[0xc0, 0x0c],
            record_type,
            CLASS_IN,
            30,
            b"\x05value",
        );
        if response_do {
            append_wire_record(&mut response, &[0], TYPE_OPT, 1232, 0x8000, &[]);
        }
        let validated = validate_opaque_response(&query, &response).unwrap();
        let mut cache = DnsCache::new();
        assert!(cache.insert_opaque(&validated, now));
        assert!(
            matches!(cache.lookup_wire(&query, now, true), CacheLookup::Fresh(_)),
            "{name}"
        );
        assert_eq!(
            matches!(
                cache.lookup_wire(&query, now + Duration::from_secs(30), true),
                CacheLookup::Stale(_)
            ),
            name == "plain",
            "{name}"
        );
    }
}

#[test]
fn opaque_cache_rewrites_id_and_all_non_opt_ttls() {
    let now = Instant::now();
    let query_wire = wire_query(0x1111, "txt.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 1, 1, 1);
    let answer_ttl =
        append_wire_record(&mut response, &[0xc0, 0x0c], 16, CLASS_IN, 120, b"payload");
    let authority_ttl = append_wire_record(&mut response, &[0xc0, 0x0c], 6, CLASS_IN, 45, &[]);
    let opt_ttl = append_wire_record(&mut response, &[0], TYPE_OPT, 1232, 0x0000_8000, &[]);
    let validated = validate_opaque_response(&query, &response).unwrap();
    assert_eq!(
        validated.cache_policy(),
        OpaqueCachePolicy::Positive { lifetime_secs: 45 }
    );

    let mut cache = OpaqueDnsCache::new();
    assert!(cache.insert(&validated, now));
    assert_eq!(cache.len(), 1);
    assert!(cache.retained_bytes() >= response.len());
    assert!(cache.retained_bytes() <= MAX_OPAQUE_CACHE_BYTES);

    let hit_query = classify_query(&wire_query(0x2222, "txt.example", 16)).unwrap();
    let hit = cache
        .get(&hit_query, now + Duration::from_secs(10))
        .unwrap();
    assert_eq!(read_u16(&hit, 0).unwrap(), 0x2222);
    assert_eq!(read_u32(&hit, answer_ttl).unwrap(), 35);
    assert_eq!(read_u32(&hit, authority_ttl).unwrap(), 35);
    assert_eq!(read_u32(&hit, opt_ttl).unwrap(), 0x0000_8000);
    assert_eq!(cache.get(&hit_query, now + Duration::from_secs(45)), None);
    assert_eq!(cache.retained_bytes(), 0);
}

#[test]
fn opaque_cache_key_covers_flags_and_complete_edns_semantics() {
    let now = Instant::now();
    let query_wire = wire_query(1, "variant.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 1, 0, 0);
    append_wire_record(&mut response, &[0xc0, 0x0c], 16, CLASS_IN, 60, b"value");
    // A cache hit must restore the current request's RD even if an upstream
    // failed to echo it.
    response[2] &= !0x01;
    let validated = validate_opaque_response(&query, &response).unwrap();
    let mut cache = OpaqueDnsCache::new();
    assert!(cache.insert(&validated, now));

    let same_semantics = classify_query(&wire_query(2, "variant.example", 16)).unwrap();
    let hit = cache.get(&same_semantics, now).unwrap();
    assert_ne!(read_u16(&hit, 2).unwrap() & 0x0100, 0);

    let mut no_rd_wire = wire_query(3, "variant.example", 16);
    no_rd_wire[2..4].copy_from_slice(&0_u16.to_be_bytes());
    let no_rd = classify_query(&no_rd_wire).unwrap();
    assert_eq!(cache.get(&no_rd, now), None);

    let mut checking_disabled_wire = wire_query(4, "variant.example", 16);
    checking_disabled_wire[2..4].copy_from_slice(&0x0110_u16.to_be_bytes());
    let checking_disabled = classify_query(&checking_disabled_wire).unwrap();
    assert_eq!(cache.get(&checking_disabled, now), None);

    let mut edns_wire = wire_query(5, "variant.example", 16);
    edns_wire[10..12].copy_from_slice(&1_u16.to_be_bytes());
    append_wire_record(&mut edns_wire, &[0], TYPE_OPT, 1232, 0x0000_8000, &[]);
    let edns = classify_query(&edns_wire).unwrap();
    assert_eq!(cache.get(&edns, now), None);
}

#[test]
fn opaque_cache_applies_fixed_negative_lifetime_and_rejects_uncacheable() {
    let now = Instant::now();
    let query_wire = wire_query(1, "missing.example", 16);
    let query = classify_query(&query_wire).unwrap();

    let mut nxdomain = opaque_response(&query_wire, RCODE_NXDOMAIN, false);
    set_counts(&mut nxdomain, 0, 1, 0);
    let soa_ttl = append_wire_record(&mut nxdomain, &[0xc0, 0x0c], 6, CLASS_IN, 300, &[]);
    let validated = validate_opaque_response(&query, &nxdomain).unwrap();
    assert_eq!(
        validated.cache_policy(),
        OpaqueCachePolicy::Negative {
            lifetime_secs: NEGATIVE_TTL_SECS
        }
    );
    let mut cache = OpaqueDnsCache::new();
    assert!(cache.insert(&validated, now));
    let hit = cache.get(&query, now + Duration::from_secs(10)).unwrap();
    assert_eq!(read_u32(&hit, soa_ttl).unwrap(), 20);

    let nodata_wire = wire_query(2, "empty.example", 16);
    let nodata_query = classify_query(&nodata_wire).unwrap();
    let nodata = opaque_response(&nodata_wire, RCODE_NOERROR, false);
    let nodata = validate_opaque_response(&nodata_query, &nodata).unwrap();
    assert_eq!(nodata.cache_policy(), OpaqueCachePolicy::NotCacheable);
    assert!(!cache.insert(&nodata, now));

    let mut referral = opaque_response(&nodata_wire, RCODE_NOERROR, false);
    set_counts(&mut referral, 0, 1, 0);
    append_wire_record(&mut referral, &[0xc0, 0x0c], 2, CLASS_IN, 300, &[0]);
    let referral = validate_opaque_response(&nodata_query, &referral).unwrap();
    assert_eq!(referral.cache_policy(), OpaqueCachePolicy::NotCacheable);
    assert!(!cache.insert(&referral, now));

    let mut confirmed_nodata = opaque_response(&nodata_wire, RCODE_NOERROR, false);
    set_counts(&mut confirmed_nodata, 0, 1, 0);
    append_wire_record(&mut confirmed_nodata, &[0xc0, 0x0c], 6, CLASS_IN, 300, &[]);
    let confirmed_nodata = validate_opaque_response(&nodata_query, &confirmed_nodata).unwrap();
    assert_eq!(
        confirmed_nodata.cache_policy(),
        OpaqueCachePolicy::Negative {
            lifetime_secs: NEGATIVE_TTL_SECS
        }
    );
    assert!(cache.insert(&confirmed_nodata, now));

    let mut zero_ttl = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut zero_ttl, 1, 0, 0);
    append_wire_record(&mut zero_ttl, &[0xc0, 0x0c], 16, CLASS_IN, 0, &[]);
    let zero_ttl = validate_opaque_response(&query, &zero_ttl).unwrap();
    assert_eq!(zero_ttl.cache_policy(), OpaqueCachePolicy::NotCacheable);
    assert!(!cache.insert(&zero_ttl, now));

    let servfail = opaque_response(&query_wire, 2, false);
    let servfail = validate_opaque_response(&query, &servfail).unwrap();
    assert_eq!(servfail.cache_policy(), OpaqueCachePolicy::NotCacheable);
    assert!(!cache.insert(&servfail, now));

    let truncated = opaque_response(&query_wire, RCODE_NOERROR, true);
    assert_eq!(
        validate_opaque_response(&query, &truncated),
        Err(DnsError::TruncatedResponse)
    );
}

#[test]
fn opaque_cache_is_bounded_and_evicts_the_least_recent_entry() {
    let now = Instant::now();
    let mut cache = OpaqueDnsCache::new();
    for index in 0..MAX_OPAQUE_CACHE_ENTRIES {
        let query_wire = wire_query(index as u16, &format!("host{index}.example"), 16);
        let query = classify_query(&query_wire).unwrap();
        let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
        set_counts(&mut response, 1, 0, 0);
        append_wire_record(
            &mut response,
            &[0xc0, 0x0c],
            16,
            CLASS_IN,
            if index == 0 { 30 } else { 60 },
            &[],
        );
        let response = validate_opaque_response(&query, &response).unwrap();
        assert!(cache.insert(&response, now));
    }
    let first_query = classify_query(&wire_query(0, "host0.example", 16)).unwrap();
    assert!(cache.get(&first_query, now).is_some());
    let new_wire = wire_query(999, "new.example", 16);
    let new_query = classify_query(&new_wire).unwrap();
    let mut new_response = opaque_response(&new_wire, RCODE_NOERROR, false);
    set_counts(&mut new_response, 1, 0, 0);
    append_wire_record(&mut new_response, &[0xc0, 0x0c], 16, CLASS_IN, 60, &[]);
    let new_response = validate_opaque_response(&new_query, &new_response).unwrap();
    assert!(cache.insert(&new_response, now));

    assert_eq!(cache.len(), MAX_OPAQUE_CACHE_ENTRIES);
    assert!(cache.retained_bytes() <= MAX_OPAQUE_CACHE_BYTES);
    assert!(cache.get(&first_query, now).is_some());
    let second_query = classify_query(&wire_query(1, "host1.example", 16)).unwrap();
    assert_eq!(cache.get(&second_query, now), None);
    assert!(cache.get(&new_query, now).is_some());
}

#[test]
fn opaque_wire_entry_accepts_4096_bytes_and_rejects_4097() {
    let query_wire = wire_query(1, "large.example", 16);
    let query = classify_query(&query_wire).unwrap();
    let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
    set_counts(&mut response, 1, 0, 0);
    let record_overhead = 2 + 2 + 2 + 4 + 2;
    let data_len = MAX_MESSAGE_SIZE - response.len() - record_overhead;
    append_wire_record(
        &mut response,
        &[0xc0, 0x0c],
        16,
        CLASS_IN,
        60,
        &vec![0xaa; data_len],
    );
    assert_eq!(response.len(), MAX_MESSAGE_SIZE);
    let validated = validate_opaque_response(&query, &response).unwrap();
    let mut cache = OpaqueDnsCache::new();
    assert!(cache.insert(&validated, Instant::now()));
    assert!(cache.retained_bytes() > MAX_MESSAGE_SIZE);
    assert!(cache.retained_bytes() <= MAX_OPAQUE_CACHE_BYTES);

    response.push(0);
    assert_eq!(
        validate_opaque_response(&query, &response),
        Err(DnsError::MessageTooLarge)
    );
}

#[test]
fn opaque_cache_total_budget_includes_key_and_ttl_metadata() {
    let now = Instant::now();
    let mut cache = OpaqueDnsCache::new();
    for index in 0..MAX_OPAQUE_CACHE_ENTRIES {
        let name = format!("large{index}.example");
        let query_wire = wire_query(index as u16, &name, 16);
        let query = classify_query(&query_wire).unwrap();
        let mut response = opaque_response(&query_wire, RCODE_NOERROR, false);
        set_counts(&mut response, 1, 0, 0);
        let record_overhead = 2 + 2 + 2 + 4 + 2;
        let data_len = MAX_MESSAGE_SIZE - response.len() - record_overhead;
        append_wire_record(
            &mut response,
            &[0xc0, 0x0c],
            16,
            CLASS_IN,
            if index == 0 { 30 } else { 60 },
            &vec![index as u8; data_len],
        );
        let response = validate_opaque_response(&query, &response).unwrap();
        assert!(cache.insert(&response, now));
        assert!(cache.retained_bytes() <= MAX_OPAQUE_CACHE_BYTES);
    }

    assert!(cache.len() < MAX_OPAQUE_CACHE_ENTRIES);
    let first = classify_query(&wire_query(0, "large0.example", 16)).unwrap();
    assert_eq!(cache.get(&first, now), None);
    let last = classify_query(&wire_query(
        (MAX_OPAQUE_CACHE_ENTRIES - 1) as u16,
        &format!("large{}.example", MAX_OPAQUE_CACHE_ENTRIES - 1),
        16,
    ))
    .unwrap();
    assert!(cache.get(&last, now).is_some());
}
