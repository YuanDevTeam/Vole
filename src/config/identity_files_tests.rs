use super::*;

#[test]
fn file_budget_is_shared_and_rejects_non_regular_files() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("first"), "ab").unwrap();
    std::fs::write(directory.path().join("second"), "cd").unwrap();
    let mut files = IdentityFiles::new(Some(directory.path()));
    files.remaining = 3;
    assert_eq!(files.read("first").unwrap(), "ab");
    assert!(files.read("second").is_err());
    assert!(files.read(".").is_err());
}

#[test]
fn file_pair_metadata_and_reads_share_the_input_budget() {
    let directory = tempfile::tempdir().unwrap();
    let certificate = directory.path().join("certificate");
    let private_key = directory.path().join("private-key");
    std::fs::write(&certificate, "ab").unwrap();
    std::fs::write(&private_key, "cd").unwrap();
    let origin = IdentityFileOrigin {
        certificate: certificate.clone(),
        private_key,
        initial: PairStamp::default(),
    };
    let mut remaining = 3;
    assert!(origin.read(&mut remaining).is_err());
    let mut remaining = 4;
    let (cert, key, stamp) = origin.read(&mut remaining).unwrap();
    assert_eq!((cert.as_str(), key.as_str(), remaining), ("ab", "cd", 0));
    assert!(stamp == origin.stamp().unwrap());
    assert_eq!(stamp.bytes(), 4);
    // A sparse oversized file is rejected by metadata, before allocating
    // or reading its content into an identity candidate.
    OpenOptions::new()
        .write(true)
        .open(certificate)
        .unwrap()
        .set_len(MAX_CONFIG_BYTES as u64 + 1)
        .unwrap();
    assert!(origin.stamp().is_err());
    let mut remaining = MAX_CONFIG_BYTES;
    assert!(origin.read(&mut remaining).is_err());
    assert_eq!(remaining, MAX_CONFIG_BYTES);
}
