use crate::artifact::signatures::{count_file_signature_matches, matches_zip_signature};

#[test]
fn zip_selection_and_signature_match_counts() -> Result<(), Box<dyn std::error::Error>> {
    for prefix in [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"] {
        assert!(
            matches_zip_signature(prefix),
            "expected ZIP prefix {prefix:?}"
        );
    }
    for source in [b"PK\x03".as_slice(), b"xPK\x03\x04", b"ordinary"] {
        assert!(
            !matches_zip_signature(source),
            "unexpected ZIP prefix in {source:?}"
        );
    }
    assert_eq!(count_file_signature_matches(b"PK\x03\x04"), 1);
    assert_eq!(count_file_signature_matches(b"ordinary bytes"), 0);
    assert_eq!(count_file_signature_matches(b"xPK\x03\x04"), 0);

    let mut hdf = vec![0; 1_032];
    for offset in [512, 1_024] {
        hdf.get_mut(offset..offset + 8)
            .ok_or("missing HDF5 fixture range")?
            .copy_from_slice(b"\x89HDF\r\n\x1a\n");
    }
    assert_eq!(count_file_signature_matches(&hdf), 2);

    let mut iso = vec![0; 19 * 2_048];
    for sector in [16, 17, 18] {
        iso.get_mut(sector * 2_048 + 1..sector * 2_048 + 6)
            .ok_or("missing ISO fixture range")?
            .copy_from_slice(b"CD001");
    }
    *iso.get_mut(17 * 2_048).ok_or("missing ISO terminator")? = u8::MAX;
    assert_eq!(count_file_signature_matches(&iso), 2);
    Ok(())
}
