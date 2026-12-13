use l2_workbench::artifact::{
    FileSignatureMatch, FileSignatureMatchKind, FileSignatureReport, scan_file_signatures,
};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;
const ISO_SECTOR: usize = 2_048;

fn put_at(bytes: &mut [u8], offset: usize, data: &[u8]) -> TestResult {
    bytes
        .get_mut(offset..offset + data.len())
        .ok_or("signature range is outside test fixture")?
        .copy_from_slice(data);
    Ok(())
}

fn find_rule<'a>(
    report: &'a FileSignatureReport,
    rule_id: &str,
) -> Result<&'a FileSignatureMatch, Box<dyn Error>> {
    report
        .matches
        .iter()
        .find(|c| c.rule_id == rule_id)
        .ok_or_else(|| format!("{rule_id} signature was not reported").into())
}

fn write_iso_descriptor(bytes: &mut [u8], sector: usize, descriptor_type: u8) -> TestResult {
    let start = sector * ISO_SECTOR;
    let desc = bytes
        .get_mut(start..start + ISO_SECTOR)
        .ok_or("ISO-9660 descriptor outside fixture")?;
    *desc.first_mut().ok_or("missing descriptor type")? = descriptor_type;
    put_at(desc, 1, b"CD001")?;
    *desc.get_mut(6).ok_or("missing descriptor version")? = 1;
    Ok(())
}

#[test]
fn common_fixed_and_tar_signatures_produce_exact_evidence() -> TestResult {
    let mut bytes = vec![0_u8; 300];
    put_at(&mut bytes, 0, b"\x89PNG\r\n\x1a\n")?;
    put_at(&mut bytes, 257, b"ustar\x0000")?;

    let report = scan_file_signatures(&bytes);
    let png = find_rule(&report, "png")?;
    assert_eq!(
        (
            png.range.offset,
            png.range.length,
            png.pattern_hex.as_str(),
            png.observed_hex.as_str(),
            png.match_kind,
        ),
        (
            0,
            8,
            "89 50 4e 47 0d 0a 1a 0a",
            "89 50 4e 47 0d 0a 1a 0a",
            FileSignatureMatchKind::Exact
        )
    );
    assert_eq!(png.possible_formats, ["png"]);

    let tar = find_rule(&report, "tar-ustar")?;
    assert_eq!((tar.range.offset, tar.range.length), (257, 8));
    assert_eq!(tar.possible_formats, ["tar"]);
    assert!(serde_json::to_value(tar)?.get("expected_offset").is_none());
    assert_eq!(
        (
            report.source_sha256,
            report.source_length,
            report.catalogue.version,
            report.catalogue.rules_evaluated
        ),
        (l2_workbench::sha256(&bytes), bytes.len(), 2, 81)
    );

    for &(sig, rule) in &[
        (b"ustar\x0000".as_slice(), "tar-ustar"),
        (b"ustar  \0", "tar-ustar-gnu"),
    ] {
        let mut buf = vec![0_u8; 265];
        put_at(&mut buf, 257, sig)?;
        assert!(
            scan_file_signatures(&buf)
                .matches
                .iter()
                .any(|c| c.rule_id == rule)
        );
    }
    let mut incomplete = vec![0_u8; 265];
    put_at(&mut incomplete, 257, b"ustar")?;
    assert!(
        scan_file_signatures(&incomplete)
            .matches
            .iter()
            .all(|c| !c.rule_id.starts_with("tar-ustar"))
    );
    Ok(())
}

#[test]
fn masked_riff_and_jpeg_subtypes_require_fixed_bytes() -> TestResult {
    let report = scan_file_signatures(b"RIFF\x11\x22\x33\x44WAVEfmt ");
    let wave = find_rule(&report, "riff-wave")?;
    assert_eq!(
        (
            wave.match_kind,
            wave.pattern_hex.as_str(),
            wave.observed_hex.as_str(),
            wave.range.offset,
            wave.range.length,
        ),
        (
            FileSignatureMatchKind::Masked,
            "52 49 46 46 ?? ?? ?? ?? 57 41 56 45",
            "52 49 46 46 11 22 33 44 57 41 56 45",
            0,
            12,
        )
    );
    assert_eq!(wave.possible_formats, ["wave"]);
    assert!(
        scan_file_signatures(b"RIFX\x11\x22\x33\x44WAVEfmt ")
            .matches
            .iter()
            .all(|c| c.rule_id != "riff-wave")
    );

    for &(bytes, rule, len) in &[
        (
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00".as_slice(),
            "jpeg-jfif",
            11,
        ),
        (b"\xff\xd8\xff\xe1\x00\x16Exif\x00\x00", "jpeg-exif", 12),
    ] {
        let report = scan_file_signatures(bytes);
        let cand = find_rule(&report, rule)?;
        assert_eq!(
            (cand.match_kind, cand.range.length),
            (FileSignatureMatchKind::Masked, len)
        );
    }
    for bad in [
        b"\xff\xd8\xff\xe0\x00\x10OTHER".as_slice(),
        b"\xff\xd8\xff\xe1\x00\x16OTHER\x00",
    ] {
        assert!(
            scan_file_signatures(bad)
                .matches
                .iter()
                .all(|c| !matches!(c.rule_id, "jpeg-jfif" | "jpeg-exif"))
        );
    }
    Ok(())
}

#[test]
fn mach_dex_shared_and_container_signatures_preserve_interpretations() -> TestResult {
    const APPLE_REF: &str =
        "https://github.com/apple-oss-distributions/cctools/blob/main/include/mach-o/fat.h";
    const DEX_REF: &str = "https://source.android.com/docs/core/runtime/dex-format";
    for &(bytes, rule, fmt, expected_ref) in &[
        (
            b"\xca\xfe\xba\xbf".as_slice(),
            "mach-o-fat-64",
            "mach_o_fat_64",
            APPLE_REF,
        ),
        (b"dex\n037\0", "dex-037", "dalvik_executable", DEX_REF),
        (b"dex\n038\0", "dex-038", "dalvik_executable", DEX_REF),
        (b"dex\n040\0", "dex-040", "dalvik_executable", DEX_REF),
        (
            b"dex\n041\0",
            "dex-041",
            "dalvik_executable_container",
            DEX_REF,
        ),
    ] {
        let report = scan_file_signatures(bytes);
        let cand = find_rule(&report, rule)?;
        assert!(cand.possible_formats.contains(&fmt));
        assert_eq!(cand.reference, expected_ref);
    }

    let shared_report = scan_file_signatures(b"\xca\xfe\xba\xbe\x00\x00\x00\x34");
    let shared = find_rule(&shared_report, "cafebabe")?;
    assert!(shared.ambiguous && shared.interpretation.contains("candidate"));
    assert_eq!(shared.possible_formats, ["java_class", "mach_o_fat"]);

    let zip_report = scan_file_signatures(b"PK\x03\x04ordinary container bytes");
    let zip = find_rule(&zip_report, "zip-local-file")?;
    assert_eq!(zip.possible_formats, ["zip_container"]);
    assert!(!zip.possible_formats.contains(&"docx") && !zip.possible_formats.contains(&"apk"));
    assert!(zip.interpretation.contains("does not prove"));

    assert!(
        scan_file_signatures(b"x\x89PNG\r\n\x1a\n")
            .matches
            .iter()
            .all(|c| c.rule_id != "png")
    );
    assert_eq!(scan_file_signatures(b"\x89PNG\r\n\x1a").matches.len(), 0);
    let mut bad_tar = vec![0_u8; 300];
    put_at(&mut bad_tar, 258, b"ustar")?;
    assert!(
        scan_file_signatures(&bad_tar)
            .matches
            .iter()
            .all(|c| c.rule_id != "tar-ustar")
    );
    Ok(())
}

#[test]
fn nonzero_offset_rules_match_full_patterns_and_reject_truncated_ones() -> TestResult {
    let cases: &[(usize, &[u8], &str)] = &[
        (4, b"ftypisom", "mp4-isom"),
        (128, b"DICM", "dicom"),
        (512, b"\x89HDF\r\n\x1a\n", "hdf5"),
        (32_769, b"CD001", "iso-9660"),
    ];
    let mut bytes = vec![0_u8; 40_000];
    for &(offset, pattern, _) in cases {
        put_at(&mut bytes, offset, pattern)?;
    }
    let report = scan_file_signatures(&bytes);
    for &(offset, pattern, rule) in cases {
        let cand = find_rule(&report, rule)?;
        assert_eq!(
            (cand.range.offset, cand.range.length),
            (offset, pattern.len())
        );
    }
    for &(offset, pattern, rule) in cases {
        let mut trunc = vec![0_u8; offset + pattern.len() - 1];
        let prefix = pattern
            .get(..pattern.len() - 1)
            .ok_or("pattern too short")?;
        put_at(&mut trunc, offset, prefix)?;
        assert!(
            scan_file_signatures(&trunc)
                .matches
                .iter()
                .all(|c| c.rule_id != rule)
        );
    }

    let hdf_offset = 16_777_216;
    let hdf_sig = b"\x89HDF\r\n\x1a\n";
    let mut hdf = vec![0_u8; hdf_offset + hdf_sig.len()];
    put_at(&mut hdf, hdf_offset, hdf_sig)?;
    let hdf_report = scan_file_signatures(&hdf);
    let cand = find_rule(&hdf_report, "hdf5")?;
    assert_eq!((cand.range.offset, cand.range.length), (hdf_offset, 8));
    Ok(())
}

#[test]
fn iso_9660_scans_sectors_and_stops_at_descriptor_terminator() -> TestResult {
    let mut bytes = vec![0_u8; 20 * ISO_SECTOR];
    for sector in 16..=19 {
        write_iso_descriptor(&mut bytes, sector, if sector == 16 { 1 } else { 2 })?;
    }
    let report = scan_file_signatures(&bytes);
    let matches: Vec<_> = report
        .matches
        .iter()
        .filter(|c| c.rule_id == "iso-9660")
        .collect();
    let offsets: Vec<_> = matches.iter().map(|c| c.range.offset).collect();
    assert_eq!(offsets, [16, 17, 18, 19].map(|s| s * ISO_SECTOR + 1));
    assert!(
        matches
            .iter()
            .all(|c| c.range.length == 5 && c.description.contains("2048-byte"))
    );
    assert_eq!(
        matches.get(3).ok_or("missing final ISO match")?.reference,
        "https://ecma-international.org/wp-content/uploads/ECMA-119_6th_edition_december_2025.pdf"
    );

    bytes.resize(22 * ISO_SECTOR, 0);
    write_iso_descriptor(&mut bytes, 20, u8::MAX)?;
    write_iso_descriptor(&mut bytes, 21, 2)?;
    let offsets: Vec<_> = scan_file_signatures(&bytes)
        .matches
        .iter()
        .filter(|c| c.rule_id == "iso-9660")
        .map(|c| c.range.offset)
        .collect();
    assert_eq!(offsets, [16, 17, 18, 19, 20].map(|s| s * ISO_SECTOR + 1));
    Ok(())
}
