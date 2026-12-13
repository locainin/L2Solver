use super::ByteMatcher;

#[test]
fn single_byte_summary_counts_and_first_offset() {
    let matcher = ByteMatcher::new(b"X");
    for (haystack, count, first) in [
        (b"abcdef".as_slice(), 0, 0),
        (b"aaXaaa", 1, 2),
        (b"aaXaaaXaX", 3, 2),
    ] {
        let summary = matcher.summary(haystack);
        assert_eq!((summary.count, summary.first), (count, first));
    }
}
