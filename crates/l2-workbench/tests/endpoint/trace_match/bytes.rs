use super::ByteMatcher;

#[test]
fn single_byte_absent() {
    let matcher = ByteMatcher::new(b"X");
    let summary = matcher.summary(b"abcdef");

    assert_eq!(summary.count, 0);
    assert_eq!(summary.first, 0);
}

#[test]
fn single_byte_unique_offset() {
    let matcher = ByteMatcher::new(b"X");
    let summary = matcher.summary(b"aaXaaa");

    assert_eq!(summary.count, 1);
    assert_eq!(summary.first, 2);
}

#[test]
fn single_byte_repeated_offset() {
    let matcher = ByteMatcher::new(b"X");
    let summary = matcher.summary(b"aaXaaaXaX");

    assert_eq!(summary.count, 3);
    assert_eq!(summary.first, 2);
}
