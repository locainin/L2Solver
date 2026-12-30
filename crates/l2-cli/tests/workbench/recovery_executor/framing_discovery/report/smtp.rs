use super::complete;

const CLIENT: &str = "EHLO example.org\r\nMAIL FROM:<>\r\nRCPT TO:<a@example.org>\r\nDATA\r\n";
const SERVER: &str =
    "220 mail\r\n250-mail\r\n250 HELP\r\n250 sender\r\n251 forward\r\n354 Send\r\n250 OK\r\n";

#[test]
fn complete_transactions() {
    assert!(complete(format!("{CLIENT}..text\r\n.\r\n").as_bytes()));
    let second = "MAIL FROM:<s>\r\nRCPT TO:<a>\r\nRCPT TO:<b>\r\nDATA\r\n.\r\nquit\r\n";
    assert!(complete(format!("{CLIENT}.\r\n{second}").as_bytes()));
    assert!(complete(SERVER.as_bytes()));
    assert!(complete(
        format!("{SERVER}250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n250 accepted\r\n221 bye\r\n")
            .as_bytes()
    ));
}

#[test]
fn incomplete_or_mixed_clients() {
    for tail in [
        "",
        "x\r\n.",
        ".text\r\n.\r\n",
        "line\n.\r\n",
        "\x02\r\n.\r\n",
        ".\r\nQUIT\n",
        ".\r\nQUIT\r\nextra\r\n",
        ".\r\nMAIL FROM:<>\r\n",
    ] {
        assert!(!complete(format!("{CLIENT}{tail}").as_bytes()), "{tail:?}");
    }
    for line in [
        "arbitrary text\r\n",
        "HELO x\r\nDATA\r\n.\r\n",
        "EHLO x\r\nMAIL FROM:<>\r\nDATA\r\n.\r\n",
    ] {
        assert!(!complete(line.as_bytes()));
    }
}

#[test]
fn missing_or_mixed_replies() {
    for invalid in [
        SERVER.replace("250 HELP", "251 HELP"),
        SERVER.replace("251 forward\r\n", ""),
        SERVER.replace("354 Send\r\n", ""),
        SERVER.replace("250 OK\r\n", "250-OK\r\n"),
        SERVER.replace("250 OK\r\n", "250 OK\n"),
        SERVER.replace("250 OK\r\n", "250 OK\r\nQUIT\r\n"),
        SERVER.replace("mail", "mail\rmore"),
        format!("{SERVER}221 bye\r\n250 OK\r\n"),
    ] {
        assert!(!complete(invalid.as_bytes()), "{invalid:?}");
    }
}

#[test]
fn line_boundaries() {
    let recognized = |size| complete(format!("{CLIENT}{}\r\n.\r\n", "x".repeat(size)).as_bytes());
    assert!(recognized(998));
    assert!(!recognized(999));
    let accepted = |size| {
        complete(
            SERVER
                .replace("220 mail", &format!("220 {}", "m".repeat(size)))
                .as_bytes(),
        )
    };
    assert!(accepted(506));
    assert!(!accepted(507));
}
