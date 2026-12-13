use std::{error::Error, net::Ipv4Addr};

use super::parse;

const HEADER: &str =
    "IP address       HW type     Flags       HW address            Mask     Device\n";

fn table(rows: &[&str]) -> Vec<u8> {
    let mut value = String::from(HEADER);
    for row in rows {
        value.push_str(row);
        value.push('\n');
    }
    value.into_bytes()
}

fn sample(input: &[u8]) -> Result<Option<[u8; 6]>, Box<dyn Error>> {
    Ok(parse(input, Ipv4Addr::new(192, 0, 2, 2), "l2r0")?)
}

#[test]
fn binding() -> Result<(), Box<dyn Error>> {
    let input = table(&[
        "192.0.2.9       0x1         0x2         02:00:00:00:00:09     *        l2r0",
        "192.0.2.2       0x1         0x2         02:00:00:00:00:02     *        l2r0",
    ]);
    assert_eq!(sample(&input)?, Some([0x02, 0, 0, 0, 0, 2]));
    Ok(())
}

#[test]
fn absent() -> Result<(), Box<dyn Error>> {
    assert_eq!(sample(HEADER.as_bytes())?, None);
    assert_eq!(
        sample(&table(&[
            "192.0.2.2       0x1         0x0         00:00:00:00:00:00     *        l2r0"
        ]))?,
        None
    );
    Ok(())
}

#[test]
fn invalid() {
    let malformed = [
        Vec::new(),
        b"wrong header\n".to_vec(),
        vec![0xff],
        table(&["192.0.2.2 0x1 0x2 bad * l2r0"]),
        table(&[
            "192.0.2.2 0x1 0x2 02:00:00:00:00:02 * l2r0",
            "192.0.2.2 0x1 0x2 02:00:00:00:00:03 * l2r0",
        ]),
        vec![b'a'; 65_537],
    ];
    for input in malformed {
        assert!(sample(&input).is_err());
    }
}

#[test]
fn scope() {
    for row in [
        "192.0.2.2 0x2 0x2 02:00:00:00:00:02 * l2r0",
        "192.0.2.2 0x1 0x2 02:00:00:00:00:02 00:00:00:00:00:00 l2r0",
        "192.0.2.2 0x1 0x2 02:00:00:00:00:02 * l2r1",
        "192.0.2.2 0x1 0x2 01:00:00:00:00:02 * l2r0",
        "192.0.2.2 0x1 0x2 02:00:00:00:00:02 * l2r0 extra",
    ] {
        assert!(sample(&table(&[row])).is_err(), "accepted {row}");
    }
}
