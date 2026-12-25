//! Inclusive DNS limits for saved messages
use l2_codecs::passive::dns::{DnsErrorKind, decode};
use std::error::Error;

#[test]
fn root_questions_at_entry_limit() -> Result<(), Box<dyn Error>> {
    let mut message = vec![0, 1, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0];
    message.extend([0, 0, 1, 0, 1].repeat(64));
    let decoded = decode(&message)?;
    assert_eq!(decoded.questions.len(), 64);
    assert!(
        decoded
            .questions
            .iter()
            .all(|q| q.name.wire() == [0] && q.qtype == 1 && q.qclass == 1)
    );
    *message.get_mut(5).ok_or("missing question count")? = 65;
    message.extend([0, 0, 1, 0, 1]);
    assert_eq!(
        decode(&message).err().map(|e| e.kind),
        Some(DnsErrorKind::EntryLimit)
    );
    Ok(())
}

#[test]
fn compression_boundaries_work_for_inline_and_heap_bitsets() -> Result<(), Box<dyn Error>> {
    // Message > 512B exercises the heap bitset path while referencing a name past offset 512
    let mut message = vec![0, 2, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
    // Question: example.test (at offset 12)
    message.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0,
    ]);
    message.extend_from_slice(&[0, 16, 0, 1]); // TXT IN
    // Answer 1: pointer to offset 12, TXT with 520 bytes of opaque rdata to push Answer 2 past 512B
    message.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
    message.extend_from_slice(&520_u16.to_be_bytes());
    message.extend(std::iter::repeat_n(b'x', 520));
    // Answer 2: new owner "late.test" starting past offset 512, CNAME pointing to itself's suffix
    let late_offset = message.len();
    assert!(late_offset > 512);
    message.extend_from_slice(&[4, b'l', b'a', b't', b'e', 0xc0, 20]); // -> "test"
    message.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60, 0, 2]); // CNAME IN, 2B pointer
    let ptr = 0xc000_u16 | u16::try_from(late_offset)?;
    message.extend_from_slice(&ptr.to_be_bytes());

    let decoded = decode(&message)?;
    assert_eq!(decoded.records.len(), 2);
    let second = decoded.records.get(1).ok_or("missing second record")?;
    assert_eq!(
        second.name.wire(),
        &[4, b'l', b'a', b't', b'e', 4, b't', b'e', b's', b't', 0]
    );
    Ok(())
}

#[test]
fn dns_name_limit_root() -> Result<(), Box<dyn Error>> {
    for last in [61_u8, 62] {
        let mut message = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        // Three 64-byte labels plus the last label and one root octet
        for size in [63, 63, 63, last] {
            message.push(size);
            message.extend(std::iter::repeat_n(b'A', usize::from(size)));
        }
        message.extend([0, 0, 1, 0, 1]);
        if last == 61 {
            let decoded = decode(&message)?;
            let question = decoded.questions.first().ok_or("missing question")?;
            assert_eq!(Some(question.name.wire()), message.get(12..267));
        } else {
            assert_eq!(
                decode(&message).err().map(|e| e.kind),
                Some(DnsErrorKind::NameLimit)
            );
        }
    }
    Ok(())
}

#[test]
fn opaque_record_budget() -> Result<(), Box<dyn Error>> {
    // A 12-byte header and an 11-byte record prefix leave 16,361 data bytes
    let mut message = vec![
        0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0xff, 0, 0, 1, 0, 0, 0, 1, 0x3f, 0xe9,
    ];
    message.resize(16_384, 0xaa);
    let decoded = decode(&message)?;
    let record = decoded.records.first().ok_or("missing record")?;
    assert_eq!((record.rdata.offset, record.rdata.length), (23, 16_361));
    message.push(0);
    assert_eq!(
        decode(&message).err().map(|e| e.kind),
        Some(DnsErrorKind::MessageLimit)
    );
    Ok(())
}
