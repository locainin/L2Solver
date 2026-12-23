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
fn expanded_name_limit_includes_root() -> Result<(), Box<dyn Error>> {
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
fn opaque_record_fills_message_budget() -> Result<(), Box<dyn Error>> {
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
