use l2_helper::{
    HelperReply, HelperReplyKind, MAX_FRAME_BYTES, MAX_IPC_BYTES, ReplyError, ReplyErrorCode,
    SessionId, decode_reply, encode_reply,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn round_trip<'a>(
    reply: &HelperReply<'_>,
    buf: &'a mut [u8],
) -> TestResult<(usize, HelperReply<'a>)> {
    let len = encode_reply(reply, buf)?;
    let decoded = decode_reply(buf.get(..len).ok_or("reply boundary")?)?;
    Ok((len, decoded))
}

#[test]
fn reply_codec_round_trips_and_rejects_oversized_or_trailing() -> TestResult {
    let session = SessionId::new([0x42; 16])?;
    let mut buf = vec![0_u8; MAX_IPC_BYTES];

    let frame = [0xaa, 0xbb, 0xcc];
    let (len, decoded) = round_trip(&HelperReply::frame(session, 9, &frame)?, &mut buf)?;
    assert_eq!(len, 36 + frame.len());
    assert_eq!(
        (
            decoded.kind(),
            decoded.session(),
            decoded.sequence(),
            decoded.payload()
        ),
        (HelperReplyKind::Frame, session, 9, frame.as_slice())
    );

    let mut err_buf = [0_u8; 38];
    let (_, err_decoded) = round_trip(
        &HelperReply::error(session, 2, ReplyErrorCode::BindingMismatch)?,
        &mut err_buf,
    )?;
    assert_eq!(
        (err_decoded.kind(), err_decoded.payload()),
        (HelperReplyKind::Error, [0, 3].as_slice())
    );

    assert!(matches!(
        HelperReply::frame(session, 1, &vec![0x7f; MAX_FRAME_BYTES + 1]),
        Err(ReplyError::MessageTooLarge { .. })
    ));

    let len = encode_reply(
        &HelperReply::empty(HelperReplyKind::Ready, session, 1)?,
        &mut buf,
    )?;
    assert!(matches!(
        decode_reply(buf.get(..len + 1).ok_or("reply boundary")?),
        Err(ReplyError::TrailingBytes)
    ));
    Ok(())
}
