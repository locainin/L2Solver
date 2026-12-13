use super::discover::validate_dump_termination;
use std::error::Error;
use wl_nl80211::{
    Nl80211Error, Nl80211Message,
    packet_core::{DoneMessage, NLM_F_DUMP_INTR, NetlinkHeader, NetlinkMessage, NetlinkPayload},
    packet_generic::GenlMessage,
};

fn done(flags: u16, code: i32) -> Nl80211Error {
    let mut header = NetlinkHeader::default();
    header.flags = flags;
    let mut done = DoneMessage::default();
    done.code = code;
    let msg: NetlinkMessage<GenlMessage<Nl80211Message>> =
        NetlinkMessage::new(header, NetlinkPayload::Done(done));
    Nl80211Error::UnexpectedMessage(msg)
}

#[test]
fn dump_termination_variants() -> Result<(), Box<dyn Error>> {
    assert_eq!(validate_dump_termination(Some(done(0, 0))), Ok(()));
    for (input, needle) in [
        (None, "without NLMSG_DONE"),
        (Some(done(NLM_F_DUMP_INTR, 0)), "interrupted"),
        (Some(done(0, -4)), "status -4"),
    ] {
        let Err(error) = validate_dump_termination(input) else {
            return Err(format!("unexpectedly completed for {needle}").into());
        };
        assert!(error.to_string().contains(needle));
    }
    Ok(())
}
