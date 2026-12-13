use std::os::fd::AsFd;
use std::process::{Command, Stdio};
use std::time::Duration;

use l2_helper::{
    ClientReply, FrontendClient, HelperConfig, HelperError, HelperReplyKind, HelperServer,
    HelperTransport, InterfaceBindingRequest, PeerIdentity, QueueReceiveSocket, SessionId,
    SessionLimits, SessionStop, TransportError,
};

mod process_support;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const HELPER_CHILD_ENV: &str = "L2_HELPER_PROCESS_TEST_CHILD";

fn session() -> TestResult<SessionId> {
    Ok(SessionId::new([41; 16])?)
}

fn binding() -> TestResult<InterfaceBindingRequest> {
    Ok(InterfaceBindingRequest::new(10, 20, 41, 1)?)
}

#[test]
fn process_fixture_entry_points_are_not_registered_as_tests() -> TestResult {
    let output = Command::new(std::env::current_exe()?)
        .arg("--list")
        .output()?;
    assert!(output.status.success(), "test discovery failed: {output:?}");
    let listing = String::from_utf8(output.stdout)?;
    for fixture in ["helper_child_process: test", "helper_child_exit: test"] {
        assert!(
            !listing.contains(fixture),
            "fixture is registered: {fixture}"
        );
    }
    Ok(())
}

#[test]
fn process_request_reply_and_cancel() -> TestResult {
    // Only the explicitly selected child uses inherited helper descriptors
    if std::env::var_os(HELPER_CHILD_ENV).is_some() {
        return run_helper_child_process();
    }
    let (frontend, helper_data, helper_control) = process_support::inherited_pair()?;
    let expected = frontend.peer_identity()?;
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", "process_request_reply_and_cancel", "--nocapture"])
        .env(HELPER_CHILD_ENV, "1")
        .env("L2_HELPER_EXPECTED_UID", expected.uid().to_string())
        .env("L2_HELPER_EXPECTED_PID", expected.pid().to_string())
        .stdin(Stdio::from(helper_data))
        .stderr(Stdio::from(helper_control))
        .stdout(Stdio::null())
        .spawn()?;
    let client = FrontendClient::new(frontend, session()?);
    assert_eq!(client.hello()?, HelperReplyKind::Ready);
    assert_eq!(client.open_receive(binding()?)?, HelperReplyKind::Ready);
    assert_eq!(
        client.receive_next()?,
        ClientReply::Frame(vec![0xde, 0xad, 0xbe, 0xef])
    );
    assert_eq!(client.cancel()?, HelperReplyKind::Cancelled);
    let status = child.wait_with_output()?;
    assert!(
        status.status.success(),
        "child helper test failed: {status:?}"
    );
    Ok(())
}

#[test]
fn process_reports_peer_exit() -> TestResult {
    let (frontend, helper_data, helper_control) = process_support::inherited_pair()?;
    // Discovery exits without executing any test or consuming the inherited channels
    let status = Command::new(std::env::current_exe()?)
        .arg("--list")
        .stdin(Stdio::from(helper_data))
        .stderr(Stdio::from(helper_control))
        .stdout(Stdio::null())
        .output()?;
    assert!(
        status.status.success(),
        "child exit test failed: {status:?}"
    );
    let client = FrontendClient::new(frontend, session()?);
    assert!(matches!(
        client.hello(),
        Err(HelperError::Transport(TransportError::PeerClosed))
    ));
    Ok(())
}

fn run_helper_child_process() -> TestResult {
    let expected = PeerIdentity::new(
        std::env::var("L2_HELPER_EXPECTED_UID")?.parse()?,
        std::env::var("L2_HELPER_EXPECTED_PID")?.parse()?,
    );
    let data = nix::unistd::dup(std::io::stdin().as_fd())?;
    let control = nix::unistd::dup(std::io::stderr().as_fd())?;
    let transport = HelperTransport::from_owned_fds(data, control)?;
    let config = HelperConfig::new(
        session()?,
        expected,
        SessionLimits::new(10, 1_024, Duration::from_secs(5))?,
    );
    let receiver = QueueReceiveSocket::new(binding()?, vec![vec![0xde, 0xad, 0xbe, 0xef]])?;
    let report = HelperServer::new(config, transport, receiver)?.run()?;
    assert_eq!(
        (report.stop(), report.frames(), report.bytes()),
        (SessionStop::Cancelled, 1, 4)
    );
    Ok(())
}
