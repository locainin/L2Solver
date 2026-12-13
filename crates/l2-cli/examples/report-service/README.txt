Read-only report registry on Linux
==================================

Build from the workspace root with cargo build -p l2-cli --no-default-features
--features daemon. The example user unit assumes a copy of l2solver under
$HOME/.local/bin and two existing trusted reports under $HOME/reports. Adjust
those paths before using the unit. No service is installed by the build.

For a foreground service, use a private directory and a short socket path.

    directory=$(mktemp -d) || exit 1
    socket=$directory/service
    l2solver reports --socket "$socket" serve --report wired.json \
        --report wifi.json --duration 300 --max-clients 128 &
    service=$!

After the socket appears, use the same account and shell.

    l2solver reports --socket "$socket" health
    l2solver reports --socket "$socket" capabilities
    l2solver reports --socket "$socket" list
    l2solver reports --socket "$socket" shell

Use help or help compare in the shell. Try complete su, complete summary a
or complete help he. At a terminal, type a prefix and press Tab then Enter
to list matches without running a command. The shell keeps normal terminal
editing. It exits after 300 seconds without a submitted line and discards
unfinished input. Set L2SOLVER_SHELL_IDLE_SECONDS to 1 through 300 to adjust
this interval. Piped input reads until quit or EOF without an idle timer.

History holds up to 32 successful commands in memory. Download destinations,
history commands and lines beginning with a space are omitted. Use history
clear to erase entries, history off to erase and stop recording, and history
on to resume. This does not clear terminal scrollback or service audit logs.

List, summary, quality and compare use the initial list until expiry. Download
accepts only IDs on that list and a new local path without whitespace. Health
and capabilities query the running service. Each live query and download
uses a connection, in addition to the initial list request.
Deltas are signed decimal strings, right minus left. Null means unavailable.
Aggregate counts may include overlapping observations across sensors.

Copy the full lowercase SHA-256 ID into the id variable before retrieval.

    l2solver reports --socket "$socket" download "$id" saved.json
    l2solver reports verify "$id" saved.json
    wait "$service"
    rmdir "$directory"

A trusted out-of-band ID is needed to authenticate a specific expected file.
An ID learned from the same service checks consistency only. Downloads require
a new local path. All same-user clients can read the complete evidence. Neither
the service nor verification establishes acquisition quality or provenance.

The registry accepts 1 to 32 distinct snapshots of up to 32 MiB each and
64 MiB total. Startup pins the exact bytes. Every connection counts toward the
limit, including failures. Four workers share the budget. The two-second
transfer deadline also applies to a stalled request. Expiry stops the service
and leaves source files intact. Capture stderr for one audit line per accepted
connection with the effective UID and operation, digest or failure category.

Protocol v1 uses one ASCII line followed by a write half-close. Send
L2REPORT/1 HEALTH, L2REPORT/1 CAPABILITIES, L2REPORT/1 LIST or L2REPORT/1 GET
followed by a space and the full lowercase digest for GET. End with LF.
Responses are JSON until EOF. GET returns the exact report. Invalid requests
receive no report. The older daemon command retains its separate GET protocol.

SSH uses only the existing fixed report-stdio forced command. The remote file
is chosen by the administrator. Pipe its output to l2solver reports receive
"$id" saved.json with a trusted expected ID. Check both process statuses.
Receive waits up to 30 seconds and accepts at most 32 MiB.

To test this path without a network listener or installed keys, run as an
unprivileged user from the workspace root with OpenSSH client and server tools
on PATH.

    python3 crates/l2-cli/examples/report-service/isolated_ssh.py target/debug/l2solver

The test starts sshd in inetd mode with temporary keys and configuration.
Its temporary directory lives under a shared temporary parent, so StrictModes
is disabled only inside this disposable stdio test. Do not deploy that config.

Optional private socket activation and mutual TLS
-------------------------------------------------

The two l2solver-report-proxy user units activate systemd-socket-proxyd on
demand. The registry itself must already be running under the same account
at $XDG_RUNTIME_DIR/l2solver-reports/service. Its original duration and
client limits still apply. The proxy exits after 30 seconds without clients.
Check the path to systemd-socket-proxyd on the target distribution. To opt
in, put the .socket and matching .service in the user unit directory and
start l2solver-report-proxy.socket after starting the registry. No changes
to the host are made by this example.

    front=$XDG_RUNTIME_DIR/l2solver-report-proxy/registry
    l2solver reports --socket "$front" health

Keep the proxy directory private (0700), the socket owner-only (0600) and
both services under the registry account. A same-user proxy terminates the
Unix connection. The registry checks and audits its immediate peer UID.
It cannot attribute requests to the original TLS client. Any authorized
reader can retrieve every published report. Use a dedicated account and
publish only material approved for that reader.

For an optional one-request TLS bridge, use socat with OpenSSL and TLS 1.3
in a private network namespace with loopback enabled. Keep both endpoints
in that namespace. The example binds only 127.0.0.1 and requires a separate
trusted certificate for each endpoint. Provision credentials out of band.
Use private working directories and owner-only keys. The server needs
server.key, server.pem and the trusted public reader.pem. The reader needs
reader.key, reader.pem and the trusted public server.pem. Use dedicated
self-signed certificates with DNS names server and reader respectively.
Do not copy the other endpoint's key or use a general-purpose trust bundle.

Check the local public certificates before use. A nonzero exit from either
command requires investigation. The seven-day check also fails when a
certificate expires within that window. It does not validate identity,
revocation or the full trust chain. Rotate credentials and replace the
corresponding peer trust files before expiry. This example has no CRL check.

    openssl x509 -in server.pem -noout -subject -enddate -checkend 604800
    openssl x509 -in reader.pem -noout -subject -enddate -checkend 604800

Run the bridge as the registry account with front set as above. For a direct
connection without socket activation, set front to the private service path.

    timeout 30s socat -T3 -t3 \
        OPENSSL-LISTEN:19443,pf=ip4,bind=127.0.0.1,reuseaddr,verify=1,cafile=reader.pem,cn=reader,cert=server.pem,key=server.key,min-version=TLS1.3 \
        UNIX-CONNECT:"$front"

From the reader directory, send one request. The input pipe closes after
the line so the bridge can forward the required write half-close.

    printf '%s\n' 'L2REPORT/1 HEALTH' | timeout 5s socat -T3 -t3 STDIO \
        OPENSSL:127.0.0.1:19443,verify=1,cafile=server.pem,cn=server,min-version=TLS1.3,cert=reader.pem,key=reader.key

Require both successful process exits and the complete reply
{"version":1,"status":"ok"}. An empty reply is a failure even when the
reader exits successfully. The bridge exits after a single connection,
including failed handshakes. Restart it for each request. Stop the proxy
socket and service when finished. The direct Unix client remains available
until the registry expires.
