<h1 align="center">sip-rtp-from-the-wire</h1>

<p align="center">
  <img src="https://img.shields.io/badge/.NET-8.0-512BD4" alt=".NET 8.0">
  <img src="https://img.shields.io/badge/language-C%23-239120" alt="C#">
  <img src="https://img.shields.io/badge/tests-64%20passing-brightgreen" alt="64 tests passing">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
</p>

<p align="justify">A minimal SIP client and RTP/SIP packet parser written from scratch in C# on .NET 8, with no SIP or RTP libraries. It speaks SIP over TCP and UDP, registers with digest authentication, places and answers calls, parses RTP and RTCP, and reads pcap files to reconstruct SIP dialogs and measure RTP stream quality. The point of the project is to work at the wire level: every SIP message is built and parsed byte by byte, every RTP header field is decoded by hand, and the pcap analyzer classifies traffic from raw Ethernet frames upward. Nothing here wraps an existing SIP stack.</p>

<p align="justify">The client was tested end to end against a real Kamailio 5.7.4 registrar running on this machine, with a REGISTER, INVITE, ACK and BYE exchange completing over TCP between two users. The pcap analyzer was verified against a deterministic fixture capture that ships in the repo, so its report output is reproducible without a live capture. The Docker Compose setup for Kamailio and Asterisk is provided but was not run here, because this machine has no Docker daemon, and the README says so plainly wherever that applies.</p>

## Architecture

<p align="justify">The solution has three projects. The library and console app live in <code>src</code>, the xUnit test suite lives in <code>tests</code>, and a minimal SIP peer for development and testing lives in <code>tools/TestPeer</code>. The code is split by layer so each piece can be tested on its own: message parsing, transport, client state machine, media parsing, and capture analysis.</p>

```
SipRtp.sln
src/
  Program.cs               entry point, wires the CLI to the client
  Cli.cs                   argument parsing and the register/call/listen/
                           analyze/version/help commands
  Sip/
    SipMessage.cs          SIP request/response parsing, strict validation,
                           builders, header parameter helpers
    Sdp.cs                 SDP offer/answer parsing and serialization
    DigestAuth.cs          MD5 digest authentication (RFC 2617)
    SipTransport.cs        UDP and TCP transports, TCP listener, in-memory
                           transport pair, client transaction (RFC 3261)
    SipClient.cs           REGISTER with digest auth, INVITE/ACK/BYE
                           dialog state machine, listen mode
  Rtp/
    RtpPacket.cs           RFC 3550 RTP header parsing, loss and jitter
    RtcpPacket.cs          RTCP sender/receiver reports, SDES, BYE
  Pcap/
    PcapReader.cs          pcap global header and per packet records,
                           Ethernet and Linux cooked capture link types
    PcapAnalyzer.cs        flow grouping by 5 tuple, SIP/RTP/RTCP
                           classification, dialog and stream reports
tests/
  SipMessageTests.cs       16 tests: parsing, validation, builders
  SdpAndDigestTests.cs     11 tests: SDP round trip, digest auth
  TransactionTests.cs      7 tests: timers, retransmission, timeout
  RtpTests.cs              18 tests: RTP (13) and RTCP (5)
  PcapTests.cs             8 tests: reader, flows, dialogs, streams
  ClientTests.cs           4 tests: register, call, listen, auth
tools/TestPeer/
  Program.cs               minimal SIP peer: answers REGISTER with a
                           digest challenge then 200 OK, INVITE with
                           100/180/200, BYE with 200 OK
lab/
  kamailio.cfg             minimal Kamailio registrar, digest auth,
                           TCP and UDP on 127.0.0.1:5060
  start-kamailio.sh        starts the apt installed Kamailio (daemon mode)
  stop-kamailio.sh         stops it
  dbtext/                  db_text subscriber table (alice/bob, "secret")
                           and location table (written at runtime)
  docker-compose.yml       Kamailio 5.7.4 + Asterisk 20.6.0 (not verified)
  asterisk/sip.conf        chan_sip peers alice/bob (not verified)
  asterisk/extensions.conf dialplan for the Asterisk lab (not verified)
scripts/
  test-kamailio.sh         end to end lab test: bob listens, alice calls
  gen-fixture.py           regenerates fixtures/sample.pcap deterministically
fixtures/
  sample.pcap              61 packet fixture: SIP registration and call,
                           RTP stream, one RTCP packet, one unknown packet
```

## SIP coverage

<p align="justify">The parser handles SIP requests and responses, the start line, and the headers a client needs: Via, From, To, <code>Call-ID</code>, CSeq, Contact, <code>Content-Length</code>, <code>WWW-Authenticate</code> and Authorization. Folded headers are unfolded, header lookup is case insensitive, and multiple headers with the same name are kept as separate values. Validation is strict: a message missing a required header, with a bad CSeq, with a <code>Content-Length</code> that does not match its body, with an unknown method, or with an out of range status code is rejected with a <code>SipParseException</code> that names the problem. A malformed message never crashes the client; the transaction drops it and keeps waiting.</p>

<p align="justify">The client implements REGISTER with MD5 digest authentication per RFC 2617, including the <code>qop=auth</code> flow: it sends the first REGISTER, answers the 401 or 407 challenge, and resends once with the Authorization header. The digest code is verified against the worked example in RFC 2617 section 3.5, user Mufasa, which produces the response <code>6629fae49393a05397450978507c4ef1</code>. INVITE, ACK and BYE follow a dialog state machine that tracks the route set, the remote target, the local and remote tags, and the remote SDP. Listen mode registers and then answers incoming calls until interrupted. Client transactions follow RFC 3261 timers: T1 starts at 500 ms and doubles up to T2 at 4 s, the transaction timeout is 64 times T1, retransmission stops on a provisional response for INVITE, and the ACK for a failure final response to INVITE is sent by the transaction itself with the To tag taken from the response.</p>

<p align="justify">TCP is the default transport, and the client also speaks UDP. SIP messages over TCP are framed by the header block terminator plus <code>Content-Length</code>, because TCP is a stream. The UDP path is exercised in the test suite through a transport pair that runs in process instead, and TCP is the default for loopback work.</p>

## RTP and RTCP coverage

<p align="justify">The RTP parser decodes every header field in RFC 3550: version, padding, extension, CSRC count, marker, payload type, sequence number, timestamp, SSRC, the CSRC list, header extensions, and padding validation. It rejects packets with the wrong version and treats RTCP packet types 200 through 204 in the second byte as not RTP, so RTCP is never mistaken for media. Stream statistics track packet loss from sequence gaps with 16 bit wraparound, ignore duplicates instead of counting them as loss, and estimate interarrival jitter with the RFC 3550 estimator. The jitter figure was checked by hand against the fixture: one packet arriving 10 ms late contributes 10/16 = 0.625 ms, decaying to 0.68 ms by the end of the stream.</p>

<p align="justify">RTCP parsing covers sender reports (type 200), receiver reports (201), source descriptions (202) and BYE (203), including compound packets and the signed 24 bit cumulative packets lost field in receiver report blocks. RTCP is classified before RTP in the analyzer, so a compound RTCP packet on a media port is never counted as media.</p>

## pcap analysis

<p align="justify">The pcap reader handles the global header in both byte orders and in microsecond and nanosecond timestamp resolutions, and decodes Ethernet (link type 1) and Linux cooked capture (link type 113) frames, then IPv4, then TCP and UDP. The analyzer groups packets into flows by the direction normalized 5 tuple, classifies each flow by port and payload, reconstructs SIP dialogs by <code>Call-ID</code> with per message timestamps relative to the first packet, and computes RTP stream statistics from SDP learned media ports. The report prints per flow packet and byte counts, per dialog message sequences, and per stream packets, expected packets, loss, jitter and duration. A fixture capture ships in the repo so the analysis is verifiable without a live capture; <code>scripts/gen-fixture.py</code> regenerates it deterministically.</p>

```
dotnet run --project src -c Release -- analyze fixtures/sample.pcap
```

```
pcap analysis: sample.pcap
packets: 61  SIP messages: 11  RTP packets: 48  RTCP packets: 1  unclassified: 1

flows (4):
  10.0.0.1:5004 <-> 10.0.0.2:5004 UDP  packets=48 bytes=8256 [RTP]
  10.0.0.1:5060 <-> 10.0.0.2:5060 UDP  packets=11 bytes=2795 [SIP]
  10.0.0.1:5005 <-> 10.0.0.2:5005 UDP  packets=1 bytes=52 [RTCP]
  10.0.0.1:1234 <-> 10.0.0.2:5678 UDP  packets=1 bytes=21 [other]

SIP dialogs (2):
  Call-ID: fixture-reg-1
    From: <sip:alice@127.0.0.1>;tag=a1
    To:   <sip:alice@127.0.0.1>
           0.0 ms  REGISTER sip:127.0.0.1
          12.0 ms  401 Unauthorized
          24.0 ms  REGISTER sip:127.0.0.1
          36.0 ms  200 OK
  Call-ID: fixture-call-1
    From: <sip:alice@127.0.0.1>;tag=a1
    To:   <sip:bob@127.0.0.1>
         100.0 ms  INVITE sip:bob@127.0.0.1
         112.0 ms  100 Trying
         140.0 ms  180 Ringing
         210.0 ms  200 OK
         222.0 ms  ACK sip:bob@127.0.0.1
        3222.0 ms  BYE sip:bob@127.0.0.1
        3234.0 ms  200 OK

RTP streams (1):
  10.0.0.1:5004 <-> 10.0.0.2:5004 UDP SSRC 0x12345678 PT 0
    packets=48 expected=50 lost=2 (4.0%) jitter=0.68 ms duration=980.0 ms
```

## Running the client

<p align="justify">The client needs a SIP server. The lab section below shows how to run one locally with Kamailio. TCP is the default transport; add <code>--transport udp</code> only on a machine where loopback UDP works. The test users in the lab are <code>alice</code> and <code>bob</code>, both with password <code>secret</code>.</p>

```
# Register and stay registered until interrupted
dotnet run --project src -c Release -- register --server 127.0.0.1:5060 \
  --user alice --password secret --transport tcp --local-port 5061

# Call bob, talk for 3 seconds, then hang up with BYE
dotnet run --project src -c Release -- call --server 127.0.0.1:5060 \
  --user alice --password secret --transport tcp --local-port 5061 \
  --to sip:bob@127.0.0.1 --duration 3

# Listen for incoming calls (registers first, answers automatically)
dotnet run --project src -c Release -- listen --server 127.0.0.1:5060 \
  --user bob --password secret --transport tcp --local-port 5062
```

<p align="justify">A call registers first, then sends INVITE with an SDP offer for audio on port 5004 using PCMU at 8000 Hz, waits for the 200 OK, sends ACK, waits for the requested duration or for Enter, then sends BYE and reports the result. The <code>listen</code> command registers and answers each incoming call with a 200 OK carrying its own SDP, then waits for the caller to hang up.</p>

## The Kamailio lab

<p align="justify">The lab ships a minimal Kamailio configuration that runs a registrar with digest authentication for the test users <code>alice</code> and <code>bob</code>, listening on TCP and UDP 127.0.0.1:5060, with the subscriber table in <code>lab/dbtext</code>. The lab was run and verified here using Kamailio 5.7.4 installed from Ubuntu universe with apt, started by <code>lab/start-kamailio.sh</code>. The apt install is ephemeral: system packages outside the home directory do not survive a virtual machine replacement, so the lab is reproducible from the repo files but the installed binary is not part of the repo.</p>

```
./lab/start-kamailio.sh          # starts Kamailio, waits for TCP 127.0.0.1:5060
./scripts/test-kamailio.sh local # bob listens, alice calls bob, checks the logs
./lab/stop-kamailio.sh           # stops Kamailio
```

<p align="justify">The lab test passed on this machine. Both users registered with 200 OK and an expiry of 3600 seconds, the INVITE reached bob through Kamailio, bob answered, alice reported the remote media as audio port 5004 payload type 0 (PCMU/8000), the call ran for 3 seconds, and the BYE was answered with 200 OK. The full transcript is in Measured results below.</p>

<p align="justify">Two details of the lab setup are worth knowing. First, Kamailio is started in daemon mode, not with <code>-D</code>: in no fork mode Kamailio never starts its TCP listener processes on this machine, so TCP on 127.0.0.1:5060 never comes up, while daemon mode starts all 9 processes including the TCP listener. Second, the configuration relays with <code>t_relay_to_tcp()</code> instead of plain <code>t_relay()</code>: a plain relay picked UDP for the callee contact, and this sandbox blocks loopback UDP sends, so Kamailio's send failed with "Operation not permitted" and the call came back 477. On a normal machine plain <code>t_relay()</code> honors the Contact transport parameter and works the same way.</p>

<p align="justify">The Docker Compose file (<code>lab/docker-compose.yml</code>) runs Kamailio 5.7.4 and Asterisk 20.6.0 with the same configuration, and <code>lab/asterisk</code> holds a minimal <code>sip.conf</code> and dialplan for the Asterisk side. <strong>The Compose setup was not run here</strong>: this machine has no Docker daemon, so the Compose file, the Asterisk configuration, and the <code>docker</code> mode of the test script are provided but not verified. Run them on a machine with Docker to verify them.</p>

## Measured results

<p align="justify">Every number in this section comes from a run on this machine (Linux sandbox, 4 CPUs, .NET 8.0.428). Nothing is projected or estimated.</p>

**Build and tests**

```
dotnet build -c Release        # 0 warnings, 0 errors, 6.18 s
dotnet test -c Release         # Passed: 64, Failed: 0, Duration: 910 ms
```

| Test group | Tests | Covers |
| --- | --- | --- |
| SipMessageTests | 16 | SIP parsing, strict validation, builders |
| SdpAndDigestTests | 11 | SDP round trip, digest auth incl. RFC 2617 example |
| TransactionTests | 7 | T1/T2 retransmission, timeout, provisional handling |
| RtpTests | 18 | RTP header parsing (13), RTCP SR/RR/SDES/BYE (5) |
| PcapTests | 8 | pcap reading, flow grouping, dialogs, stream stats |
| ClientTests | 4 | register, call, listen, digest auth against TestPeer |
| Total | 64 | 0 failed |

**Fixture pcap analysis** (fixtures/sample.pcap, 14,686 bytes, regenerated deterministically by scripts/gen-fixture.py): 61 packets, 11 SIP messages, 48 RTP packets, 1 RTCP packet, 1 unclassified packet, 4 flows, 2 SIP dialogs, 1 RTP stream with SSRC 0x12345678 and payload type 0: 48 packets received out of 50 expected, 2 lost (4.0%), jitter 0.68 ms, duration 980.0 ms. The full report output is shown in the pcap analysis section above.

**Kamailio lab test** (Kamailio 5.7.4, 9 processes, TCP 127.0.0.1:5060 listening; scripts/test-kamailio.sh local, whole run about 8.5 s):

```
--- bob log ---
Listening as sip:bob@127.0.0.1 on port 5062 (TCP)
Registered: 200 OK (expires 3600s)
Waiting for calls. Press Ctrl+C to stop.
Incoming call answered: Call-ID de81a145... from sip:alice@127.0.0.1;tag=4116d9f28429
Call ended: Call-ID de81a145...

--- alice log ---
REGISTER sip:alice@127.0.0.1 via TCP to 127.0.0.1:5060
Registered: 200 OK (expires 3600s)
INVITE sip:bob@127.0.0.1
  ... 100 trying -- your call is important to us
Call answered: 200 OK (Call-ID de81a145...)
Remote media: audio port 5004, payload 0 (PCMU/8000)
Talking for 3 s, then hanging up...
BYE: 200 OK
Call ended.
LAB TEST PASSED: REGISTER + INVITE + ACK + BYE through Kamailio over TCP.
```

<p align="justify">The tests caught real bugs during the build. The client transaction never received responses until it subscribed to the transport itself; digest challenge parameters are comma separated, not semicolon separated; the SDP parser threw on the trailing empty line after the final CRLF; RTP loss went negative on duplicate packets and is now clamped at zero; and an async void exception in the test peer crashed the test host until the auth parsing was fixed and the handler was guarded. Each fix has a regression test.</p>

## Tests

<p align="justify">The suite needs the .NET 8 SDK. In this sandbox the SDK lives outside the default path, and the test host needs IPv6 disabled for its loopback redirect; on a normal machine plain <code>dotnet test</code> works.</p>

```
export PATH="$HOME/.dotnet:$PATH"
export DOTNET_SYSTEM_NET_DISABLEIPV6=true   # sandbox only
dotnet test
```

## Limitations

<p align="justify">This project is honest about what it does not do. SIP over UDP to 127.0.0.1 cannot be verified in this sandbox because the environment drops loopback UDP datagrams; the UDP transport is exercised in the test suite through a transport pair that runs in process instead, and TCP is the default for loopback work. No real RTP media flow was verified over loopback UDP for the same reason: the call above negotiates SDP and completes the signaling, but no audio packets were sent or received, and the RTP statistics come from the fixture capture, not from a live call.</p>

<p align="justify">The Docker Compose Kamailio and Asterisk setup was not run here because this machine has no Docker daemon, and the Asterisk configuration is untested. The Kamailio run that was verified used the apt install on this machine, not Compose, and that install does not survive a virtual machine replacement. The client does not implement a second INVITE, REFER, presence, or SRTP, and it sends no actual audio: the SDP offer describes PCMU on port 5004, but no media socket is opened. The pcap reader handles Ethernet and Linux cooked capture only, not other link types, and it assumes IPv4. The lab uses two test users with fixed credentials, which is fine for a local lab and not something to expose.</p>

## License

<p align="justify">MIT. See <code>LICENSE</code>.</p>
