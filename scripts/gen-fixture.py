#!/usr/bin/env python3
"""Generates fixtures/sample.pcap: a SIP REGISTER + INVITE/BYE dialog and an
RTP stream with known loss and jitter, so `analyze` output is verifiable
without a live capture. Deterministic: same bytes on every run."""
import struct

ALICE = bytes([10, 0, 0, 1])
SERVER = bytes([10, 0, 0, 2])
BASE_MS = 1764028800000  # 2026-11-25 00:00:00 UTC


def sip_msg(body, **headers):
    lines = []
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return (head + body).encode()


def request(method, uri, branch, call_id, cseq, frm, to, contact=None, body=""):
    h = {
        "Via": f"SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        "Max-Forwards": "70",
        "From": frm,
        "To": to,
        "Call-ID": call_id,
        "CSeq": f"{cseq} {method}",
        "Content-Length": str(len(body.encode())),
    }
    if contact:
        h["Contact"] = contact
    if body:
        h["Content-Type"] = "application/sdp"
    return f"{method} {uri} SIP/2.0\r\n".encode() + sip_msg(body, **h)


def response(code, reason, branch, call_id, cseq, method, frm, to, body=""):
    h = {
        "Via": f"SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        "From": frm,
        "To": to,
        "Call-ID": call_id,
        "CSeq": f"{cseq} {method}",
        "Content-Length": str(len(body.encode())),
    }
    if body:
        h["Content-Type"] = "application/sdp"
    return f"SIP/2.0 {code} {reason}\r\n".encode() + sip_msg(body, **h)


SDP = ("v=0\r\n"
       "o=alice 1234567890 1 IN IP4 10.0.0.1\r\n"
       "s=sip-rtp-from-the-wire\r\n"
       "c=IN IP4 10.0.0.1\r\n"
       "t=0 0\r\n"
       "m=audio 5004 RTP/AVP 0\r\n"
       "a=rtpmap:0 PCMU/8000\r\n"
       "a=sendrecv\r\n")

frames = []  # (timestamp_ms, src, dst, sport, dport, payload)


def add(ts, src, dst, sport, dport, payload):
    frames.append((ts, src, dst, sport, dport, payload))


ALICE_URI = "sip:alice@127.0.0.1"
BOB_URI = "sip:bob@127.0.0.1"
FRM_ALICE = f"<{ALICE_URI}>;tag=a1"
TO_ALICE = f"<{ALICE_URI}>"
TO_BOB = f"<{BOB_URI}>"

# --- SIP dialog 1: REGISTER with digest challenge -------------------------
add(0, ALICE, SERVER, 5060, 5060,
    request("REGISTER", "sip:127.0.0.1", "z9hG4bKreg1", "fixture-reg-1", 1,
            FRM_ALICE, TO_ALICE, contact="<sip:alice@10.0.0.1:5060>"))
resp401 = response(401, "Unauthorized", "z9hG4bKreg1", "fixture-reg-1", 1,
                   "REGISTER", FRM_ALICE, TO_ALICE)
add(12, SERVER, ALICE, 5060, 5060, resp401)
add(24, ALICE, SERVER, 5060, 5060,
    request("REGISTER", "sip:127.0.0.1", "z9hG4bKreg2", "fixture-reg-1", 2,
            FRM_ALICE, TO_ALICE, contact="<sip:alice@10.0.0.1:5060>"))
add(36, SERVER, ALICE, 5060, 5060,
    response(200, "OK", "z9hG4bKreg2", "fixture-reg-1", 2,
             "REGISTER", FRM_ALICE, TO_ALICE + ";tag=s1"))

# --- SIP dialog 2: INVITE / 100 / 180 / 200 / ACK / BYE / 200 ------------
FRM_BOB_TAG = f"<{BOB_URI}>;tag=b1"
add(100, ALICE, SERVER, 5060, 5060,
    request("INVITE", BOB_URI, "z9hG4bKinv1", "fixture-call-1", 1,
            FRM_ALICE, TO_BOB, contact="<sip:alice@10.0.0.1:5060>", body=SDP))
add(112, SERVER, ALICE, 5060, 5060,
    response(100, "Trying", "z9hG4bKinv1", "fixture-call-1", 1,
             "INVITE", FRM_ALICE, TO_BOB))
add(140, SERVER, ALICE, 5060, 5060,
    response(180, "Ringing", "z9hG4bKinv1", "fixture-call-1", 1,
             "INVITE", FRM_ALICE, TO_BOB))
add(210, SERVER, ALICE, 5060, 5060,
    response(200, "OK", "z9hG4bKinv1", "fixture-call-1", 1,
             "INVITE", FRM_ALICE, FRM_BOB_TAG, body=SDP))
add(222, ALICE, SERVER, 5060, 5060,
    request("ACK", BOB_URI, "z9hG4bKinv1", "fixture-call-1", 1,
            FRM_ALICE, FRM_BOB_TAG))
add(3222, ALICE, SERVER, 5060, 5060,
    request("BYE", BOB_URI, "z9hG4bKbye1", "fixture-call-1", 2,
            FRM_ALICE, FRM_BOB_TAG))
add(3234, SERVER, ALICE, 5060, 5060,
    response(200, "OK", "z9hG4bKbye1", "fixture-call-1", 2,
             "BYE", FRM_ALICE, FRM_BOB_TAG))

# --- RTP stream: 50 packets, seq 25 and 26 missing, one 10 ms late -------
SSRC = 0x12345678
for i in range(1, 51):
    if i in (25, 26):
        continue
    ts = 1000 + i * 20
    if i == 40:
        ts += 10  # arrives 10 ms late: contributes jitter
    rtp = struct.pack(">BBHII", 0x80, 0x00, i, i * 160, SSRC) + bytes(160)
    add(ts, ALICE, SERVER, 5004, 5004, rtp)

# --- One RTCP sender report (server -> alice) ------------------------------
sr = struct.pack(">BBHIQIII", 0x81, 200, 12, SSRC,
                 0x1234567890ABCDEF, 0x55667788, 100, 16000)
sr += struct.pack(">IBBHIIII", 0xAABBCCDD, 5, 0, 3, 0x1234, 100,
                  0x11111111, 0x22222222)
add(2500, SERVER, ALICE, 5005, 5005, sr)

# --- One unclassified UDP packet -------------------------------------------
add(4000, ALICE, SERVER, 1234, 5678, b"hello, not sip or rtp")


def ethernet(src, dst, sport, dport, payload):
    ip_total = 20 + 8 + len(payload)
    eth = bytes([0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00])
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0x4000, 64, 17, 0,
                     src, dst)
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    return eth + ip + udp + payload


def main():
    out = bytearray()
    out += struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts_ms, src, dst, sport, dport, payload in sorted(frames):
        frame = ethernet(src, dst, sport, dport, payload)
        sec = BASE_MS // 1000 + ts_ms // 1000
        usec = (BASE_MS % 1000 + ts_ms % 1000) * 1000
        out += struct.pack(">IIII", sec, usec, len(frame), len(frame))
        out += frame
    with open("fixtures/sample.pcap", "wb") as f:
        f.write(out)
    print(f"wrote fixtures/sample.pcap: {len(out)} bytes, "
          f"{len(frames)} packets")


if __name__ == "__main__":
    main()
