using System.Buffers.Binary;

namespace SipRtp.Rtp;

/// <summary>
/// An RTP packet (RFC 3550 section 5.1). Parses the fixed header, the
/// CSRC list, and the header extension; the remainder is payload.
/// </summary>
public sealed class RtpPacket
{
    public int Version { get; private set; }
    public bool Padding { get; private set; }
    public bool Extension { get; private set; }
    public int CsrcCount { get; private set; }
    public bool Marker { get; private set; }
    public int PayloadType { get; private set; }
    public ushort SequenceNumber { get; private set; }
    public uint Timestamp { get; private set; }
    public uint Ssrc { get; private set; }
    public List<uint> CsrcList { get; } = new();
    public ushort? ExtensionProfile { get; private set; }
    public byte[]? ExtensionData { get; private set; }
    public byte[] Payload { get; private set; } = Array.Empty<byte>();
    public int PaddingLength { get; private set; }

    public int HeaderLength =>
        12 + CsrcList.Count * 4 + (Extension ? 4 + (ExtensionData?.Length ?? 0) : 0);

    public static RtpPacket Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12)
            throw new RtpParseException($"RTP packet is {data.Length} bytes, shorter than the 12-byte fixed header.");
        var packet = new RtpPacket();
        var b0 = data[0];
        packet.Version = b0 >> 6;
        if (packet.Version != 2)
            throw new RtpParseException($"Unsupported RTP version {packet.Version}; expected 2.");
        packet.Padding = (b0 & 0x20) != 0;
        packet.Extension = (b0 & 0x10) != 0;
        packet.CsrcCount = b0 & 0x0F;
        var b1 = data[1];
        packet.Marker = (b1 & 0x80) != 0;
        packet.PayloadType = b1 & 0x7F;
        packet.SequenceNumber = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
        packet.Timestamp = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(4, 4));
        packet.Ssrc = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(8, 4));

        var offset = 12;
        if (data.Length < offset + packet.CsrcCount * 4)
            throw new RtpParseException("RTP packet is truncated inside the CSRC list.");
        for (var i = 0; i < packet.CsrcCount; i++)
        {
            packet.CsrcList.Add(BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4)));
            offset += 4;
        }
        if (packet.Extension)
        {
            if (data.Length < offset + 4)
                throw new RtpParseException("RTP packet is truncated inside the header extension.");
            packet.ExtensionProfile = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
            var extensionWords = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2));
            offset += 4;
            var extensionBytes = extensionWords * 4;
            if (data.Length < offset + extensionBytes)
                throw new RtpParseException("RTP packet is truncated inside the header extension data.");
            packet.ExtensionData = data.Slice(offset, extensionBytes).ToArray();
            offset += extensionBytes;
        }
        var payloadLength = data.Length - offset;
        if (packet.Padding)
        {
            if (payloadLength == 0)
                throw new RtpParseException("RTP packet claims padding but has no payload.");
            packet.PaddingLength = data[^1];
            if (packet.PaddingLength == 0 || packet.PaddingLength > payloadLength)
                throw new RtpParseException($"Invalid RTP padding length {packet.PaddingLength}.");
            payloadLength -= packet.PaddingLength;
        }
        packet.Payload = data.Slice(offset, payloadLength).ToArray();
        return packet;
    }

    public static RtpPacket Parse(byte[] data) => Parse(new ReadOnlySpan<byte>(data));

    /// <summary>Serializes the packet (payload included, no padding).</summary>
    public byte[] Serialize()
    {
        var header = new byte[12 + CsrcList.Count * 4];
        header[0] = (byte)((2 << 6) | (Extension ? 0x10 : 0) | CsrcList.Count);
        header[1] = (byte)((Marker ? 0x80 : 0) | (PayloadType & 0x7F));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2, 2), SequenceNumber);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4, 4), Timestamp);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(8, 4), Ssrc);
        for (var i = 0; i < CsrcList.Count; i++)
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(12 + i * 4, 4), CsrcList[i]);
        var result = new byte[header.Length + Payload.Length];
        header.CopyTo(result, 0);
        Payload.CopyTo(result, header.Length);
        return result;
    }

    /// <summary>
    /// Quick check used by the pcap classifier: does this UDP payload look
    /// like an RTP packet (version 2, plausible payload type)? RTCP packet
    /// types (200-204 in the second byte) are excluded: an RTP payload
    /// type is 7 bits, so a second byte of 200+ can only be RTCP.
    /// </summary>
    public static bool LooksLikeRtp(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12) return false;
        if ((data[0] >> 6) != 2) return false;
        if (data[1] is >= 200 and <= 204) return false;
        return true;
    }
}

public sealed class RtpParseException : Exception
{
    public RtpParseException(string message) : base(message) { }
}

/// <summary>
/// Per-stream RTP statistics: packet and loss counts from sequence-number
/// gaps (with 16-bit wrap handling) and interarrival jitter per RFC 3550
/// section 6.4.1. Arrival times are supplied by the caller in
/// milliseconds so the same code works for live capture and pcap replay.
/// </summary>
public sealed class RtpStreamStats
{
    private ushort? _lastSequence;
    private uint? _lastTimestamp;
    private double? _lastArrivalMs;
    private uint _expected;

    public uint Ssrc { get; }
    public int PayloadType { get; private set; } = -1;
    public long PacketsReceived { get; private set; }
    public long PacketsExpected { get; private set; }
    public long PacketsLost => Math.Max(0, PacketsExpected - PacketsReceived);
    public double LossPercent => PacketsExpected == 0 ? 0 : 100.0 * PacketsLost / PacketsExpected;
    /// <summary>Interarrival jitter in milliseconds (RFC 3550 estimator).</summary>
    public double JitterMs { get; private set; }
    public double? FirstArrivalMs { get; private set; }
    public double? LastArrivalMs { get; private set; }
    public double DurationMs => (FirstArrivalMs is null || LastArrivalMs is null) ? 0 : LastArrivalMs.Value - FirstArrivalMs.Value;

    public RtpStreamStats(uint ssrc)
    {
        Ssrc = ssrc;
    }

    /// <summary>Feeds one packet (with its arrival time in ms) into the statistics.</summary>
    public void Observe(RtpPacket packet, double arrivalMs)
    {
        if (PayloadType < 0)
            PayloadType = packet.PayloadType;
        if (_lastSequence is null)
        {
            _expected = 1;
            _lastSequence = packet.SequenceNumber;
            _lastTimestamp = packet.Timestamp;
            _lastArrivalMs = arrivalMs;
            FirstArrivalMs = arrivalMs;
            LastArrivalMs = arrivalMs;
            PacketsReceived = 1;
            PacketsExpected = 1;
            return;
        }
        // Sequence gap in 16-bit arithmetic: a positive delta means packets
        // were skipped (lost); a non-positive delta is a duplicate or reorder.
        var delta = (ushort)(packet.SequenceNumber - _lastSequence.Value);
        if (delta > 0 && delta < 0x8000)
        {
            _expected += delta;
            _lastSequence = packet.SequenceNumber;
        }
        else if (delta == 0)
        {
            // Duplicate: counts as received, not as expected.
        }
        else
        {
            // Reordered or wrapped late packet: count it, do not move the
            // expected counter backwards.
        }
        PacketsReceived++;

        // RFC 3550 interarrival jitter: D = (arrival - previous arrival) -
        // (timestamp - previous timestamp), in the timestamp clock's units,
        // converted here with the 8 kHz clock assumed for the timestamp.
        // The caller supplies arrival in ms; the timestamp delta is
        // converted from 8 kHz ticks to ms.
        var arrivalDelta = arrivalMs - _lastArrivalMs!.Value;
        var timestampDeltaMs = (int)(packet.Timestamp - _lastTimestamp!.Value) / 8.0;
        var d = arrivalDelta - timestampDeltaMs;
        JitterMs += (Math.Abs(d) - JitterMs) / 16.0;
        _lastTimestamp = packet.Timestamp;
        _lastArrivalMs = arrivalMs;
        LastArrivalMs = arrivalMs;
        PacketsExpected = Math.Max(PacketsExpected, _expected);
    }
}
