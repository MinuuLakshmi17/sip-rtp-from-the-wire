using System.Buffers.Binary;

namespace SipRtp.Rtp;

/// <summary>One report block inside an RTCP sender or receiver report.</summary>
public sealed class RtcpReportBlock
{
    public uint Ssrc { get; set; }
    public byte FractionLost { get; set; }
    public int CumulativeLost { get; set; }
    public uint ExtendedHighestSequence { get; set; }
    public uint Jitter { get; set; }
    public uint LastSenderReport { get; set; }
    public uint DelaySinceLastSenderReport { get; set; }
}

/// <summary>
/// An RTCP packet (RFC 3550 section 6). Parses sender reports (PT 200),
/// receiver reports (PT 201), source descriptions (PT 202, items skipped),
/// and BYE (PT 203). Compound packets are parsed one packet at a time by
/// <see cref="ParseCompound"/>.
/// </summary>
public sealed class RtcpPacket
{
    public int Version { get; private set; }
    public bool Padding { get; private set; }
    public int ReportCount { get; private set; }
    public int PacketType { get; private set; }
    public uint SenderSsrc { get; private set; }

    // Sender report fields (PT 200 only).
    public ulong? NtpTimestamp { get; private set; }
    public uint? RtpTimestamp { get; private set; }
    public uint? SenderPacketCount { get; private set; }
    public uint? SenderOctetCount { get; private set; }

    public List<RtcpReportBlock> ReportBlocks { get; } = new();

    // BYE fields (PT 203 only).
    public List<uint> ByeSources { get; } = new();
    public string? ByeReason { get; private set; }

    public string TypeName => PacketType switch
    {
        200 => "SR",
        201 => "RR",
        202 => "SDES",
        203 => "BYE",
        204 => "APP",
        _ => $"PT {PacketType}"
    };

    /// <summary>Parses every RTCP packet in a compound datagram.</summary>
    public static List<RtcpPacket> ParseCompound(ReadOnlySpan<byte> data)
    {
        var packets = new List<RtcpPacket>();
        var offset = 0;
        while (offset + 4 <= data.Length)
        {
            var packet = ParseOne(data[offset..], out var consumed);
            packets.Add(packet);
            offset += consumed;
        }
        if (offset != data.Length)
            throw new RtcpParseException($"Compound RTCP datagram has {data.Length - offset} trailing bytes.");
        return packets;
    }

    private static RtcpPacket ParseOne(ReadOnlySpan<byte> data, out int consumed)
    {
        if (data.Length < 4)
            throw new RtcpParseException("RTCP packet is shorter than 4 bytes.");
        var packet = new RtcpPacket();
        packet.Version = data[0] >> 6;
        if (packet.Version != 2)
            throw new RtcpParseException($"Unsupported RTCP version {packet.Version}; expected 2.");
        packet.Padding = (data[0] & 0x20) != 0;
        packet.ReportCount = data[0] & 0x1F;
        packet.PacketType = data[1];
        var lengthWords = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
        var totalBytes = (lengthWords + 1) * 4;
        if (data.Length < totalBytes)
            throw new RtcpParseException($"RTCP packet claims {totalBytes} bytes but only {data.Length} are present.");
        consumed = totalBytes;
        var body = data.Slice(0, totalBytes);

        switch (packet.PacketType)
        {
            case 200:
            case 201:
                packet.ParseSrRr(body);
                break;
            case 202:
                packet.ParseSdes(body);
                break;
            case 203:
                packet.ParseBye(body);
                break;
            default:
                // APP and other types: only the header and sender SSRC are read.
                if (body.Length >= 8)
                    packet.SenderSsrc = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4));
                break;
        }
        return packet;
    }

    private void ParseSrRr(ReadOnlySpan<byte> body)
    {
        if (body.Length < 8)
            throw new RtcpParseException("RTCP SR/RR packet is shorter than 8 bytes.");
        SenderSsrc = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4));
        var offset = 8;
        if (PacketType == 200)
        {
            if (body.Length < 28)
                throw new RtcpParseException("RTCP sender report is shorter than 28 bytes.");
            NtpTimestamp = BinaryPrimitives.ReadUInt64BigEndian(body.Slice(8, 8));
            RtpTimestamp = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(16, 4));
            SenderPacketCount = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(20, 4));
            SenderOctetCount = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(24, 4));
            offset = 28;
        }
        for (var i = 0; i < ReportCount; i++)
        {
            if (body.Length < offset + 24)
                throw new RtcpParseException("RTCP packet is truncated inside a report block.");
            var block = new RtcpReportBlock
            {
                Ssrc = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset, 4)),
                FractionLost = body[offset + 4],
                CumulativeLost = (body[offset + 5] << 16) | (body[offset + 6] << 8) | body[offset + 7],
                ExtendedHighestSequence = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset + 8, 4)),
                Jitter = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset + 12, 4)),
                LastSenderReport = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset + 16, 4)),
                DelaySinceLastSenderReport = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset + 20, 4))
            };
            // Cumulative lost is a signed 24-bit integer.
            if ((block.CumulativeLost & 0x800000) != 0)
                block.CumulativeLost -= 0x1000000;
            ReportBlocks.Add(block);
            offset += 24;
        }
    }

    private void ParseSdes(ReadOnlySpan<byte> body)
    {
        if (body.Length < 8)
            throw new RtcpParseException("RTCP SDES packet is shorter than 8 bytes.");
        SenderSsrc = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4));
        // SDES items are informational only; the count is in the header.
    }

    private void ParseBye(ReadOnlySpan<byte> body)
    {
        if (body.Length < 8)
            throw new RtcpParseException("RTCP BYE packet is shorter than 8 bytes.");
        for (var i = 0; i < ReportCount; i++)
        {
            if (body.Length < 4 + (i + 1) * 4)
                throw new RtcpParseException("RTCP BYE packet is truncated inside the source list.");
            ByeSources.Add(BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4 + i * 4, 4)));
        }
        var offset = 4 + ReportCount * 4;
        if (body.Length > offset)
        {
            var reasonLength = body[offset];
            if (body.Length >= offset + 1 + reasonLength)
                ByeReason = System.Text.Encoding.UTF8.GetString(body.Slice(offset + 1, reasonLength));
        }
    }
}

public sealed class RtcpParseException : Exception
{
    public RtcpParseException(string message) : base(message) { }
}
