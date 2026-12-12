using System.Buffers.Binary;
using System.Net;

namespace SipRtp.Pcap;

/// <summary>One packet from a pcap file, with its capture timestamp.</summary>
public sealed class PcapPacket
{
    public required DateTime Timestamp { get; init; }
    public required double TimestampMs { get; init; }
    public required byte[] Data { get; init; }
    public int OriginalLength { get; init; }
}

/// <summary>A decoded link-layer + IP + transport view of a captured packet.</summary>
public sealed class DecodedPacket
{
    public required PcapPacket Raw { get; init; }
    public required IPAddress SourceAddress { get; init; }
    public required IPAddress DestinationAddress { get; init; }
    public required int Protocol { get; init; } // 6 = TCP, 17 = UDP
    public required int SourcePort { get; init; }
    public required int DestinationPort { get; init; }
    public required byte[] Payload { get; init; }
    public bool IsTcp => Protocol == 6;
    public bool IsUdp => Protocol == 17;

    public string FlowKey =>
        $"{SourceAddress}:{SourcePort} -> {DestinationAddress}:{DestinationPort} {(IsTcp ? "TCP" : "UDP")}";

    /// <summary>Direction-normalized flow key so both directions group together.</summary>
    public string CanonicalFlowKey
    {
        get
        {
            var a = $"{SourceAddress}:{SourcePort}";
            var b = $"{DestinationAddress}:{DestinationPort}";
            var proto = IsTcp ? "TCP" : "UDP";
            return string.CompareOrdinal(a, b) <= 0 ? $"{a} <-> {b} {proto}" : $"{b} <-> {a} {proto}";
        }
    }
}

/// <summary>
/// Reads pcap files (RFC: libpcap file format). Supports both byte orders
/// (magic 0xa1b2c3d4 and 0xd4c3b2a1), microsecond and nanosecond
/// timestamps, and link types Ethernet (1) and Linux cooked capture (113).
/// IPv4 only; IPv6 packets are skipped with a count, not an error.
/// </summary>
public sealed class PcapReader
{
    public int LinkType { get; private set; }
    public int SnapLength { get; private set; }
    public bool NanoSecondTimestamps { get; private set; }
    public int PacketsSkippedNonIp { get; private set; }
    public int PacketsSkippedIpv6 { get; private set; }

    public List<PcapPacket> ReadAll(byte[] bytes)
    {
        var packets = new List<PcapPacket>();
        if (bytes.Length < 24)
            throw new PcapParseException("File is shorter than the 24-byte pcap global header.");
        var magic = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(0, 4));
        bool swapped;
        switch (magic)
        {
            case 0xa1b2c3d4:
                swapped = false;
                NanoSecondTimestamps = false;
                break;
            case 0xd4c3b2a1:
                swapped = true;
                NanoSecondTimestamps = false;
                break;
            case 0xa1b23c4d:
                swapped = false;
                NanoSecondTimestamps = true;
                break;
            case 0x4d3cb2a1:
                swapped = true;
                NanoSecondTimestamps = true;
                break;
            default:
                throw new PcapParseException($"Unrecognized pcap magic 0x{magic:x8}.");
        }
        ushort ReadU16(int offset) => swapped
            ? BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(offset, 2))
            : BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset, 2));
        uint ReadU32(int offset) => swapped
            ? BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset, 4))
            : BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(offset, 4));

        var versionMajor = ReadU16(4);
        var versionMinor = ReadU16(6);
        if (versionMajor != 2)
            throw new PcapParseException($"Unsupported pcap version {versionMajor}.{versionMinor}.");
        SnapLength = (int)ReadU32(16);
        LinkType = (int)ReadU32(20);
        if (LinkType is not (1 or 113))
            throw new PcapParseException($"Unsupported link type {LinkType}; only Ethernet (1) and Linux cooked capture (113) are supported.");

        var offset = 24;
        var firstTimestampMs = -1.0;
        while (offset + 16 <= bytes.Length)
        {
            var tsSec = ReadU32(offset);
            var tsFrac = ReadU32(offset + 4);
            var inclLen = (int)ReadU32(offset + 8);
            var origLen = (int)ReadU32(offset + 12);
            offset += 16;
            if (inclLen < 0 || offset + inclLen > bytes.Length)
                throw new PcapParseException($"Packet record at offset {offset - 16} claims {inclLen} bytes, past end of file.");
            var data = bytes.AsSpan(offset, inclLen).ToArray();
            offset += inclLen;
            var timestampMs = tsSec * 1000.0 + tsFrac / (NanoSecondTimestamps ? 1_000_000.0 : 1000.0);
            if (firstTimestampMs < 0) firstTimestampMs = timestampMs;
            packets.Add(new PcapPacket
            {
                Timestamp = DateTimeOffset.FromUnixTimeSeconds(tsSec).UtcDateTime,
                TimestampMs = timestampMs,
                Data = data,
                OriginalLength = origLen
            });
        }
        if (offset != bytes.Length)
            throw new PcapParseException($"Trailing {bytes.Length - offset} bytes after the last packet record.");
        return packets;
    }

    public List<PcapPacket> ReadAll(string path) => ReadAll(File.ReadAllBytes(path));

    /// <summary>Decodes link, IP, and transport headers. Returns null for non-IPv4 packets.</summary>
    public DecodedPacket? Decode(PcapPacket packet)
    {
        var data = packet.Data;
        var ipOffset = LinkType switch
        {
            1 => 14,   // Ethernet header
            113 => 16, // Linux cooked capture header
            _ => throw new PcapParseException($"Unsupported link type {LinkType}.")
        };
        if (data.Length < ipOffset + 1)
        {
            PacketsSkippedNonIp++;
            return null;
        }
        if (LinkType == 1)
        {
            var etherType = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(12, 2));
            if (etherType != 0x0800)
            {
                if (etherType == 0x86DD) PacketsSkippedIpv6++;
                else PacketsSkippedNonIp++;
                return null;
            }
        }
        else
        {
            // Linux cooked capture: protocol is the last 2 bytes of the header.
            var protocol = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(14, 2));
            if (protocol != 0x0800)
            {
                if (protocol == 0x86DD) PacketsSkippedIpv6++;
                else PacketsSkippedNonIp++;
                return null;
            }
        }
        if (data.Length < ipOffset + 20)
        {
            PacketsSkippedNonIp++;
            return null;
        }
        var version = data[ipOffset] >> 4;
        if (version != 4)
        {
            if (version == 6) PacketsSkippedIpv6++;
            else PacketsSkippedNonIp++;
            return null;
        }
        var ihl = (data[ipOffset] & 0x0F) * 4;
        if (ihl < 20 || data.Length < ipOffset + ihl)
        {
            PacketsSkippedNonIp++;
            return null;
        }
        var protocolNumber = data[ipOffset + 9];
        if (protocolNumber is not (6 or 17))
        {
            PacketsSkippedNonIp++;
            return null;
        }
        var src = new IPAddress(data.AsSpan(ipOffset + 12, 4));
        var dst = new IPAddress(data.AsSpan(ipOffset + 16, 4));
        var transportOffset = ipOffset + ihl;
        if (data.Length < transportOffset + 4)
        {
            PacketsSkippedNonIp++;
            return null;
        }
        var srcPort = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(transportOffset, 2));
        var dstPort = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(transportOffset + 2, 2));
        var payloadOffset = protocolNumber == 17
            ? transportOffset + 8
            : transportOffset + (data[transportOffset + 12] >> 4) * 4;
        if (payloadOffset > data.Length)
        {
            PacketsSkippedNonIp++;
            return null;
        }
        return new DecodedPacket
        {
            Raw = packet,
            SourceAddress = src,
            DestinationAddress = dst,
            Protocol = protocolNumber,
            SourcePort = srcPort,
            DestinationPort = dstPort,
            Payload = data.AsSpan(payloadOffset).ToArray()
        };
    }
}

public sealed class PcapParseException : Exception
{
    public PcapParseException(string message) : base(message) { }
}
