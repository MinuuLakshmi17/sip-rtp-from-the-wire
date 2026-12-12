using System.Buffers.Binary;
using SipRtp.Rtp;

namespace SipRtp.Tests;

public sealed class RtpTests
{
    private static byte[] BuildRtpPacket(
        ushort sequence, uint timestamp, uint ssrc, int payloadType = 0,
        byte[]? payload = null, bool marker = false, uint[]? csrc = null,
        ushort? extensionProfile = null, byte[]? extensionData = null,
        int padding = 0)
    {
        var csrcCount = csrc?.Length ?? 0;
        var headerLength = 12 + csrcCount * 4 + (extensionData is null ? 0 : 4 + extensionData.Length);
        var body = payload ?? new byte[] { 0xAA, 0xBB, 0xCC };
        var packet = new byte[headerLength + body.Length + padding];
        packet[0] = (byte)((2 << 6) | (padding > 0 ? 0x20 : 0) | (extensionData is null ? 0 : 0x10) | csrcCount);
        packet[1] = (byte)((marker ? 0x80 : 0) | (payloadType & 0x7F));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4, 4), timestamp);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(8, 4), ssrc);
        var offset = 12;
        if (csrc is not null)
        {
            foreach (var c in csrc)
            {
                BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), (ushort)(c >> 16));
                BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset + 2, 2), (ushort)c);
                offset += 4;
            }
        }
        if (extensionData is not null)
        {
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), extensionProfile ?? 0xBEDE);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset + 2, 2), (ushort)(extensionData.Length / 4));
            offset += 4;
            extensionData.CopyTo(packet, offset);
            offset += extensionData.Length;
        }
        body.CopyTo(packet, offset);
        if (padding > 0)
            packet[^1] = (byte)padding;
        return packet;
    }

    [Fact]
    public void ParsesBasicRtpPacket()
    {
        var packet = RtpPacket.Parse(BuildRtpPacket(42, 1600, 0x12345678, payloadType: 0, marker: true));
        Assert.Equal(2, packet.Version);
        Assert.False(packet.Padding);
        Assert.False(packet.Extension);
        Assert.Equal(0, packet.CsrcCount);
        Assert.True(packet.Marker);
        Assert.Equal(0, packet.PayloadType);
        Assert.Equal(42, packet.SequenceNumber);
        Assert.Equal(1600u, packet.Timestamp);
        Assert.Equal(0x12345678u, packet.Ssrc);
        Assert.Equal(new byte[] { 0xAA, 0xBB, 0xCC }, packet.Payload);
    }

    [Fact]
    public void ParsesCsrcAndExtension()
    {
        var packet = RtpPacket.Parse(BuildRtpPacket(7, 320, 0x11111111,
            csrc: new uint[] { 0x22222222, 0x33333333 },
            extensionProfile: 0xBEDE, extensionData: new byte[] { 1, 2, 3, 4 }));
        Assert.Equal(2, packet.CsrcCount);
        Assert.Equal(new uint[] { 0x22222222, 0x33333333 }, packet.CsrcList);
        Assert.True(packet.Extension);
        Assert.Equal((ushort?)0xBEDE, packet.ExtensionProfile);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, packet.ExtensionData);
        Assert.Equal(12 + 8 + 8, packet.HeaderLength);
    }

    [Fact]
    public void ParsesPadding()
    {
        var packet = RtpPacket.Parse(BuildRtpPacket(9, 480, 0x11111111, padding: 4));
        Assert.True(packet.Padding);
        Assert.Equal(4, packet.PaddingLength);
        Assert.Equal(new byte[] { 0xAA, 0xBB, 0xCC }, packet.Payload);
    }

    [Fact]
    public void RejectsWrongVersion()
    {
        var bytes = BuildRtpPacket(1, 0, 1);
        bytes[0] = (byte)((1 << 6) | (bytes[0] & 0x3F));
        Assert.Throws<RtpParseException>(() => RtpPacket.Parse(bytes));
    }

    [Fact]
    public void RejectsTruncatedPacket()
    {
        Assert.Throws<RtpParseException>(() => RtpPacket.Parse(new byte[8]));
        var bytes = BuildRtpPacket(1, 0, 1, csrc: new uint[] { 1, 2 });
        Assert.Throws<RtpParseException>(() => RtpPacket.Parse(bytes[..14]));
    }

    [Fact]
    public void RejectsBadPaddingLength()
    {
        var bytes = BuildRtpPacket(1, 0, 1, padding: 4);
        bytes[^1] = 99;
        Assert.Throws<RtpParseException>(() => RtpPacket.Parse(bytes));
    }

    [Fact]
    public void SerializeRoundTrip()
    {
        var original = BuildRtpPacket(100, 16000, 0xDEADBEEF, payloadType: 8, marker: true);
        var packet = RtpPacket.Parse(original);
        var reserialized = packet.Serialize();
        var reparsed = RtpPacket.Parse(reserialized);
        Assert.Equal(packet.SequenceNumber, reparsed.SequenceNumber);
        Assert.Equal(packet.Timestamp, reparsed.Timestamp);
        Assert.Equal(packet.Ssrc, reparsed.Ssrc);
        Assert.Equal(packet.Payload, reparsed.Payload);
    }

    [Fact]
    public void LooksLikeRtpClassifier()
    {
        Assert.True(RtpPacket.LooksLikeRtp(BuildRtpPacket(1, 0, 1)));
        Assert.False(RtpPacket.LooksLikeRtp(new byte[] { 0x47, 0x40, 0x00, 0x10 })); // MPEG-TS sync
        Assert.False(RtpPacket.LooksLikeRtp(new byte[8]));
    }

    [Fact]
    public void StreamStatsCountsLossFromSequenceGaps()
    {
        var stats = new RtpStreamStats(0x12345678);
        foreach (var seq in new ushort[] { 1, 2, 3, 5, 6 })
            stats.Observe(RtpPacket.Parse(BuildRtpPacket(seq, (uint)(seq * 160), 0x12345678)), seq * 20.0);
        Assert.Equal(5, stats.PacketsReceived);
        Assert.Equal(6, stats.PacketsExpected);
        Assert.Equal(1, stats.PacketsLost);
        Assert.Equal(100.0 * 1 / 6, stats.LossPercent, precision: 3);
    }

    [Fact]
    public void StreamStatsHandlesSequenceWraparound()
    {
        var stats = new RtpStreamStats(0x12345678);
        foreach (var seq in new ushort[] { 65534, 65535, 0, 1 })
            stats.Observe(RtpPacket.Parse(BuildRtpPacket(seq, (uint)(seq * 160), 0x12345678)), 20.0);
        Assert.Equal(4, stats.PacketsReceived);
        Assert.Equal(0, stats.PacketsLost);
    }

    [Fact]
    public void StreamStatsIgnoresDuplicateSequence()
    {
        var stats = new RtpStreamStats(0x12345678);
        stats.Observe(RtpPacket.Parse(BuildRtpPacket(10, 1600, 0x12345678)), 0);
        stats.Observe(RtpPacket.Parse(BuildRtpPacket(10, 1600, 0x12345678)), 20.0);
        stats.Observe(RtpPacket.Parse(BuildRtpPacket(11, 1760, 0x12345678)), 40.0);
        Assert.Equal(3, stats.PacketsReceived);
        Assert.Equal(0, stats.PacketsLost);
    }

    [Fact]
    public void StreamStatsJitterIsZeroForPerfectSpacing()
    {
        var stats = new RtpStreamStats(0x12345678);
        for (var i = 0; i < 5; i++)
            stats.Observe(RtpPacket.Parse(BuildRtpPacket((ushort)(i + 1), (uint)(i * 160), 0x12345678)), i * 20.0);
        Assert.Equal(0, stats.JitterMs, precision: 6);
        Assert.Equal(80.0, stats.DurationMs);
    }

    [Fact]
    public void StreamStatsJitterGrowsWithLateArrival()
    {
        var stats = new RtpStreamStats(0x12345678);
        stats.Observe(RtpPacket.Parse(BuildRtpPacket(1, 0, 0x12345678)), 0);
        stats.Observe(RtpPacket.Parse(BuildRtpPacket(2, 160, 0x12345678)), 20.0);
        // Third packet arrives 10 ms late: D = (50-20) - (320-160)/8 = 30-20 = 10.
        stats.Observe(RtpPacket.Parse(BuildRtpPacket(3, 320, 0x12345678)), 50.0);
        Assert.Equal(10.0 / 16, stats.JitterMs, precision: 6);
    }
}

public sealed class RtcpTests
{
    private static byte[] BuildSenderReport()
    {
        var body = new byte[28 + 24];
        body[0] = 0x81; // version 2, RC 1
        body[1] = 200;  // SR
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(2, 2), (ushort)((body.Length / 4) - 1));
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(4, 4), 0x11223344);
        BinaryPrimitives.WriteUInt64BigEndian(body.AsSpan(8, 8), 0x1234567890ABCDEF);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(16, 4), 0x55667788);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(20, 4), 100);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(24, 4), 16000);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(28, 4), 0xAABBCCDD);
        body[32] = 5; // fraction lost
        body[33] = 0; body[34] = 0; body[35] = 3; // cumulative lost 3
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(36, 4), 0x00001234);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(40, 4), 0x00000064);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(44, 4), 0x11111111);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(48, 4), 0x22222222);
        return body;
    }

    [Fact]
    public void ParsesSenderReport()
    {
        var packets = RtcpPacket.ParseCompound(BuildSenderReport());
        Assert.Single(packets);
        var sr = packets[0];
        Assert.Equal("SR", sr.TypeName);
        Assert.Equal(200, sr.PacketType);
        Assert.Equal(0x11223344u, sr.SenderSsrc);
        Assert.Equal(0x1234567890ABCDEFul, sr.NtpTimestamp);
        Assert.Equal(0x55667788u, sr.RtpTimestamp);
        Assert.Equal(100u, sr.SenderPacketCount);
        Assert.Equal(16000u, sr.SenderOctetCount);
        Assert.Single(sr.ReportBlocks);
        var block = sr.ReportBlocks[0];
        Assert.Equal(0xAABBCCDDu, block.Ssrc);
        Assert.Equal(5, block.FractionLost);
        Assert.Equal(3, block.CumulativeLost);
        Assert.Equal(0x1234u, block.ExtendedHighestSequence);
        Assert.Equal(100u, block.Jitter);
        Assert.Equal(0x11111111u, block.LastSenderReport);
        Assert.Equal(0x22222222u, block.DelaySinceLastSenderReport);
    }

    [Fact]
    public void ParsesReceiverReport()
    {
        var body = new byte[8 + 24];
        body[0] = 0x81;
        body[1] = 201; // RR
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(2, 2), (ushort)((body.Length / 4) - 1));
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(4, 4), 0x99887766);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(8, 4), 0xAABBCCDD);
        body[12] = 10;
        body[13] = 0; body[14] = 0; body[15] = 7;
        var rr = RtcpPacket.ParseCompound(body)[0];
        Assert.Equal("RR", rr.TypeName);
        Assert.Equal(0x99887766u, rr.SenderSsrc);
        Assert.Single(rr.ReportBlocks);
        Assert.Equal(10, rr.ReportBlocks[0].FractionLost);
        Assert.Equal(7, rr.ReportBlocks[0].CumulativeLost);
    }

    [Fact]
    public void ParsesCompoundPacket()
    {
        var sr = BuildSenderReport();
        var bye = new byte[8];
        bye[0] = 0x81; // version 2, SC 1
        bye[1] = 203;  // BYE
        BinaryPrimitives.WriteUInt16BigEndian(bye.AsSpan(2, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(bye.AsSpan(4, 4), 0x11223344);
        var compound = sr.Concat(bye).ToArray();
        var packets = RtcpPacket.ParseCompound(compound);
        Assert.Equal(2, packets.Count);
        Assert.Equal("SR", packets[0].TypeName);
        Assert.Equal("BYE", packets[1].TypeName);
        Assert.Equal(0x11223344u, packets[1].ByeSources[0]);
    }

    [Fact]
    public void RejectsWrongVersion()
    {
        var body = BuildSenderReport();
        body[0] = 0x41; // version 1
        Assert.Throws<RtcpParseException>(() => RtcpPacket.ParseCompound(body));
    }

    [Fact]
    public void RejectsTruncatedPacket()
    {
        var body = BuildSenderReport();
        Assert.Throws<RtcpParseException>(() => RtcpPacket.ParseCompound(body[..20]));
    }
}
