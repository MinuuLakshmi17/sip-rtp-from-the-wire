using System.Buffers.Binary;
using System.Net;
using System.Text;
using SipRtp.Pcap;
using SipRtp.Rtp;
using SipRtp.Sip;

namespace SipRtp.Tests;

/// <summary>
/// Builds pcap files in memory (Ethernet + IPv4 + UDP) so the reader and
/// analyzer are verified without a live capture.
/// </summary>
public static class PcapBuilder
{
    public static byte[] BuildEthernetFrame(IPAddress src, IPAddress dst, int srcPort, int dstPort, byte[] payload)
    {
        var udpLength = 8 + payload.Length;
        var ipLength = 20 + udpLength;
        var frame = new byte[14 + ipLength];
        // Ethernet header: dst MAC, src MAC, EtherType IPv4.
        frame[0] = 0x02; frame[5] = 0x02;
        frame[6] = 0x02; frame[11] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), 0x0800);
        // IPv4 header.
        frame[14] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16, 2), (ushort)ipLength);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(18, 2), 1); // identification
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(20, 2), 0x4000); // DF
        frame[22] = 64; // TTL
        frame[23] = 17; // UDP
        src.GetAddressBytes().CopyTo(frame, 26);
        dst.GetAddressBytes().CopyTo(frame, 30);
        // UDP header.
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(34, 2), (ushort)srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(36, 2), (ushort)dstPort);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(38, 2), (ushort)udpLength);
        payload.CopyTo(frame, 42);
        return frame;
    }

    public static byte[] BuildPcap(int linkType, params (double timestampMs, byte[] frame)[] packets)
    {
        using var stream = new MemoryStream();
        var header = new byte[24];
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(0, 4), 0xa1b2c3d4);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4, 2), 2);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6, 2), 4);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(16, 4), 65535);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(20, 4), (uint)linkType);
        stream.Write(header);
        foreach (var (timestampMs, frame) in packets)
        {
            var record = new byte[16];
            var sec = (uint)(timestampMs / 1000);
            var usec = (uint)((timestampMs % 1000) * 1000);
            BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(0, 4), sec);
            BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(4, 4), usec);
            BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(8, 4), (uint)frame.Length);
            BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(12, 4), (uint)frame.Length);
            stream.Write(record);
            stream.Write(frame);
        }
        return stream.ToArray();
    }

    public static byte[] SipFrame(IPAddress src, IPAddress dst, int srcPort, int dstPort, string sipText) =>
        BuildEthernetFrame(src, dst, srcPort, dstPort, Encoding.UTF8.GetBytes(sipText));

    public static byte[] RtpFrame(IPAddress src, IPAddress dst, int srcPort, int dstPort, byte[] rtpBytes) =>
        BuildEthernetFrame(src, dst, srcPort, dstPort, rtpBytes);
}

public sealed class PcapTests
{
    private static readonly IPAddress Alice = IPAddress.Parse("10.0.0.1");
    private static readonly IPAddress Server = IPAddress.Parse("10.0.0.2");

    private static string RegisterText(string callId, int cseq, string branch) =>
        $"REGISTER sip:127.0.0.1 SIP/2.0\r\n" +
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=" + branch + "\r\n" +
        "Max-Forwards: 70\r\n" +
        "From: <sip:alice@127.0.0.1>;tag=a1\r\n" +
        "To: <sip:alice@127.0.0.1>\r\n" +
        $"Call-ID: {callId}\r\n" +
        $"CSeq: {cseq} REGISTER\r\n" +
        "Contact: <sip:alice@10.0.0.1:5060>\r\n" +
        "Content-Length: 0\r\n\r\n";

    private static string ResponseText(string callId, int cseq, string method, int code, string reason, string branch) =>
        $"SIP/2.0 {code} {reason}\r\n" +
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=" + branch + "\r\n" +
        "From: <sip:alice@127.0.0.1>;tag=a1\r\n" +
        "To: <sip:alice@127.0.0.1>;tag=b1\r\n" +
        $"Call-ID: {callId}\r\n" +
        $"CSeq: {cseq} {method}\r\n" +
        "Content-Length: 0\r\n\r\n";

    private static byte[] BuildRtpBytes(ushort seq, uint ts, uint ssrc)
    {
        var packet = new byte[12 + 160];
        packet[0] = 0x80;
        packet[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), seq);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4, 4), ts);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(8, 4), ssrc);
        return packet;
    }

    [Fact]
    public void ReaderParsesGlobalHeaderAndRecords()
    {
        var pcap = PcapBuilder.BuildPcap(1,
            (1000.0, PcapBuilder.SipFrame(Alice, Server, 5060, 5060, RegisterText("c1", 1, "z9hG4bK1"))),
            (1050.0, PcapBuilder.SipFrame(Server, Alice, 5060, 5060, ResponseText("c1", 1, "REGISTER", 200, "OK", "z9hG4bK1"))));
        var reader = new PcapReader();
        var packets = reader.ReadAll(pcap);
        Assert.Equal(2, packets.Count);
        Assert.Equal(1, reader.LinkType);
        Assert.Equal(1000.0, packets[0].TimestampMs);
        Assert.Equal(1050.0, packets[1].TimestampMs);
    }

    [Fact]
    public void ReaderRejectsBadMagic()
    {
        Assert.Throws<PcapParseException>(() => new PcapReader().ReadAll(new byte[32]));
    }

    [Fact]
    public void ReaderRejectsTruncatedRecord()
    {
        var pcap = PcapBuilder.BuildPcap(1, (1000.0, new byte[20]));
        Assert.Throws<PcapParseException>(() => new PcapReader().ReadAll(pcap[..30]));
    }

    [Fact]
    public void ReaderRejectsUnsupportedLinkType()
    {
        var pcap = PcapBuilder.BuildPcap(101, (1000.0, new byte[20]));
        Assert.Throws<PcapParseException>(() => new PcapReader().ReadAll(pcap));
    }

    [Fact]
    public void DecodeExtractsIpAndUdpHeaders()
    {
        var pcap = PcapBuilder.BuildPcap(1,
            (1000.0, PcapBuilder.SipFrame(Alice, Server, 5060, 5060, RegisterText("c1", 1, "z9hG4bK1"))));
        var reader = new PcapReader();
        var decoded = reader.Decode(reader.ReadAll(pcap)[0]);
        Assert.NotNull(decoded);
        Assert.Equal(Alice, decoded.SourceAddress);
        Assert.Equal(Server, decoded.DestinationAddress);
        Assert.Equal(5060, decoded.SourcePort);
        Assert.True(decoded.IsUdp);
        Assert.StartsWith("REGISTER", Encoding.UTF8.GetString(decoded.Payload));
    }

    [Fact]
    public void AnalyzerReconstructsSipDialogAndRtpStream()
    {
        var packets = new List<(double, byte[])>();
        // REGISTER dialog: request, 401, request with auth, 200.
        packets.Add((0.0, PcapBuilder.SipFrame(Alice, Server, 5060, 5060, RegisterText("reg1", 1, "z9hG4bK1"))));
        packets.Add((10.0, PcapBuilder.SipFrame(Server, Alice, 5060, 5060, ResponseText("reg1", 1, "REGISTER", 401, "Unauthorized", "z9hG4bK1"))));
        packets.Add((20.0, PcapBuilder.SipFrame(Alice, Server, 5060, 5060, RegisterText("reg1", 2, "z9hG4bK2"))));
        packets.Add((30.0, PcapBuilder.SipFrame(Server, Alice, 5060, 5060, ResponseText("reg1", 2, "REGISTER", 200, "OK", "z9hG4bK2"))));
        // RTP stream: 50 packets, seq 25 and 26 missing, 20 ms apart.
        var ssrc = 0x12345678u;
        for (var i = 1; i <= 50; i++)
        {
            if (i is 25 or 26) continue;
            var ts = 1000.0 + i * 20;
            packets.Add((ts, PcapBuilder.RtpFrame(Alice, Server, 5004, 5004, BuildRtpBytes((ushort)i, (uint)(i * 160), ssrc))));
        }
        var pcap = PcapBuilder.BuildPcap(1, packets.ToArray());
        var reader = new PcapReader();
        var decoded = reader.ReadAll(pcap).Select(p => reader.Decode(p)!).ToList();
        var analyzer = new PcapAnalyzer();
        analyzer.Analyze(decoded);

        Assert.Equal(52, analyzer.TotalPackets);
        Assert.Equal(4, analyzer.SipMessages);
        Assert.Equal(48, analyzer.RtpPackets);
        Assert.Single(analyzer.SipDialogs);
        Assert.Equal("reg1", analyzer.SipDialogs[0].CallId);
        Assert.Equal(4, analyzer.SipDialogs[0].Messages.Count);
        Assert.Single(analyzer.RtpStreams);
        var stats = analyzer.RtpStreams[0].Stats;
        Assert.Equal(48, stats.PacketsReceived);
        Assert.Equal(50, stats.PacketsExpected);
        Assert.Equal(2, stats.PacketsLost);
        Assert.Equal(4.0, stats.LossPercent);
        Assert.Equal(0x12345678u, stats.Ssrc);
    }

    [Fact]
    public void AnalyzerGroupsBothDirectionsIntoOneFlow()
    {
        var pcap = PcapBuilder.BuildPcap(1,
            (0.0, PcapBuilder.SipFrame(Alice, Server, 5060, 5060, RegisterText("c1", 1, "z9hG4bK1"))),
            (10.0, PcapBuilder.SipFrame(Server, Alice, 5060, 5060, ResponseText("c1", 1, "REGISTER", 200, "OK", "z9hG4bK1"))));
        var reader = new PcapReader();
        var decoded = reader.ReadAll(pcap).Select(p => reader.Decode(p)!).ToList();
        var analyzer = new PcapAnalyzer();
        analyzer.Analyze(decoded);
        Assert.Single(analyzer.Flows);
        Assert.Equal(2, analyzer.Flows[0].PacketCount);
        Assert.Equal("SIP", analyzer.Flows[0].Classification);
    }

    [Fact]
    public void AnalyzerIgnoresNonSipUdpPayloads()
    {
        var pcap = PcapBuilder.BuildPcap(1,
            (0.0, PcapBuilder.BuildEthernetFrame(Alice, Server, 1234, 5678, Encoding.UTF8.GetBytes("hello"))));
        var reader = new PcapReader();
        var decoded = reader.ReadAll(pcap).Select(p => reader.Decode(p)!).ToList();
        var analyzer = new PcapAnalyzer();
        analyzer.Analyze(decoded);
        Assert.Equal(1, analyzer.TotalPackets);
        Assert.Equal(0, analyzer.SipMessages);
        Assert.Equal(0, analyzer.RtpPackets);
        Assert.Equal(1, analyzer.UnclassifiedPackets);
    }
}
