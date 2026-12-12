using System.Text;
using SipRtp.Rtp;
using SipRtp.Sip;

namespace SipRtp.Pcap;

/// <summary>One SIP message observed in a capture, with its flow and timestamp.</summary>
public sealed class ObservedSipMessage
{
    public required double TimestampMs { get; init; }
    public required string FlowKey { get; init; }
    public required SipMessage Message { get; init; }
}

/// <summary>One SIP dialog reconstructed from a capture, grouped by Call-ID.</summary>
public sealed class ObservedSipDialog
{
    public required string CallId { get; init; }
    public List<ObservedSipMessage> Messages { get; } = new();
    public string? From => Messages.FirstOrDefault()?.Message.From;
    public string? To => Messages.FirstOrDefault()?.Message.To;
}

/// <summary>One RTP stream observed in a capture, grouped by flow + SSRC.</summary>
public sealed class ObservedRtpStream
{
    public required string FlowKey { get; init; }
    public required RtpStreamStats Stats { get; init; }
    public int RtcpPackets { get; set; }
}

/// <summary>One transport flow (5-tuple, direction-normalized).</summary>
public sealed class ObservedFlow
{
    public required string Key { get; init; }
    public int PacketCount { get; set; }
    public long Bytes { get; set; }
    public string Classification { get; set; } = "other";
}

/// <summary>
/// Analyzes a pcap capture: groups packets into flows by 5-tuple,
/// classifies SIP vs RTP, reconstructs SIP dialogs by Call-ID, and
/// computes per-stream RTP statistics (packets, loss, jitter, duration).
/// </summary>
public sealed class PcapAnalyzer
{
    public List<ObservedFlow> Flows { get; } = new();
    public List<ObservedSipDialog> SipDialogs { get; } = new();
    public List<ObservedRtpStream> RtpStreams { get; } = new();
    public int TotalPackets { get; private set; }
    public int SipMessages { get; private set; }
    public int RtpPackets { get; private set; }
    public int RtcpPackets { get; private set; }
    public int UnclassifiedPackets { get; private set; }
    /// <summary>Timestamp of the first packet seen, in ms; dialog times print relative to it.</summary>
    public double FirstTimestampMs { get; private set; } = double.NaN;

    private static readonly string[] SipMethods =
        { "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER", "PRACK", "SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO", "MESSAGE", "UPDATE", "REFER" };

    /// <summary>Analyzes decoded packets. SDP media ports from SIP dialogs are used to confirm RTP flows.</summary>
    public void Analyze(IEnumerable<DecodedPacket> packets)
    {
        var flows = new Dictionary<string, ObservedFlow>();
        var dialogs = new Dictionary<string, ObservedSipDialog>();
        var streams = new Dictionary<string, ObservedRtpStream>();
        var rtpPorts = new HashSet<int>();

        foreach (var packet in packets)
        {
            TotalPackets++;
            if (double.IsNaN(FirstTimestampMs) || packet.Raw.TimestampMs < FirstTimestampMs)
                FirstTimestampMs = packet.Raw.TimestampMs;
            var key = packet.CanonicalFlowKey;
            if (!flows.TryGetValue(key, out var flow))
            {
                flow = new ObservedFlow { Key = key };
                flows[key] = flow;
            }
            flow.PacketCount++;
            flow.Bytes += packet.Payload.Length;

            if (TryParseSip(packet, out var sip))
            {
                SipMessages++;
                flow.Classification = "SIP";
                var callId = sip.CallId ?? "(no Call-ID)";
                if (!dialogs.TryGetValue(callId, out var dialog))
                {
                    dialog = new ObservedSipDialog { CallId = callId };
                    dialogs[callId] = dialog;
                }
                dialog.Messages.Add(new ObservedSipMessage
                {
                    TimestampMs = packet.Raw.TimestampMs,
                    FlowKey = key,
                    Message = sip
                });
                // Learn RTP media ports from SDP so RTP flows are classified
                // by the dialog that negotiated them, not by guessing.
                if (sip.Body.Length > 0 && string.Equals(sip.ContentType, "application/sdp", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        var sdp = SdpMessage.Parse(sip.BodyText);
                        foreach (var media in sdp.Media)
                            rtpPorts.Add(media.Port);
                    }
                    catch (SdpParseException) { /* ignore bad SDP in capture */ }
                }
                continue;
            }

            if (packet.IsUdp && IsRtcp(packet.Payload))
            {
                RtcpPackets++;
                flow.Classification = "RTCP";
                continue;
            }

            if (packet.IsUdp && IsRtp(packet, rtpPorts, out var rtp))
            {
                RtpPackets++;
                flow.Classification = "RTP";
                var streamKey = $"{key} SSRC 0x{rtp.Ssrc:x8}";
                if (!streams.TryGetValue(streamKey, out var stream))
                {
                    stream = new ObservedRtpStream { FlowKey = key, Stats = new RtpStreamStats(rtp.Ssrc) };
                    streams[streamKey] = stream;
                }
                stream.Stats.Observe(rtp, packet.Raw.TimestampMs);
                continue;
            }

            UnclassifiedPackets++;
        }

        Flows.AddRange(flows.Values.OrderByDescending(f => f.PacketCount));
        SipDialogs.AddRange(dialogs.Values.OrderBy(d => d.Messages.First().TimestampMs));
        RtpStreams.AddRange(streams.Values.OrderBy(s => s.Stats.FirstArrivalMs));
    }

    private static bool TryParseSip(DecodedPacket packet, out SipMessage message)
    {
        message = null!;
        // SIP usually lives on 5060/5061, but the payload decides: a SIP
        // message starts with a method or "SIP/2.0". TCP may carry a
        // partial message at the end of a segment; only whole messages
        // parse, the rest stays unclassified.
        var text = Encoding.UTF8.GetString(packet.Payload);
        var firstLine = text.Split('\n')[0].TrimEnd('\r');
        var looksSip = firstLine.StartsWith("SIP/2.0 ", StringComparison.Ordinal) ||
            SipMethods.Any(m => firstLine.StartsWith(m + " ", StringComparison.Ordinal));
        if (!looksSip) return false;
        try
        {
            message = SipMessage.Parse(packet.Payload);
            return true;
        }
        catch (SipParseException)
        {
            return false;
        }
    }

    private static bool IsRtp(DecodedPacket packet, HashSet<int> knownRtpPorts, out RtpPacket rtp)
    {
        rtp = null!;
        if (!RtpPacket.LooksLikeRtp(packet.Payload))
            return false;
        // Confirm by port when the dialog told us the media port, otherwise
        // accept any UDP payload with RTP version 2 and a sane length.
        if (knownRtpPorts.Count > 0 &&
            !knownRtpPorts.Contains(packet.SourcePort) &&
            !knownRtpPorts.Contains(packet.DestinationPort))
            return false;
        try
        {
            rtp = RtpPacket.Parse(packet.Payload);
            return true;
        }
        catch (RtpParseException)
        {
            return false;
        }
    }

    private static bool IsRtcp(byte[] payload)
    {
        if (payload.Length < 8) return false;
        if ((payload[0] >> 6) != 2) return false;
        var pt = payload[1];
        if (pt is < 200 or > 204) return false;
        try
        {
            var packets = RtcpPacket.ParseCompound(payload);
            return packets.Count > 0;
        }
        catch (RtcpParseException)
        {
            return false;
        }
    }

    /// <summary>Renders the analysis as a human-readable text report.</summary>
    public string Report(string sourceName)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"pcap analysis: {sourceName}");
        sb.AppendLine($"packets: {TotalPackets}  SIP messages: {SipMessages}  RTP packets: {RtpPackets}  RTCP packets: {RtcpPackets}  unclassified: {UnclassifiedPackets}");
        sb.AppendLine();
        sb.AppendLine($"flows ({Flows.Count}):");
        foreach (var flow in Flows)
            sb.AppendLine($"  {flow.Key}  packets={flow.PacketCount} bytes={flow.Bytes} [{flow.Classification}]");
        sb.AppendLine();
        sb.AppendLine($"SIP dialogs ({SipDialogs.Count}):");
        foreach (var dialog in SipDialogs)
        {
            sb.AppendLine($"  Call-ID: {dialog.CallId}");
            sb.AppendLine($"    From: {dialog.From}");
            sb.AppendLine($"    To:   {dialog.To}");
            foreach (var m in dialog.Messages)
            {
                var msg = m.Message;
                var summary = msg.IsRequest
                    ? $"{msg.Method} {msg.RequestUri}"
                    : $"{msg.StatusCode} {msg.ReasonPhrase}";
                var relativeMs = double.IsNaN(FirstTimestampMs) ? m.TimestampMs : m.TimestampMs - FirstTimestampMs;
                sb.AppendLine($"    {relativeMs,10:F1} ms  {summary}");
            }
        }
        sb.AppendLine();
        sb.AppendLine($"RTP streams ({RtpStreams.Count}):");
        foreach (var stream in RtpStreams)
        {
            var s = stream.Stats;
            sb.AppendLine($"  {stream.FlowKey} SSRC 0x{s.Ssrc:x8} PT {s.PayloadType}");
            sb.AppendLine($"    packets={s.PacketsReceived} expected={s.PacketsExpected} lost={s.PacketsLost} ({s.LossPercent:F1}%) jitter={s.JitterMs:F2} ms duration={s.DurationMs:F1} ms");
        }
        return sb.ToString();
    }
}
