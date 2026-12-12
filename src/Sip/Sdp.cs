namespace SipRtp.Sip;

/// <summary>
/// A parsed Session Description Protocol body (RFC 8866). Only the fields
/// a SIP client needs are modeled: origin, session name, connection data,
/// timing, and media descriptions with their attributes.
/// </summary>
public sealed class SdpMessage
{
    public string Version { get; set; } = "0";
    public string OriginUsername { get; set; } = "-";
    public string OriginSessionId { get; set; } = "0";
    public string OriginSessionVersion { get; set; } = "0";
    public string OriginNetType { get; set; } = "IN";
    public string OriginAddrType { get; set; } = "IP4";
    public string OriginAddress { get; set; } = "127.0.0.1";
    public string SessionName { get; set; } = "-";
    public string? ConnectionNetType { get; set; }
    public string? ConnectionAddrType { get; set; }
    public string? ConnectionAddress { get; set; }
    public string Timing { get; set; } = "0 0";
    public List<SdpMedia> Media { get; } = new();
    public List<string> SessionAttributes { get; } = new();

    public static SdpMessage Parse(string text)
    {
        var sdp = new SdpMessage();
        SdpMedia? current = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r').Trim();
            if (line.Length == 0)
                continue; // trailing CRLF after the last line
            if (line.Length < 2 || line[1] != '=')
                throw new SdpParseException($"Malformed SDP line: '{line}'.");
            var type = line[0];
            var value = line[2..];
            switch (type)
            {
                case 'v':
                    sdp.Version = value;
                    break;
                case 'o':
                {
                    var parts = value.Split(' ');
                    if (parts.Length != 6)
                        throw new SdpParseException($"Malformed o= line: '{line}'.");
                    sdp.OriginUsername = parts[0];
                    sdp.OriginSessionId = parts[1];
                    sdp.OriginSessionVersion = parts[2];
                    sdp.OriginNetType = parts[3];
                    sdp.OriginAddrType = parts[4];
                    sdp.OriginAddress = parts[5];
                    break;
                }
                case 's':
                    sdp.SessionName = value;
                    break;
                case 'c':
                {
                    var parts = value.Split(' ');
                    if (parts.Length != 3)
                        throw new SdpParseException($"Malformed c= line: '{line}'.");
                    if (current is null)
                    {
                        sdp.ConnectionNetType = parts[0];
                        sdp.ConnectionAddrType = parts[1];
                        sdp.ConnectionAddress = parts[2];
                    }
                    else
                    {
                        current.ConnectionNetType = parts[0];
                        current.ConnectionAddrType = parts[1];
                        current.ConnectionAddress = parts[2];
                    }
                    break;
                }
                case 't':
                    sdp.Timing = value;
                    break;
                case 'm':
                {
                    var parts = value.Split(' ');
                    if (parts.Length < 4)
                        throw new SdpParseException($"Malformed m= line: '{line}'.");
                    if (!int.TryParse(parts[1], out var port))
                        throw new SdpParseException($"Malformed media port in m= line: '{line}'.");
                    current = new SdpMedia
                    {
                        MediaType = parts[0],
                        Port = port,
                        Protocol = parts[2],
                        Formats = parts[3..].ToList()
                    };
                    sdp.Media.Add(current);
                    break;
                }
                case 'a':
                    if (current is null)
                        sdp.SessionAttributes.Add(value);
                    else
                        current.Attributes.Add(value);
                    break;
                case 'b':
                case 'k':
                case 'r':
                case 'z':
                case 'i':
                case 'u':
                case 'e':
                case 'p':
                    // Known but not modeled; ignored.
                    break;
                default:
                    throw new SdpParseException($"Unknown SDP line type '{type}' in line: '{line}'.");
            }
        }
        if (sdp.Media.Count == 0)
            throw new SdpParseException("SDP has no media descriptions.");
        return sdp;
    }

    /// <summary>Builds a minimal SDP offering one audio media line.</summary>
    public static SdpMessage Offer(string username, string address, int rtpPort, int payloadType, string rtpMap)
    {
        var sdp = new SdpMessage
        {
            OriginUsername = username,
            OriginSessionId = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(),
            OriginSessionVersion = "1",
            OriginAddress = address,
            SessionName = "sip-rtp-from-the-wire",
            ConnectionNetType = "IN",
            ConnectionAddrType = "IP4",
            ConnectionAddress = address
        };
        var media = new SdpMedia
        {
            MediaType = "audio",
            Port = rtpPort,
            Protocol = "RTP/AVP",
            Formats = new List<string> { payloadType.ToString() }
        };
        media.Attributes.Add($"rtpmap:{payloadType} {rtpMap}");
        media.Attributes.Add("sendrecv");
        sdp.Media.Add(media);
        return sdp;
    }

    public string Serialize()
    {
        var lines = new List<string>
        {
            $"v={Version}",
            $"o={OriginUsername} {OriginSessionId} {OriginSessionVersion} {OriginNetType} {OriginAddrType} {OriginAddress}",
            $"s={SessionName}"
        };
        if (ConnectionAddress is not null)
            lines.Add($"c={ConnectionNetType} {ConnectionAddrType} {ConnectionAddress}");
        lines.Add($"t={Timing}");
        foreach (var a in SessionAttributes)
            lines.Add($"a={a}");
        foreach (var m in Media)
        {
            lines.Add($"m={m.MediaType} {m.Port} {m.Protocol} {string.Join(" ", m.Formats)}");
            if (m.ConnectionAddress is not null)
                lines.Add($"c={m.ConnectionNetType} {m.ConnectionAddrType} {m.ConnectionAddress}");
            foreach (var a in m.Attributes)
                lines.Add($"a={a}");
        }
        return string.Join("\r\n", lines) + "\r\n";
    }

    /// <summary>First audio media description, or null.</summary>
    public SdpMedia? Audio => Media.FirstOrDefault(m => m.MediaType == "audio");
}

public sealed class SdpMedia
{
    public string MediaType { get; set; } = "audio";
    public int Port { get; set; }
    public string Protocol { get; set; } = "RTP/AVP";
    public List<string> Formats { get; set; } = new();
    public List<string> Attributes { get; } = new();
    public string? ConnectionNetType { get; set; }
    public string? ConnectionAddrType { get; set; }
    public string? ConnectionAddress { get; set; }

    /// <summary>Payload type of the first format, or null.</summary>
    public int? FirstPayloadType =>
        Formats.Count > 0 && int.TryParse(Formats[0], out var pt) ? pt : null;

    /// <summary>The rtpmap attribute for a payload type, e.g. "0 PCMU/8000".</summary>
    public string? RtpMap(int payloadType)
    {
        foreach (var a in Attributes)
        {
            if (a.StartsWith($"rtpmap:{payloadType} ", StringComparison.Ordinal))
                return a[($"rtpmap:{payloadType} ".Length)..];
        }
        return null;
    }
}

public sealed class SdpParseException : Exception
{
    public SdpParseException(string message) : base(message) { }
}
