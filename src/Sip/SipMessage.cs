using System.Text;

namespace SipRtp.Sip;

/// <summary>
/// A parsed SIP message: either a request (method + request URI) or a
/// response (status code + reason phrase). Headers are stored in insertion
/// order with case-insensitive lookup, and multiple headers with the same
/// name are kept as separate values. The body is the raw bytes after the
/// header block; for SDP bodies use <see cref="SdpMessage"/>.
/// </summary>
public sealed class SipMessage
{
    public bool IsRequest { get; private set; }
    public string Method { get; private set; } = string.Empty;
    public string RequestUri { get; private set; } = string.Empty;
    public int StatusCode { get; private set; }
    public string ReasonPhrase { get; private set; } = string.Empty;
    public string SipVersion { get; private set; } = "SIP/2.0";

    public List<KeyValuePair<string, string>> Headers { get; } = new();

    /// <summary>Raw message body bytes (empty when there is no body).</summary>
    public byte[] Body { get; private set; } = Array.Empty<byte>();

    public string BodyText => Encoding.UTF8.GetString(Body);

    public static readonly string[] KnownMethods =
    {
        "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER",
        "PRACK", "SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO", "MESSAGE",
        "UPDATE", "REFER"
    };

    /// <summary>First header value with this name, or null.</summary>
    public string? GetHeader(string name)
    {
        foreach (var h in Headers)
        {
            if (string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase))
                return h.Value;
        }
        return null;
    }

    /// <summary>All header values with this name, in order.</summary>
    public IEnumerable<string> GetHeaders(string name)
    {
        foreach (var h in Headers)
        {
            if (string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase))
                yield return h.Value;
        }
    }

    /// <summary>
    /// Sets a header, replacing its first occurrence in place so the
    /// header order is preserved (Via stays first, as RFC 3261 requires).
    /// Any duplicate occurrences are removed.
    /// </summary>
    public void SetHeader(string name, string value)
    {
        var index = Headers.FindIndex(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase));
        if (index < 0)
        {
            Headers.Add(new KeyValuePair<string, string>(name, value));
            return;
        }
        Headers[index] = new KeyValuePair<string, string>(name, value);
        for (var i = Headers.Count - 1; i > index; i--)
        {
            if (string.Equals(Headers[i].Key, name, StringComparison.OrdinalIgnoreCase))
                Headers.RemoveAt(i);
        }
    }

    public void AddHeader(string name, string value) =>
        Headers.Add(new KeyValuePair<string, string>(name, value));

    public string? CallId => GetHeader("Call-ID");
    public string? From => GetHeader("From");
    public string? To => GetHeader("To");
    public string? Contact => GetHeader("Contact");
    public string? ContentType => GetHeader("Content-Type");

    public string? ViaBranch
    {
        get
        {
            var via = GetHeader("Via");
            if (via is null) return null;
            return HeaderParameters.GetParameter(via, "branch");
        }
    }

    public string? FromTag => HeaderParameters.GetParameter(From, "tag");
    public string? ToTag => HeaderParameters.GetParameter(To, "tag");

    /// <summary>
    /// The CSeq as (sequence number, method). Null when the header is
    /// absent or malformed.
    /// </summary>
    public (int Number, string Method)? CSeq
    {
        get
        {
            var raw = GetHeader("CSeq");
            if (raw is null) return null;
            var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2) return null;
            if (!int.TryParse(parts[0], out var n)) return null;
            return (n, parts[1]);
        }
    }

    /// <summary>
    /// Parses a complete SIP message from text. Throws
    /// <see cref="SipParseException"/> on any malformed input; never
    /// returns a half-parsed message.
    /// </summary>
    public static SipMessage Parse(string text) => Parse(Encoding.UTF8.GetBytes(text));

    public static SipMessage Parse(byte[] bytes)
    {
        var text = Encoding.UTF8.GetString(bytes);
        var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        var separatorLength = 4;
        if (headerEnd < 0)
        {
            headerEnd = text.IndexOf("\n\n", StringComparison.Ordinal);
            separatorLength = 2;
        }
        if (headerEnd < 0)
            throw new SipParseException("Message has no header/body separator.");

        var headerBlock = text[..headerEnd];
        var bodyText = text[(headerEnd + separatorLength)..];

        var lines = SplitLines(headerBlock);
        if (lines.Count == 0)
            throw new SipParseException("Message is empty.");

        var msg = new SipMessage();
        msg.ParseStartLine(lines[0]);

        string? currentName = null;
        var currentValue = new StringBuilder();
        void FlushHeader()
        {
            if (currentName is not null)
                msg.Headers.Add(new KeyValuePair<string, string>(currentName, currentValue.ToString().Trim()));
            currentName = null;
            currentValue.Clear();
        }

        for (var i = 1; i < lines.Count; i++)
        {
            var line = lines[i];
            if (line.Length == 0)
                continue;
            if ((line[0] == ' ' || line[0] == '\t') && currentName is not null)
            {
                // Folded header continuation (RFC 3261 section 7.3.1).
                currentValue.Append(' ').Append(line.Trim());
                continue;
            }
            FlushHeader();
            var colon = line.IndexOf(':');
            if (colon <= 0)
                throw new SipParseException($"Malformed header line: '{line}'.");
            currentName = line[..colon].Trim();
            if (currentName.Length == 0 || currentName.Any(char.IsWhiteSpace))
                throw new SipParseException($"Malformed header name in line: '{line}'.");
            currentValue.Append(line[(colon + 1)..].Trim());
        }
        FlushHeader();

        msg.ValidateHeaders();

        var contentLengthRaw = msg.GetHeader("Content-Length");
        var contentLength = 0;
        if (contentLengthRaw is not null)
        {
            if (!int.TryParse(contentLengthRaw.Trim(), out contentLength) || contentLength < 0)
                throw new SipParseException($"Invalid Content-Length: '{contentLengthRaw}'.");
        }
        var bodyBytes = Encoding.UTF8.GetBytes(bodyText);
        if (bodyBytes.Length < contentLength)
            throw new SipParseException(
                $"Body is {bodyBytes.Length} bytes but Content-Length says {contentLength}.");
        msg.Body = bodyBytes[..contentLength];
        return msg;
    }

    private void ParseStartLine(string line)
    {
        if (line.StartsWith("SIP/", StringComparison.Ordinal))
        {
            // Response: SIP/2.0 SP status-code SP reason-phrase
            IsRequest = false;
            var parts = line.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
                throw new SipParseException($"Malformed status line: '{line}'.");
            SipVersion = parts[0];
            if (SipVersion != "SIP/2.0")
                throw new SipParseException($"Unsupported SIP version: '{SipVersion}'.");
            if (!int.TryParse(parts[1], out var code) || code < 100 || code > 699)
                throw new SipParseException($"Invalid status code in line: '{line}'.");
            StatusCode = code;
            ReasonPhrase = parts.Length == 3 ? parts[2] : string.Empty;
            return;
        }

        // Request: Method SP Request-URI SP SIP/2.0
        IsRequest = true;
        var reqParts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (reqParts.Length != 3)
            throw new SipParseException($"Malformed request line: '{line}'.");
        Method = reqParts[0].ToUpperInvariant();
        if (!KnownMethods.Contains(Method))
            throw new SipParseException($"Unknown SIP method: '{Method}'.");
        RequestUri = reqParts[1];
        if (RequestUri.Length == 0)
            throw new SipParseException("Request-URI is empty.");
        SipVersion = reqParts[2];
        if (SipVersion != "SIP/2.0")
            throw new SipParseException($"Unsupported SIP version: '{SipVersion}'.");
    }

    private void ValidateHeaders()
    {
        foreach (var required in new[] { "Via", "From", "To", "Call-ID", "CSeq" })
        {
            if (GetHeader(required) is null)
                throw new SipParseException($"Missing required header: {required}.");
        }
        var cseq = CSeq;
        if (cseq is null)
            throw new SipParseException("Malformed CSeq header.");
        if (IsRequest && !string.Equals(cseq.Value.Method, Method, StringComparison.OrdinalIgnoreCase))
            throw new SipParseException(
                $"CSeq method '{cseq.Value.Method}' does not match request method '{Method}'.");
        var maxForwards = GetHeader("Max-Forwards");
        if (maxForwards is not null && !int.TryParse(maxForwards.Trim(), out _))
            throw new SipParseException($"Invalid Max-Forwards: '{maxForwards}'.");
    }

    private static List<string> SplitLines(string block)
    {
        var lines = new List<string>();
        foreach (var raw in block.Split('\n'))
            lines.Add(raw.TrimEnd('\r'));
        return lines;
    }

    /// <summary>Serializes the message back to wire format (CRLF line endings).</summary>
    public string Serialize()
    {
        var sb = new StringBuilder();
        if (IsRequest)
            sb.Append(Method).Append(' ').Append(RequestUri).Append(" SIP/2.0\r\n");
        else
            sb.Append("SIP/2.0 ").Append(StatusCode).Append(' ').Append(ReasonPhrase).Append("\r\n");
        foreach (var h in Headers)
            sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        sb.Append("\r\n");
        if (Body.Length > 0)
            sb.Append(Encoding.UTF8.GetString(Body));
        return sb.ToString();
    }

    public byte[] SerializeBytes() => Encoding.UTF8.GetBytes(Serialize());

    /// <summary>Builds a request with the standard headers filled in.</summary>
    public static SipMessage CreateRequest(
        string method, string requestUri, string from, string to, string callId,
        int cseq, string viaBranch, string contact, string? body = null,
        string? contentType = null)
    {
        var msg = new SipMessage
        {
            IsRequest = true,
            Method = method.ToUpperInvariant(),
            RequestUri = requestUri
        };
        msg.AddHeader("Via", $"SIP/2.0/UDP 127.0.0.1:5060;branch={viaBranch}");
        msg.AddHeader("Max-Forwards", "70");
        msg.AddHeader("From", from);
        msg.AddHeader("To", to);
        msg.AddHeader("Call-ID", callId);
        msg.AddHeader("CSeq", $"{cseq} {method.ToUpperInvariant()}");
        if (contact.Length > 0)
            msg.AddHeader("Contact", contact);
        if (body is not null)
        {
            msg.AddHeader("Content-Type", contentType ?? "application/sdp");
            msg.Body = Encoding.UTF8.GetBytes(body);
        }
        msg.AddHeader("Content-Length", msg.Body.Length.ToString());
        return msg;
    }

    /// <summary>Builds a response to a request, copying Via/From/To/Call-ID/CSeq.</summary>
    public static SipMessage CreateResponse(SipMessage request, int statusCode, string reason, string? body = null, string? contentType = null)
    {
        var msg = new SipMessage
        {
            IsRequest = false,
            StatusCode = statusCode,
            ReasonPhrase = reason
        };
        foreach (var via in request.GetHeaders("Via"))
            msg.AddHeader("Via", via);
        msg.AddHeader("From", request.From!);
        msg.AddHeader("To", request.To!);
        msg.AddHeader("Call-ID", request.CallId!);
        msg.AddHeader("CSeq", request.GetHeader("CSeq")!);
        if (body is not null)
        {
            msg.AddHeader("Content-Type", contentType ?? "application/sdp");
            msg.Body = Encoding.UTF8.GetBytes(body);
        }
        msg.AddHeader("Content-Length", msg.Body.Length.ToString());
        return msg;
    }
}

/// <summary>Raised when a SIP message fails strict validation.</summary>
public sealed class SipParseException : Exception
{
    public SipParseException(string message) : base(message) { }
}

/// <summary>Helpers for reading ;-separated parameters from header values.</summary>
public static class HeaderParameters
{
    /// <summary>Returns the value of a parameter (e.g. tag, branch) or null.</summary>
    public static string? GetParameter(string? headerValue, string name)
    {
        if (headerValue is null) return null;
        foreach (var part in headerValue.Split(';'))
        {
            var p = part.Trim();
            if (p.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))
                return p[(name.Length + 1)..].Trim().Trim('"');
        }
        return null;
    }

    /// <summary>Parses all parameters of a header value into a dictionary.</summary>
    public static Dictionary<string, string> ParseAll(string headerValue)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var parts = headerValue.Split(';');
        for (var i = 1; i < parts.Length; i++)
        {
            var p = parts[i].Trim();
            var eq = p.IndexOf('=');
            if (eq > 0)
                result[p[..eq].Trim()] = p[(eq + 1)..].Trim().Trim('"');
        }
        return result;
    }
}
