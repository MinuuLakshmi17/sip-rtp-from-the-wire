using System.Security.Cryptography;
using System.Text;

namespace SipRtp.Sip;

/// <summary>
/// HTTP Digest authentication (RFC 2617), as used by SIP (RFC 3261
/// section 22). Supports the MD5 algorithm and qop=auth. The password is
/// never sent on the wire; only the MD5 response hash is.
/// </summary>
public static class DigestAuth
{
    public sealed class Challenge
    {
        public string Realm { get; set; } = string.Empty;
        public string Nonce { get; set; } = string.Empty;
        public string? Opaque { get; set; }
        public string? Algorithm { get; set; }
        public string? Qop { get; set; }
        public bool Stale { get; set; }
    }

    /// <summary>
    /// Parses a WWW-Authenticate (or Proxy-Authenticate) header value.
    /// Digest parameters are comma-separated (RFC 2617), unlike the
    /// semicolon-separated parameters of other SIP headers.
    /// </summary>
    public static Challenge ParseChallenge(string headerValue)
    {
        var value = headerValue.Trim();
        if (value.StartsWith("Digest", StringComparison.OrdinalIgnoreCase))
            value = value["Digest".Length..].Trim();
        var parameters = ParseCommaParameters(value);
        var challenge = new Challenge();
        if (parameters.TryGetValue("realm", out var realm)) challenge.Realm = realm;
        if (parameters.TryGetValue("nonce", out var nonce)) challenge.Nonce = nonce;
        if (parameters.TryGetValue("opaque", out var opaque)) challenge.Opaque = opaque;
        if (parameters.TryGetValue("algorithm", out var algorithm)) challenge.Algorithm = algorithm;
        if (parameters.TryGetValue("qop", out var qop)) challenge.Qop = qop;
        if (parameters.TryGetValue("stale", out var stale))
            challenge.Stale = stale.Equals("true", StringComparison.OrdinalIgnoreCase);
        if (challenge.Realm.Length == 0 || challenge.Nonce.Length == 0)
            throw new SipParseException("Digest challenge is missing realm or nonce.");
        if (challenge.Algorithm is not null &&
            !challenge.Algorithm.Equals("MD5", StringComparison.OrdinalIgnoreCase))
            throw new SipParseException($"Unsupported digest algorithm: '{challenge.Algorithm}'. Only MD5 is supported.");
        return challenge;
    }

    /// <summary>
    /// Computes the response hash. When qop is "auth", nc and cnonce must
    /// be supplied. Verified against the worked example in RFC 2617
    /// section 3.5 (user Mufasa, response 6629fae49393a05397450978507c4ef1).
    /// </summary>
    public static string ComputeResponse(
        string username, string password, string realm, string nonce,
        string method, string uri, string? qop = null, string? nc = null, string? cnonce = null)
    {
        var ha1 = Md5Hex($"{username}:{realm}:{password}");
        var ha2 = Md5Hex($"{method}:{uri}");
        if (qop is null)
            return Md5Hex($"{ha1}:{nonce}:{ha2}");
        return Md5Hex($"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}");
    }

    /// <summary>
    /// Builds a complete Authorization header value for a request.
    /// When the challenge offers qop=auth, a fixed nc of 00000001 and a
    /// random cnonce are used.
    /// </summary>
    public static string BuildAuthorization(
        string username, string password, Challenge challenge, string method, string uri)
    {
        string? qop = null;
        string? nc = null;
        string? cnonce = null;
        if (challenge.Qop is not null)
        {
            var offered = challenge.Qop.Split(',').Select(s => s.Trim().Trim('"'));
            if (offered.Contains("auth", StringComparer.OrdinalIgnoreCase))
            {
                qop = "auth";
                nc = "00000001";
                cnonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
            }
        }
        var response = ComputeResponse(username, password, challenge.Realm, challenge.Nonce, method, uri, qop, nc, cnonce);
        var sb = new StringBuilder();
        sb.Append("Digest ");
        sb.Append($"username=\"{username}\", ");
        sb.Append($"realm=\"{challenge.Realm}\", ");
        sb.Append($"nonce=\"{challenge.Nonce}\", ");
        sb.Append($"uri=\"{uri}\", ");
        sb.Append($"response=\"{response}\"");
        if (challenge.Algorithm is not null)
            sb.Append($", algorithm={challenge.Algorithm}");
        if (challenge.Opaque is not null)
            sb.Append($", opaque=\"{challenge.Opaque}\"");
        if (qop is not null)
            sb.Append($", qop={qop}, nc={nc}, cnonce=\"{cnonce}\"");
        return sb.ToString();
    }

    /// <summary>
    /// Parses an Authorization header value (comma-separated Digest
    /// parameters) into a dictionary.
    /// </summary>
    public static Dictionary<string, string> ParseAuthorization(string headerValue)
    {
        var value = headerValue.Trim();
        if (value.StartsWith("Digest", StringComparison.OrdinalIgnoreCase))
            value = value["Digest".Length..].Trim();
        return ParseCommaParameters(value);
    }

    public static string Md5Hex(string input)
    {
        var hash = MD5.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Splits a comma-separated parameter list, keeping quoted strings
    /// (which may contain commas) intact.
    /// </summary>
    private static Dictionary<string, string> ParseCommaParameters(string value)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var parts = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;
        foreach (var ch in value)
        {
            if (ch == '"') inQuotes = !inQuotes;
            if (ch == ',' && !inQuotes)
            {
                parts.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }
        parts.Add(current.ToString());
        foreach (var part in parts)
        {
            var p = part.Trim();
            var eq = p.IndexOf('=');
            if (eq > 0)
                result[p[..eq].Trim()] = p[(eq + 1)..].Trim().Trim('"');
        }
        return result;
    }
}
