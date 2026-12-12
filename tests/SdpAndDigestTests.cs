using SipRtp.Sip;

namespace SipRtp.Tests;

public sealed class SdpAndDigestTests
{
    private const string OfferText =
        "v=0\r\n" +
        "o=alice 1234567890 1 IN IP4 127.0.0.1\r\n" +
        "s=sip-rtp-from-the-wire\r\n" +
        "c=IN IP4 127.0.0.1\r\n" +
        "t=0 0\r\n" +
        "m=audio 5004 RTP/AVP 0 8\r\n" +
        "a=rtpmap:0 PCMU/8000\r\n" +
        "a=rtpmap:8 PCMA/8000\r\n" +
        "a=sendrecv\r\n";

    [Fact]
    public void ParsesSdpOffer()
    {
        var sdp = SdpMessage.Parse(OfferText);
        Assert.Equal("alice", sdp.OriginUsername);
        Assert.Equal("1234567890", sdp.OriginSessionId);
        Assert.Equal("127.0.0.1", sdp.OriginAddress);
        Assert.Equal("127.0.0.1", sdp.ConnectionAddress);
        Assert.Single(sdp.Media);
        var audio = sdp.Audio!;
        Assert.Equal("audio", audio.MediaType);
        Assert.Equal(5004, audio.Port);
        Assert.Equal("RTP/AVP", audio.Protocol);
        Assert.Equal(new[] { "0", "8" }, audio.Formats);
        Assert.Equal("PCMU/8000", audio.RtpMap(0));
        Assert.Equal("PCMA/8000", audio.RtpMap(8));
        Assert.Equal(0, audio.FirstPayloadType);
    }

    [Fact]
    public void OfferRoundTrip()
    {
        var sdp = SdpMessage.Offer("alice", "127.0.0.1", 5004, 0, "PCMU/8000");
        var reparsed = SdpMessage.Parse(sdp.Serialize());
        Assert.Equal("alice", reparsed.OriginUsername);
        Assert.Equal(5004, reparsed.Audio!.Port);
        Assert.Equal("PCMU/8000", reparsed.Audio.RtpMap(0));
        Assert.Contains("sendrecv", reparsed.Audio.Attributes);
    }

    [Fact]
    public void RejectsSdpWithNoMedia()
    {
        Assert.Throws<SdpParseException>(() => SdpMessage.Parse("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"));
    }

    [Fact]
    public void RejectsMalformedSdpLine()
    {
        Assert.Throws<SdpParseException>(() => SdpMessage.Parse("v=0\r\nbad line\r\nm=audio 5004 RTP/AVP 0\r\n"));
    }

    [Fact]
    public void RejectsBadMediaPort()
    {
        Assert.Throws<SdpParseException>(() => SdpMessage.Parse("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio nope RTP/AVP 0\r\n"));
    }

    /// <summary>RFC 2617 section 3.5 worked example.</summary>
    [Fact]
    public void DigestMatchesRfc2617Example()
    {
        var response = DigestAuth.ComputeResponse(
            "Mufasa", "Circle Of Life", "testrealm@host.com",
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            "GET", "/dir/index.html",
            "auth", "00000001", "0a4f113b");
        Assert.Equal("6629fae49393a05397450978507c4ef1", response);
    }

    [Fact]
    public void DigestWithoutQop()
    {
        var response = DigestAuth.ComputeResponse("alice", "secret", "127.0.0.1", "nonce1", "REGISTER", "sip:127.0.0.1");
        Assert.Equal(32, response.Length);
        Assert.Equal(response, DigestAuth.ComputeResponse("alice", "secret", "127.0.0.1", "nonce1", "REGISTER", "sip:127.0.0.1"));
        Assert.NotEqual(response, DigestAuth.ComputeResponse("alice", "wrong", "127.0.0.1", "nonce1", "REGISTER", "sip:127.0.0.1"));
    }

    [Fact]
    public void ParseChallengeAndBuildAuthorization()
    {
        var challenge = DigestAuth.ParseChallenge(
            "Digest realm=\"127.0.0.1\", nonce=\"abc123\", algorithm=MD5, qop=\"auth\"");
        Assert.Equal("127.0.0.1", challenge.Realm);
        Assert.Equal("abc123", challenge.Nonce);
        Assert.Equal("auth", challenge.Qop);
        var auth = DigestAuth.BuildAuthorization("alice", "secret", challenge, "REGISTER", "sip:127.0.0.1");
        Assert.Contains("username=\"alice\"", auth);
        Assert.Contains("qop=auth", auth);
        Assert.Contains("nc=00000001", auth);
        var parameters = DigestAuth.ParseAuthorization(auth);
        var expected = DigestAuth.ComputeResponse("alice", "secret", "127.0.0.1", "abc123",
            "REGISTER", "sip:127.0.0.1", "auth", "00000001", parameters["cnonce"]);
        Assert.Equal(expected, parameters["response"]);
    }

    [Fact]
    public void ParseChallengeRejectsMissingRealm()
    {
        Assert.Throws<SipParseException>(() => DigestAuth.ParseChallenge("Digest nonce=\"abc\""));
    }

    [Fact]
    public void ParseChallengeRejectsUnsupportedAlgorithm()
    {
        Assert.Throws<SipParseException>(() =>
            DigestAuth.ParseChallenge("Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256"));
    }

    [Fact]
    public void Md5HexMatchesKnownVector()
    {
        Assert.Equal("5d41402abc4b2a76b9719d911017c592", DigestAuth.Md5Hex("hello"));
    }
}
