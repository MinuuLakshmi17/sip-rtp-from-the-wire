using SipRtp.Sip;

namespace SipRtp.Tests;

public sealed class SipMessageTests
{
    private const string InviteText =
        "INVITE sip:bob@127.0.0.1 SIP/2.0\r\n" +
        "Via: SIP/2.0/TCP 127.0.0.1:5061;branch=z9hG4bKabc123\r\n" +
        "Max-Forwards: 70\r\n" +
        "From: <sip:alice@127.0.0.1>;tag=alice1\r\n" +
        "To: <sip:bob@127.0.0.1>\r\n" +
        "Call-ID: call1@127.0.0.1\r\n" +
        "CSeq: 1 INVITE\r\n" +
        "Contact: <sip:alice@127.0.0.1:5061;transport=tcp>\r\n" +
        "Content-Type: application/sdp\r\n" +
        "Content-Length: 5\r\n" +
        "\r\n" +
        "v=0\r\n";

    private const string ResponseText =
        "SIP/2.0 200 OK\r\n" +
        "Via: SIP/2.0/TCP 127.0.0.1:5061;branch=z9hG4bKabc123\r\n" +
        "From: <sip:alice@127.0.0.1>;tag=alice1\r\n" +
        "To: <sip:bob@127.0.0.1>;tag=bob1\r\n" +
        "Call-ID: call1@127.0.0.1\r\n" +
        "CSeq: 1 INVITE\r\n" +
        "Contact: <sip:bob@127.0.0.1:5062;transport=tcp>\r\n" +
        "Content-Length: 0\r\n" +
        "\r\n";

    [Fact]
    public void ParsesInviteRequest()
    {
        var msg = SipMessage.Parse(InviteText);
        Assert.True(msg.IsRequest);
        Assert.Equal("INVITE", msg.Method);
        Assert.Equal("sip:bob@127.0.0.1", msg.RequestUri);
        Assert.Equal("z9hG4bKabc123", msg.ViaBranch);
        Assert.Equal("call1@127.0.0.1", msg.CallId);
        Assert.Equal("alice1", msg.FromTag);
        Assert.Null(msg.ToTag);
        Assert.Equal((1, "INVITE"), msg.CSeq);
        Assert.Equal("<sip:alice@127.0.0.1:5061;transport=tcp>", msg.Contact);
        Assert.Equal("application/sdp", msg.ContentType);
        Assert.Equal("v=0\r\n", msg.BodyText);
    }

    [Fact]
    public void ParsesResponse()
    {
        var msg = SipMessage.Parse(ResponseText);
        Assert.False(msg.IsRequest);
        Assert.Equal(200, msg.StatusCode);
        Assert.Equal("OK", msg.ReasonPhrase);
        Assert.Equal("bob1", msg.ToTag);
        Assert.Equal((1, "INVITE"), msg.CSeq);
        Assert.Empty(msg.Body);
    }

    [Fact]
    public void ParsesFoldedHeader()
    {
        var text = InviteText.Replace(
            "Contact: <sip:alice@127.0.0.1:5061;transport=tcp>\r\n",
            "Contact: <sip:alice@127.0.0.1:5061;\r\n transport=tcp>\r\n");
        var msg = SipMessage.Parse(text);
        Assert.Equal("<sip:alice@127.0.0.1:5061; transport=tcp>", msg.Contact);
    }

    [Fact]
    public void HeaderLookupIsCaseInsensitive()
    {
        var msg = SipMessage.Parse(InviteText);
        Assert.Equal("call1@127.0.0.1", msg.GetHeader("call-id"));
        Assert.Equal("call1@127.0.0.1", msg.GetHeader("CALL-ID"));
    }

    [Fact]
    public void RejectsMessageWithNoSeparator()
    {
        Assert.Throws<SipParseException>(() => SipMessage.Parse("INVITE sip:bob@127.0.0.1 SIP/2.0\r\nVia: x\r\n"));
    }

    [Fact]
    public void RejectsUnknownMethod()
    {
        var text = InviteText.Replace("INVITE sip:", "FROBNICATE sip:");
        Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
    }

    [Fact]
    public void RejectsMissingCallId()
    {
        var text = InviteText.Replace("Call-ID: call1@127.0.0.1\r\n", "");
        Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
    }

    [Fact]
    public void RejectsContentLengthMismatch()
    {
        var text = InviteText.Replace("Content-Length: 5\r\n", "Content-Length: 100\r\n");
        var ex = Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
        Assert.Contains("Content-Length", ex.Message);
    }

    [Fact]
    public void RejectsBadCSeq()
    {
        var text = InviteText.Replace("CSeq: 1 INVITE\r\n", "CSeq: one INVITE\r\n");
        Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
    }

    [Fact]
    public void RejectsCSeqMethodMismatch()
    {
        var text = InviteText.Replace("CSeq: 1 INVITE\r\n", "CSeq: 1 BYE\r\n");
        Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
    }

    [Fact]
    public void RejectsBadStatusCode()
    {
        var text = ResponseText.Replace("SIP/2.0 200 OK", "SIP/2.0 99 OK");
        Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
    }

    [Fact]
    public void RejectsMalformedHeaderLine()
    {
        var text = InviteText.Replace("Max-Forwards: 70\r\n", "Max-Forwards 70\r\n");
        Assert.Throws<SipParseException>(() => SipMessage.Parse(text));
    }

    [Fact]
    public void SerializeRoundTrip()
    {
        var msg = SipMessage.Parse(InviteText);
        var reparsed = SipMessage.Parse(msg.Serialize());
        Assert.Equal(msg.Method, reparsed.Method);
        Assert.Equal(msg.RequestUri, reparsed.RequestUri);
        Assert.Equal(msg.CallId, reparsed.CallId);
        Assert.Equal(msg.ViaBranch, reparsed.ViaBranch);
        Assert.Equal(msg.BodyText, reparsed.BodyText);
    }

    [Fact]
    public void CreateRequestFillsStandardHeaders()
    {
        var req = SipMessage.CreateRequest("REGISTER", "sip:127.0.0.1",
            "sip:alice@127.0.0.1;tag=t1", "sip:alice@127.0.0.1",
            "c1@127.0.0.1", 1, "z9hG4bKx", "sip:alice@127.0.0.1:5061;transport=tcp");
        Assert.Equal("REGISTER", req.Method);
        Assert.Equal("70", req.GetHeader("Max-Forwards"));
        Assert.Equal("0", req.GetHeader("Content-Length"));
        var reparsed = SipMessage.Parse(req.Serialize());
        Assert.Equal("REGISTER", reparsed.Method);
    }

    [Fact]
    public void CreateResponseCopiesDialogHeaders()
    {
        var req = SipMessage.Parse(InviteText);
        var resp = SipMessage.CreateResponse(req, 180, "Ringing");
        Assert.Equal("call1@127.0.0.1", resp.CallId);
        Assert.Equal("z9hG4bKabc123", resp.ViaBranch);
        Assert.Equal("alice1", resp.FromTag);
        Assert.Equal((1, "INVITE"), resp.CSeq);
    }

    [Fact]
    public void HeaderParametersReadTagAndBranch()
    {
        Assert.Equal("alice1", HeaderParameters.GetParameter("<sip:alice@127.0.0.1>;tag=alice1", "tag"));
        Assert.Equal("z9hG4bKabc123", HeaderParameters.GetParameter("SIP/2.0/TCP 127.0.0.1:5061;branch=z9hG4bKabc123", "branch"));
        Assert.Null(HeaderParameters.GetParameter("SIP/2.0/TCP 127.0.0.1:5061", "branch"));
    }
}
