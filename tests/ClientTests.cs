using System.Net;
using SipRtp.Sip;

namespace SipRtp.Tests;

/// <summary>
/// A fake SIP peer that lives on the other end of an in-memory transport:
/// it challenges REGISTER with digest auth, answers INVITE with
/// 100/180/200, and answers BYE with 200. The full SipClient is exercised
/// against it without any socket.
/// </summary>
public sealed class FakeSipPeer : IAsyncDisposable
{
    private readonly InMemoryTransport _transport;
    private readonly string _password;
    private readonly HashSet<string> _nonces = new();
    private int _nonceCounter;

    public FakeSipPeer(InMemoryTransport transport, string password = "secret")
    {
        _transport = transport;
        _password = password;
        _transport.MessageReceived += OnMessage;
    }

    public List<string> ReceivedMethods { get; } = new();

    private async void OnMessage(object? sender, SipTransportMessage e)
    {
        try
        {
            await HandleMessageAsync(e);
        }
        catch (Exception ex)
        {
            // A test peer must never crash the test host on bad input.
            Console.WriteLine($"FakeSipPeer error: {ex.Message}");
        }
    }

    private async Task HandleMessageAsync(SipTransportMessage e)
    {
        SipMessage msg;
        try
        {
            msg = SipMessage.Parse(e.Data);
        }
        catch (SipParseException)
        {
            return;
        }
        if (!msg.IsRequest) return;
        ReceivedMethods.Add(msg.Method);
        switch (msg.Method)
        {
            case "REGISTER":
            {
                var auth = msg.GetHeader("Authorization");
                if (auth is null)
                {
                    var nonce = $"nonce{++_nonceCounter}";
                    _nonces.Add(nonce);
                    var challenge = SipMessage.CreateResponse(msg, 401, "Unauthorized");
                    challenge.AddHeader("WWW-Authenticate",
                        $"Digest realm=\"127.0.0.1\", nonce=\"{nonce}\", algorithm=MD5, qop=\"auth\"");
                    await _transport.SendAsync(challenge.SerializeBytes());
                    return;
                }
                var parameters = DigestAuth.ParseAuthorization(auth);
                var expected = DigestAuth.ComputeResponse(
                    parameters["username"], _password, "127.0.0.1", parameters["nonce"],
                    "REGISTER", parameters["uri"], "auth", parameters["nc"], parameters["cnonce"]);
                if (!string.Equals(expected, parameters["response"], StringComparison.OrdinalIgnoreCase))
                {
                    await _transport.SendAsync(SipMessage.CreateResponse(msg, 403, "Forbidden").SerializeBytes());
                    return;
                }
                await _transport.SendAsync(SipMessage.CreateResponse(msg, 200, "OK").SerializeBytes());
                break;
            }
            case "INVITE":
            {
                await _transport.SendAsync(SipMessage.CreateResponse(msg, 100, "Trying").SerializeBytes());
                await Task.Delay(10);
                await _transport.SendAsync(SipMessage.CreateResponse(msg, 180, "Ringing").SerializeBytes());
                await Task.Delay(10);
                var sdp = SdpMessage.Offer("peer", "127.0.0.1", 5006, 0, "PCMU/8000");
                var ok = SipMessage.CreateResponse(msg, 200, "OK", sdp.Serialize(), "application/sdp");
                ok.SetHeader("To", msg.To! + ";tag=peer1");
                ok.AddHeader("Contact", "sip:peer@127.0.0.1:5062;transport=tcp");
                await _transport.SendAsync(ok.SerializeBytes());
                break;
            }
            case "ACK":
                break;
            case "BYE":
                await _transport.SendAsync(SipMessage.CreateResponse(msg, 200, "OK").SerializeBytes());
                break;
            default:
                await _transport.SendAsync(SipMessage.CreateResponse(msg, 405, "Method Not Allowed").SerializeBytes());
                break;
        }
    }

    public async ValueTask DisposeAsync() => await _transport.DisposeAsync();
}

public sealed class ClientTests : IAsyncDisposable
{
    private readonly InMemoryTransport _clientTransport = new();
    private readonly InMemoryTransport _peerTransport = new();
    private readonly FakeSipPeer _peer;

    public ClientTests()
    {
        _clientTransport.Peer = _peerTransport;
        _peerTransport.Peer = _clientTransport;
        _peer = new FakeSipPeer(_peerTransport);
    }

    public async ValueTask DisposeAsync()
    {
        await _clientTransport.DisposeAsync();
        await _peerTransport.DisposeAsync();
    }

    private SipClient BuildClient()
    {
        var options = new SipClientOptions
        {
            User = "alice",
            Domain = "127.0.0.1",
            Password = "secret",
            Server = new IPEndPoint(IPAddress.Loopback, 5060),
            Transport = "tcp",
            TransactionOptions = new SipTransactionOptions
            {
                T1 = TimeSpan.FromMilliseconds(500),
                TimerB = TimeSpan.FromSeconds(5),
                TimerF = TimeSpan.FromSeconds(5)
            },
            TestOutbound = _clientTransport
        };
        return new SipClient(options);
    }

    [Fact]
    public async Task RegisterSucceedsAfterDigestChallenge()
    {
        await _clientTransport.StartAsync();
        await _peerTransport.StartAsync();
        await using var client = BuildClient();
        await client.StartAsync();
        var (ok, detail) = await client.RegisterAsync();
        Assert.True(ok, detail);
        Assert.Contains("200 OK", detail);
        Assert.Equal(new[] { "REGISTER", "REGISTER" }, _peer.ReceivedMethods);
    }

    [Fact]
    public async Task RegisterFailsWithWrongPassword()
    {
        await _clientTransport.StartAsync();
        await _peerTransport.StartAsync();
        await using var client = BuildClient();
        // Rebuild with a wrong password: the peer expects "secret".
        var options = new SipClientOptions
        {
            User = "alice",
            Domain = "127.0.0.1",
            Password = "wrong",
            Server = new IPEndPoint(IPAddress.Loopback, 5060),
            Transport = "tcp",
            TransactionOptions = new SipTransactionOptions { T1 = TimeSpan.FromMilliseconds(50) },
            TestOutbound = _clientTransport
        };
        await using var wrongClient = new SipClient(options);
        await wrongClient.StartAsync();
        var (ok, detail) = await wrongClient.RegisterAsync();
        Assert.False(ok);
        Assert.Contains("403", detail);
    }

    [Fact]
    public async Task FullCallFlowInviteAckBye()
    {
        await _clientTransport.StartAsync();
        await _peerTransport.StartAsync();
        await using var client = BuildClient();
        await client.StartAsync();
        var (registered, _) = await client.RegisterAsync();
        Assert.True(registered);
        var (dialog, detail) = await client.CallAsync("sip:bob@127.0.0.1");
        Assert.NotNull(dialog);
        Assert.Equal("200 OK", detail);
        Assert.Equal(DialogState.Confirmed, dialog.State);
        Assert.Equal("peer1", dialog.RemoteTag);
        Assert.NotNull(dialog.RemoteSdp);
        Assert.Equal(5006, dialog.RemoteSdp!.Audio!.Port);
        var byeResult = await client.HangupAsync(dialog);
        Assert.Equal("200 OK", byeResult);
        Assert.Equal(DialogState.Terminated, dialog.State);
        Assert.Contains("INVITE", _peer.ReceivedMethods);
        Assert.Contains("ACK", _peer.ReceivedMethods);
        Assert.Contains("BYE", _peer.ReceivedMethods);
    }

    [Fact]
    public async Task IncomingInviteIsAnsweredAutomatically()
    {
        await _clientTransport.StartAsync();
        await _peerTransport.StartAsync();
        await using var client = BuildClient();
        SipDialog? answered = null;
        client.IncomingCallAnswered += (_, d) => answered = d;
        await client.StartAsync();
        // The peer sends an INVITE to the client over the in-memory pair.
        var invite = SipMessage.CreateRequest("INVITE", "sip:alice@127.0.0.1",
            "sip:bob@127.0.0.1;tag=bob1", "sip:alice@127.0.0.1",
            "incoming@127.0.0.1", 1, "z9hG4bKin1", "sip:bob@127.0.0.1:5062;transport=tcp",
            SdpMessage.Offer("bob", "127.0.0.1", 5004, 0, "PCMU/8000").Serialize(), "application/sdp");
        await _peerTransport.SendAsync(invite.SerializeBytes());
        await Task.Delay(500);
        Assert.NotNull(answered);
        Assert.Equal(DialogState.Confirmed, answered.State);
        Assert.Equal("bob1", answered.RemoteTag);
    }
}
