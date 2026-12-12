using SipRtp.Sip;

namespace SipRtp.Tests;

/// <summary>
/// Transaction tests run over the in-memory transport pair: this sandbox
/// drops loopback UDP datagrams, so the retransmission logic is proven
/// here rather than over a real socket.
/// </summary>
public sealed class TransactionTests : IAsyncDisposable
{
    private readonly InMemoryTransport _clientTransport = new();
    private readonly InMemoryTransport _peerTransport = new();
    private readonly List<SipMessage> _peerReceived = new();

    public TransactionTests()
    {
        _clientTransport.Peer = _peerTransport;
        _peerTransport.Peer = _clientTransport;
    }

    public async ValueTask DisposeAsync()
    {
        await _clientTransport.DisposeAsync();
        await _peerTransport.DisposeAsync();
    }

    private async Task StartAsync()
    {
        await _clientTransport.StartAsync();
        await _peerTransport.StartAsync();
    }

    private SipMessage BuildRequest(string method, string branch, int cseq = 1)
    {
        var req = SipMessage.CreateRequest(method, "sip:bob@127.0.0.1",
            "sip:alice@127.0.0.1;tag=alice1", "sip:bob@127.0.0.1",
            "txn-test@127.0.0.1", cseq, branch, "sip:alice@127.0.0.1:5061;transport=tcp");
        req.SetHeader("Via", $"SIP/2.0/TCP 127.0.0.1:5061;branch={branch}");
        return req;
    }

    private void ReplyTo(SipMessage request, int code, string reason)
    {
        var response = SipMessage.CreateResponse(request, code, reason);
        _ = _peerTransport.SendAsync(response.SerializeBytes());
    }

    [Fact]
    public async Task InviteCompletesOn200Ok()
    {
        await StartAsync();
        var txn = new SipClientTransaction("INVITE", 1, "z9hG4bKtest1",
            new SipTransactionOptions { T1 = TimeSpan.FromMilliseconds(50) });
        _peerTransport.MessageReceived += (_, e) =>
        {
            var req = SipMessage.Parse(e.Data);
            _peerReceived.Add(req);
            ReplyTo(req, 200, "OK");
        };
        var request = BuildRequest("INVITE", "z9hG4bKtest1");
        var response = await txn.SendAsync(request, _clientTransport, CancellationToken.None);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal(1, txn.TransmitCount);
        Assert.Single(_peerReceived);
    }

    [Fact]
    public async Task RetransmitsWhenPeerDropsResponses()
    {
        await StartAsync();
        var options = new SipTransactionOptions
        {
            T1 = TimeSpan.FromMilliseconds(20),
            T2 = TimeSpan.FromMilliseconds(40),
            TimerB = TimeSpan.FromSeconds(5)
        };
        var txn = new SipClientTransaction("INVITE", 1, "z9hG4bKtest2", options);
        var sends = 0;
        _peerTransport.MessageReceived += (_, e) =>
        {
            var req = SipMessage.Parse(e.Data);
            sends++;
            if (sends >= 3)
                ReplyTo(req, 200, "OK");
            // First two requests are dropped: no reply.
        };
        var request = BuildRequest("INVITE", "z9hG4bKtest2");
        var response = await txn.SendAsync(request, _clientTransport, CancellationToken.None);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal(3, txn.TransmitCount);
        Assert.Equal(3, sends);
    }

    [Fact]
    public async Task ProvisionalResponseStopsInviteRetransmission()
    {
        await StartAsync();
        var options = new SipTransactionOptions
        {
            T1 = TimeSpan.FromMilliseconds(20),
            T2 = TimeSpan.FromMilliseconds(40),
            TimerB = TimeSpan.FromSeconds(5)
        };
        var txn = new SipClientTransaction("INVITE", 1, "z9hG4bKtest3", options);
        var sends = 0;
        _peerTransport.MessageReceived += async (_, e) =>
        {
            var req = SipMessage.Parse(e.Data);
            sends++;
            if (sends == 1)
            {
                ReplyTo(req, 180, "Ringing");
                await Task.Delay(150);
                ReplyTo(req, 200, "OK");
            }
        };
        var request = BuildRequest("INVITE", "z9hG4bKtest3");
        var response = await txn.SendAsync(request, _clientTransport, CancellationToken.None);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal(1, txn.TransmitCount);
    }

    [Fact]
    public async Task NonInviteRetransmitsUntilFinalResponse()
    {
        await StartAsync();
        var options = new SipTransactionOptions
        {
            T1 = TimeSpan.FromMilliseconds(20),
            T2 = TimeSpan.FromMilliseconds(40),
            TimerF = TimeSpan.FromSeconds(5)
        };
        var txn = new SipClientTransaction("REGISTER", 1, "z9hG4bKtest4", options);
        var sends = 0;
        _peerTransport.MessageReceived += (_, e) =>
        {
            var req = SipMessage.Parse(e.Data);
            sends++;
            if (sends >= 2)
                ReplyTo(req, 200, "OK");
        };
        var request = BuildRequest("REGISTER", "z9hG4bKtest4");
        var response = await txn.SendAsync(request, _clientTransport, CancellationToken.None);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal(2, txn.TransmitCount);
    }

    [Fact]
    public async Task TimesOutWhenPeerNeverResponds()
    {
        await StartAsync();
        var options = new SipTransactionOptions
        {
            T1 = TimeSpan.FromMilliseconds(20),
            T2 = TimeSpan.FromMilliseconds(40),
            TimerB = TimeSpan.FromMilliseconds(200)
        };
        var txn = new SipClientTransaction("INVITE", 1, "z9hG4bKtest5", options);
        var request = BuildRequest("INVITE", "z9hG4bKtest5");
        await Assert.ThrowsAsync<SipTransactionTimeoutException>(() =>
            txn.SendAsync(request, _clientTransport, CancellationToken.None));
        Assert.True(txn.TransmitCount >= 3, $"Expected several retransmissions, got {txn.TransmitCount}.");
    }

    [Fact]
    public async Task Non2xxInviteFinalResponseSendsAck()
    {
        await StartAsync();
        var options = new SipTransactionOptions { T1 = TimeSpan.FromMilliseconds(50) };
        var txn = new SipClientTransaction("INVITE", 1, "z9hG4bKtest6", options);
        SipMessage? ack = null;
        _peerTransport.MessageReceived += (_, e) =>
        {
            var req = SipMessage.Parse(e.Data);
            if (req.Method == "ACK")
            {
                ack = req;
                return;
            }
            var response = SipMessage.CreateResponse(req, 486, "Busy Here");
            response.SetHeader("To", req.To! + ";tag=bob1");
            _ = _peerTransport.SendAsync(response.SerializeBytes());
        };
        var request = BuildRequest("INVITE", "z9hG4bKtest6");
        var response = await txn.SendAsync(request, _clientTransport, CancellationToken.None);
        Assert.Equal(486, response.StatusCode);
        await Task.Delay(100);
        Assert.NotNull(ack);
        Assert.Equal("ACK", ack.Method);
        Assert.Equal("bob1", ack.ToTag);
    }

    [Fact]
    public async Task TcpTransportFramesMessagesByContentLength()
    {
        // Two SIP messages back to back on one TCP connection must arrive
        // as two separate messages.
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        var serverReceived = new List<SipMessage>();
        var serverDone = new TaskCompletionSource();
        _ = Task.Run(async () =>
        {
            var accepted = await listener.AcceptTcpClientAsync();
            var serverTransport = new TcpSipTransport(accepted, (System.Net.IPEndPoint)accepted.Client.RemoteEndPoint!);
            serverTransport.MessageReceived += (_, e) =>
            {
                serverReceived.Add(SipMessage.Parse(e.Data));
                if (serverReceived.Count == 2)
                    serverDone.TrySetResult();
            };
            await serverTransport.StartAsync();
            await serverDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await serverTransport.StopAsync();
        });
        var clientTransport = new TcpSipTransport(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, port));
        await clientTransport.StartAsync();
        await clientTransport.SendAsync(BuildRequest("REGISTER", "z9hG4bKtcp1").SerializeBytes());
        await clientTransport.SendAsync(BuildRequest("OPTIONS", "z9hG4bKtcp2").SerializeBytes());
        await serverDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, serverReceived.Count);
        Assert.Equal("REGISTER", serverReceived[0].Method);
        Assert.Equal("OPTIONS", serverReceived[1].Method);
        await clientTransport.StopAsync();
        listener.Stop();
    }
}
