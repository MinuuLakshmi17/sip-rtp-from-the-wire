using System.Net;
using System.Net.Sockets;
using SipRtp.Sip;

/// <summary>
/// A minimal SIP peer for tests and local development: listens on TCP,
/// answers REGISTER with a digest challenge (password "secret") then 200
/// OK, answers INVITE with 100/180/200, and answers BYE with 200 OK.
/// It is a test tool, not a server: one user, no persistence.
/// Usage: TestPeer [--port 15060] [--password secret]
/// </summary>
var port = 15060;
var password = "secret";
for (var i = 0; i < args.Length; i++)
{
    if (args[i] == "--port" && i + 1 < args.Length) port = int.Parse(args[++i]);
    if (args[i] == "--password" && i + 1 < args.Length) password = args[++i];
}

var listener = new TcpListener(IPAddress.Loopback, port);
listener.Start();
Console.WriteLine($"TestPeer listening on TCP 127.0.0.1:{port} (password is \"{password}\")");
Console.WriteLine("Press Ctrl+C to stop.");

var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

var seenNonces = new HashSet<string>();
try
{
    while (!cts.IsCancellationRequested)
    {
        TcpClient accepted;
        try
        {
            accepted = await listener.AcceptTcpClientAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            break;
        }
        _ = HandleConnectionAsync(accepted, cts.Token);
    }
}
finally
{
    listener.Stop();
}
return 0;

async Task HandleConnectionAsync(TcpClient client, CancellationToken ct)
{
    using var _ = client;
    var transport = new TcpSipTransport(client, (IPEndPoint)client.Client.RemoteEndPoint!);
    transport.MessageReceived += async (_, e) =>
    {
        SipMessage msg;
        try
        {
            msg = SipMessage.Parse(e.Data);
        }
        catch (SipParseException ex)
        {
            Console.WriteLine($"  malformed message dropped: {ex.Message}");
            return;
        }
        Console.WriteLine($"  <- {Describe(msg)}");
        if (msg.IsRequest && msg.Method == "INVITE")
        {
            // Answer like a real phone: 100, then 180, then 200.
            var trying = SipMessage.CreateResponse(msg, 100, "Trying");
            Console.WriteLine($"  -> {Describe(trying)}");
            await e.Transport.SendAsync(trying.SerializeBytes(), ct);
            await Task.Delay(50, ct);
            var ringing = SipMessage.CreateResponse(msg, 180, "Ringing");
            Console.WriteLine($"  -> {Describe(ringing)}");
            await e.Transport.SendAsync(ringing.SerializeBytes(), ct);
            await Task.Delay(100, ct);
        }
        var reply = await HandleAsync(msg);
        if (reply is not null)
        {
            Console.WriteLine($"  -> {Describe(reply)}");
            await e.Transport.SendAsync(reply.SerializeBytes(), ct);
        }
    };
    await transport.StartAsync(ct);
    try
    {
        await Task.Delay(Timeout.Infinite, ct);
    }
    catch (OperationCanceledException) { /* connection done */ }
}

string Describe(SipMessage msg) =>
    msg.IsRequest ? $"{msg.Method} {msg.RequestUri}" : $"{msg.StatusCode} {msg.ReasonPhrase}";

async Task<SipMessage?> HandleAsync(SipMessage msg)
{
    await Task.CompletedTask;
    if (!msg.IsRequest) return null;
    switch (msg.Method)
    {
        case "REGISTER":
        {
            var auth = msg.GetHeader("Authorization");
            if (auth is null)
            {
                var challenge = SipMessage.CreateResponse(msg, 401, "Unauthorized");
                var nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
                seenNonces.Add(nonce);
                challenge.AddHeader("WWW-Authenticate", $"Digest realm=\"testpeer\", nonce=\"{nonce}\", algorithm=MD5, qop=\"auth\"");
                return challenge;
            }
            var parameters = DigestAuth.ParseAuthorization(auth);
            if (!parameters.TryGetValue("username", out var username) ||
                !parameters.TryGetValue("nonce", out var nonce2) ||
                !parameters.TryGetValue("response", out var response) ||
                !parameters.TryGetValue("uri", out var uri) ||
                !seenNonces.Contains(nonce2))
                return SipMessage.CreateResponse(msg, 400, "Bad Request");
            var expected = DigestAuth.ComputeResponse(username, password, "testpeer", nonce2,
                "REGISTER", uri,
                parameters.TryGetValue("qop", out var qop) ? qop : null,
                parameters.TryGetValue("nc", out var nc) ? nc : null,
                parameters.TryGetValue("cnonce", out var cnonce) ? cnonce : null);
            if (!string.Equals(expected, response, StringComparison.OrdinalIgnoreCase))
                return SipMessage.CreateResponse(msg, 403, "Forbidden");
            var ok = SipMessage.CreateResponse(msg, 200, "OK");
            ok.AddHeader("Contact", msg.Contact ?? msg.From!);
            ok.AddHeader("Expires", "3600");
            return ok;
        }
        case "INVITE":
        {
            // The caller drives the sequence: 100, 180, then 200 after a
            // short delay, so the test peer looks like a real phone.
            // This handler only returns the 200; the 100/180 are sent by
            // the connection handler through a side channel below.
            var sdp = SdpMessage.Offer("testpeer", "127.0.0.1", 5006, 0, "PCMU/8000");
            var ok = SipMessage.CreateResponse(msg, 200, "OK", sdp.Serialize(), "application/sdp");
            ok.SetHeader("To", msg.To! + ";tag=testpeer1");
            ok.AddHeader("Contact", "sip:testpeer@127.0.0.1:15060;transport=tcp");
            return ok;
        }
        case "ACK":
            Console.WriteLine("  (ACK absorbed)");
            return null;
        case "BYE":
            return SipMessage.CreateResponse(msg, 200, "OK");
        default:
            return SipMessage.CreateResponse(msg, 405, "Method Not Allowed");
    }
}
