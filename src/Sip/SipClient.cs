using System.Net;
using System.Text;

namespace SipRtp.Sip;

/// <summary>State of a SIP dialog (one call leg).</summary>
public enum DialogState
{
    /// <summary>INVITE sent, no final response yet.</summary>
    Early,
    /// <summary>200 OK received and ACK sent (or sent by us).</summary>
    Confirmed,
    /// <summary>BYE sent or received; the dialog is over.</summary>
    Terminated
}

/// <summary>
/// One SIP dialog: the call leg between this client and one remote party.
/// Holds the route set, remote target, and tags needed for in-dialog
/// requests (BYE), per RFC 3261 section 12.
/// </summary>
public sealed class SipDialog
{
    public required string CallId { get; init; }
    public required string LocalTag { get; init; }
    public required string RemoteTag { get; init; }
    public required string RemoteTarget { get; init; }
    public required string RemoteUri { get; init; }
    public List<string> RouteSet { get; init; } = new();
    public SdpMessage? RemoteSdp { get; set; }
    public DialogState State { get; set; } = DialogState.Early;
    public int LocalCSeq { get; set; }
}

/// <summary>Configuration for one <see cref="SipClient"/> identity.</summary>
public sealed class SipClientOptions
{
    /// <summary>Local SIP user, e.g. "alice".</summary>
    public required string User { get; init; }
    /// <summary>Domain / registrar host, e.g. "127.0.0.1".</summary>
    public required string Domain { get; init; }
    /// <summary>Password for digest authentication. Empty means no auth.</summary>
    public string Password { get; set; } = string.Empty;
    /// <summary>Registrar / proxy address.</summary>
    public required IPEndPoint Server { get; init; }
    /// <summary>"tcp" or "udp". TCP is required for loopback in this sandbox.</summary>
    public string Transport { get; set; } = "tcp";
    /// <summary>Local SIP port to listen on (0 = ephemeral for outbound-only use).</summary>
    public int LocalPort { get; set; }
    /// <summary>Local UDP/TCP port offered for RTP media in SDP.</summary>
    public int RtpPort { get; set; } = 5004;
    /// <summary>Registration expiry in seconds.</summary>
    public int Expires { get; set; } = 3600;
    public SipTransactionOptions TransactionOptions { get; set; } = new();

    /// <summary>
    /// Test-only: when set, the client uses this transport instead of
    /// opening a socket. Lets the full client run over the in-memory
    /// transport in tests.
    /// </summary>
    internal ISipTransport? TestOutbound { get; set; }
}

/// <summary>
/// A minimal SIP user agent: REGISTER with digest authentication, INVITE /
/// ACK / BYE call setup and teardown, and a listen mode that answers
/// incoming calls. Signaling only; no media is sent or received by this
/// client (RTP is parsed and analyzed by the pcap tools instead).
/// </summary>
public sealed class SipClient : IAsyncDisposable
{
    private readonly SipClientOptions _options;
    private readonly List<ISipTransport> _transports = new();
    private readonly Dictionary<string, SipClientTransaction> _transactions = new();
    private readonly Dictionary<string, SipDialog> _dialogs = new();
    private readonly Random _random = new();
    private ISipTransport? _outbound;
    private TcpSipListener? _listener;
    private int _cseq = 1;
    private bool _started;

    /// <summary>Raised when an incoming INVITE is answered and confirmed.</summary>
    public event EventHandler<SipDialog>? IncomingCallAnswered;
    /// <summary>Raised when a dialog ends (BYE sent or received).</summary>
    public event EventHandler<SipDialog>? CallEnded;

    /// <summary>When true, incoming INVITEs are answered automatically with SDP.</summary>
    public bool AutoAnswer { get; set; } = true;

    public SipClient(SipClientOptions options)
    {
        _options = options;
    }

    public string LocalUri => $"sip:{_options.User}@{_options.Domain}";
    public string ContactUri =>
        $"sip:{_options.User}@127.0.0.1:{LocalSipPort}" +
        (_options.Transport == "tcp" ? ";transport=tcp" : string.Empty);

    /// <summary>The local port this client listens on (0 until started with a listener).</summary>
    public int LocalSipPort { get; private set; }

    public async Task StartAsync(CancellationToken ct = default)
    {
        if (_started) return;
        _started = true;

        _outbound = _options.TestOutbound ?? (_options.Transport == "tcp"
            ? new TcpSipTransport(_options.Server)
            : new UdpSipTransport(_options.Server, _options.LocalPort));
        Attach(_outbound);
        await _outbound.StartAsync(ct);

        if (_options.LocalPort > 0)
        {
            // Listen for inbound connections (a proxy relays INVITEs to our
            // registered contact). UDP listen uses the same outbound socket;
            // TCP needs a listener on the contact port.
            if (_options.Transport == "tcp")
            {
                _listener = new TcpSipListener(IPAddress.Loopback, _options.LocalPort);
                _listener.TransportAccepted += (_, t) =>
                {
                    Attach(t);
                    lock (_transports) _transports.Add(t);
                };
                await _listener.StartAsync(ct);
                LocalSipPort = _listener.Port;
            }
            else
            {
                LocalSipPort = _options.LocalPort;
            }
        }
        else
        {
            // Outbound-only use: the contact port is the ephemeral local
            // port of the outbound connection.
            LocalSipPort = _outbound switch
            {
                TcpSipTransport tcp => tcp.LocalPort,
                UdpSipTransport udp => udp.LocalPort,
                _ => 0
            };
        }
    }

    private void Attach(ISipTransport transport)
    {
        transport.MessageReceived += OnMessageReceived;
        lock (_transports)
        {
            if (!_transports.Contains(transport))
                _transports.Add(transport);
        }
    }

    private void OnMessageReceived(object? sender, SipTransportMessage e)
    {
        SipMessage msg;
        try
        {
            msg = SipMessage.Parse(e.Data);
        }
        catch (SipParseException)
        {
            // Malformed input is dropped, never crashes the client.
            return;
        }
        _ = DispatchAsync(msg, e.Transport);
    }

    private async Task DispatchAsync(SipMessage msg, ISipTransport transport)
    {
        if (!msg.IsRequest)
        {
            // Responses are consumed by the client transaction that sent
            // the request (it subscribes to the transport itself). A
            // response with no matching transaction is ignored.
            return;
        }

        switch (msg.Method)
        {
            case "INVITE":
                await HandleInviteAsync(msg, transport);
                break;
            case "BYE":
                await HandleByeAsync(msg, transport);
                break;
            case "ACK":
                // ACK for a 2xx is absorbed by the dialog; nothing to do.
                break;
            case "CANCEL":
            {
                var response = SipMessage.CreateResponse(msg, 200, "OK");
                await transport.SendAsync(response.SerializeBytes());
                break;
            }
            default:
            {
                var response = SipMessage.CreateResponse(msg, 405, "Method Not Allowed");
                await transport.SendAsync(response.SerializeBytes());
                break;
            }
        }
    }

    private async Task HandleInviteAsync(SipMessage invite, ISipTransport transport)
    {
        if (!AutoAnswer)
        {
            var decline = SipMessage.CreateResponse(invite, 486, "Busy Here");
            await transport.SendAsync(decline.SerializeBytes());
            return;
        }
        var trying = SipMessage.CreateResponse(invite, 100, "Trying");
        await transport.SendAsync(trying.SerializeBytes());

        var localTag = NewTag();
        var sdp = SdpMessage.Offer(_options.User, "127.0.0.1", _options.RtpPort, 0, "PCMU/8000");
        var ok = SipMessage.CreateResponse(invite, 200, "OK", sdp.Serialize(), "application/sdp");
        var to = invite.To!;
        ok.SetHeader("To", to + $";tag={localTag}");
        if (invite.Contact is not null)
            ok.AddHeader("Contact", ContactUri);
        await transport.SendAsync(ok.SerializeBytes());

        var dialog = new SipDialog
        {
            CallId = invite.CallId!,
            LocalTag = localTag,
            RemoteTag = invite.FromTag ?? string.Empty,
            RemoteTarget = invite.Contact ?? invite.From!,
            RemoteUri = invite.From!,
            LocalCSeq = 1,
            State = DialogState.Confirmed
        };
        if (invite.Body.Length > 0 && string.Equals(invite.ContentType, "application/sdp", StringComparison.OrdinalIgnoreCase))
        {
            try { dialog.RemoteSdp = SdpMessage.Parse(invite.BodyText); } catch (SdpParseException) { /* ignore bad SDP */ }
        }
        lock (_dialogs) _dialogs[dialog.CallId] = dialog;
        IncomingCallAnswered?.Invoke(this, dialog);
    }

    private async Task HandleByeAsync(SipMessage bye, ISipTransport transport)
    {
        var ok = SipMessage.CreateResponse(bye, 200, "OK");
        await transport.SendAsync(ok.SerializeBytes());
        SipDialog? dialog = null;
        lock (_dialogs)
        {
            if (_dialogs.TryGetValue(bye.CallId!, out var d))
            {
                d.State = DialogState.Terminated;
                dialog = d;
            }
        }
        if (dialog is not null)
            CallEnded?.Invoke(this, dialog);
    }

    private int NextCSeq() => _cseq++;

    private string NewBranch() => "z9hG4bK" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();

    private string NewTag() => Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();

    private string NewCallId() => Guid.NewGuid().ToString("N") + "@" + _options.Domain;

    /// <summary>
    /// Sends a request in a new client transaction. Handles a 401/407
    /// digest challenge by resending once with an Authorization header.
    /// </summary>
    private async Task<SipMessage> SendRequestAsync(
        string method, string requestUri, string to, string? body, string? contentType,
        ISipTransport transport, CancellationToken ct)
    {
        var callId = NewCallId();
        var cseq = NextCSeq();
        var branch = NewBranch();
        var from = $"{LocalUri};tag={NewTag()}";
        var request = SipMessage.CreateRequest(method, requestUri, from, to, callId, cseq, branch, ContactUri, body, contentType);
        request.SetHeader("Via", $"SIP/2.0/{_options.Transport.ToUpperInvariant()} 127.0.0.1:{LocalSipPort};branch={branch}");
        var txn = new SipClientTransaction(method, cseq, branch, _options.TransactionOptions);
        lock (_transactions) _transactions[branch] = txn;
        try
        {
            var response = await txn.SendAsync(request, transport, ct);
            if ((response.StatusCode == 401 || response.StatusCode == 407) &&
                _options.Password.Length > 0)
            {
                var challengeHeader = response.GetHeader(response.StatusCode == 401 ? "WWW-Authenticate" : "Proxy-Authenticate");
                if (challengeHeader is not null)
                {
                    var challenge = DigestAuth.ParseChallenge(challengeHeader);
                    var auth = DigestAuth.BuildAuthorization(_options.User, _options.Password, challenge, method, requestUri);
                    var cseq2 = NextCSeq();
                    var branch2 = NewBranch();
                    var retry = SipMessage.CreateRequest(method, requestUri, from, to, callId, cseq2, branch2, ContactUri, body, contentType);
                    retry.SetHeader("Via", $"SIP/2.0/{_options.Transport.ToUpperInvariant()} 127.0.0.1:{LocalSipPort};branch={branch2}");
                    retry.SetHeader("Authorization", auth);
                    var txn2 = new SipClientTransaction(method, cseq2, branch2, _options.TransactionOptions);
                    lock (_transactions) _transactions[branch2] = txn2;
                    try
                    {
                        return await txn2.SendAsync(retry, transport, ct);
                    }
                    finally
                    {
                        lock (_transactions) _transactions.Remove(branch2);
                    }
                }
            }
            return response;
        }
        finally
        {
            lock (_transactions) _transactions.Remove(branch);
        }
    }

    /// <summary>Registers with the server. Returns (success, status line).</summary>
    public async Task<(bool Ok, string Detail)> RegisterAsync(CancellationToken ct = default)
    {
        if (_outbound is null) throw new InvalidOperationException("Client is not started.");
        var to = LocalUri;
        var requestUri = $"sip:{_options.Domain}";
        var response = await SendRequestAsync("REGISTER", requestUri, to, null, null, _outbound, ct);
        if (response.StatusCode == 200)
            return (true, $"200 OK (expires {_options.Expires}s)");
        return (false, $"{response.StatusCode} {response.ReasonPhrase}");
    }

    /// <summary>
    /// Calls a SIP URI. Returns the confirmed dialog, or null when the
    /// call fails (busy, not found, timeout, ...). The detail string
    /// carries the final status line.
    /// </summary>
    public async Task<(SipDialog? Dialog, string Detail)> CallAsync(string calleeUri, CancellationToken ct = default)
    {
        if (_outbound is null) throw new InvalidOperationException("Client is not started.");
        var sdp = SdpMessage.Offer(_options.User, "127.0.0.1", _options.RtpPort, 0, "PCMU/8000");
        var to = calleeUri;
        var callId = NewCallId();
        var cseq = NextCSeq();
        var branch = NewBranch();
        var from = $"{LocalUri};tag={NewTag()}";
        var invite = SipMessage.CreateRequest("INVITE", calleeUri, from, to, callId, cseq, branch, ContactUri, sdp.Serialize(), "application/sdp");
        invite.SetHeader("Via", $"SIP/2.0/{_options.Transport.ToUpperInvariant()} 127.0.0.1:{LocalSipPort};branch={branch}");
        var txn = new SipClientTransaction("INVITE", cseq, branch, _options.TransactionOptions);
        txn.ProvisionalResponse += (_, r) =>
        {
            Console.WriteLine($"  ... {r.StatusCode} {r.ReasonPhrase}");
        };
        lock (_transactions) _transactions[branch] = txn;
        SipMessage response;
        try
        {
            response = await txn.SendAsync(invite, _outbound, ct);
        }
        finally
        {
            lock (_transactions) _transactions.Remove(branch);
        }
        if (response.StatusCode != 200)
            return (null, $"{response.StatusCode} {response.ReasonPhrase}");
        // ACK for a 2xx is the UAC's job, sent on the same transport.
        var ack = SipMessage.CreateRequest("ACK", calleeUri, from, to, callId, cseq, branch, contact: string.Empty);
        ack.SetHeader("Via", invite.GetHeader("Via")!);
        await _outbound.SendAsync(ack.SerializeBytes(), ct);

        var dialog = new SipDialog
        {
            CallId = callId,
            LocalTag = HeaderParameters.GetParameter(from, "tag") ?? string.Empty,
            RemoteTag = response.ToTag ?? string.Empty,
            RemoteTarget = response.Contact ?? calleeUri,
            RemoteUri = calleeUri,
            LocalCSeq = cseq,
            State = DialogState.Confirmed
        };
        foreach (var rr in response.GetHeaders("Record-Route"))
            dialog.RouteSet.Add(rr);
        if (response.Body.Length > 0 && string.Equals(response.ContentType, "application/sdp", StringComparison.OrdinalIgnoreCase))
        {
            try { dialog.RemoteSdp = SdpMessage.Parse(response.BodyText); } catch (SdpParseException) { /* ignore bad SDP */ }
        }
        lock (_dialogs) _dialogs[callId] = dialog;
        return (dialog, "200 OK");
    }

    /// <summary>Sends BYE for a confirmed dialog. Returns the final status line.</summary>
    public async Task<string> HangupAsync(SipDialog dialog, CancellationToken ct = default)
    {
        if (_outbound is null) throw new InvalidOperationException("Client is not started.");
        var cseq = ++dialog.LocalCSeq;
        var branch = NewBranch();
        var from = $"{LocalUri};tag={dialog.LocalTag}";
        var to = $"{dialog.RemoteUri};tag={dialog.RemoteTag}";
        var requestUri = dialog.RemoteTarget;
        var bye = SipMessage.CreateRequest("BYE", requestUri, from, to, dialog.CallId, cseq, branch, contact: string.Empty);
        bye.SetHeader("Via", $"SIP/2.0/{_options.Transport.ToUpperInvariant()} 127.0.0.1:{LocalSipPort};branch={branch}");
        foreach (var route in dialog.RouteSet)
            bye.AddHeader("Route", route);
        var txn = new SipClientTransaction("BYE", cseq, branch, _options.TransactionOptions);
        lock (_transactions) _transactions[branch] = txn;
        try
        {
            var response = await txn.SendAsync(bye, _outbound, ct);
            dialog.State = DialogState.Terminated;
            CallEnded?.Invoke(this, dialog);
            return $"{response.StatusCode} {response.ReasonPhrase}";
        }
        finally
        {
            lock (_transactions) _transactions.Remove(branch);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_listener is not null)
            await _listener.DisposeAsync();
        foreach (var t in _transports.ToArray())
        {
            try { await t.DisposeAsync(); } catch { /* shutting down */ }
        }
    }
}
