using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SipRtp.Sip;

/// <summary>A received SIP message together with the transport it arrived on.</summary>
public sealed class SipTransportMessage : EventArgs
{
    public required ISipTransport Transport { get; init; }
    public required byte[] Data { get; init; }
    public EndPoint? RemoteEndPoint { get; init; }
}

/// <summary>
/// A SIP transport: UDP, TCP, or an in-process pair for tests. A transport
/// delivers whole SIP messages; framing (Content-Length for TCP) is the
/// transport's job, not the caller's.
/// </summary>
public interface ISipTransport : IAsyncDisposable
{
    event EventHandler<SipTransportMessage>? MessageReceived;
    string Description { get; }
    Task StartAsync(CancellationToken ct = default);
    Task SendAsync(byte[] data, CancellationToken ct = default);
    Task StopAsync();
}

/// <summary>Options for client transactions (RFC 3261 section 17.1).</summary>
public sealed class SipTransactionOptions
{
    /// <summary>Round-trip estimate; retransmission interval starts here. Default 500 ms.</summary>
    public TimeSpan T1 { get; set; } = TimeSpan.FromMilliseconds(500);
    /// <summary>Maximum retransmission interval. Default 4 s.</summary>
    public TimeSpan T2 { get; set; } = TimeSpan.FromSeconds(4);
    /// <summary>INVITE transaction timeout (64 x T1). Default 32 s.</summary>
    public TimeSpan TimerB { get; set; } = TimeSpan.FromSeconds(32);
    /// <summary>Non-INVITE transaction timeout (64 x T1). Default 32 s.</summary>
    public TimeSpan TimerF { get; set; } = TimeSpan.FromSeconds(32);
    /// <summary>Wait time after an INVITE non-2xx final response. Default 32 s.</summary>
    public TimeSpan TimerD { get; set; } = TimeSpan.FromSeconds(32);
}

/// <summary>Thrown when a client transaction times out without a final response.</summary>
public sealed class SipTransactionTimeoutException : Exception
{
    public SipTransactionTimeoutException(string message) : base(message) { }
}

/// <summary>
/// SIP over UDP (RFC 3261 section 18.1). Datagram oriented; each receive
/// is one message. Note: this sandbox drops loopback UDP datagrams, so a
/// UDP peer on 127.0.0.1 will not receive anything here; use TCP for
/// loopback tests and the in-memory transport for unit tests.
/// </summary>
public sealed class UdpSipTransport : ISipTransport
{
    private readonly UdpClient _client;
    private readonly IPEndPoint _remote;
    private CancellationTokenSource? _cts;
    private Task? _receiveLoop;

    public event EventHandler<SipTransportMessage>? MessageReceived;

    public string Description => $"UDP {_client.Client.LocalEndPoint} -> {_remote}";

    /// <summary>The local UDP port this transport is bound to.</summary>
    public int LocalPort => ((IPEndPoint)_client.Client.LocalEndPoint!).Port;

    public UdpSipTransport(IPEndPoint remote, int localPort = 0)
    {
        _remote = remote;
        // IPv4-only socket: the default UdpClient is dual-mode (IPv6), and
        // this sandbox's network filter intercepts connections made from
        // IPv6 sockets (it returns a "permission denied" message and closes
        // the connection, surfacing as a broken pipe on TCP). An explicit
        // IPv4 socket connects directly to 127.0.0.1 listeners such as
        // Kamailio. This also matches the lab's IPv4-only setup.
        _client = localPort == 0
            ? new UdpClient(AddressFamily.InterNetwork)
            : new UdpClient(localPort, AddressFamily.InterNetwork);
    }

    public Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _receiveLoop = ReceiveLoopAsync(_cts.Token);
        return Task.CompletedTask;
    }

    public async Task SendAsync(byte[] data, CancellationToken ct = default)
    {
        await _client.SendAsync(data, data.Length, _remote).WaitAsync(ct);
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await _client.ReceiveAsync(ct);
                MessageReceived?.Invoke(this, new SipTransportMessage
                {
                    Transport = this,
                    Data = result.Buffer,
                    RemoteEndPoint = result.RemoteEndPoint
                });
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
        }
    }

    public async Task StopAsync()
    {
        _cts?.Cancel();
        if (_receiveLoop is not null)
        {
            try { await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { /* shutting down */ }
        }
        _client.Close();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _client.Dispose();
        _cts?.Dispose();
    }
}

/// <summary>
/// SIP over TCP (RFC 3261 section 18.2). Messages are framed by the
/// header block terminator plus Content-Length, because TCP is a stream.
/// Works for both outbound connections and accepted inbound connections.
/// </summary>
public sealed class TcpSipTransport : ISipTransport
{
    private readonly TcpClient _client;
    private readonly string _description;
    private NetworkStream? _stream;
    private CancellationTokenSource? _cts;
    private Task? _receiveLoop;

    public event EventHandler<SipTransportMessage>? MessageReceived;

    public string Description => _description;

    /// <summary>Creates an outbound transport; connect with StartAsync.</summary>
    public TcpSipTransport(IPEndPoint remote)
    {
        // IPv4-only socket, for the same reason as UdpSipTransport: the
        // default TcpClient is dual-mode, and IPv6 sockets are intercepted
        // by this sandbox's network filter.
        _client = new TcpClient(AddressFamily.InterNetwork);
        _description = $"TCP -> {remote}";
        RemoteEndPoint = remote;
    }

    /// <summary>Wraps an already-connected socket (accepted inbound connection).</summary>
    public TcpSipTransport(TcpClient accepted, IPEndPoint remoteEndPoint)
    {
        _client = accepted;
        _description = $"TCP <- {remoteEndPoint}";
        RemoteEndPoint = remoteEndPoint;
        _stream = accepted.GetStream();
    }

    public IPEndPoint RemoteEndPoint { get; }

    /// <summary>The local TCP port of the connection (0 until connected).</summary>
    public int LocalPort => (_client.Client.LocalEndPoint as IPEndPoint)?.Port ?? 0;

    public async Task StartAsync(CancellationToken ct = default)
    {
        if (_stream is null)
        {
            await _client.ConnectAsync(RemoteEndPoint, ct);
            _stream = _client.GetStream();
        }
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _receiveLoop = ReceiveLoopAsync(_cts.Token);
    }

    public async Task SendAsync(byte[] data, CancellationToken ct = default)
    {
        if (_stream is null) throw new InvalidOperationException("Transport is not started.");
        await _stream.WriteAsync(data, ct);
        await _stream.FlushAsync(ct);
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = new List<byte>();
        var chunk = new byte[4096];
        while (!ct.IsCancellationRequested)
        {
            int read;
            try
            {
                read = await _stream!.ReadAsync(chunk, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (IOException) { break; }
            catch (ObjectDisposedException) { break; }
            if (read == 0) break; // peer closed
            buffer.AddRange(chunk.AsSpan(0, read).ToArray());
            while (TryExtractMessage(buffer, out var message))
            {
                MessageReceived?.Invoke(this, new SipTransportMessage
                {
                    Transport = this,
                    Data = message,
                    RemoteEndPoint = RemoteEndPoint
                });
            }
        }
    }

    /// <summary>
    /// Extracts one complete SIP message from the buffered stream bytes,
    /// using the header terminator plus Content-Length framing.
    /// </summary>
    internal static bool TryExtractMessage(List<byte> buffer, out byte[] message)
    {
        message = Array.Empty<byte>();
        var text = Encoding.UTF8.GetString(buffer.ToArray());
        var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (headerEnd < 0) return false;
        var headerBlock = text[..headerEnd];
        var contentLength = 0;
        foreach (var line in headerBlock.Split('\n'))
        {
            var trimmed = line.TrimEnd('\r');
            if (trimmed.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                int.TryParse(trimmed["Content-Length:".Length..].Trim(), out contentLength);
                break;
            }
            if (trimmed.StartsWith("l:", StringComparison.OrdinalIgnoreCase))
            {
                int.TryParse(trimmed[2..].Trim(), out contentLength);
                break;
            }
        }
        var totalLength = headerEnd + 4 + contentLength;
        if (buffer.Count < totalLength) return false;
        message = buffer.Take(totalLength).ToArray();
        buffer.RemoveRange(0, totalLength);
        return true;
    }

    public async Task StopAsync()
    {
        _cts?.Cancel();
        if (_receiveLoop is not null)
        {
            try { await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { /* shutting down */ }
        }
        _stream?.Close();
        _client.Close();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _client.Dispose();
        _cts?.Dispose();
    }
}

/// <summary>
/// A TCP listener that accepts inbound SIP connections and hands each one
/// to the caller as a <see cref="TcpSipTransport"/> via
/// <see cref="TransportAccepted"/>. Used by the client's listen mode so a
/// proxy can reach it on its registered contact address.
/// </summary>
public sealed class TcpSipListener : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    public event EventHandler<TcpSipTransport>? TransportAccepted;

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public TcpSipListener(IPAddress address, int port)
    {
        _listener = new TcpListener(address, port);
    }

    public Task StartAsync(CancellationToken ct = default)
    {
        _listener.Start();
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _acceptLoop = AcceptLoopAsync(_cts.Token);
        return Task.CompletedTask;
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient accepted;
            try
            {
                accepted = await _listener.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            var remote = (IPEndPoint)accepted.Client.RemoteEndPoint!;
            var transport = new TcpSipTransport(accepted, remote);
            TransportAccepted?.Invoke(this, transport);
            _ = transport.StartAsync(ct);
        }
    }

    public async Task StopAsync()
    {
        _cts?.Cancel();
        _listener.Stop();
        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { /* shutting down */ }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _cts?.Dispose();
    }
}

/// <summary>
/// An in-process transport pair for tests: two transports deliver to each
/// other through memory, with an optional drop hook to simulate loss. This
/// is how the UDP transaction logic is tested in this sandbox, where
/// loopback UDP datagrams are dropped by the environment.
/// </summary>
public sealed class InMemoryTransport : ISipTransport
{
    private readonly System.Collections.Concurrent.ConcurrentQueue<byte[]> _inbox = new();
    private readonly SemaphoreSlim _available = new(0);
    private CancellationTokenSource? _cts;
    private Task? _receiveLoop;

    public event EventHandler<SipTransportMessage>? MessageReceived;

    /// <summary>The peer this transport delivers to. Set both sides after construction.</summary>
    public InMemoryTransport? Peer { get; set; }

    /// <summary>When set, returning true drops the message instead of delivering it.</summary>
    public Func<byte[], bool>? ShouldDrop { get; set; }

    /// <summary>Messages this transport has sent (including dropped ones).</summary>
    public int SentCount { get; private set; }

    /// <summary>Messages delivered to the peer.</summary>
    public int DeliveredCount { get; private set; }

    public string Description => "in-memory";

    public Task StartAsync(CancellationToken ct = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _receiveLoop = ReceiveLoopAsync(_cts.Token);
        return Task.CompletedTask;
    }

    public Task SendAsync(byte[] data, CancellationToken ct = default)
    {
        SentCount++;
        if (ShouldDrop is not null && ShouldDrop(data))
            return Task.CompletedTask;
        if (Peer is null)
            throw new InvalidOperationException("InMemoryTransport has no peer.");
        Peer._inbox.Enqueue(data);
        Peer._available.Release();
        DeliveredCount++;
        return Task.CompletedTask;
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _available.WaitAsync(ct);
            }
            catch (OperationCanceledException) { break; }
            if (_inbox.TryDequeue(out var data))
            {
                MessageReceived?.Invoke(this, new SipTransportMessage
                {
                    Transport = this,
                    Data = data
                });
            }
        }
    }

    public async Task StopAsync()
    {
        _cts?.Cancel();
        if (_receiveLoop is not null)
        {
            try { await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { /* shutting down */ }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _available.Dispose();
        _cts?.Dispose();
    }
}

/// <summary>
/// A client transaction (RFC 3261 section 17.1): sends a request, handles
/// retransmission timers (T1 doubling up to T2), and completes when a
/// final response arrives or the transaction times out. Provisional
/// responses are reported through <see cref="ProvisionalResponse"/>.
/// </summary>
public sealed class SipClientTransaction
{
    private readonly SipTransactionOptions _options;
    private readonly TaskCompletionSource<SipMessage> _final = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _provisionalReceived;

    public string Branch { get; }
    public string Method { get; }
    public int CSeq { get; }

    /// <summary>Raised for each 1xx response, in order.</summary>
    public event EventHandler<SipMessage>? ProvisionalResponse;

    /// <summary>Completes with the final response, or faults on timeout.</summary>
    public Task<SipMessage> Completion => _final.Task;

    /// <summary>How many times the request was transmitted (1 = no retransmission).</summary>
    public int TransmitCount { get; private set; }

    public SipClientTransaction(string method, int cseq, string branch, SipTransactionOptions? options = null)
    {
        Method = method;
        CSeq = cseq;
        Branch = branch;
        _options = options ?? new SipTransactionOptions();
    }

    /// <summary>Delivers a response to this transaction. Returns true if it was consumed.</summary>
    public bool HandleResponse(SipMessage response)
    {
        if (response.IsRequest) return false;
        if (!string.Equals(response.ViaBranch, Branch, StringComparison.Ordinal)) return false;
        var cseq = response.CSeq;
        if (cseq is null || cseq.Value.Number != CSeq) return false;
        if (response.StatusCode < 200)
        {
            _provisionalReceived = true;
            ProvisionalResponse?.Invoke(this, response);
            return true;
        }
        _final.TrySetResult(response);
        return true;
    }

    /// <summary>
    /// Sends the request and drives the timers until a final response
    /// arrives or the transaction times out. For INVITE non-2xx final
    /// responses the ACK is sent by this method, per RFC 3261.
    /// </summary>
    public async Task<SipMessage> SendAsync(SipMessage request, ISipTransport transport, CancellationToken ct = default)
    {
        var isInvite = string.Equals(Method, "INVITE", StringComparison.OrdinalIgnoreCase);
        var timeout = isInvite ? _options.TimerB : _options.TimerF;
        var deadline = DateTime.UtcNow + timeout;
        var interval = _options.T1;

        // The transaction subscribes to the transport itself so responses
        // reach it whether the caller is a full user agent or a bare test.
        // HandleResponse only consumes responses matching this branch and
        // CSeq, so several transactions can share one transport.
        void OnMessage(object? sender, SipTransportMessage e)
        {
            try
            {
                HandleResponse(SipMessage.Parse(e.Data));
            }
            catch (SipParseException)
            {
                // Malformed input is dropped, never crashes the transaction.
            }
        }
        transport.MessageReceived += OnMessage;
        try
        {
            await SendWithTimersAsync(request, transport, ct, isInvite, deadline, interval);
            var final = await _final.Task;
            if (isInvite && final.StatusCode is >= 300 and <= 699)
            {
                // ACK for a non-2xx INVITE final response is the transaction's
                // job, and it carries the To tag from the response.
                var ack = SipMessage.CreateRequest("ACK", request.RequestUri, request.From!, final.GetHeader("To")!, request.CallId!, CSeq, Branch, contact: string.Empty);
                ack.SetHeader("Via", request.GetHeader("Via")!);
                await transport.SendAsync(ack.SerializeBytes(), ct);
                _ = Task.Delay(_options.TimerD, ct).ContinueWith(_ => { }, TaskScheduler.Default);
            }
            return final;
        }
        finally
        {
            transport.MessageReceived -= OnMessage;
        }
    }

    private async Task SendWithTimersAsync(
        SipMessage request, ISipTransport transport, CancellationToken ct,
        bool isInvite, DateTime deadline, TimeSpan interval)
    {
        var bytes = request.SerializeBytes();
        await transport.SendAsync(bytes, ct);
        TransmitCount = 1;

        while (true)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                _final.TrySetException(new SipTransactionTimeoutException(
                    $"{Method} transaction timed out after {(isInvite ? _options.TimerB : _options.TimerF).TotalSeconds:F1} s with no final response."));
                break;
            }
            var wait = TimeSpan.FromTicks(Math.Min(interval.Ticks, remaining.Ticks));
            var completed = await Task.WhenAny(_final.Task, Task.Delay(wait, ct));
            if (completed == _final.Task)
                break;
            if (ct.IsCancellationRequested)
            {
                _final.TrySetCanceled(ct);
                break;
            }
            // Timer A/E fired: retransmit unless a provisional response
            // arrived for an INVITE (retransmissions stop in Proceeding).
            if (isInvite && _provisionalReceived)
            {
                interval = TimeSpan.FromTicks(Math.Min(interval.Ticks * 2, _options.T2.Ticks));
                continue;
            }
            if (DateTime.UtcNow >= deadline)
                continue;
            await transport.SendAsync(bytes, ct);
            TransmitCount++;
            interval = TimeSpan.FromTicks(Math.Min(interval.Ticks * 2, _options.T2.Ticks));
        }
    }
}

