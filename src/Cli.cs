using System.Net;
using SipRtp.Pcap;
using SipRtp.Sip;

namespace SipRtp;

/// <summary>Command-line interface for the SIP client and the pcap analyzer.</summary>
public static class Cli
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintHelp();
            return 0;
        }
        return args[0] switch
        {
            "version" or "--version" => PrintVersion(),
            "register" => await RegisterAsync(ParseOptions(args[1..])),
            "call" => await CallAsync(ParseOptions(args[1..])),
            "listen" => await ListenAsync(ParseOptions(args[1..])),
            "analyze" => Analyze(args[1..]),
            _ => UnknownCommand(args[0])
        };
    }

    private static void PrintHelp()
    {
        Console.WriteLine("sip-rtp-from-the-wire: minimal SIP client plus RTP/SIP packet parser");
        Console.WriteLine();
        Console.WriteLine("  register --server <host:port> --user <name> [--password <pw>]");
        Console.WriteLine("           [--transport tcp|udp] [--local-port <n>] [--expires <s>]");
        Console.WriteLine("  call     --server <host:port> --user <name> [--password <pw>] --to <sip-uri>");
        Console.WriteLine("           [--transport tcp|udp] [--local-port <n>] [--duration <s>]");
        Console.WriteLine("  listen   --server <host:port> --user <name> [--password <pw>]");
        Console.WriteLine("           [--transport tcp|udp] [--local-port <n>]");
        Console.WriteLine("  analyze  <pcap-file>");
        Console.WriteLine("  version");
        Console.WriteLine();
        Console.WriteLine("TCP is the default transport: this sandbox drops loopback UDP");
        Console.WriteLine("datagrams, so SIP over UDP to 127.0.0.1 does not arrive.");
    }

    private static int PrintVersion()
    {
        Console.WriteLine("sip-rtp-from-the-wire 1.0.0");
        return 0;
    }

    private static int UnknownCommand(string command)
    {
        Console.WriteLine($"Unknown command: {command}");
        PrintHelp();
        return 2;
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
            {
                options["__positional"] = args[i];
                continue;
            }
            var name = args[i][2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                options[name] = args[i + 1];
                i++;
            }
            else
            {
                options[name] = "true";
            }
        }
        return options;
    }

    private static string Required(Dictionary<string, string> options, string name)
    {
        if (!options.TryGetValue(name, out var value))
            throw new CliException($"Missing required option --{name}.");
        return value;
    }

    private static IPEndPoint ParseServer(string value)
    {
        var parts = value.Split(':');
        if (parts.Length != 2 || !int.TryParse(parts[1], out var port))
            throw new CliException($"Invalid --server value '{value}'; expected host:port.");
        var addresses = Dns.GetHostAddresses(parts[0]);
        if (addresses.Length == 0)
            throw new CliException($"Cannot resolve host '{parts[0]}'.");
        return new IPEndPoint(addresses[0], port);
    }

    private static SipClientOptions BuildOptions(Dictionary<string, string> options)
    {
        var server = ParseServer(Required(options, "server"));
        var user = Required(options, "user");
        options.TryGetValue("password", out var password);
        options.TryGetValue("transport", out var transport);
        transport = (transport ?? "tcp").ToLowerInvariant();
        if (transport is not ("tcp" or "udp"))
            throw new CliException($"Invalid --transport '{transport}'; expected tcp or udp.");
        var localPort = 0;
        if (options.TryGetValue("local-port", out var lp) && !int.TryParse(lp, out localPort))
            throw new CliException($"Invalid --local-port '{lp}'.");
        var expires = 3600;
        if (options.TryGetValue("expires", out var ex) && !int.TryParse(ex, out expires))
            throw new CliException($"Invalid --expires '{ex}'.");
        var domain = server.Address.ToString();
        return new SipClientOptions
        {
            User = user,
            Domain = domain,
            Password = password ?? string.Empty,
            Server = server,
            Transport = transport,
            LocalPort = localPort,
            Expires = expires
        };
    }

    private static async Task<int> RegisterAsync(Dictionary<string, string> options)
    {
        try
        {
            var clientOptions = BuildOptions(options);
            await using var client = new SipClient(clientOptions);
            await client.StartAsync();
            Console.WriteLine($"REGISTER sip:{clientOptions.User}@{clientOptions.Domain} via {clientOptions.Transport.ToUpperInvariant()} to {clientOptions.Server}");
            var (ok, detail) = await client.RegisterAsync();
            Console.WriteLine(ok ? $"Registered: {detail}" : $"Registration failed: {detail}");
            return ok ? 0 : 1;
        }
        catch (CliException ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
            return 2;
        }
        catch (Exception ex) when (ex is SipTransactionTimeoutException or OperationCanceledException)
        {
            Console.WriteLine($"Registration failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> CallAsync(Dictionary<string, string> options)
    {
        try
        {
            var clientOptions = BuildOptions(options);
            var to = Required(options, "to");
            var duration = 0;
            if (options.TryGetValue("duration", out var d) && !int.TryParse(d, out duration))
                throw new CliException($"Invalid --duration '{d}'.");
            await using var client = new SipClient(clientOptions);
            await client.StartAsync();
            Console.WriteLine($"REGISTER sip:{clientOptions.User}@{clientOptions.Domain} via {clientOptions.Transport.ToUpperInvariant()} to {clientOptions.Server}");
            var (registered, registerDetail) = await client.RegisterAsync();
            Console.WriteLine(registered ? $"Registered: {registerDetail}" : $"Registration failed: {registerDetail}");
            if (!registered) return 1;
            Console.WriteLine($"INVITE {to}");
            var (dialog, detail) = await client.CallAsync(to);
            if (dialog is null)
            {
                Console.WriteLine($"Call failed: {detail}");
                return 1;
            }
            Console.WriteLine($"Call answered: {detail} (Call-ID {dialog.CallId[..8]}...)");
            if (dialog.RemoteSdp?.Audio is { } audio)
                Console.WriteLine($"Remote media: audio port {audio.Port}, payload {audio.FirstPayloadType} ({audio.RtpMap(audio.FirstPayloadType ?? 0) ?? "unknown"})");
            if (duration > 0)
            {
                Console.WriteLine($"Talking for {duration} s, then hanging up...");
                await Task.Delay(TimeSpan.FromSeconds(duration));
            }
            else
            {
                Console.WriteLine("Press Enter to hang up.");
                Console.ReadLine();
            }
            var byeResult = await client.HangupAsync(dialog);
            Console.WriteLine($"BYE: {byeResult}");
            Console.WriteLine("Call ended.");
            return 0;
        }
        catch (CliException ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
            return 2;
        }
        catch (Exception ex) when (ex is SipTransactionTimeoutException or OperationCanceledException)
        {
            Console.WriteLine($"Call failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> ListenAsync(Dictionary<string, string> options)
    {
        try
        {
            var clientOptions = BuildOptions(options);
            await using var client = new SipClient(clientOptions);
            client.IncomingCallAnswered += (_, dialog) =>
                Console.WriteLine($"Incoming call answered: Call-ID {dialog.CallId[..8]}... from {dialog.RemoteUri}");
            client.CallEnded += (_, dialog) =>
                Console.WriteLine($"Call ended: Call-ID {dialog.CallId[..8]}...");
            await client.StartAsync();
            Console.WriteLine($"Listening as sip:{clientOptions.User}@{clientOptions.Domain} on port {client.LocalSipPort} ({clientOptions.Transport.ToUpperInvariant()})");
            var (registered, detail) = await client.RegisterAsync();
            Console.WriteLine(registered ? $"Registered: {detail}" : $"Registration failed: {detail}");
            if (!registered) return 1;
            Console.WriteLine("Waiting for calls. Press Ctrl+C to stop.");
            var done = new TaskCompletionSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                done.TrySetResult();
            };
            await done.Task;
            Console.WriteLine("Stopping.");
            return 0;
        }
        catch (CliException ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
            return 2;
        }
        catch (Exception ex) when (ex is SipTransactionTimeoutException or OperationCanceledException)
        {
            Console.WriteLine($"Listen failed: {ex.Message}");
            return 1;
        }
    }

    private static int Analyze(string[] args)
    {
        if (args.Length == 0)
        {
            Console.WriteLine("Usage: analyze <pcap-file>");
            return 2;
        }
        var path = args[0];
        if (!File.Exists(path))
        {
            Console.WriteLine($"File not found: {path}");
            return 2;
        }
        try
        {
            var reader = new PcapReader();
            var packets = reader.ReadAll(path);
            var decoded = packets.Select(p => reader.Decode(p)).Where(d => d is not null).Select(d => d!).ToList();
            var analyzer = new PcapAnalyzer();
            analyzer.Analyze(decoded);
            Console.Write(analyzer.Report(Path.GetFileName(path)));
            if (reader.PacketsSkippedNonIp > 0 || reader.PacketsSkippedIpv6 > 0)
                Console.WriteLine($"(skipped {reader.PacketsSkippedNonIp} non-IP and {reader.PacketsSkippedIpv6} IPv6 packets)");
            return 0;
        }
        catch (PcapParseException ex)
        {
            Console.WriteLine($"Cannot analyze {path}: {ex.Message}");
            return 1;
        }
    }
}

public sealed class CliException : Exception
{
    public CliException(string message) : base(message) { }
}
