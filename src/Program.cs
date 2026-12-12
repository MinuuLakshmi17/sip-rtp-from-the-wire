using SipRtp;

try
{
    return await Cli.RunAsync(args);
}
catch (Exception ex)
{
    Console.WriteLine($"Error: {ex.Message}");
    return 1;
}
