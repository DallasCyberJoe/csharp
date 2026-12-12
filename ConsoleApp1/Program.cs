// Run: dotnet run --project ConsoleApp1/ConsoleApp1.csproj -- <host> [--port 443] [--insecure] [--timeout 30]
// Example: dotnet run --project ConsoleApp1/ConsoleApp1.csproj -- example.com
// Restore package: dotnet add ConsoleApp1/ConsoleApp1.csproj package BouncyCastle.Cryptography

using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.X509;

if (args.Length == 0 || args.Contains("--help") || args.Contains("-h"))
{
    Console.WriteLine("Usage: ConsoleApp1 <host> [--port 443] [--insecure] [--timeout 30]");
    Console.WriteLine("Captures a TLS handshake and prints certificate metadata.");
    return;
}

var host = args[0];
var port = GetIntOption(args, "--port", 443);
var timeoutSeconds = GetIntOption(args, "--timeout", 30);
var insecure = args.Contains("--insecure", StringComparer.OrdinalIgnoreCase);

Console.WriteLine($"Target: {host}:{port}");
Console.WriteLine($"TLS validation: {(insecure ? "disabled (--insecure)" : "system trust store")}");

SslPolicyErrors capturedErrors = SslPolicyErrors.None;
X509Chain? capturedChain = null;
X509Certificate2? remoteCertificate = null;

try
{
    using var client = new TcpClient();
    await client.ConnectAsync(host, port).WaitAsync(TimeSpan.FromSeconds(timeoutSeconds));
    await using var networkStream = client.GetStream();
    await using var ssl = new SslStream(
        networkStream,
        leaveInnerStreamOpen: false,
        (sender, certificate, chain, errors) =>
        {
            capturedErrors = errors;
            capturedChain = chain;
            remoteCertificate = certificate as X509Certificate2
                ?? (certificate is null ? null : new X509Certificate2(certificate));
            return insecure || errors == SslPolicyErrors.None;
        });

    await ssl.AuthenticateAsClientAsync(host);

    if (remoteCertificate is not null &&
        (capturedChain is null || capturedChain.ChainElements.Count == 0))
    {
        var rebuiltChain = new X509Chain
        {
            ChainPolicy =
            {
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid
            }
        };
        rebuiltChain.Build(remoteCertificate);
        capturedChain = rebuiltChain;
    }

    Console.WriteLine();
    Console.WriteLine("TLS HANDSHAKE");
    Console.WriteLine($"  Protocol: {ssl.SslProtocol}");
    Console.WriteLine($"  Negotiated cipher suite: {ssl.NegotiatedCipherSuite}");
    Console.WriteLine($"  Remote certificate validation: {capturedErrors}");

    if (capturedChain is not null)
    {
        Console.WriteLine();
        Console.WriteLine("CHAIN");
        for (var i = 0; i < capturedChain.ChainElements.Count; i++)
        {
            Console.WriteLine($"  [{i}] {capturedChain.ChainElements[i].Certificate.Subject}");
        }

        foreach (var chainStatus in capturedChain.ChainStatus)
        {
            Console.WriteLine($"  Chain status: {chainStatus.StatusInformation.Trim()}");
        }
    }

    if (capturedChain is not null && capturedChain.ChainElements.Count > 0)
    {
        for (var i = 0; i < capturedChain.ChainElements.Count; i++)
        {
            Console.WriteLine();
            Console.WriteLine($"X509 CERTIFICATE [{i}]");
            PrintCertificate(capturedChain.ChainElements[i].Certificate);
        }
    }
    else if (remoteCertificate is not null)
    {
        Console.WriteLine();
        Console.WriteLine("X509 CERTIFICATE [0]");
        PrintCertificate(remoteCertificate);
    }
}
catch (Exception exception)
{
    Console.Error.WriteLine($"TLS handshake failed: {exception.GetType().Name}: {exception.Message}");
    Environment.ExitCode = 1;
}

static int GetIntOption(string[] args, string name, int defaultValue)
{
    var index = Array.FindIndex(args, argument =>
        argument.Equals(name, StringComparison.OrdinalIgnoreCase));
    if (index >= 0 && index + 1 < args.Length &&
        int.TryParse(args[index + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var value))
    {
        return value;
    }

    return defaultValue;
}

static void PrintCertificate(X509Certificate2 certificate)
{
    var bcCertificate = new X509CertificateParser().ReadCertificate(certificate.RawData);

    Console.WriteLine("  .NET/X509 Metadata");
    Console.WriteLine($"    Subject: {certificate.Subject}");
    Console.WriteLine($"    Issuer: {certificate.Issuer}");
    Console.WriteLine($"    Serial number (hex): {certificate.SerialNumber}");
    Console.WriteLine($"    Thumbprint SHA-1: {certificate.Thumbprint}");
    Console.WriteLine($"    Thumbprint SHA-256: {GetSha256Hex(certificate.RawData)}");
    Console.WriteLine($"    Not before (UTC): {certificate.NotBefore.ToUniversalTime():O}");
    Console.WriteLine($"    Not after (UTC): {certificate.NotAfter.ToUniversalTime():O}");
    Console.WriteLine($"    Version: {bcCertificate.Version}");
    Console.WriteLine($"    Signature algorithm: {certificate.SignatureAlgorithm.FriendlyName} ({certificate.SignatureAlgorithm.Value})");
    Console.WriteLine($"    Public key algorithm: {certificate.PublicKey.Oid.FriendlyName} ({certificate.PublicKey.Oid.Value})");
    Console.WriteLine($"    Public key size: {GetPublicKeySize(certificate)}");
    Console.WriteLine($"    Friendly name: {certificate.FriendlyName}");
    Console.WriteLine($"    Has private key: {certificate.HasPrivateKey}");
    Console.WriteLine($"    Archived: {certificate.Archived}");
    Console.WriteLine($"    Raw length: {certificate.RawData.Length} bytes");

    Console.WriteLine("  Bouncy Castle/X509 Metadata");
    Console.WriteLine($"    Bouncy Castle issuer: {bcCertificate.IssuerDN}");
    Console.WriteLine($"    Bouncy Castle subject: {bcCertificate.SubjectDN}");
    Console.WriteLine($"    Bouncy Castle serial: 0x{bcCertificate.SerialNumber.ToString(16).ToUpperInvariant()}");
    Console.WriteLine($"    Bouncy Castle not before: {bcCertificate.NotBefore.ToUniversalTime():O}");
    Console.WriteLine($"    Bouncy Castle not after: {bcCertificate.NotAfter.ToUniversalTime():O}");
    Console.WriteLine($"    Bouncy Castle signature algorithm: {bcCertificate.SigAlgName}");
    Console.WriteLine($"    Bouncy Castle signature OID: {bcCertificate.SigAlgOid}");
    Console.WriteLine($"    Bouncy Castle public key: {bcCertificate.GetPublicKey().GetType().Name}");

    PrintSubjectAlternativeNames(certificate);
    PrintKeyUsages(certificate);
    PrintEnhancedKeyUsages(certificate);

    Console.WriteLine("  Extensions");
    if (certificate.Extensions.Count == 0)
    {
        Console.WriteLine("    (none)");
    }
    else
    {
        foreach (X509Extension extension in certificate.Extensions)
        {
            var oid = extension.Oid?.Value ?? "(unknown)";
            var bcExtension = bcCertificate.GetExtensionValue(new DerObjectIdentifier(oid));
            var octets = bcExtension?.GetOctets();
            Console.WriteLine($"    OID: {oid}");
            Console.WriteLine($"      Name: {GetOidFriendlyName(oid)}");
            Console.WriteLine($"      Critical: {extension.Critical}");
            Console.WriteLine($"      DER length: {octets?.Length ?? 0} bytes");
            if (octets is not null)
            {
                Console.WriteLine($"      DER hex: {Convert.ToHexString(octets)}");
            }
        }
    }

    Console.WriteLine("  DER certificate (Base64)");
    foreach (var line in SplitLines(Convert.ToBase64String(certificate.RawData), 76))
    {
        Console.WriteLine($"    {line}");
    }
}

static void PrintSubjectAlternativeNames(X509Certificate2 certificate)
{
    Console.WriteLine("  Subject alternative name extensions");
    var found = false;
    foreach (var extension in certificate.Extensions)
    {
        if (extension.Oid?.Value != "2.5.29.17")
        {
            continue;
        }

        found = true;
        Console.WriteLine($"    OID: {extension.Oid.Value}");
        Console.WriteLine($"    Critical: {extension.Critical}");
        Console.WriteLine($"    ASN.1 format: {extension.Format(true)}");
    }

    if (!found)
    {
        Console.WriteLine("    (none)");
    }
}

static void PrintKeyUsages(X509Certificate2 certificate)
{
    Console.WriteLine("  Key usages");
    var found = false;
    foreach (var extension in certificate.Extensions)
    {
        if (extension is X509KeyUsageExtension keyUsageExtension)
        {
            found = true;
            Console.WriteLine($"    {keyUsageExtension.KeyUsages}");
        }
    }

    if (!found)
    {
        Console.WriteLine("    (not present)");
    }
}

static void PrintEnhancedKeyUsages(X509Certificate2 certificate)
{
    Console.WriteLine("  Enhanced key usages");
    var found = false;
    foreach (var extension in certificate.Extensions)
    {
        if (extension is X509EnhancedKeyUsageExtension enhancedExtension)
        {
            found = true;
            foreach (var usage in enhancedExtension.EnhancedKeyUsages)
            {
                Console.WriteLine($"    {usage.FriendlyName} ({usage.Value})");
            }
        }
    }

    if (!found)
    {
        Console.WriteLine("    (not present)");
    }
}

static string GetSha256Hex(byte[] data)
{
    return Convert.ToHexString(SHA256.HashData(data));
}

static string GetPublicKeySize(X509Certificate2 certificate)
{
    if (certificate.GetRSAPublicKey() is { } rsa)
    {
        return $"{rsa.KeySize} bits";
    }

    if (certificate.GetECDsaPublicKey() is { } ecdsa)
    {
        return $"{ecdsa.KeySize} bits";
    }

    if (certificate.GetDSAPublicKey() is { } dsa)
    {
        return $"{dsa.KeySize} bits";
    }

    return "(unknown)";
}

static string GetOidFriendlyName(string oid)
{
    try
    {
        return Oid.FromOidValue(oid, OidGroup.All).FriendlyName ?? "(unknown)";
    }
    catch
    {
        return "(unknown)";
    }
}

static IEnumerable<string> SplitLines(string value, int lineLength)
{
    for (var start = 0; start < value.Length; start += lineLength)
    {
        yield return value.Substring(start, Math.Min(lineLength, value.Length - start));
    }
}
