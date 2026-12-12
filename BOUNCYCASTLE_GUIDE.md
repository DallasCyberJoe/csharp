# Bouncy Castle for C# Developers

This guide describes the C# Bouncy Castle cryptography libraries and shows how to use them in a modern .NET project. The sample project uses `BouncyCastle.Cryptography` 2.7.0.

## 1. Installation

For a modern C# project, install the official cross-platform package:

```powershell
dotnet add .\ConsoleApp1\ConsoleApp1.csproj package BouncyCastle.Cryptography
```

The package reference is:

```xml
<PackageReference Include="BouncyCastle.Cryptography" Version="2.7.0" />
```

Use namespace names beginning with `Org.BouncyCastle`. Do not add the old `BouncyCastle` package as a second implementation.

## 2. Choose .NET Cryptography or Bouncy Castle

Prefer the built-in `System.Security.Cryptography` API for operations that are widely exposed by .NET:

- TLS
- RSA and ECDSA keys
- AES-GCM
- SHA-2
- HMAC
- Key derivation
- Certificate store integration

Prefer Bouncy Castle when a platform-independent implementation or an operation absent from .NET is required:

- `X509CertificateParser` for parsing DER certificates
- X.509 certificate and CRL generation
- CMS/PKCS#7 and S/MIME
- PGP/OpenPGP
- PKCS#12 files
- PEM parsing and writing
- A broader set of public-key algorithms
- Low-level cryptographic primitives
- OpenSSL compatibility

The two APIs can be used together. The included [Program.cs](./ConsoleApp1/Program.cs) uses TLS and `System.Security.Cryptography.X509Certificates` for trust-chain validation, then uses Bouncy Castle to inspect parsed certificate metadata and extensions.

## 3. Library Layout

The package is organized by namespace:

| Namespace | Purpose |
|---|---|
| `Org.BouncyCastle.Crypto` | Core cipher and key interfaces |
| `Org.BouncyCastle.Crypto.Parameters` | Key parameters and cipher parameters |
| `Org.BouncyCastle.Crypto.Operators` | Signers and content verification operators |
| `Org.BouncyCastle.Crypto.Generators` | Key and secret generation |
| `Org.BouncyCastle.Asn1` | ASN.1 encoding and decoding |
| `Org.BouncyCastle.X509` | X.509 certificate parsing |
| `Org.BouncyCastle.Pkix` | X.509 path validation |
| `Org.BouncyCastle.Pkcs` | PKCS#12 and PKCS#8 key files |
| `Org.BouncyCastle.Cms` | CMS/PKCS#7 signed and encrypted data |
| `Org.BouncyCastle.Pem` | PEM objects |
| `Org.BouncyCastle.OpenSsl` | OpenSSL key and PEM interoperability |
| `Org.BouncyCastle.Tls` | Direct TLS implementation |
| `Org.BouncyCastle.Bcpg` | OpenPGP packets |
| `Org.BouncyCastle.Security` | Utilities and signature/cipher factories |

## 4. Generating an RSA Key Pair

```csharp
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

var generator = new RsaKeyPairGenerator();
generator.Init(new KeyGenerationParameters(
    new SecureRandom(),
    strength: 2048));

AsymmetricCipherKeyPair pair = generator.GenerateKeyPair();
RsaPrivateCrtKeyParameters privateKey =
    (RsaPrivateCrtKeyParameters)pair.Private;
RsaKeyParameters publicKey =
    (RsaKeyParameters)pair.Public;
```

Use 2048 bits or more for RSA. Private keys must be stored as secrets and not included in source control or logs.

## 5. Signing and Verifying with RSA

```csharp
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

byte[] message = System.Text.Encoding.UTF8.GetBytes("Signed document");

ISigner signer = SignerUtilities.GetSigner("SHA-256withRSA");
signer.Init(forSigning: true, privateKey);
signer.BlockUpdate(message, 0, message.Length);
byte[] signature = signer.GenerateSignature();

ISigner verifier = SignerUtilities.GetSigner("SHA-256withRSA");
verifier.Init(forSigning: false, publicKey);
verifier.BlockUpdate(message, 0, message.Length);

bool valid = verifier.VerifySignature(signature);
```

Prefer RSA-PSS where the protocol allows it. PSS parameter selection must match for both signing and verification.

## 6. Signing and Verifying with ECDSA

```csharp
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

ISigner signer = SignerUtilities.GetSigner("SHA-256withECDSA");
signer.Init(forSigning: true, ecPrivateKey);
signer.BlockUpdate(message, 0, message.Length);
byte[] signature = signer.GenerateSignature();

ISigner verifier = SignerUtilities.GetSigner("SHA-256withECDSA");
verifier.Init(forSigning: false, ecPublicKey);
verifier.BlockUpdate(message, 0, message.Length);

bool valid = verifier.VerifySignature(signature);
```

Generate ECDSA keys with a standard named curve such as `secp256r1`, `secp384r1`, or `secp521r1`. Avoid custom curves unless interoperability requires them.

## 7. Parsing an X.509 Certificate

This pattern is useful for DER-encoded certificates returned by a TLS server or loaded from a file:

```csharp
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.X509;

byte[] der = File.ReadAllBytes("certificate.cer");
X509Certificate certificate =
    new X509CertificateParser().ReadCertificate(der);

Console.WriteLine(certificate.SubjectDN);
Console.WriteLine(certificate.IssuerDN);
Console.WriteLine($"Serial: 0x{certificate.SerialNumber.ToString(16)}");
Console.WriteLine(certificate.NotBefore);
Console.WriteLine(certificate.NotAfter);
Console.WriteLine(certificate.SigAlgName);

var sanOid = new DerObjectIdentifier("2.5.29.17");
Asn1OctetString? san = certificate.GetExtensionValue(sanOid);
```

To read a PEM certificate, parse it with `PemReader` or remove the PEM framing and decode the Base64 payload, then use `X509CertificateParser`.

The project implementation converts each remote certificate into a Bouncy Castle object in `PrintCertificate`, reads subject/issuer metadata, reports signature and public-key details, and prints raw DER extension values.

## 8. Reading an RSA Private Key from PEM

A common way to read legacy PEM data is with `PemReader`:

```csharp
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Crypto;

using var reader = new StreamReader("private-key.pem");
var pemReader = new PemReader(reader);

object pemObject = pemReader.ReadObject();
if (pemObject is AsymmetricCipherKeyPair keyPair)
{
    pemObject = keyPair.Private;
}

var privateKey = pemObject as AsymmetricKeyParameter;
```

Encrypted PEM files require a password finder or an explicitly supplied password depending on the parser and format.

For modern applications, prefer PKCS#8 (`BEGIN PRIVATE KEY`) or encrypted PKCS#8. Support legacy PKCS#1 or OpenSSL "traditional" files only when interoperability requires it.

## 9. Converting to a .NET Key

Bouncy Castle keys can often be converted to the built-in API using `DotNetUtilities`.

```csharp
using Org.BouncyCastle.Security;

using System.Security.Cryptography.RsaCryptoServiceProvider rsa =
    DotNetUtilities.ToRSA((RsaPrivateCrtKeyParameters)pair.Private);
```

The same utility class supports conversions for selected RSA, EC, DH, and certificate types. Conversion is useful when Bouncy Castle performs parsing or generation but .NET performs the operating-system or TLS integration.

## 10. AES-GCM Pattern

The lowest-risk C# guidance is usually to use the native API:

```csharp
using System.Security.Cryptography;

byte[] key = RandomNumberGenerator.GetBytes(32);
byte[] nonce = RandomNumberGenerator.GetBytes(12);
byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("Secret");
byte[] ciphertext = new byte[plaintext.Length];
byte[] tag = new byte[16];

using var aes = new AesGcm(key, tagSizeInBytes: 16);
aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData: null);
```

For decryption:

```csharp
byte[] recovered = new byte[ciphertext.Length];
using var aes = new AesGcm(key, tagSizeInBytes: 16);
aes.Decrypt(nonce, ciphertext, tag, recovered, associatedData: null);
```

Generate a unique random nonce for each key and encryption operation. Never reuse a nonce for the same key. Zero or dispose of sensitive byte arrays and keys when the application no longer needs them.

Bouncy Castle is also capable of AES-GCM. Native .NET is preferable for AES-GCM unless Bouncy Castle compatibility or low-level control is explicitly required.

## 11. Secure Randomness

Use Bouncy Castle's `SecureRandom` for cryptographic values or use `RandomNumberGenerator` in `System.Security.Cryptography`:

```csharp
using Org.BouncyCastle.Security;

byte[] token = new byte[32];
new SecureRandom().NextBytes(token);
```

Do not use `System.Random`, GUID strings, timestamps, or other process-generated values for keys, salts, nonces, or authentication tokens.

## 12. ASN.1 and DER

DER certificates, signatures, PKCS containers, and X.509 extensions are ASN.1 structures. Bouncy Castle's `Org.BouncyCastle.Asn1` namespace supplies primitives such as:

- `DerObjectIdentifier`
- `DerOctetString`
- `DerSequence`
- `DerTaggedObject`
- `Asn1Sequence`
- `Asn1Object`

Decode X.509 extensions by OID, then parse their ASN.1 structure. Do not assume that a DER object's byte length equals the length of a text or date field.

Certificate extension examples in the included app:

- `2.5.29.17` - Subject Alternative Name
- `2.5.29.15` - Key Usage
- `2.5.29.37` - Extended Key Usage
- `2.5.29.35` - Authority Key Identifier
- `2.5.29.14` - Subject Key Identifier

## 13. PEM and File Encoding

Use the following conventions:

```text
-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----
```

```text
-----BEGIN PRIVATE KEY-----
-----END PRIVATE KEY-----
```

```text
-----BEGIN RSA PRIVATE KEY-----
-----END RSA PRIVATE KEY-----
```

Rules:

- Certificates and public keys are usually public data.
- Private keys must be protected.
- PEM Base64 is encoding, not encryption.
- Password-encrypted PEM or PKCS#12 should use a strong password and appropriate KDF parameters.
- Convert line endings if required for the target platform, but do not alter DER content.

## 14. X.509 Validation

Certificate parsing does not establish trust. Validate the complete chain with:

- An issuer certificate chain
- A trusted root or trust anchor
- Name validation for the intended host
- Validity periods
- Basic Constraints
- Key Usage
- Extended Key Usage
- Signature verification
- Revocation status when required

For TLS, prefer `SslStream` and the operating-system trust store rather than implementing a custom trust path. The included app disables validation only when `--insecure` is supplied.

Bouncy Castle's `Pkix` namespace provides cross-platform path validation capabilities, but integrating revocation and application policy is more complex than a simple parser call.

## 15. CMS and PKCS#7

CMS supports:

- Detached or attached signatures
- Multiple signers
- Trusted timestamp attributes
- Certificate and CRL sets
- Enveloped or encrypted content
- MIME/S/MIME integration

Use a current CMS API and preserve the signed content exactly. In verification, validate the signer certificate chain and intended signing purpose separately from checking that a signature mathematically verifies.

## 16. PGP/OpenPGP

The `Org.BouncyCastle.Bcpg` and PGP-oriented namespaces support OpenPGP packets and key rings. Typical operations include:

- Generating and loading key rings
- Public-key and symmetric encryption
- Signing and verification
- Armored text
- Compression

For new formats and workflows, consult the package XML documentation and package source for the exact overloads available in the installed version.

## 17. TLS

Use `Org.BouncyCastle.Tls` only when direct TLS behavior is required. For normal .NET applications, use `SslStream`, Kestrel, HttpClient, or an OS-backed TLS implementation.

Direct TLS is useful for cross-platform or embedded implementations that need Bouncy Castle-specific algorithms or custom protocol behavior. TLS credential and trust policy should be reviewed carefully.

## 18. Package and API Stability

Bouncy Castle has substantial backward compatibility, but namespace and method changes can occur. Before upgrading:

1. Pin the package version.
2. Run all cryptographic round-trip tests.
3. Verify signature and certificate interoperability.
4. Test PEM and PKCS#12 import/export.
5. Review deprecated APIs and release notes.
6. Re-run TLS, CMS, PGP, and key-size tests.

Treat cross-version test vectors as a release requirement.

## 19. Common Mistakes

| Mistake | Safe approach |
|---|---|
| Using `System.Random` for a key or nonce | Use `SecureRandom` or `RandomNumberGenerator` |
| Reusing an AES-GCM nonce | Generate one fresh random nonce per encryption |
| Treating PEM as encrypted | Protect the private key; PEM is commonly just an encoding |
| Checking a signature without validating the certificate chain | Validate chain, identity, usages, time, and policy |
| Catching all cryptographic exceptions and returning success | Fail closed and report a meaningful verification or parsing error |
| Using a weak RSA key | Use at least 2048 bits, or 3072 bits for long-lived keys |
| Hard-coding private keys | Use secure configuration or a key-management/HSM service |
| Using SHA-1 or MD5 for signatures | Use SHA-256 or stronger for new designs |
| Rolling a custom cipher mode or protocol | Use a standard library and established protocol |
| Ignoring serialization format differences | Specify DER, PEM, PKCS#8, PKCS#12, or CMS explicitly |

## 20. Security Review Checklist

Before shipping cryptographic code:

- Key sizes meet current policy.
- Random values come from a CSPRNG.
- Signatures use a modern digest and approved padding.
- AES-GCM and ChaCha20-Poly1305 nonce rules are enforced.
- Private keys are not logged or serialized unexpectedly.
- Error messages do not disclose key material.
- Certificate names, validity, usages, and trust chains are checked.
- Encrypted archives and files include authenticated encryption.
- Downgrade paths and weak algorithm fallbacks are removed.
- Test vectors cover valid, invalid, and tampered inputs.
- Version upgrades are covered by interoperability tests.

## 21. Running the Included Certificate Scanner

From the project parent directory:

```powershell
dotnet run --project .\ConsoleApp1\ConsoleApp1.csproj -- example.com
dotnet run --project .\ConsoleApp1\ConsoleApp1.csproj -- example.com --port 443 --timeout 30
```

For a controlled test only:

```powershell
dotnet run --project .\ConsoleApp1\ConsoleApp1.csproj -- example.com --insecure
```

The `--insecure` option bypasses TLS certificate validation and is intended only for diagnosis. It must not be the production trust policy.
