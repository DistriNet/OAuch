using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OAuch.Helpers {
    /// <summary>
    /// Provides the HTTPS certificate that OAuch uses when the operator did not configure one.
    /// A certificate that is supplied through the standard Kestrel configuration (e.g.
    /// <c>Kestrel__Certificates__Default__Path</c>, optionally with <c>__KeyPath</c> for PEM files
    /// and <c>__Password</c>) always takes precedence; this class is only the fallback.
    /// </summary>
    public static class SelfSignedCertificateProvider {
        /// <summary>
        /// The configuration key that holds the path where the generated certificate is persisted.
        /// </summary>
        public const string StoragePathKey = "SelfSignedCertificatePath";

        private static readonly TimeSpan Validity = TimeSpan.FromDays(5 * 365);
        private static readonly TimeSpan RenewBefore = TimeSpan.FromDays(30);

        /// <summary>
        /// Returns true when the Kestrel configuration already contains a server certificate.
        /// </summary>
        public static bool IsCertificateConfigured(IConfiguration configuration) {
            return configuration.GetSection("Kestrel:Certificates:Default").Exists()
                || configuration.GetSection("Kestrel:Endpoints:Https:Certificate").Exists();
        }

        /// <summary>
        /// Loads the persisted self-signed certificate, or creates (and persists) a new one when
        /// there is none, it cannot be read or it is (almost) expired.
        /// </summary>
        public static X509Certificate2 GetOrCreate(string? storagePath, ILogger logger) {
            if (!string.IsNullOrEmpty(storagePath) && File.Exists(storagePath)) {
                try {
                    var existing = X509CertificateLoader.LoadPkcs12FromFile(storagePath, null);
                    if (existing.NotAfter.ToUniversalTime() - DateTime.UtcNow > RenewBefore) {
                        logger.LogInformation("Using the self-signed HTTPS certificate in '{Path}' (expires {Expiry:u}).", storagePath, existing.NotAfter);
                        return existing;
                    }
                    existing.Dispose();
                    logger.LogInformation("The self-signed HTTPS certificate in '{Path}' is (almost) expired. A new one is generated.", storagePath);
                } catch (Exception ex) {
                    logger.LogWarning(ex, "The self-signed HTTPS certificate in '{Path}' could not be read. A new one is generated.", storagePath);
                }
            }

            // Keep the original PFX for persistence. Windows may prevent re-exporting the imported key.
            var pfx = CreatePkcs12();
            var certificate = X509CertificateLoader.LoadPkcs12(pfx, null);
            logger.LogInformation("Generated a new self-signed HTTPS certificate (expires {Expiry:u}). Browsers will show a warning for it. " +
                "To use your own certificate, set Kestrel__Certificates__Default__Path (and Kestrel__Certificates__Default__KeyPath for PEM files).", certificate.NotAfter);

            if (!string.IsNullOrEmpty(storagePath)) {
                try {
                    var directory = Path.GetDirectoryName(Path.GetFullPath(storagePath));
                    if (!string.IsNullOrEmpty(directory))
                        Directory.CreateDirectory(directory);
                    File.WriteAllBytes(storagePath, pfx);
                    if (!OperatingSystem.IsWindows())
                        File.SetUnixFileMode(storagePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                } catch (Exception ex) {
                    logger.LogWarning(ex, "The self-signed HTTPS certificate could not be saved to '{Path}'. A new certificate will be generated at the next start.", storagePath);
                }
            }
            return certificate;
        }

        private static byte[] CreatePkcs12() {
            var host = Environment.MachineName;
            using var key = RSA.Create(2048);
            var request = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddDnsName(host);
            names.AddIpAddress(IPAddress.Loopback);
            names.AddIpAddress(IPAddress.IPv6Loopback);
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)); // server authentication

            var now = DateTimeOffset.UtcNow;
            using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.Add(Validity));
            return certificate.Export(X509ContentType.Pkcs12);
        }
    }
}
