using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.Tls;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Linq;
using System.Security.Authentication;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.Shared {
    public abstract class AreStrongCiphersEnabledTestImplementationBase : TestImplementation {
        public AreStrongCiphersEnabledTestImplementationBase(TestRunContext context, TestResult result, string? url, bool strictCheck, HasSupportedFlowsTestResult supportedFlows, TestResult<IsModernTlsSupportedExtraInfo> modernTls, IsDeprecatedTlsSupportedTestResult deprecatedTls) : base(context, result, supportedFlows, modernTls, deprecatedTls) {
            _url = url;
            _strictCheck = strictCheck;
        }
        public override async Task Run() {
            if (HasFailed<HasSupportedFlowsTestResult>() || !Uri.TryCreate(_url, UriKind.Absolute, out var uri)) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var sniffer = new TlsSniffer();
            var options = new SniffOptions() {
                SniffProtocols = true,
                SniffAlgorithms = true
            };
            EvaluateCipherSuites(await sniffer.Sniff(uri, options));
        }

        private void EvaluateCipherSuites(SniffResult report) {
            var suites = report.AcceptedCipherSuites.OrderBy(c => c.Name, StringComparer.Ordinal).ToArray();
            if (suites.Length == 0) {
                LogInfo("No cipher suites were detected during the TLS handshake.");
            } else {
                LogInfo("Detected cipher suites include " + string.Join(", ", suites.Select(c => c.Name)) + ".");
            }

            if (HasFailed<TestResult<IsModernTlsSupportedExtraInfo>>()) {
                LogInfo("The modern TLS check did not confirm support for TLS 1.2 or TLS 1.3. At least one is required for secure cipher suites.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
            } else if (suites.Length == 0) {
                Result.Outcome = TestOutcomes.Skipped;
            } else if (report.AcceptedProtocols.Contains(SslProtocols.Tls12)) {
                Result.Outcome = CheckTls12Suites(suites);
            } else if (suites.Any(c => c.IsTls13Cipher)) {
                LogInfo("The detected TLS 1.3 cipher suites meet the requirements.");
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
            } else {
                LogInfo("No TLS 1.2 or TLS 1.3 cipher suites were detected.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
            }

            if (HasSucceeded<IsDeprecatedTlsSupportedTestResult>() ||
                report.AcceptedProtocols.Any(p => p is SslProtocols.Ssl3 or SslProtocols.Tls or SslProtocols.Tls11)) {
                LogInfo("At least one configured server supports deprecated SSL or TLS versions. These weak protocols may allow downgrade attacks even when strong cipher suites are available.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
            }
        }

        private TestOutcomes CheckTls12Suites(CipherSuite[] suites) {
            bool hasRequiredSuite = suites.Any(RequiredTls12Suites.Contains);
            if (hasRequiredSuite)
                LogInfo("The endpoint supports a required TLS 1.2 cipher suite.");
            else
                LogInfo("The endpoint supports none of the required TLS 1.2 suites (" + string.Join(", ", RequiredTls12Suites.Select(c => c.Name)) + ").");

            if (_strictCheck) {
                var disallowed = suites.Where(c => !c.IsTls13Cipher && !RequiredTls12Suites.Contains(c)).ToArray();
                if (disallowed.Length > 0) {
                    LogInfo("The endpoint accepts disallowed cipher suites (" + string.Join(", ", disallowed.Select(c => c.Name)) + ").");
                    return TestOutcomes.SpecificationNotImplemented;
                }
            }
            return hasRequiredSuite ? TestOutcomes.SpecificationFullyImplemented : TestOutcomes.SpecificationNotImplemented;
        }

        private static readonly CipherSuite[] RequiredTls12Suites = [
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
        ];
        private readonly string? _url;
        private readonly bool _strictCheck;
    }
}
