using OAuch.Compliance.Tests.DocumentSupport;
using OAuch.Protocols.JWT;
using OAuch.Protocols.OAuth2;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Text;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.IdTokens {
    public class CodeHashValidTest : Test {
        public override string Title => "Is the c_hash claim correct";
        public override string Description => "This test determines whether the value of the c_hash claim is correct.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(CodeHashValidTestResult);
    }
    public class CodeHashValidTestResult : TestResult {
        public CodeHashValidTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(CodeHashValidTestImplementation);
    }
    public class CodeHashValidTestImplementation : TestImplementation {
        public CodeHashValidTestImplementation(TestRunContext context, CodeHashValidTestResult result, OpenIdSupportedTestResult oidc)
            : base(context, result, oidc) { }

        public override Task Run() {
            if (HasFailed<OpenIdSupportedTestResult>()) {
                Result.Outcome = TestOutcomes.Skipped;
                return Task.CompletedTask;
            }

            foreach (var sample in TokenHelper.GetAllTokenResults(Context)) {
                var hybrid = sample.FlowType == OAuthHelper.CODE_IDTOKEN_FLOW_TYPE || sample.FlowType == OAuthHelper.CODE_IDTOKEN_TOKEN_FLOW_TYPE;
                // Older hybrid samples do not identify which endpoint issued the cached ID token.
                if (hybrid && sample.AuthorizationIdentityToken == null)
                    continue;

                var value = sample.AuthorizationCode;
                var identityToken = hybrid ? sample.AuthorizationIdentityToken : sample.IdentityToken;
                if (string.IsNullOrEmpty(value))
                    continue;

                var jwtIdToken = JsonWebToken.CreateFromString(identityToken, Context.Log);
                string? hashInIdToken = jwtIdToken?.Claims.CodeHash;
                if (jwtIdToken != null && hashInIdToken != null) {
                    var hash = jwtIdToken.Header.Algorithm?.Hash;
                    if (hash == null) {
                        LogInfo("Cannot compute the authorization code hash with the ID token algorithm.");
                        continue;
                    }
                    var hashed = hash.ComputeHash(Encoding.ASCII.GetBytes(value));
                    var computedHash = EncodingHelper.Base64UrlEncode(hashed, 0, hashed.Length / 2);
                    if (computedHash == hashInIdToken) {
                        LogInfo("The ID token contains a valid authorization code hash");
                        Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                    } else {
                        LogInfo("The ID token contains the hash of the authorization code, but the value is wrong", computedHash, hashInIdToken);
                        Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                    }
                    return Task.CompletedTask;
                }
            }
            LogInfo("No evaluable ID token found with the c_hash claim");
            Result.Outcome = TestOutcomes.Skipped;
            return Task.CompletedTask;
        }
    }
}
