using System.Collections.Generic;
using System.Security.Authentication;

namespace OAuch.Protocols.Tls {
    public class SniffOptions {
#pragma warning disable SYSLIB0039
#pragma warning disable CS0618
        public SniffOptions() {
            this.SniffAlgorithms = false;
            this.SniffProtocols = false;
            this.Protocols = [SslProtocols.Ssl3, SslProtocols.Tls, SslProtocols.Tls11, SslProtocols.Tls12, SslProtocols.Tls13];
            this.CipherSuites = CipherSuite.All;
            this.SniffGroups = false;
            this.Groups = NamedGroup.All;
        }
#pragma warning restore SYSLIB0039
#pragma warning restore CS0618
        /// <summary>
        /// Set to true to sniff support for individual cipher suites
        /// </summary>
        public bool SniffAlgorithms { get; set; }
        /// <summary>
        /// Set to true to sniff support for individual protocols
        /// </summary>
        public bool SniffProtocols { get; set; }
        /// <summary>
        /// The list of cipher suites to offer to the server. If SniffAlgorithms is true, a connection
        /// will be set up for each of these suites to see if the server supports it.
        /// </summary>
        public IEnumerable<CipherSuite> CipherSuites { get; set; }

        /// <summary>
        /// The list of protocols to allow. If SniffProtocols is true, a connection
        /// will be set up for each of these suites to see if the server supports it.
        /// </summary>
        public IEnumerable<SslProtocols> Protocols { get; set; }

        /// <summary>
        /// Set to true to sniff support for individual key exchange groups (including the post-quantum
        /// hybrid groups of RFC 10024). Group support can only be determined for TLS 1.3, so this
        /// requires that TLS 1.3 is included in Protocols and supported by the server.
        /// </summary>
        public bool SniffGroups { get; set; }

        /// <summary>
        /// The list of key exchange groups to test if SniffGroups is true. A connection will be set up
        /// for each of these groups to see if the server supports it. The order of this list is also
        /// the preference order that is offered to the server to determine the server's preferred group.
        /// </summary>
        public IEnumerable<NamedGroup> Groups { get; set; }

        public static SniffOptions Default => new();
    }
}
