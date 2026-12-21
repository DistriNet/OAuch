using System.Collections.Generic;
using System.Linq;
using System.Security.Authentication;

namespace OAuch.Protocols.Tls {
    public class SniffResult {
        public SniffResult(List<SslProtocols> protocols, List<CipherSuite> ciphers) : this(protocols, ciphers, [], null) { }
        public SniffResult(List<SslProtocols> protocols, List<CipherSuite> ciphers, List<NamedGroup> groups, NamedGroup? preferredGroup) {
            _acceptedCipherSuites = ciphers;
            _acceptedProtocols = protocols;
            _acceptedGroups = groups;
            this.PreferredGroup = preferredGroup;
        }
        public IReadOnlyList<SslProtocols> AcceptedProtocols => _acceptedProtocols;
        public IReadOnlyList<CipherSuite> AcceptedCipherSuites => _acceptedCipherSuites;
        /// <summary>
        /// The TLS 1.3 key exchange groups that the server accepts. This list is only filled in if
        /// SniffOptions.SniffGroups is true and the server supports TLS 1.3.
        /// </summary>
        public IReadOnlyList<NamedGroup> AcceptedGroups => _acceptedGroups;
        /// <summary>
        /// The group the server selects when it is offered all the groups in SniffOptions.Groups (in that order),
        /// or null if this could not be determined.
        /// </summary>
        public NamedGroup? PreferredGroup { get; }
        /// <summary>
        /// The post-quantum groups (hybrid or pure ML-KEM, including obsolete drafts) that the server accepts.
        /// </summary>
        public IEnumerable<NamedGroup> AcceptedPostQuantumGroups => _acceptedGroups.Where(g => g.IsPostQuantum);
        /// <summary>
        /// True if the server accepts at least one standardized (non-obsolete) post-quantum key exchange group.
        /// </summary>
        public bool IsPostQuantumReady => _acceptedGroups.Any(g => g.IsPostQuantum && !g.IsObsolete);
        /// <summary>
        /// True if the server selects a standardized post-quantum group when a client offers both
        /// post-quantum and classic groups.
        /// </summary>
        public bool PrefersPostQuantum => PreferredGroup != null && PreferredGroup.IsPostQuantum && !PreferredGroup.IsObsolete;

        private readonly List<SslProtocols> _acceptedProtocols;
        private readonly List<CipherSuite> _acceptedCipherSuites;
        private readonly List<NamedGroup> _acceptedGroups;
    }
}
