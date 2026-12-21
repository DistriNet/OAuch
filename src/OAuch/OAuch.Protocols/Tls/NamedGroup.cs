using OAuch.Shared;
using System.Collections.Generic;

namespace OAuch.Protocols.Tls {
    /// <summary>
    /// The kind of key exchange algorithm behind a TLS NamedGroup.
    /// </summary>
    public enum NamedGroupKind {
        /// <summary>Elliptic curve Diffie-Hellman (ECDHE)</summary>
        EllipticCurve,
        /// <summary>Finite field Diffie-Hellman (DHE, RFC 7919)</summary>
        FiniteField,
        /// <summary>Post-quantum/traditional hybrid that combines ECDHE with ML-KEM (RFC 9954 construction)</summary>
        PostQuantumHybrid,
        /// <summary>Pure post-quantum key encapsulation (ML-KEM, FIPS 203)</summary>
        PostQuantum
    }

    /// <summary>
    /// A TLS NamedGroup (the 'supported_groups' and 'key_share' code points from the IANA TLS Supported Groups registry).
    /// </summary>
    public class NamedGroup : Enumeration {
        /*
            Elliptic curve groups (ECDHE)
        */
        public static readonly NamedGroup Secp256r1 = new(0x0017, "secp256r1", NamedGroupKind.EllipticCurve);
        public static readonly NamedGroup Secp384r1 = new(0x0018, "secp384r1", NamedGroupKind.EllipticCurve);
        public static readonly NamedGroup Secp521r1 = new(0x0019, "secp521r1", NamedGroupKind.EllipticCurve);
        public static readonly NamedGroup X25519 = new(0x001d, "x25519", NamedGroupKind.EllipticCurve);
        public static readonly NamedGroup X448 = new(0x001e, "x448", NamedGroupKind.EllipticCurve);

        /*
            Finite field groups (DHE)
        */
        public static readonly NamedGroup Ffdhe2048 = new(0x0100, "ffdhe2048", NamedGroupKind.FiniteField);
        public static readonly NamedGroup Ffdhe3072 = new(0x0101, "ffdhe3072", NamedGroupKind.FiniteField);
        public static readonly NamedGroup Ffdhe4096 = new(0x0102, "ffdhe4096", NamedGroupKind.FiniteField);
        public static readonly NamedGroup Ffdhe6144 = new(0x0103, "ffdhe6144", NamedGroupKind.FiniteField);
        public static readonly NamedGroup Ffdhe8192 = new(0x0104, "ffdhe8192", NamedGroupKind.FiniteField);

        /*
            Pure post-quantum groups (ML-KEM, draft-ietf-tls-mlkem; registered in the IANA TLS Supported Groups registry)
        */
        public static readonly NamedGroup MLKEM512 = new(0x0200, "MLKEM512", NamedGroupKind.PostQuantum);
        public static readonly NamedGroup MLKEM768 = new(0x0201, "MLKEM768", NamedGroupKind.PostQuantum);
        public static readonly NamedGroup MLKEM1024 = new(0x0202, "MLKEM1024", NamedGroupKind.PostQuantum);

        /*
            Post-quantum/traditional hybrid groups (RFC 10024, using the RFC 9954 construction)
        */
        public static readonly NamedGroup SecP256r1MLKEM768 = new(0x11eb, "SecP256r1MLKEM768", NamedGroupKind.PostQuantumHybrid);
        public static readonly NamedGroup X25519MLKEM768 = new(0x11ec, "X25519MLKEM768", NamedGroupKind.PostQuantumHybrid);
        public static readonly NamedGroup SecP384r1MLKEM1024 = new(0x11ed, "SecP384r1MLKEM1024", NamedGroupKind.PostQuantumHybrid);

        /*
            Pre-standard hybrid groups based on draft Kyber; obsoleted by RFC 10024
        */
        public static readonly NamedGroup X25519Kyber768Draft00 = new(0x6399, "X25519Kyber768Draft00", NamedGroupKind.PostQuantumHybrid, isObsolete: true);
        public static readonly NamedGroup SecP256r1Kyber768Draft00 = new(0x639a, "SecP256r1Kyber768Draft00", NamedGroupKind.PostQuantumHybrid, isObsolete: true);

        public static readonly NamedGroup UNKNOWN = new(0x0, nameof(UNKNOWN), NamedGroupKind.EllipticCurve);

        private NamedGroup(int id, string name, NamedGroupKind kind, bool isObsolete = false) : base(id, name) {
            this.Kind = kind;
            this.IsObsolete = isObsolete;
        }

        public NamedGroupKind Kind { get; }
        /// <summary>
        /// True if the group is a pre-standard version that has been obsoleted (e.g., the Kyber drafts that were replaced by ML-KEM).
        /// </summary>
        public bool IsObsolete { get; }
        /// <summary>
        /// True if the group offers protection against a quantum adversary (hybrid or pure post-quantum key exchange).
        /// Post-quantum groups can only be negotiated in TLS 1.3.
        /// </summary>
        public bool IsPostQuantum => Kind == NamedGroupKind.PostQuantumHybrid || Kind == NamedGroupKind.PostQuantum;

        /// <summary>
        /// Returns the group with the given code point, or null if the group is not known.
        /// </summary>
        public static NamedGroup? FromId(int id) {
            foreach (var g in All) {
                if (g.Id == id)
                    return g;
            }
            return null;
        }

        /// <summary>
        /// The classic (non post-quantum) groups that are offered by default in a ClientHello.
        /// </summary>
        public static IEnumerable<NamedGroup> Classic => [
            Secp256r1, Secp384r1, Secp521r1, X25519, X448,
            Ffdhe2048, Ffdhe3072, Ffdhe4096, Ffdhe6144, Ffdhe8192
        ];

        /// <summary>
        /// The post-quantum groups (hybrid, pure and obsolete drafts), in the order a modern client would prefer them.
        /// </summary>
        public static IEnumerable<NamedGroup> PostQuantum => [
            X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
            MLKEM768, MLKEM1024, MLKEM512,
            X25519Kyber768Draft00, SecP256r1Kyber768Draft00
        ];

        /// <summary>
        /// All known groups: the post-quantum groups first (as modern clients order them), followed by the classic groups.
        /// </summary>
        public static IEnumerable<NamedGroup> All => [.. PostQuantum, .. Classic];
    }
}
