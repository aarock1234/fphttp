package catalog

import (
	"slices"

	utls "github.com/refraction-networking/utls"
)

// safariClientHello describes one captured generation of Safari's
// ClientHello: the four places the cataloged generations differ. Safari 26
// changed all four at once, so a wire names a generation instead of
// selecting features of its own.
//
// The rest of the hello is the same in both, and spec writes it: the
// leading GREASE value, the cipher suites of safariTLS12Ciphers, the
// extension order, ALPN, EC point formats, zlib certificate compression,
// the trailing one-byte GREASE extension, and the signature algorithms,
// which repeat PSSWithSHA384 as Safari does on the wire.
type safariClientHello struct {
	// TLS13Ciphers are the TLS 1.3 cipher suites in wire order, which the
	// hello offers after the leading GREASE value.
	TLS13Ciphers []uint16

	// OldestVersion is the oldest TLS version the hello offers. Safari
	// lists every version from TLS 1.3 down to it in supported_versions,
	// and accepts the range it lists.
	OldestVersion uint16

	// PostQuantum offers the hybrid X25519MLKEM768 group ahead of X25519,
	// in the supported groups and in the key shares.
	PostQuantum bool

	// Padding ends the hello with a padding extension, which pads a hello
	// of 256 to 511 bytes up to 512, the BoringSSL rule Apple's TLS stack
	// follows. A longer hello is left unpadded.
	Padding bool
}

// The captured generations of Safari's ClientHello, each named after the
// first release that sent it.
var (
	// safari18Hello is the hello of Safari 18 on macOS and iPhone, which
	// reports JA4 t13d2014h2_a09f3c656075_e42f34c56612. It is short enough
	// to be padded, which is the extension its JA4 counts beyond
	// safari26Hello's.
	safari18Hello = safariClientHello{
		TLS13Ciphers: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
		},
		OldestVersion: utls.VersionTLS10,
		Padding:       true,
	}

	// safari26Hello is the hello of Safari 26 and 27 on macOS and iPhone,
	// which reports JA4 t13d2013h2_a09f3c656075_7f0f34a4126d. iOS 26 and
	// macOS 26 added the hybrid post-quantum group (Apple Support 122756),
	// dropped TLS 1.1 and 1.0, and moved AES-128-GCM behind ChaCha20. The
	// ML-KEM key share also grew the hello past the 512 bytes padding
	// applies below, so this generation sends no padding extension.
	safari26Hello = safariClientHello{
		TLS13Ciphers: []uint16{
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_128_GCM_SHA256,
		},
		OldestVersion: utls.VersionTLS12,
		PostQuantum:   true,
	}
)

// safariTLS12Ciphers are the TLS 1.2 and earlier cipher suites every
// captured Safari hello offers, in wire order, after its TLS 1.3 suites.
var safariTLS12Ciphers = []uint16{
	utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	utls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	utls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	utls.TLS_RSA_WITH_AES_256_CBC_SHA,
	utls.TLS_RSA_WITH_AES_128_CBC_SHA,
	utls.FAKE_TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
	utls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	utls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

// spec builds a fresh copy of the generation's ClientHello. It is safe for
// concurrent use: every slice it places in the spec is newly allocated.
func (h safariClientHello) spec() (*utls.ClientHelloSpec, error) {
	extensions := []utls.TLSExtension{
		&utls.UtlsGREASEExtension{},
		&utls.SNIExtension{},
		&utls.ExtendedMasterSecretExtension{},
		&utls.RenegotiationInfoExtension{},
		&utls.SupportedCurvesExtension{Curves: h.curves()},
		&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
		&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
		&utls.StatusRequestExtension{},
		&utls.SignatureAlgorithmsExtension{
			SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PSSWithSHA384, // Safari repeats this value on the wire.
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
				utls.PKCS1WithSHA1,
			},
		},
		&utls.SCTExtension{},
		&utls.KeyShareExtension{KeyShares: h.keyShares()},
		&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
		&utls.SupportedVersionsExtension{Versions: h.supportedVersions()},
		&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{utls.CertCompressionZlib}},
		&utls.UtlsGREASEExtension{Body: []byte{0}},
	}

	if h.Padding {
		extensions = append(extensions, &utls.UtlsPaddingExtension{
			GetPaddingLen: utls.BoringPaddingStyle,
		})
	}

	return &utls.ClientHelloSpec{
		TLSVersMin:         h.OldestVersion,
		TLSVersMax:         utls.VersionTLS13,
		CipherSuites:       h.cipherSuites(),
		CompressionMethods: []byte{0},
		Extensions:         extensions,
	}, nil
}

// cipherSuites returns the cipher suites in wire order: a GREASE value, the
// generation's TLS 1.3 suites, then the suites every generation shares.
func (h safariClientHello) cipherSuites() []uint16 {
	return slices.Concat([]uint16{utls.GREASE_PLACEHOLDER}, h.TLS13Ciphers, safariTLS12Ciphers)
}

// curves returns the supported groups in wire order: a GREASE value, the
// hybrid post-quantum group where the generation offers it, then X25519 and
// the NIST curves.
func (h safariClientHello) curves() []utls.CurveID {
	curves := []utls.CurveID{utls.GREASE_PLACEHOLDER}

	if h.PostQuantum {
		curves = append(curves, utls.X25519MLKEM768)
	}

	return append(curves, utls.X25519, utls.CurveP256, utls.CurveP384, utls.CurveP521)
}

// keyShares returns the key shares in wire order: a one-byte GREASE share,
// the hybrid post-quantum share where the generation offers it, then
// X25519.
func (h safariClientHello) keyShares() []utls.KeyShare {
	shares := []utls.KeyShare{
		{
			Group: utls.GREASE_PLACEHOLDER,
			Data:  []byte{0},
		},
	}

	if h.PostQuantum {
		shares = append(shares, utls.KeyShare{Group: utls.X25519MLKEM768})
	}

	return append(shares, utls.KeyShare{Group: utls.X25519})
}

// supportedVersions returns the supported versions in wire order: a GREASE
// value, then every version from TLS 1.3 down to the oldest the generation
// offers. TLS version numbers are consecutive, so counting down from 1.3
// lists them newest first, as Safari sends them.
func (h safariClientHello) supportedVersions() []uint16 {
	versions := []uint16{utls.GREASE_PLACEHOLDER}

	for version := uint16(utls.VersionTLS13); version >= h.OldestVersion; version-- {
		versions = append(versions, version)
	}

	return versions
}
