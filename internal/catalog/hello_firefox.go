package catalog

import (
	"fmt"
	"slices"

	utls "github.com/refraction-networking/utls"
)

// firefoxHello builds a fresh ClientHello for a Firefox feature set from the
// uTLS Firefox 120 preset. It is safe for concurrent use: it reads features
// and copies every slice it places in the spec.
func firefoxHello(features *FirefoxWire) (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_120)
	if err != nil {
		return nil, fmt.Errorf("construct Firefox hello: %w", err)
	}

	spec.CipherSuites = slices.DeleteFunc(spec.CipherSuites, func(cipher uint16) bool {
		return slices.Contains(features.DisabledCiphers, cipher)
	})

	extensions := make([]utls.TLSExtension, 0, len(spec.Extensions)+3)
	for _, extension := range spec.Extensions {
		switch extension := extension.(type) {
		case *utls.SupportedCurvesExtension:
			extension.Curves = firefoxCurves(features, extension.Curves)

		case *utls.KeyShareExtension:
			extension.KeyShares = firefoxKeyShares(features, extension.KeyShares)

		case *utls.FakeDelegatedCredentialsExtension:
			extensions = append(extensions, extension)
			if features.SCT {
				extensions = append(extensions, &utls.SCTExtension{})
			}

			continue

		case *utls.GREASEEncryptedClientHelloExtension:
			// Certificate compression sits where the ECH extension is, even
			// when ECH itself is dropped.
			if len(features.CertCompression) > 0 {
				extensions = append(extensions, &utls.UtlsCompressCertExtension{
					Algorithms: slices.Clone(features.CertCompression),
				})
			}

			if !features.ECH {
				continue
			}

			if features.ECHRFC9849Padding {
				// RFC 9849 Section 6.1.3 pads EncodedClientHelloInner to a
				// multiple of 32 bytes (224), giving a 240-byte payload with
				// the 16-byte AEAD tag.
				extension.CandidatePayloadLens = []uint16{224}
			}
		}

		extensions = append(extensions, extension)
	}

	// NSS pads every initial ClientHello of 256 to 511 bytes up to 512 with
	// a trailing padding extension (ssl_InsertPaddingExtension), the same
	// rule as BoringSSL. Only the wires without ECH GREASE are short enough
	// to be padded; the extension writes nothing for longer hellos.
	extensions = append(extensions, &utls.UtlsPaddingExtension{
		GetPaddingLen: utls.BoringPaddingStyle,
	})

	spec.Extensions = extensions

	return &spec, nil
}

// firefoxCurves returns the preset's supported groups without the FFDHE
// groups when features drop them, and with X25519MLKEM768 first when
// features enable ML-KEM.
func firefoxCurves(features *FirefoxWire, preset []utls.CurveID) []utls.CurveID {
	curves := preset

	if !features.FFDHE {
		curves = slices.DeleteFunc(curves, func(curve utls.CurveID) bool {
			return curve == utls.FakeCurveFFDHE2048 || curve == utls.FakeCurveFFDHE3072
		})
	}

	if features.MLKEM {
		curves = append([]utls.CurveID{utls.X25519MLKEM768}, curves...)
	}

	return curves
}

// firefoxKeyShares returns the preset's key shares with X25519MLKEM768
// prepended when features enable ML-KEM. When ReuseHybridKeyShare is set,
// the standalone X25519 share reuses the X25519 component of X25519MLKEM768
// while any remaining classical shares (such as P-256) stay intact.
func firefoxKeyShares(features *FirefoxWire, preset []utls.KeyShare) []utls.KeyShare {
	if !features.MLKEM {
		return preset
	}

	if !features.ReuseHybridKeyShare {
		return append([]utls.KeyShare{
			{
				Group: utls.X25519MLKEM768,
			},
		}, preset...)
	}

	reused := utls.ReuseHybridAndClassicalKeyShares(
		utls.KeyShare{
			Group: utls.X25519MLKEM768,
		},
		utls.KeyShare{
			Group: utls.X25519,
		},
	)

	shares := make([]utls.KeyShare, 0, len(preset)+1)
	shares = append(shares, reused...)
	for _, share := range preset {
		if share.Group == utls.X25519 {
			continue
		}

		shares = append(shares, share)
	}

	return shares
}
