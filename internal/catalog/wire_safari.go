package catalog

// Safari wires. Safari 26 and 27 on macOS and iPhone send the same
// ClientHello and HTTP/2 preface; those platforms differ only in the
// captured subresource header order. Safari 18 sends the older ClientHello
// of safari18Hello; on macOS (captured at 18.4) its HTTP/2 preface and
// unprioritized HEADERS frames match Safari 26 and 27, while Safari 18 on
// iPhone still puts a priority on its HEADERS frames.
var (
	// safariMac is Safari 26.0 through 27.2 on macOS. Its subresource
	// order comes from the Safari 27 fetch captures; Safari 26.0.1 was
	// captured only for a navigation, so Safari 26.0 carries the order over
	// from 27.
	safariMac = &Wire{
		Name:              "safari-mac",
		NewHello:          safari26Hello.spec,
		HTTP2:             safariHTTP2(),
		PseudoHeaderOrder: safariPseudoHeaderOrder,
		NavigationOrder:   safariNavigationOrder,
		SubresourceOrder:  safariMacSubresourceOrder,
	}

	// safariMac18 is Safari 18.4 through 18.6 on macOS. Safari 18.4 on
	// macOS Sequoia (captured 2027-01-02 on tls.but.sh across HTTP/2 and
	// HTTP/1.1 fetches) sent safari18Hello (JA4
	// t13d2014h2_a09f3c656075_e42f34c56612) and the safariHTTP2 preface
	// (2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p) with no PRIORITY flag on
	// its HEADERS frames.
	safariMac18 = &Wire{
		Name:              "safari-mac-18",
		NewHello:          safari18Hello.spec,
		HTTP2:             safariHTTP2(),
		PseudoHeaderOrder: safariPseudoHeaderOrder,
		NavigationOrder:   safariNavigationOrder,
		SubresourceOrder:  safariMacSubresourceOrder,
	}

	// safariIOS is Safari 26.0 through 27.2 on iPhone.
	safariIOS = &Wire{
		Name:              "safari-ios",
		NewHello:          safari26Hello.spec,
		HTTP2:             safariHTTP2(),
		PseudoHeaderOrder: safariPseudoHeaderOrder,
		NavigationOrder:   safariNavigationOrder,
		SubresourceOrder:  safariIOSSubresourceOrder,
	}

	// safariIOS18 is Safari 18.4 through 18.7 on iPhone. Safari 18.0 to
	// 18.3 also sent ENABLE_CONNECT_PROTOCOL 1 in SETTINGS, which was gone
	// by 18.4, so the wire starts at 18.4.
	//
	// Top-level document HEADERS carry priority weight byte 255 (effective
	// 256, confirmed 2027-01-02 on iPhone 16 Pro iOS 18.7.5 on tls.but.sh);
	// fetch() omits the HEADERS PRIORITY flag (confirmed 2027-01-02 on
	// iPhone 18.7.5 and iPadOS 18.6 against h2.tls.but.sh, handled in
	// safariPriority). Subresource header order matches the 2027-01-02
	// iPhone 18.7.5 and iPadOS 18.6 fetch captures (Sec-Fetch-Site before
	// Pragma, as in safariIOSSubresourceOrder).
	safariIOS18 = &Wire{
		Name:              "safari-ios-18",
		NewHello:          safari18Hello.spec,
		HTTP2:             safari18HTTP2(),
		PseudoHeaderOrder: safariPseudoHeaderOrder,
		NavigationOrder:   safariNavigationOrder,
		SubresourceOrder:  safariIOSSubresourceOrder,
	}
)

// safariRelease is one captured Safari release on one platform.
type safariRelease struct {
	platform Platform
	release  line
	wire     *Wire
}

// safariReleases lists the Safari releases with a direct capture or library
// profile, each with the evidence it rests on.
var safariReleases = []safariRelease{
	// Safari 18.4 on macOS: captured 2027-01-02 on macOS Sequoia against
	// tls.but.sh (HTTP/2 and HTTP/1.1 fetches). Every connection sent
	// safari18Hello (JA4 t13d2014h2_a09f3c656075_e42f34c56612), the
	// safariHTTP2 preface (2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p) with
	// no PRIORITY flag on HEADERS frames, Accept-Encoding "gzip, deflate,
	// br", and Priority "u=3, i" on both HTTP/2 and HTTP/1.1 fetches.
	{
		platform: Mac,
		release: line{
			major: 18,
			minor: 4,
		},
		wire: safariMac18,
	},

	// Safari 26.0 and 27.0 on macOS rest on the macOS captures the
	// safariMac comment describes.
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 0,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 27,
			minor: 0,
		},
		wire: safariMac,
	},

	// Safari 27.2 on macOS: two captures of 2026-12-13 on a MacBook, each
	// with HTTP/2 and HTTP/1.1 fetches. Every connection sent the
	// safari26Hello ClientHello (JA4 t13d2013h2_a09f3c656075_7f0f34a4126d)
	// and the safariHTTP2 preface (2:0;3:100;4:2097152;9:1|10420225|0|
	// m,s,a,p) unchanged.
	{
		platform: Mac,
		release: line{
			major: 27,
			minor: 2,
		},
		wire: safariMac,
	},

	// Safari 18.4 on iPhone is the one release of its wire with a capture
	// of its own: iOS 18.4, captured 2025-05-13 (curl_cffi issue 555). The
	// same ClientHello came from iOS 18.0 on 2024-09-25 (curl-impersonate
	// tests/signatures/safari_18.0_iOS.yaml) and iOS 18.3 on 2025-04-05
	// (curl_cffi issue 530), both with the SETTINGS of 18.0 to 18.3.
	{
		platform: IOS,
		release: line{
			major: 18,
			minor: 4,
		},
		wire: safariIOS18,
	},

	// Safari 18.5 and 18.6 on iPhone rest on library profiles rather than
	// captures: bogdanfinn tls-client's Safari_IOS_18_5 and tlsprint's
	// TLS_SAFARI_18_6_IPHONE_IOS_18_6, which carry the 18.4 ClientHello
	// and SETTINGS unchanged.
	{
		platform: IOS,
		release: line{
			major: 18,
			minor: 5,
		},
		wire: safariIOS18,
	},
	{
		platform: IOS,
		release: line{
			major: 18,
			minor: 6,
		},
		wire: safariIOS18,
	},

	// Safari 18.7 on iPhone: iPhone 16 Pro running iOS 18.7.5, captured
	// 2027-01-02 on tls.but.sh (record 0f32ff2d; HTTP/2 document + HTTP/2
	// and HTTP/1.1 fetches). Sent safari18Hello (JA4
	// t13d2014h2_a09f3c656075_e42f34c56612), top-level document HEADERS
	// priority 1:0:0:256 (flags=37 before SETTINGS ACK; Akamai
	// 2:0;3:100;4:2097152;9:1|10420225|1:0:0:256|m,s,a,p), unprioritized
	// fetch() HEADERS (flags=5/4 on h2.tls.but.sh even before SETTINGS
	// ACK), Accept-Encoding "gzip, deflate, br", Priority "u=3, i" on
	// HTTP/2 and HTTP/1.1 fetches, and safariIOSSubresourceOrder. Three
	// 2027-01-02 iPadOS 18.6 captures on tls.but.sh sent the same
	// ClientHello, SETTINGS, unprioritized fetch() HEADERS, and subresource
	// header order: iPad Air 13 2025 (73b28c9e) sent pre-ACK HEADERS
	// flags=37 with weight 64 (3:0:0:64,5:0:0:64) on page streams 3 and 5,
	// while iPad Air 13 2025 (c95eb1fe) and iPad 9th (38042aed) opened page
	// streams after SETTINGS ACK with flags=5.
	{
		platform: IOS,
		release: line{
			major: 18,
			minor: 7,
		},
		wire: safariIOS18,
	},

	// Safari 26.0 on iPhone: iOS 26.0.1, captured 2025-10-16
	// (curl-impersonate issue 186).
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 0,
		},
		wire: safariIOS,
	},

	// Safari 26.3 on iPhone: iOS 26.3, captured 2026-02-26
	// (curl-impersonate issue 221).
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 3,
		},
		wire: safariIOS,
	},

	// Safari 26.5 on iPhone: iOS 26.5.2, captured 2026-07-26 (external wafer
	// iOS reference; see docs/architecture.md).
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 5,
		},
		wire: safariIOS,
	},

	// Safari 26.6 on iPhone: iOS 26.6.1, captured 2026-10-19 (httpcloak
	// presets).
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 6,
		},
		wire: safariIOS,
	},

	// Safari 27.0 on iPhone: the Safari 27 iPhone captures, which the
	// safariIOS header orders come from.
	{
		platform: IOS,
		release: line{
			major: 27,
			minor: 0,
		},
		wire: safariIOS,
	},

	// Safari 27.2 on iPhone: captured 2026-12-24 on tls.but.sh. The
	// connection sent the safari26Hello ClientHello (JA4
	// t13d2013h2_a09f3c656075_7f0f34a4126d), the safariHTTP2 preface
	// (2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p), and the
	// safariIOSSubresourceOrder header order unchanged.
	{
		platform: IOS,
		release: line{
			major: 27,
			minor: 2,
		},
		wire: safariIOS,
	},
}

// safariVerifiedMinorReleases lists Safari minor and maintenance releases
// whose wire is established by bracketing captures and Apple release notes:
//   - Safari 18.5 and 18.6 on macOS sit between captured macOS 18.4 on
//     safariMac18 and macOS 26's post-quantum TLS transition (Apple Support
//     122756), with 18.5–18.6 shipping no TLS or HTTP/2 changes on macOS.
//   - Safari 26.1 through 26.6 and 27.1 on macOS sit between captured 26.0,
//     27.0, and 27.2 on safariMac; Apple's release notes introduce only
//     Zstandard content encoding at 26.3 (handled by AcceptEncoding).
//   - Safari 26.1, 26.2, 26.4, 26.7, and 27.1 on iPhone sit between
//     captured 26.0, 26.3, 26.5, 26.6, 27.0, and 27.2 on safariIOS, with
//     Zstandard starting at 26.3. WebKit 299818@main (shipped in
//     safari-7622.2.11.10-branch for Safari 26.1 and
//     safari-7623.1.14.10-branch for Safari 26.2) confirms the frozen
//     CPU iPhone OS 18_7 clause across all of Safari 26.1 and later.
var safariVerifiedMinorReleases = []safariRelease{
	{
		platform: Mac,
		release: line{
			major: 18,
			minor: 5,
		},
		wire: safariMac18,
	},
	{
		platform: Mac,
		release: line{
			major: 18,
			minor: 6,
		},
		wire: safariMac18,
	},
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 1,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 2,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 3,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 4,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 5,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 26,
			minor: 6,
		},
		wire: safariMac,
	},
	{
		platform: Mac,
		release: line{
			major: 27,
			minor: 1,
		},
		wire: safariMac,
	},
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 1,
		},
		wire: safariIOS,
	},
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 2,
		},
		wire: safariIOS,
	},
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 4,
		},
		wire: safariIOS,
	},
	{
		platform: IOS,
		release: line{
			major: 26,
			minor: 7,
		},
		wire: safariIOS,
	},
	{
		platform: IOS,
		release: line{
			major: 27,
			minor: 1,
		},
		wire: safariIOS,
	},
}

// safariWire returns the wire of a supported Safari release on platform.
func safariWire(platform Platform, release line) (*Wire, bool) {
	for _, captured := range safariReleases {
		if captured.platform == platform && captured.release == release {
			return captured.wire, true
		}
	}

	for _, verified := range safariVerifiedMinorReleases {
		if verified.platform == platform && verified.release == release {
			return verified.wire, true
		}
	}

	return nil, false
}
