package catalog

import "github.com/aarock1234/fphttp/v2/internal/fingerprint"

// Header layouts per engine family. Orders list canonical field names in
// wire order, with fingerprint.UnlistedHeaderOrder marking where caller-set
// or uncaptured fields are placed (in lexical order) so trailing network
// fields such as Cookie and Connection stay at the end of the request.
//
// HTTP/2 drops the connection-specific fields (Host, Connection,
// Proxy-Connection, Transfer-Encoding) on the wire. Every slice and map here
// is shared by all wires of its family and must not be modified.
//
// The fields a browser appends after every other field on HTTP/2 only,
// Chromium's Priority and Firefox's Te, are deliberately not listed: the
// HTTP/2 transport appends unlisted added fields strictly after both listed
// and unlisted fields, as the browsers do.

// Pseudo-header orders.
var (
	// chromiumPseudoHeaderOrder is :method, :authority, :scheme, :path.
	chromiumPseudoHeaderOrder = []string{
		":method",
		":authority",
		":scheme",
		":path",
	}

	// firefoxPseudoHeaderOrder is :method, :path, :authority, :scheme.
	firefoxPseudoHeaderOrder = []string{
		":method",
		":path",
		":authority",
		":scheme",
	}

	// safariPseudoHeaderOrder is :method, :scheme, :authority, :path.
	safariPseudoHeaderOrder = []string{
		":method",
		":scheme",
		":authority",
		":path",
	}
)

// chromiumNavigationOrder is the order Chromium assembles a frame
// navigation in, identical in structure on every platform: the network
// prefix (Host, Connection, cache directives, authorization), client hints,
// renderer fields, DNT and Sec-GPC, Upgrade-Insecure-Requests, User-Agent,
// Origin, Accept, fetch metadata, then the network tail (Referer,
// Accept-Encoding, Accept-Language, Cookie, validators). HTTP/2 Priority
// follows these fields.
//
// URLRequestHttpJob::AddExtraHeaders appends Accept-Encoding and then
// Accept-Language ahead of Cookie, matching Chromium's compiled default
// (kReduceAcceptLanguage was disabled by default and removed in 160) and
// the Chrome 155 Windows and Chrome 159 macOS and Windows captures. Origin
// follows User-Agent because the browser process appends it for non-GET
// navigations (verified at 152+).
var chromiumNavigationOrder = []string{
	"Host",
	"Connection",
	"Proxy-Connection",
	"Content-Length",
	"Transfer-Encoding",
	"Pragma",
	"Cache-Control",
	"Proxy-Authorization",
	"Authorization",
	"Device-Memory",
	"Sec-Ch-Device-Memory",
	"Dpr",
	"Sec-Ch-Dpr",
	"Viewport-Width",
	"Sec-Ch-Viewport-Width",
	"Sec-Ch-Viewport-Height",
	"Rtt",
	"Downlink",
	"Ect",
	"Sec-Ch-Ua",
	"Sec-Ch-Ua-Mobile",
	"Sec-Ch-Ua-Full-Version",
	"Sec-Ch-Ua-Arch",
	"Sec-Ch-Ua-Platform",
	"Sec-Ch-Ua-Platform-Version",
	"Sec-Ch-Ua-Model",
	"Sec-Ch-Ua-Bitness",
	"Sec-Ch-Ua-Wow64",
	"Sec-Ch-Ua-Full-Version-List",
	"Sec-Ch-Ua-Form-Factors",
	"Sec-Ch-Prefers-Color-Scheme",
	"Sec-Ch-Prefers-Reduced-Motion",
	"Sec-Ch-Prefers-Reduced-Transparency",
	"Save-Data",
	fingerprint.UnlistedHeaderOrder,
	"Content-Type",
	"Dnt",
	"Sec-Gpc",
	"Upgrade-Insecure-Requests",
	"User-Agent",
	"Origin",
	"Accept",
	"Sec-Fetch-Site",
	"Sec-Fetch-Mode",
	"Sec-Fetch-User",
	"Sec-Fetch-Dest",
	"Sec-Fetch-Storage-Access",
	"Referer",
	"Accept-Encoding",
	"Accept-Language",
	"Cookie",
	"If-None-Match",
	"If-Modified-Since",
}

// chromiumSubresourceOrder is the order of a renderer subresource request:
// the network prefix, the renderer's fields, Accept, the CORS Origin, fetch
// metadata, then the network tail (Referer, Accept-Encoding,
// Accept-Language, Cookie, validators).
//
// Blink copies its renderer fields in hash order (rapidhash since Chromium
// 129), and Accept follows them. The captures show only part of that block.
// The renderer fields they do not show, Sec-Gpc through Save-Data below,
// deliberately extend the captured list: they sit at the end of the
// renderer block, ahead of Accept as in source, instead of after the whole
// list in the lexical order used for unlisted fields. Their order inside
// the block is not verified. Accept-Language sits after Accept-Encoding as
// URLRequestHttpJob appends it and as Chrome 159 macOS and Windows captures
// send it.
var chromiumSubresourceOrder = []string{
	"Host",
	"Connection",
	"Proxy-Connection",
	"Content-Length",
	"Transfer-Encoding",
	"Pragma",
	"Cache-Control",
	"Proxy-Authorization",
	"Authorization",
	"Sec-Ch-Ua-Platform",
	"Sec-Ch-Ua",
	"Dnt",
	"User-Agent",
	"Sec-Ch-Ua-Mobile",
	"Sec-Gpc",
	"Content-Type",
	"Range",
	"Sec-Ch-Ua-Full-Version",
	"Sec-Ch-Ua-Arch",
	"Sec-Ch-Ua-Platform-Version",
	"Sec-Ch-Ua-Model",
	"Sec-Ch-Ua-Bitness",
	"Sec-Ch-Ua-Wow64",
	"Sec-Ch-Ua-Full-Version-List",
	"Sec-Ch-Ua-Form-Factors",
	"Device-Memory",
	"Sec-Ch-Device-Memory",
	"Dpr",
	"Sec-Ch-Dpr",
	"Width",
	"Sec-Ch-Width",
	"Viewport-Width",
	"Sec-Ch-Viewport-Width",
	"Sec-Ch-Viewport-Height",
	"Rtt",
	"Downlink",
	"Ect",
	"Sec-Ch-Prefers-Color-Scheme",
	"Sec-Ch-Prefers-Reduced-Motion",
	"Sec-Ch-Prefers-Reduced-Transparency",
	"Save-Data",
	fingerprint.UnlistedHeaderOrder,
	"Accept",
	"Origin",
	"Sec-Fetch-Site",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Dest",
	"Sec-Fetch-Storage-Access",
	"Referer",
	"Accept-Encoding",
	"Accept-Language",
	"Cookie",
	"If-None-Match",
	"If-Modified-Since",
}

// chromiumWebSocketOrder is the order of a Chromium WebSocket handshake,
// from source; no handshake was captured. HttpNetworkTransaction writes
// Host, Connection, the cache-bypass fields, and authorization, then merges
// the extra fields in insertion order: the browser's User-Agent, Upgrade,
// Origin, and Sec-WebSocket-Version from WebSocketStreamRequestImpl, then
// Accept-Encoding, Accept-Language, and Cookie from URLRequestHttpJob, then
// Brave's Sec-GPC from the network delegate. The extra Connection: Upgrade
// replaces keep-alive in place. The HTTP/1.1 handshake stream appends
// Sec-WebSocket-Key, Sec-WebSocket-Extensions, and Sec-WebSocket-Protocol
// last.
var chromiumWebSocketOrder = []string{
	"Host",
	"Connection",
	"Pragma",
	"Cache-Control",
	"Proxy-Authorization",
	"Authorization",
	"User-Agent",
	"Upgrade",
	"Origin",
	"Sec-Websocket-Version",
	fingerprint.UnlistedHeaderOrder,
	"Accept-Encoding",
	"Accept-Language",
	"Cookie",
	"Sec-Gpc",
	"Sec-Websocket-Key",
	"Sec-Websocket-Extensions",
	"Sec-Websocket-Protocol",
}

// chromiumHeaderCase spells the fields Chromium does not write in canonical
// form on HTTP/1.1: client hints come from lowercase name tables, DNT and
// Sec-GPC are upper-case constants, and the WebSocket fields keep the
// spelling of net/websockets/websocket_handshake_constants.h.
//
// Save-Data is lowercase only on navigations; Blink subresources send
// "Save-Data". The navigation spelling is used because the zero request
// destination is a navigation.
var chromiumHeaderCase = map[string]string{
	"Device-Memory":                       "device-memory",
	"Dnt":                                 "DNT",
	"Downlink":                            "downlink",
	"Dpr":                                 "dpr",
	"Ect":                                 "ect",
	"Rtt":                                 "rtt",
	"Save-Data":                           "save-data",
	"Sec-Ch-Device-Memory":                "sec-ch-device-memory",
	"Sec-Ch-Dpr":                          "sec-ch-dpr",
	"Sec-Ch-Prefers-Color-Scheme":         "sec-ch-prefers-color-scheme",
	"Sec-Ch-Prefers-Reduced-Motion":       "sec-ch-prefers-reduced-motion",
	"Sec-Ch-Prefers-Reduced-Transparency": "sec-ch-prefers-reduced-transparency",
	"Sec-Ch-Ua":                           "sec-ch-ua",
	"Sec-Ch-Ua-Arch":                      "sec-ch-ua-arch",
	"Sec-Ch-Ua-Bitness":                   "sec-ch-ua-bitness",
	"Sec-Ch-Ua-Form-Factors":              "sec-ch-ua-form-factors",
	"Sec-Ch-Ua-Full-Version":              "sec-ch-ua-full-version",
	"Sec-Ch-Ua-Full-Version-List":         "sec-ch-ua-full-version-list",
	"Sec-Ch-Ua-Mobile":                    "sec-ch-ua-mobile",
	"Sec-Ch-Ua-Model":                     "sec-ch-ua-model",
	"Sec-Ch-Ua-Platform":                  "sec-ch-ua-platform",
	"Sec-Ch-Ua-Platform-Version":          "sec-ch-ua-platform-version",
	"Sec-Ch-Ua-Wow64":                     "sec-ch-ua-wow64",
	"Sec-Ch-Viewport-Height":              "sec-ch-viewport-height",
	"Sec-Ch-Viewport-Width":               "sec-ch-viewport-width",
	"Sec-Ch-Width":                        "sec-ch-width",
	"Sec-Gpc":                             "Sec-GPC",
	"Sec-Websocket-Extensions":            "Sec-WebSocket-Extensions",
	"Sec-Websocket-Key":                   "Sec-WebSocket-Key",
	"Sec-Websocket-Protocol":              "Sec-WebSocket-Protocol",
	"Sec-Websocket-Version":               "Sec-WebSocket-Version",
	"Viewport-Width":                      "viewport-width",
	"Width":                               "width",
}

// firefoxNavigationOrder is Firefox's field insertion order for document
// and iframe loads, the same from 102 through 162 and on every ESR: Host
// and the standard fields, loader fields (Referer, upload fields),
// BeginConnect fields (storage access from 147, Origin, DNT, Sec-GPC,
// authorization, Connection), Cookie, Upgrade-Insecure-Requests and fetch
// metadata, cache validators, Priority (from 126), and cache directives.
// Te, which Firefox appends last on HTTP/2 only, is left to the HTTP/2
// transport.
//
// The positions of Content-Type and Content-Length on form-POST navigations
// and of Proxy-Authorization are not verified; they follow the subresource
// upload and authorization positions.
var firefoxNavigationOrder = []string{
	"Host",
	"User-Agent",
	"Accept",
	"Accept-Language",
	"Accept-Encoding",
	"Content-Type",
	fingerprint.UnlistedHeaderOrder,
	"Referer",
	"Content-Length",
	"Sec-Fetch-Storage-Access",
	"Origin",
	"Dnt",
	"Sec-Gpc",
	"Proxy-Authorization",
	"Authorization",
	"Connection",
	"Cookie",
	"Upgrade-Insecure-Requests",
	"Sec-Fetch-Dest",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Site",
	"Sec-Fetch-User",
	"If-Modified-Since",
	"If-None-Match",
	"Priority",
	"Pragma",
	"Cache-Control",
}

// firefoxSubresourceOrder is Firefox's field insertion order for fetch,
// XHR, and subresource loads. Caller fields such as Content-Type and a media
// Range sit between Accept-Encoding and Referer; the upload stream then adds
// Content-Length. Subresources never carry Upgrade-Insecure-Requests or
// Sec-Fetch-User. The Range and Proxy-Authorization positions are not
// verified.
var firefoxSubresourceOrder = []string{
	"Host",
	"User-Agent",
	"Accept",
	"Accept-Language",
	"Accept-Encoding",
	"Content-Type",
	"Range",
	fingerprint.UnlistedHeaderOrder,
	"Referer",
	"Content-Length",
	"Sec-Fetch-Storage-Access",
	"Origin",
	"Dnt",
	"Sec-Gpc",
	"Proxy-Authorization",
	"Authorization",
	"Connection",
	"Cookie",
	"Sec-Fetch-Dest",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Site",
	"If-Modified-Since",
	"If-None-Match",
	"Priority",
	"Pragma",
	"Cache-Control",
}

// firefoxWebSocketOrder is Firefox's field insertion order for a WebSocket
// handshake, the same from 102 through 162, from source; no handshake was
// captured. The standard fields come first, then the fields
// WebSocketChannel::SetupRequest sets, then the BeginConnect fields as in
// firefoxNavigationOrder, fetch metadata, the cache-bypass fields, and
// Upgrade last. Connection keeps its BeginConnect position, where Firefox
// merges Upgrade into it ("keep-alive, Upgrade").
var firefoxWebSocketOrder = []string{
	"Host",
	"User-Agent",
	"Accept",
	"Accept-Language",
	"Accept-Encoding",
	fingerprint.UnlistedHeaderOrder,
	"Sec-Websocket-Version",
	"Origin",
	"Sec-Websocket-Protocol",
	"Sec-Websocket-Extensions",
	"Sec-Websocket-Key",
	"Sec-Fetch-Storage-Access",
	"Dnt",
	"Sec-Gpc",
	"Proxy-Authorization",
	"Authorization",
	"Connection",
	"Cookie",
	"Sec-Fetch-Dest",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Site",
	"Priority",
	"Pragma",
	"Cache-Control",
	"Upgrade",
}

// firefoxHeaderCase spells the fields Firefox does not write in canonical
// form on HTTP/1.1, from its header atom table and the names
// WebSocketChannel sets. TE is listed for completeness; Firefox sends it on
// HTTP/2 only.
var firefoxHeaderCase = map[string]string{
	"Dnt":                      "DNT",
	"Sec-Gpc":                  "Sec-GPC",
	"Sec-Websocket-Extensions": "Sec-WebSocket-Extensions",
	"Sec-Websocket-Key":        "Sec-WebSocket-Key",
	"Sec-Websocket-Protocol":   "Sec-WebSocket-Protocol",
	"Sec-Websocket-Version":    "Sec-WebSocket-Version",
	"Te":                       "TE",
}

// safariNavigationOrder is the captured Safari 18, 26, and 27 navigation
// order on macOS and iPhone. Safari sends neither Upgrade-Insecure-Requests
// nor Sec-Fetch-User on these navigations, so the order omits both, and
// Entry.UpgradeInsecureRequests and Entry.SecFetchUser return "" for Safari.
//
// Referer, Cookie, and Connection come from a published HTTP/1.1 page load
// of Safari 18.6 on iPhone, whose other fields are in the captured order:
// Referer follows Accept, and Cookie and then Connection: keep-alive end
// the request. A Safari 26.2 page load on macOS ends with Connection too.
// No HTTP/2 navigation with a Referer or form-POST body was captured, so
// HTTP/2 shares the HTTP/1.1 Referer position and uncaptured fields
// (including Content-Type, Content-Length, Origin, and custom headers at
// fingerprint.UnlistedHeaderOrder) sit between Accept-Encoding and Cookie
// so Cookie and Connection always end the request.
var safariNavigationOrder = []string{
	"Host",
	"Sec-Fetch-Dest",
	"User-Agent",
	"Accept",
	"Referer",
	"Sec-Fetch-Site",
	"Sec-Fetch-Mode",
	"Accept-Language",
	"Priority",
	"Accept-Encoding",
	"Authorization",
	"Cache-Control",
	"Content-Length",
	"Content-Type",
	"If-Modified-Since",
	"If-None-Match",
	"Origin",
	"Pragma",
	"Proxy-Authorization",
	fingerprint.UnlistedHeaderOrder,
	"Cookie",
	"Connection",
}

// safariMacSubresourceOrder is the captured Safari 27 macOS fetch order,
// where Pragma precedes Sec-Fetch-Site. Safari 26.0 shares it without a
// fetch capture of its own.
//
// Content-Type, Origin, and Content-Length come from the 2026-12-13 macOS
// Safari 27.2 POST and beacon captures: Content-Type precedes
// Sec-Fetch-Site, Origin sits between Sec-Fetch-Site and Sec-Fetch-Mode,
// and Content-Length sits beside Sec-Fetch-Dest ahead of Accept-Language.
// Referer, Cookie, and Connection agree with the published HTTP/1.1 script
// load of Safari 26.0.1 on macOS and the 2026-12-13 captures: Referer sits
// between User-Agent and Sec-Fetch-Dest, and Cookie then Connection end the
// request.
//
// Uncaptured fields sit between Accept-Encoding and Cookie in lexical
// order so Cookie and Connection always end the request.
var safariMacSubresourceOrder = []string{
	"Host",
	"Accept",
	"Content-Type",
	"Pragma",
	"Sec-Fetch-Site",
	"Origin",
	"Sec-Fetch-Mode",
	"User-Agent",
	"Referer",
	"Sec-Fetch-Dest",
	"Content-Length",
	"Cache-Control",
	"Accept-Language",
	"Priority",
	"Accept-Encoding",
	"Authorization",
	"If-Modified-Since",
	"If-None-Match",
	"Proxy-Authorization",
	"Range",
	fingerprint.UnlistedHeaderOrder,
	"Cookie",
	"Connection",
}

// safariIOSSubresourceOrder is the captured Safari 27 iPhone fetch order,
// where Sec-Fetch-Site precedes Pragma. Content-Type, Origin, Referer,
// Content-Length, Cookie, and Connection come from the 2026-10-26..29 and
// 2026-12-10 iPhone Safari 27.2 POST, DELETE, and beacon captures:
// Content-Type precedes Sec-Fetch-Site, Origin sits beside Sec-Fetch-Mode,
// Referer sits between User-Agent and Sec-Fetch-Dest, Content-Length sits
// beside Sec-Fetch-Dest ahead of Accept-Language, and Cookie then
// Connection end the request. Uncaptured and caller-set fields sit between
// Accept-Encoding and Cookie in lexical order.
var safariIOSSubresourceOrder = []string{
	"Host",
	"Accept",
	"Content-Type",
	"Sec-Fetch-Site",
	"Pragma",
	"Origin",
	"Sec-Fetch-Mode",
	"User-Agent",
	"Referer",
	"Sec-Fetch-Dest",
	"Content-Length",
	"Cache-Control",
	"Accept-Language",
	"Priority",
	"Accept-Encoding",
	"Authorization",
	"If-Modified-Since",
	"If-None-Match",
	"Proxy-Authorization",
	"Range",
	fingerprint.UnlistedHeaderOrder,
	"Cookie",
	"Connection",
}
