package http

import "net/url"

// fetchMetadata adds the Sec-Fetch-* fields, which browsers send only to
// potentially trustworthy URLs: Sec-Fetch-Site (see secFetchSite),
// Sec-Fetch-Mode and Sec-Fetch-Dest from the Destination, and
// Sec-Fetch-User where the release sends it, on top-level page loads.
// WebSocket handshakes follow their own rules (see webSocketFetchMetadata).
func (g *fieldGenerator) fetchMetadata() {
	if !g.trustworthy() {
		return
	}

	if g.webSocket() {
		g.webSocketFetchMetadata()

		return
	}

	destination := g.request.Destination
	initiator := fetchInitiator(g.request, g.chain)

	g.addMissing("Sec-Fetch-Site", secFetchSite(initiator, g.chain))
	g.addMissing("Sec-Fetch-Mode", string(destination.modeFor(g.entry.Family)))
	g.addMissing("Sec-Fetch-User", g.entry.SecFetchUser(g.destination()))
	g.addMissing("Sec-Fetch-Dest", destination.secFetchDest())
}

// fetchInitiator returns the initiator URL used to derive Sec-Fetch-Site. An
// explicit Request.Initiator always wins. Otherwise, a valid HTTP(S) Referer
// or Origin header supplies the initiator so Sec-Fetch-Site never contradicts
// caller-set Referer or Origin metadata. Non-top-level requests without any
// of those fall back to the first hop's URL so subresources never emit
// Sec-Fetch-Site: none.
func fetchInitiator(request *Request, chain []*Request) *url.URL {
	if request.Initiator != nil {
		return request.Initiator
	}

	for _, name := range []string{"Referer", "Origin"} {
		if parsed := parseHTTPURL(request.Header.Get(name)); parsed != nil {
			return parsed
		}
	}

	if !request.Destination.topLevel() && len(chain) > 0 {
		return chain[0].URL
	}

	return nil
}

// parseHTTPURL parses raw as an http or https URL with a non-empty host.
func parseHTTPURL(raw string) *url.URL {
	if raw == "" || raw == "null" {
		return nil
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil
	}

	return parsed
}

// webSocketFetchMetadata adds the fetch metadata of a WebSocket handshake
// where the release sends it, as Firefox does and Chromium does not:
// Sec-Fetch-Dest from the release (catalog Entry.WebSocketSecFetchDest),
// Sec-Fetch-Mode: websocket, and Sec-Fetch-Site. A page always opens the
// socket, so Sec-Fetch-Site is never "none" (see
// Request.webSocketInitiator).
func (g *fieldGenerator) webSocketFetchMetadata() {
	secFetchDest := g.entry.WebSocketSecFetchDest()
	if secFetchDest == "" {
		return
	}

	initiator := g.request.webSocketInitiator()

	g.addMissing("Sec-Fetch-Site", secFetchSite(initiator, g.chain))
	g.addMissing("Sec-Fetch-Mode", string(modeWebSocket))
	g.addMissing("Sec-Fetch-Dest", secFetchDest)
}

// secFetchSite returns the Sec-Fetch-Site value of a request started by
// initiator whose redirect chain, oldest first, is chain: "none" when the
// user started it (a nil initiator), and otherwise the farthest relation
// between the initiator and any URL of the chain, so a request redirected
// through another site stays cross-site.
func secFetchSite(initiator *url.URL, chain []*Request) string {
	if initiator == nil {
		return "none"
	}

	relation := relationSameOrigin
	for _, hop := range chain {
		relation = max(relation, relationBetween(initiator, hop.URL))
	}

	return relation.secFetchSite()
}
