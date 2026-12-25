package http

import (
	"maps"

	"github.com/aarock1234/fphttp/v2/internal/fingerprint"
)

// selectHeaderOrder gives a prepared request whose HeaderOrder is nil the
// profile's order for its Destination: SubresourceHeaderOrder for requests
// that are not navigations, when the profile has one. Navigations, and
// subresources of a profile without SubresourceHeaderOrder, keep a nil
// HeaderOrder, which the HTTP/1.1 and HTTP/2 writers resolve to the
// profile's HeaderOrder.
//
// A WebSocket handshake takes the release's handshake order when the
// profile has a release identity whose handshake is verified (see
// webSocketHeaderOrder), and is otherwise ordered as a subresource. The
// request shares the snapshot's or the catalog's slice, which is never
// modified.
func selectHeaderOrder(request *Request, snapshot *Profile) {
	if request.HeaderOrder != nil || request.Destination.navigationFor(snapshot.family()) {
		return
	}

	if order := webSocketHeaderOrder(request, snapshot); order != nil {
		request.HeaderOrder = order

		return
	}

	if snapshot.SubresourceHeaderOrder == nil {
		return
	}

	request.HeaderOrder = snapshot.SubresourceHeaderOrder
}

// webSocketHeaderOrder returns the release's WebSocket handshake order for
// a request with DestinationWebSocket (catalog Wire.WebSocketOrder), or nil
// for any other request, for a profile without a release identity, and for
// a release whose handshake is not verified, such as Safari's.
func webSocketHeaderOrder(request *Request, snapshot *Profile) []string {
	if request.Destination != DestinationWebSocket || !snapshot.hasIdentity() {
		return nil
	}

	wire := snapshot.entry.Wire
	if wire == nil {
		return nil
	}

	return wire.WebSocketOrder
}

// http1Layout returns the request to write on an HTTP/1.1 connection and
// the field order that Request.write uses when the request has no
// HeaderOrder of its own. toProxy reports that the connection forwards
// plain-http requests to a proxy.
//
// Without a profile both are the caller's, as upstream. With a profile the
// fallback order is the snapshot's HeaderOrder, and the casing map is the
// snapshot's H1HeaderCase overlaid with the request's, the request winning
// per field. A request to a proxy may also carry Proxy-Connection instead
// of Connection (see withProxyConnection). In those cases the returned
// request is a shallow copy; the request passed in is never modified.
func (t *Transport) http1Layout(request *Request, toProxy bool) (*Request, []string) {
	snapshot := t.profileState.snapshot
	if snapshot == nil {
		return request, nil
	}

	request = t.withProxyConnection(request, toProxy)
	if len(snapshot.H1HeaderCase) == 0 {
		return request, snapshot.HeaderOrder
	}

	layered := new(*request)
	layered.H1HeaderCase = mergeHeaderCase(snapshot.H1HeaderCase, request.H1HeaderCase)

	return layered, snapshot.HeaderOrder
}

// mergeHeaderCase returns the profile's casing map overlaid with the
// request's, keyed by canonical field name. When the request has no casing
// of its own, the profile map, already canonical, is returned as it is.
// Neither input is modified.
func mergeHeaderCase(profile, request map[string]string) map[string]string {
	if len(request) == 0 {
		return profile
	}

	merged := make(map[string]string, len(profile)+len(request))
	maps.Copy(merged, profile)

	for name, spelling := range request {
		merged[CanonicalHeaderKey(name)] = spelling
	}

	return merged
}

// withCanonicalHeaderCase returns r when its H1HeaderCase keys are
// canonical, and otherwise a shallow copy whose map has canonical keys.
// HTTP/1.1 writers look spellings up by canonical name, but H1HeaderCase
// accepts keys in any case. r is never modified.
func (r *Request) withCanonicalHeaderCase() *Request {
	if hasCanonicalKeys(r.H1HeaderCase) {
		return r
	}

	canonical := new(*r)
	canonical.H1HeaderCase = canonicalHeaderCase(r.H1HeaderCase)

	return canonical
}

// canonicalHeaderCase returns names keyed by canonical field name. It
// returns names itself when every key is already canonical and never
// modifies it.
func canonicalHeaderCase(names map[string]string) map[string]string {
	if hasCanonicalKeys(names) {
		return names
	}

	canonical := make(map[string]string, len(names))
	for name, spelling := range names {
		canonical[CanonicalHeaderKey(name)] = spelling
	}

	return canonical
}

// hasCanonicalKeys reports whether every key of names is a canonical field
// name.
func hasCanonicalKeys(names map[string]string) bool {
	for name := range names {
		if CanonicalHeaderKey(name) != name {
			return false
		}
	}

	return true
}

// resolveOrder prefers the request's order over the transport's fallback.
// A non-nil request order wins even when empty. The result is nil, which
// selects Go's order, whenever the chosen order is empty.
func resolveOrder(request, fallback []string) []string {
	return fingerprint.ResolveOrder(request, fallback)
}
