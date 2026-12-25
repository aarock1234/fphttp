package http2

import (
	"maps"
	"net/textproto"
	"strings"

	"github.com/aarock1234/fphttp/v2/internal/fingerprint"
)

// requestHeadersToEncode returns the fields and the order to encode for
// req: its Header plus the fields the transport adds, each only when Header
// does not have it under any spelling. The Priority field from
// H2PriorityHeader comes first, then LastFields in order. Added fields that
// headerOrder does not list follow every other field, listed or unlisted.
// req.Header is never modified; when fields are added, the result is a copy.
func requestHeadersToEncode(req *ClientRequest, headerOrder []string) (Header, []string) {
	added := addedRequestFields(req)
	if len(added) == 0 {
		return req.Header, headerOrder
	}

	headers := maps.Clone(req.Header)
	if headers == nil {
		headers = make(Header)
	}

	for _, field := range added {
		headers[field.Name] = append(headers[field.Name], field.Value)
	}

	return headers, addedFieldsOrder(headerOrder, added)
}

// addedRequestFields returns the fields the transport adds to req's Header,
// under canonical names: Priority from H2PriorityHeader, then LastFields,
// skipping each field Header already has.
func addedRequestFields(req *ClientRequest) []fingerprint.Field {
	var added []fingerprint.Field

	if req.H2PriorityHeader != "" && !hasField(req.Header, "Priority") {
		added = append(added, fingerprint.Field{
			Name:  "Priority",
			Value: req.H2PriorityHeader,
		})
	}

	for _, field := range req.LastFields {
		if hasField(req.Header, field.Name) {
			continue
		}

		added = append(added, fingerprint.Field{
			Name:  textproto.CanonicalMIMEHeaderKey(field.Name),
			Value: field.Value,
		})
	}

	return added
}

// hasField reports whether headers has the field name under any spelling.
func hasField(headers Header, name string) bool {
	for key := range headers {
		if strings.EqualFold(key, name) {
			return true
		}
	}

	return false
}

// addedFieldsOrder returns an order that places unlisted added fields strictly
// after every listed and unlisted field. When headerOrder already lists every
// added field, it is returned unchanged.
func addedFieldsOrder(headerOrder []string, added []fingerprint.Field) []string {
	listed := make(map[string]bool, len(headerOrder)+len(added))
	hasUnlistedSlot := false
	for _, name := range headerOrder {
		if name == fingerprint.UnlistedHeaderOrder {
			hasUnlistedSlot = true

			continue
		}

		listed[strings.ToLower(name)] = true
	}

	var last []string
	for _, field := range added {
		key := strings.ToLower(field.Name)
		if listed[key] {
			continue
		}

		listed[key] = true
		last = append(last, field.Name)
	}

	if len(last) == 0 {
		return headerOrder
	}

	extra := len(last)
	if !hasUnlistedSlot {
		extra++
	}

	order := make([]string, 0, len(headerOrder)+extra)
	order = append(order, headerOrder...)
	if !hasUnlistedSlot {
		order = append(order, fingerprint.UnlistedHeaderOrder)
	}

	return append(order, last...)
}
