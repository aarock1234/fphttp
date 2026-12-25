package fingerprint

import (
	"errors"
	"fmt"
	"net/textproto"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// UnlistedHeaderOrder marks the position where header fields not named in a
// HeaderOrder list are placed (in lexical order). When omitted from a
// HeaderOrder list, unlisted fields follow every listed field.
const UnlistedHeaderOrder = "*"

// requestPseudoHeaders are the four pseudo-header fields of an ordinary
// HTTP/2 request.
var requestPseudoHeaders = []string{
	":method",
	":authority",
	":scheme",
	":path",
}

// HeaderOrderIndex maps lowercase header field names to their 1-based rank in
// a HeaderOrder slice, together with the rank assigned to fields the order
// does not list.
type HeaderOrderIndex struct {
	ranks    map[string]int
	unlisted int
}

// IndexHeaderOrder builds a rank index for order. Names match fields ignoring
// case and duplicate entries keep their first position. When order contains
// UnlistedHeaderOrder, unlisted fields take that slot's rank; otherwise they
// rank after every listed field.
func IndexHeaderOrder(order []string) HeaderOrderIndex {
	ranks := make(map[string]int, len(order))
	unlisted := len(order) + 1

	for index, name := range order {
		if name == UnlistedHeaderOrder {
			if unlisted == len(order)+1 {
				unlisted = index + 1
			}

			continue
		}

		key := strings.ToLower(name)
		if _, listed := ranks[key]; !listed {
			ranks[key] = index + 1
		}
	}

	return HeaderOrderIndex{
		ranks:    ranks,
		unlisted: unlisted,
	}
}

// Rank returns the 1-based position of name (matched ignoring case), or the
// unlisted slot rank when order does not list name.
func (idx HeaderOrderIndex) Rank(name string) int {
	if rank, listed := idx.ranks[strings.ToLower(name)]; listed {
		return rank
	}

	return idx.unlisted
}

// ValidateHeaderOrder checks a header order list named field, such as
// "Profile.HeaderOrder". Names may use any case because ordering matches
// fields ignoring case, so two names that differ only in case are
// duplicates. UnlistedHeaderOrder may appear at most once to place unlisted
// fields before the tail of the list.
func ValidateHeaderOrder(field string, order []string) error {
	if len(order) == 0 {
		return nil
	}

	var problems []error
	seen := make(map[string]bool, len(order))

	for _, name := range order {
		if name == UnlistedHeaderOrder {
			if seen[UnlistedHeaderOrder] {
				problems = append(problems, fmt.Errorf("fphttp: %s lists %q more than once", field, UnlistedHeaderOrder))
			}

			seen[UnlistedHeaderOrder] = true

			continue
		}

		if !httpguts.ValidHeaderFieldName(name) {
			problems = append(problems, fmt.Errorf("fphttp: %s contains invalid field name %q", field, name))

			continue
		}

		key := textproto.CanonicalMIMEHeaderKey(name)
		if seen[key] {
			problems = append(problems, fmt.Errorf("fphttp: %s lists %q more than once", field, key))
		}

		seen[key] = true
	}

	return errors.Join(problems...)
}

// ValidatePseudoHeaderOrder checks a pseudo-header order list named field.
// A non-empty order lists all four request pseudo-headers exactly once; an
// empty order selects the standard Go order.
func ValidatePseudoHeaderOrder(field string, order []string) error {
	if len(order) == 0 {
		return nil
	}

	var problems []error
	seen := make(map[string]bool, len(requestPseudoHeaders))

	for _, name := range order {
		switch {
		case !slices.Contains(requestPseudoHeaders, name):
			problems = append(problems, fmt.Errorf("fphttp: %s contains invalid pseudo-header %q", field, name))

		case seen[name]:
			problems = append(problems, fmt.Errorf("fphttp: %s lists %q more than once", field, name))
		}

		seen[name] = true
	}

	for _, name := range requestPseudoHeaders {
		if !seen[name] {
			problems = append(problems, fmt.Errorf("fphttp: %s is missing pseudo-header %q", field, name))
		}
	}

	return errors.Join(problems...)
}

// ResolveOrder returns the field order of one request: request when it is
// non-nil, even when empty, and otherwise fallback. It returns nil when the
// chosen order is empty, so an empty order from either source selects Go's
// order and writers only need to test for nil.
func ResolveOrder(request, fallback []string) []string {
	order := fallback
	if request != nil {
		order = request
	}

	if len(order) == 0 {
		return nil
	}

	return order
}
