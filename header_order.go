package http

import (
	"cmp"
	"io"
	"slices"

	"github.com/aarock1234/fphttp/v2/httptrace"
	"github.com/aarock1234/fphttp/v2/internal/fingerprint"
)

// HeaderOrderUnlisted may appear once in a Profile or Request HeaderOrder to
// place fields not named in the list (in lexical order) at that position
// instead of after every listed field.
const HeaderOrderUnlisted = fingerprint.UnlistedHeaderOrder

// writeSubsetOrdered writes the fields according to order, placing unlisted
// fields in lexical order at HeaderOrderUnlisted (or at the end when omitted).
// Values keep their order within each field.
func (h Header) writeSubsetOrdered(w io.Writer, exclude map[string]bool, order []string, trace *httptrace.ClientTrace) error {
	return h.writeSubsetOrderedCase(w, exclude, order, trace, nil)
}

// writeSubsetOrderedCase is writeSubsetOrdered with HTTP/1.1 spellings from
// names. Order entries match keys ignoring case.
func (h Header) writeSubsetOrderedCase(w io.Writer, exclude map[string]bool, order []string, trace *httptrace.ClientTrace, names map[string]string) error {
	kvs, sorter := h.sortedKeyValues(exclude)
	defer headerSorterPool.Put(sorter)

	index := fingerprint.IndexHeaderOrder(order)
	slices.SortStableFunc(kvs, func(a, b keyValues) int {
		return cmp.Compare(index.Rank(a.key), index.Rank(b.key))
	})

	return writeHeaderKeyValuesCase(w, kvs, trace, names)
}
