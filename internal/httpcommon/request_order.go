package httpcommon

import (
	"cmp"
	"slices"
	"strings"

	"github.com/aarock1234/fphttp/v2/internal/fingerprint"
)

type requestHeaderField struct {
	name  string
	value string
}

func orderRequestHeaders(enumerate func(func(string, string)), param EncodeHeadersParam) func(func(string, string)) {
	var pseudoHeaders, headers []requestHeaderField
	enumerate(func(name, value string) {
		field := requestHeaderField{
			name:  name,
			value: value,
		}
		if strings.HasPrefix(name, ":") {
			pseudoHeaders = append(pseudoHeaders, field)
		} else {
			headers = append(headers, field)
		}
	})

	if len(param.PseudoHeaderOrder) > 0 {
		pseudoIndex := fingerprint.IndexHeaderOrder(param.PseudoHeaderOrder)
		slices.SortStableFunc(pseudoHeaders, func(a, b requestHeaderField) int {
			return cmp.Compare(pseudoIndex.Rank(a.name), pseudoIndex.Rank(b.name))
		})
	}
	if len(param.HeaderOrder) > 0 {
		headerIndex := fingerprint.IndexHeaderOrder(param.HeaderOrder)
		slices.SortStableFunc(headers, func(a, b requestHeaderField) int {
			if result := cmp.Compare(headerIndex.Rank(a.name), headerIndex.Rank(b.name)); result != 0 {
				return result
			}

			return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
		})
	}

	return func(write func(string, string)) {
		for _, field := range pseudoHeaders {
			write(field.name, field.value)
		}
		for _, field := range headers {
			write(field.name, field.value)
		}
	}
}
