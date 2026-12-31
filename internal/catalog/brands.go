package catalog

import (
	"strconv"
	"strings"
)

// Inputs of Chromium's GREASE brand (GetGreasedUserAgentBrandVersion) and
// brand permutation (ShuffleBrandList). The Chromium major seeds both, so
// every build of a major sends the same list. This GREASE is unrelated to
// TLS GREASE.
var (
	// greaseBrandCharacters fill the two gaps in "Not?A?Brand".
	greaseBrandCharacters = [...]string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}

	// greaseBrandVersions are the GREASE brand's possible major versions.
	greaseBrandVersions = [...]string{"8", "99", "24"}

	// brandOrders lists every order of the GREASE, Chromium, and product
	// brands. Each row holds the list position of those three brands in
	// turn.
	brandOrders = [...][3]int{
		{0, 1, 2},
		{0, 2, 1},
		{1, 0, 2},
		{1, 2, 0},
		{2, 0, 1},
		{2, 1, 0},
	}
)

// brand is one member of a client hint brand list.
type brand struct {
	name    string
	version string
}

// brands returns the Sec-CH-UA brand list: the GREASE brand and Chromium,
// plus the product brand for branded browsers, with their major versions.
// Dia and Arc build unbranded Chromium and emit only GREASE and Chromium.
func (e Entry) brands() string {
	major := e.chromiumMajor()

	if unbranded(e.Browser) {
		return serializeUnbranded(major, [2]brand{
			greaseBrand(major),
			{
				name:    "Chromium",
				version: strconv.Itoa(major),
			},
		})
	}

	return serializeBrands(major, [3]brand{
		greaseBrand(major),
		{
			name:    "Chromium",
			version: strconv.Itoa(major),
		},
		{
			name:    productBrandName(e.Browser),
			version: strconv.Itoa(e.productBrandMajor()),
		},
	})
}

// fullVersionList returns the Sec-CH-UA-Full-Version-List brand list with
// full versions. Brave zeroes all but the major of every brand. Dia and Arc
// emit only GREASE and Chromium with the full Chromium build. Vivaldi masks
// as Google Chrome and reports its Chromium build for both brands. Other
// Chromium-family browsers need both a concrete Chromium build and a concrete
// product build, so the list is "" when either is missing or a reduced
// placeholder (such as Edge, or Opera without a caller-supplied build).
func (e Entry) fullVersionList() string {
	major := e.chromiumMajor()

	grease := greaseBrand(major)
	grease.version += ".0.0.0"

	switch {
	case e.Browser == Brave:
		return serializeBrands(major, [3]brand{
			grease,
			{
				name:    "Chromium",
				version: reducedVersion(major),
			},
			{
				name:    productBrandName(e.Browser),
				version: reducedVersion(major),
			},
		})

	case unbranded(e.Browser):
		if !completeBuild(e.Engine) {
			return ""
		}

		return serializeUnbranded(major, [2]brand{
			grease,
			{
				name:    "Chromium",
				version: e.Engine,
			},
		})

	case e.Browser == Vivaldi:
		if !completeBuild(e.Engine) {
			return ""
		}

		return serializeBrands(major, [3]brand{
			grease,
			{
				name:    "Chromium",
				version: e.Engine,
			},
			{
				name:    productBrandName(e.Browser),
				version: e.Engine,
			},
		})
	}

	if !completeBuild(e.Engine) || !completeBuild(e.Version) {
		return ""
	}

	return serializeBrands(major, [3]brand{
		grease,
		{
			name:    "Chromium",
			version: e.Engine,
		},
		{
			name:    productBrandName(e.Browser),
			version: e.Version,
		},
	})
}

// greaseBrand returns the GREASE brand Chromium derives from seed.
func greaseBrand(seed int) brand {
	first := greaseBrandCharacters[seed%len(greaseBrandCharacters)]
	second := greaseBrandCharacters[(seed+1)%len(greaseBrandCharacters)]

	return brand{
		name:    "Not" + first + "A" + second + "Brand",
		version: greaseBrandVersions[seed%len(greaseBrandVersions)],
	}
}

// serializeBrands places the GREASE, Chromium, and product brands in the
// order seed selects and serializes them as a structured field list.
func serializeBrands(seed int, members [3]brand) string {
	order := brandOrders[seed%len(brandOrders)]

	var placed [3]string
	for i, member := range members {
		placed[order[i]] = sfString(member.name) + ";v=" + sfString(member.version)
	}

	return strings.Join(placed[:], ", ")
}

// serializeUnbranded places the GREASE and Chromium brands in Chromium's
// two-brand seeded order (GetRandomOrder(seed, 2u): {seed % 2, (seed+1) % 2})
// and serializes them as a structured field list.
func serializeUnbranded(seed int, members [2]brand) string {
	var placed [2]string
	placed[seed%2] = sfString(members[0].name) + ";v=" + sfString(members[0].version)
	placed[(seed+1)%2] = sfString(members[1].name) + ";v=" + sfString(members[1].version)

	return placed[0] + ", " + placed[1]
}

// unbranded reports whether browser ships with CHROMIUM_BRANDING and omits
// a third product brand from Sec-CH-UA.
func unbranded(browser Browser) bool {
	return browser == Dia || browser == Arc
}

// productBrandName returns the brand a Chromium-family browser reports for
// itself. Vivaldi masks as Google Chrome by default.
func productBrandName(browser Browser) string {
	switch browser {
	case Edge:
		return "Microsoft Edge"
	case Brave:
		return "Brave"
	case Opera:
		return "Opera"
	case OperaGX:
		return "Opera GX"
	default:
		return "Google Chrome"
	}
}

// productBrandMajor returns the major version of the product brand: Edge's,
// Opera's, and Opera GX's own major, and the Chromium major for Chrome and
// Brave.
func (e Entry) productBrandMajor() int {
	switch e.Browser {
	case Edge, Opera, OperaGX:
		return e.Major()
	default:
		return e.chromiumMajor()
	}
}
