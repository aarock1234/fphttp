package catalog

import (
	"cmp"
	"strings"
)

const (
	// maxVersionParts is the most dotted components any cataloged browser
	// uses, as in Chrome's "152.0.7977.85".
	maxVersionParts = 4

	// maxComponentDigits keeps a component well inside int range.
	maxComponentDigits = 9

	// saturatedComponent stands in for a component with more than
	// maxComponentDigits digits. It is above every cataloged component, so
	// such a version still sorts as newer than every release.
	saturatedComponent = 1_000_000_000

	// braveProductMajor is the first component of every Brave release.
	braveProductMajor = 1

	// vivaldiChromiumMajorFloor separates Chromium major requests (such as
	// "156") from Vivaldi's own version numbers (such as "8.3").
	vivaldiChromiumMajorFloor = 100

	// safariPointPatch18Major and safariPointPatch18Minor identify the
	// earliest Safari 18 minor line where Apple emits a three-part
	// Version/X.Y.Z alongside a frozen CPU iPhone OS 18_7 clause.
	safariPointPatch18Major = 18
	safariPointPatch18Minor = 7
)

// line identifies a release line: the version prefix whose builds share one
// wire. Chrome, Edge, Opera, Opera GX, Dia, Arc, Firefox, and Firefox ESR
// lines are majors ("152", minor zero); Brave, Vivaldi, and Safari lines
// have two components ("1.90", "8.3", "26.0").
type line struct {
	major int
	minor int
}

// compare orders lines by major, then minor.
func (l line) compare(other line) int {
	if order := cmp.Compare(l.major, other.major); order != 0 {
		return order
	}

	return cmp.Compare(l.minor, other.minor)
}

// versionParts holds the numeric components of a dotted version without
// allocating.
type versionParts struct {
	values [maxVersionParts]int
	count  int
}

// major returns the first component.
func (p versionParts) major() int {
	return p.values[0]
}

// compare orders versions component by component; a version that runs out
// of components first sorts lower.
func (p versionParts) compare(other versionParts) int {
	for i := range min(p.count, other.count) {
		if order := cmp.Compare(p.values[i], other.values[i]); order != 0 {
			return order
		}
	}

	return cmp.Compare(p.count, other.count)
}

// parseVersionParts parses a dotted decimal version such as
// "152.0.7977.85". It rejects empty components, signs, leading zeros, and
// more than four components.
func parseVersionParts(version string) (versionParts, bool) {
	var parts versionParts

	rest := version
	for {
		if parts.count == maxVersionParts {
			return versionParts{}, false
		}

		component, remainder, more := strings.Cut(rest, ".")

		value, ok := parseVersionComponent(component)
		if !ok {
			return versionParts{}, false
		}

		parts.values[parts.count] = value
		parts.count++

		if !more {
			return parts, true
		}

		rest = remainder
	}
}

// parseVersionComponent parses one decimal component of a version. A
// component longer than maxComponentDigits is well formed but saturates at
// saturatedComponent, so it compares as newer than every release instead
// of overflowing.
func parseVersionComponent(component string) (int, bool) {
	if component == "" {
		return 0, false
	}

	if len(component) > 1 && component[0] == '0' {
		return 0, false
	}

	value := 0
	for i := range len(component) {
		digit := component[i]
		if digit < '0' || digit > '9' {
			return 0, false
		}

		if i < maxComponentDigits {
			value = value*10 + int(digit-'0')
		}
	}

	if len(component) > maxComponentDigits {
		return saturatedComponent, true
	}

	return value, true
}

// releaseLine returns the release line of a cataloged build version.
func releaseLine(browser Browser, version string) (line, bool) {
	parts, ok := parseVersionParts(version)
	if !ok {
		return line{}, false
	}

	switch browser {
	case Brave, Vivaldi, Safari:
		if parts.count < 2 {
			return line{}, false
		}

		return line{
			major: parts.values[0],
			minor: parts.values[1],
		}, true

	default:
		return line{major: parts.major()}, true
	}
}

// versionRequest is a parsed Lookup version argument.
type versionRequest struct {
	// release is the requested release line.
	release line

	// anyMinor matches the newest line whose major is release.major, as
	// for the Safari version "26".
	anyMinor bool

	// engineMajor is a Chromium major requested for Brave or Vivaldi, such
	// as "148" or "156". It is zero when release names a product line
	// instead.
	engineMajor int

	// build is a Chrome, Edge, Opera, Opera GX, Dia, Arc, or Safari point
	// patch build to report verbatim. It is empty for every other request,
	// including full builds of Brave, Vivaldi, Firefox, and Firefox ESR,
	// which select their line's newest cataloged build.
	build string
}

// parseVersionRequest parses the version forms Lookup accepts for browser.
// It reports false for malformed versions.
func parseVersionRequest(browser Browser, version string) (versionRequest, bool) {
	parts, ok := parseVersionParts(version)
	if !ok {
		return versionRequest{}, false
	}

	switch browser {
	case Chrome, Edge, Opera, OperaGX, Dia, Arc:
		return chromiumVersionRequest(parts, version)
	case Brave:
		return braveVersionRequest(parts)
	case Vivaldi:
		return vivaldiVersionRequest(parts)
	case Firefox, FirefoxESR:
		return firefoxVersionRequest(parts)
	case Safari:
		return safariVersionRequest(parts, version)
	default:
		return versionRequest{}, false
	}
}

// chromiumVersionRequest accepts a major ("152") or a full four-part build
// ("152.0.7977.85").
func chromiumVersionRequest(parts versionParts, version string) (versionRequest, bool) {
	release := line{major: parts.major()}

	switch parts.count {
	case 1:
		return versionRequest{release: release}, true

	case 4:
		return versionRequest{
			release: release,
			build:   version,
		}, true

	default:
		return versionRequest{}, false
	}
}

// braveVersionRequest accepts a Brave line ("1.90"), any build of a line
// ("1.90.128"), or the Chromium major a Brave line is built on ("148"). A
// build selects its line, so "1.90.5" resolves like "1.90".
func braveVersionRequest(parts versionParts) (versionRequest, bool) {
	if parts.major() != braveProductMajor {
		if parts.count != 1 {
			return versionRequest{}, false
		}

		return versionRequest{engineMajor: parts.major()}, true
	}

	switch parts.count {
	case 2, 3:
		return versionRequest{
			release: line{
				major: braveProductMajor,
				minor: parts.values[1],
			},
		}, true

	default:
		return versionRequest{}, false
	}
}

// vivaldiVersionRequest accepts a Vivaldi major ("8"), a Vivaldi line
// ("8.3"), a full Vivaldi build ("8.3.4191.69"), or the Chromium major or
// build a Vivaldi line is built on ("156", "156.0.8078.164").
func vivaldiVersionRequest(parts versionParts) (versionRequest, bool) {
	if parts.major() >= vivaldiChromiumMajorFloor {
		switch parts.count {
		case 1, 4:
			return versionRequest{
				engineMajor: parts.major(),
			}, true
		default:
			return versionRequest{}, false
		}
	}

	switch parts.count {
	case 1:
		return versionRequest{
			release: line{
				major: parts.major(),
			},
			anyMinor: true,
		}, true

	case 2, 4:
		return versionRequest{
			release: line{
				major: parts.values[0],
				minor: parts.values[1],
			},
		}, true

	default:
		return versionRequest{}, false
	}
}

// firefoxVersionRequest accepts a major ("150") or any build of up to three
// parts ("150.0", "150.0.3", "128.14.0"). A build selects its major, so
// "128.0" resolves like "128".
func firefoxVersionRequest(parts versionParts) (versionRequest, bool) {
	switch parts.count {
	case 1, 2, 3:
		return versionRequest{
			release: line{major: parts.major()},
		}, true

	default:
		return versionRequest{}, false
	}
}

// safariVersionRequest accepts a major ("27"), which selects the newest
// supported release of that major, a minor line ("27.0"), or a security
// point patch on a line where Safari emits three-part Version/X.Y.Z
// ("18.7.5", "26.6.2", "27.0.1"). Earlier iOS 18.4 to 18.6 point updates
// kept a two-part Version/18.x and varied the OS clause instead, so
// three-part versions are rejected on those lines. A zero patch component
// ("26.0.0") is also rejected because Apple does not version Safari that
// way.
func safariVersionRequest(parts versionParts, version string) (versionRequest, bool) {
	switch parts.count {
	case 1:
		return versionRequest{
			release:  line{major: parts.major()},
			anyMinor: true,
		}, true

	case 2:
		return versionRequest{
			release: line{
				major: parts.values[0],
				minor: parts.values[1],
			},
		}, true

	case 3:
		release := line{
			major: parts.values[0],
			minor: parts.values[1],
		}
		if parts.values[2] == 0 || !safariAllowsPointPatch(release) {
			return versionRequest{}, false
		}

		return versionRequest{
			release: release,
			build:   version,
		}, true

	default:
		return versionRequest{}, false
	}
}

// safariAllowsPointPatch reports whether release emits a three-part
// Version/X.Y.Z alongside a frozen OS version in its User-Agent. macOS
// Safari 18.4–18.6 shipped no three-part point patches in the release feed
// and macOS has no 18.7 release to match, so accepting 18.7+ allows
// three-part 18.x versions only on iOS 18.7+.
func safariAllowsPointPatch(release line) bool {
	return release.major >= safariFrozenIOSMajor ||
		(release.major == safariPointPatch18Major && release.minor >= safariPointPatch18Minor)
}

// versionAtLeast reports whether a dotted version is at least minimum. A
// version with more components sorts higher, so "1.69.153" is at least
// "1.69". A malformed version is never at least anything.
func versionAtLeast(version, minimum string) bool {
	parts, ok := parseVersionParts(version)
	if !ok {
		return false
	}

	floor, ok := parseVersionParts(minimum)
	if !ok {
		return false
	}

	return parts.compare(floor) >= 0
}

// completeBuild reports whether version is a concrete four-part Chromium build
// (not a reduced placeholder such as "142.0.0.0"), for example
// "152.0.7977.85".
func completeBuild(version string) bool {
	parts, ok := parseVersionParts(version)

	return ok && parts.count == maxVersionParts &&
		(parts.values[1] != 0 || parts.values[2] != 0 || parts.values[3] != 0)
}
