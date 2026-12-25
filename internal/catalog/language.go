package catalog

// Default Accept-Language values of an English (United States) browser.
const (
	// chromiumAcceptLanguage is Chromium's en-US default: en-US, then en at
	// q=0.9.
	chromiumAcceptLanguage = "en-US,en;q=0.9"

	// firefoxDesktopAcceptLanguage is desktop Firefox's en-US default before
	// 147. Its intl.accept_languages list "en-US, en" divided quality values
	// evenly, giving the second language q=0.5.
	firefoxDesktopAcceptLanguage = "en-US,en;q=0.5"

	// firefoxDesktopAcceptLanguage147 is desktop Firefox's en-US default
	// from 147 on (including ESR 153). rust_prepare_accept_languages in
	// netwerk/base/rust-helper/src/lib.rs switched to 0.1 decrements to
	// match Chromium, giving the second language q=0.9, confirmed in the
	// 2026-12-21 Firefox 161.0 Windows capture.
	firefoxDesktopAcceptLanguage147 = "en-US,en;q=0.9"

	// firefoxAcceptLanguage147Major is the first Firefox major whose
	// Accept-Language uses 0.1 quality decrements.
	firefoxAcceptLanguage147Major = 147

	// firefoxAndroidAcceptLanguage is Firefox for Android on a device whose
	// only locale is en-US. GeckoView replaces intl.accept_languages with the
	// device locales, joined without quality values.
	firefoxAndroidAcceptLanguage = "en-US"

	// safariAcceptLanguage is Safari on an English system, shared across
	// Safari 18, 26, and 27 on macOS and iPhone.
	safariAcceptLanguage = "en-US,en;q=0.9"
)

// AcceptLanguage returns the Accept-Language the release sends with an
// English (United States) locale. It is empty for an Entry that Lookup did
// not return.
func (e Entry) AcceptLanguage() string {
	switch e.Family {
	case FamilyChromium:
		return chromiumAcceptLanguage

	case FamilyFirefox:
		if e.Platform == Android {
			return firefoxAndroidAcceptLanguage
		}

		if e.Major() >= firefoxAcceptLanguage147Major {
			return firefoxDesktopAcceptLanguage147
		}

		return firefoxDesktopAcceptLanguage

	case FamilySafari:
		return safariAcceptLanguage

	default:
		return ""
	}
}
