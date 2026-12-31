package catalog

const (
	// diaMinChromiumMajor and diaMaxChromiumMajor bound the macOS Chromium
	// majors cataloged for Dia (June 2025 public release line through Dia
	// 1.63.0 on Chromium 159.0.8154.113).
	diaMinChromiumMajor = 137
	diaMaxChromiumMajor = 159

	// arcMinChromiumMajor and arcMaxChromiumMajor bound the macOS Chromium
	// majors cataloged for Arc (from the catalog's earliest macOS Chrome
	// build through Arc 1.178.2 on Chromium 159.0.8154.113 before sunset).
	arcMinChromiumMajor = 109
	arcMaxChromiumMajor = 159
)

// vivaldiRelease pairs a Vivaldi desktop release line with the Chromium
// Extended Stable build it shipped on macOS.
type vivaldiRelease struct {
	version  string
	engine   string
	released string
}

// vivaldiReleases lists cataloged Vivaldi desktop release lines on macOS and
// their paired Chromium Extended Stable builds. Keeping these outside
// builds_gen.go preserves them when syncprofiles regenerates the feed-backed
// table.
var vivaldiReleases = []vivaldiRelease{
	{
		version:  "7.6",
		engine:   "140.0.7339.242",
		released: "2025-10-08",
	},
	{
		version:  "7.7",
		engine:   "142.0.7444.267",
		released: "2026-01-07",
	},
	{
		version:  "7.8",
		engine:   "144.0.7559.246",
		released: "2026-03-13",
	},
	{
		version:  "7.9",
		engine:   "146.0.7680.226",
		released: "2026-05-08",
	},
	{
		version:  "8.0",
		engine:   "148.0.7778.289",
		released: "2026-07-03",
	},
	{
		version:  "8.1",
		engine:   "150.0.7871.253",
		released: "2026-08-27",
	},
	{
		version:  "8.2",
		engine:   "152.0.7977.170",
		released: "2026-10-23",
	},
	{
		version:  "8.3",
		engine:   "156.0.8078.164",
		released: "2026-12-30",
	},
}

// diaBuilds derives macOS Dia build rows from the cataloged macOS Chrome
// builds. Dia exposes only its Chromium version on the wire.
func diaBuilds() []build {
	return derivedMacChromeBuilds(Dia, diaMinChromiumMajor, diaMaxChromiumMajor)
}

// arcBuilds derives macOS Arc build rows from the cataloged macOS Chrome
// builds. Arc exposes only its Chromium version on the wire.
func arcBuilds() []build {
	return derivedMacChromeBuilds(Arc, arcMinChromiumMajor, arcMaxChromiumMajor)
}

// derivedMacChromeBuilds copies cataloged macOS Chrome builds whose major
// falls in [minMajor, maxMajor] for browser.
func derivedMacChromeBuilds(browser Browser, minMajor, maxMajor int) []build {
	var rows []build

	for _, row := range builds {
		if row.browser != Chrome || row.platform != Mac {
			continue
		}

		parts, ok := parseVersionParts(row.version)
		if !ok || parts.major() < minMajor || parts.major() > maxMajor {
			continue
		}

		rows = append(rows, build{
			browser:  browser,
			platform: Mac,
			version:  row.version,
			engine:   row.engine,
			released: row.released,
		})
	}

	return rows
}

// vivaldiBuilds expands vivaldiReleases into catalog build rows for Vivaldi
// on macOS.
func vivaldiBuilds() []build {
	rows := make([]build, 0, len(vivaldiReleases))

	for _, release := range vivaldiReleases {
		rows = append(rows, build{
			browser:  Vivaldi,
			platform: Mac,
			version:  release.version,
			engine:   release.engine,
			released: release.released,
		})
	}

	return rows
}
