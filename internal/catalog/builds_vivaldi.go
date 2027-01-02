package catalog

// vivaldiRelease pairs a Vivaldi desktop release line with the Chromium
// Extended Stable build it shipped on Windows and macOS.
type vivaldiRelease struct {
	version  string
	engine   string
	released string
}

// vivaldiReleases lists cataloged Vivaldi desktop release lines on Windows
// and macOS and their paired Chromium Extended Stable builds. Keeping these
// outside builds_gen.go preserves them when syncprofiles regenerates the
// feed-backed table.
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

// vivaldiBuilds expands vivaldiReleases into catalog build rows for Vivaldi
// on Windows and macOS.
func vivaldiBuilds() []build {
	platforms := [...]Platform{
		Windows,
		Mac,
	}

	rows := make([]build, 0, len(platforms)*len(vivaldiReleases))

	for _, platform := range platforms {
		for _, release := range vivaldiReleases {
			rows = append(rows, build{
				browser:  Vivaldi,
				platform: platform,
				version:  release.version,
				engine:   release.engine,
				released: release.released,
			})
		}
	}

	return rows
}
