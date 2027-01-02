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
