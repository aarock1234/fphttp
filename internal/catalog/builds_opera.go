package catalog

// operaRelease pairs an Opera and Opera GX major version with the Chromium
// engine build it ships on Windows and macOS. Opera's major version trails
// its Chromium major by 17 (Opera 129 on Chromium 146 through Opera 142 on
// Chromium 159).
type operaRelease struct {
	major     int
	winEngine string
	macEngine string
}

// operaReleases lists the cataloged Opera and Opera GX majors and their
// paired Chromium builds. Keeping these outside builds_gen.go preserves
// them when syncprofiles regenerates the feed-backed table.
var operaReleases = []operaRelease{
	{
		major:     129,
		winEngine: "146.0.7680.180",
		macEngine: "146.0.7680.180",
	},
	{
		major:     130,
		winEngine: "147.0.7727.139",
		macEngine: "147.0.7727.139",
	},
	{
		major:     131,
		winEngine: "148.0.7778.218",
		macEngine: "148.0.7778.217",
	},
	{
		major:     132,
		winEngine: "149.0.7827.201",
		macEngine: "149.0.7827.201",
	},
	{
		major:     133,
		winEngine: "150.0.7871.189",
		macEngine: "150.0.7871.189",
	},
	{
		major:     134,
		winEngine: "151.0.7922.176",
		macEngine: "151.0.7922.176",
	},
	{
		major:     135,
		winEngine: "152.0.7977.85",
		macEngine: "152.0.7977.85",
	},
	{
		major:     136,
		winEngine: "153.0.8010.55",
		macEngine: "153.0.8010.55",
	},
	{
		major:     137,
		winEngine: "154.0.8037.100",
		macEngine: "154.0.8037.100",
	},
	{
		major:     138,
		winEngine: "155.0.8059.86",
		macEngine: "155.0.8059.86",
	},
	{
		major:     139,
		winEngine: "156.0.8078.82",
		macEngine: "156.0.8078.82",
	},
	{
		major:     140,
		winEngine: "157.0.8103.81",
		macEngine: "157.0.8103.81",
	},
	{
		major:     141,
		winEngine: "158.0.8127.110",
		macEngine: "158.0.8127.110",
	},
	{
		major:     142,
		winEngine: "159.0.8154.113",
		macEngine: "159.0.8154.113",
	},
}

// operaBuilds expands operaReleases into catalog build rows for Opera and
// Opera GX on Windows and macOS.
func operaBuilds() []build {
	browsers := [...]Browser{
		Opera,
		OperaGX,
	}

	rows := make([]build, 0, len(browsers)*2*len(operaReleases))

	for _, browser := range browsers {
		for _, release := range operaReleases {
			rows = append(rows, build{
				browser:  browser,
				platform: Windows,
				version:  reducedVersion(release.major),
				engine:   release.winEngine,
			})
		}

		for _, release := range operaReleases {
			rows = append(rows, build{
				browser:  browser,
				platform: Mac,
				version:  reducedVersion(release.major),
				engine:   release.macEngine,
			})
		}
	}

	return rows
}
