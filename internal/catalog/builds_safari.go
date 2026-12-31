package catalog

// safariMaintenanceBuilds returns iPhone Safari maintenance releases that
// Apple shipped without standalone Safari release notes pages, so
// syncprofiles cannot import them into builds_gen.go.
func safariMaintenanceBuilds() []build {
	return []build{
		{
			browser:  Safari,
			platform: IOS,
			version:  "18.7",
			released: "2025-09-15",
		},
		{
			browser:  Safari,
			platform: IOS,
			version:  "26.7",
			released: "2026-09-14",
		},
	}
}
