// Package version is the build's version. Release builds set Version with
//
//	-ldflags "-X github.com/THeuker/securetunnel/internal/version.Version=v0.1.0"
//
// Other builds report "dev" with the VCS revision Go recorded, if any.
package version

import (
	"runtime"
	"runtime/debug"
)

// Version is the release, or "dev".
var Version = "dev"

// Get returns Version, or for dev builds "dev-<revision>[-dirty]" when Go
// recorded the revision.
func Get() string {
	if Version != "dev" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Version
	}
	var rev, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev == "" {
		return Version
	}
	return Version + "-" + rev + dirty
}

// Full is Get with the Go version and platform, for "st version".
func Full() string {
	return "st " + Get() + " (" + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}
