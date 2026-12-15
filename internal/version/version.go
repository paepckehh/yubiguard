// Package version holds the version string that is shown at start-up.
package version

// Version is the release tag. A release build overwrites it with -ldflags -X. A
// build without it, like go run paepcke.de/yubiguard/cmd/yubiguard@latest, shows
// this value, so it moves with every release tag.
var Version = "v0.2.18"
