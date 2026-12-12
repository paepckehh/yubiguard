// Package version holds the version string that is shown at start-up.
package version

// Version is set at build time with -ldflags. Without it the build reports dev.
var Version = "dev"
