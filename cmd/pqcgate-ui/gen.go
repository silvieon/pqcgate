package main

// Windows resources (manifest, icon, version info) as .syso files, which the
// linker picks up for GOOS=windows. Generated, not committed; the release
// build runs this with the release version.
//go:generate go run ../../internal/tools/winres -out .
