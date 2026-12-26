package main

import (
	"expvar"
	"os"
	"strings"
	"testing"
)

// expvar publishes os.Args on the unauthenticated /debug/vars endpoint, so no
// argument may remain there once parsed (GHSA-c2gp-cp66-qxvr).
func TestParseArgsHidesCommandLineFromExpvar(t *testing.T) {
	oldOSArgs, oldArgs := os.Args, args
	t.Cleanup(func() { os.Args, args = oldOSArgs, oldArgs })

	os.Args = []string{"glauth", "-c", "s3://bucket/glauth.cfg", "-K", "key-id-marker", "-S", "secret-marker"}
	if err := parseArgs(); err != nil {
		t.Fatal(err)
	}

	if published := expvar.Get("cmdline").String(); strings.Contains(published, "marker") {
		t.Errorf("expvar still publishes the credentials: %s", published)
	}
	if args["-K"] != "key-id-marker" || args["-S"] != "secret-marker" {
		t.Errorf("parsed credentials were lost: -K=%v -S=%v", args["-K"], args["-S"])
	}
}
