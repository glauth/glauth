package toml

import (
	"testing"

	"github.com/glauth/glauth/v2/pkg/config"
)

// A misplaced requirelocalrecord has to be an error: an administrator would
// otherwise believe in a protection that is not there.
func TestValidateConfigRequireLocalRecord(t *testing.T) {
	proxy := config.Backend{Datastore: "ldap"}
	strictProxy := config.Backend{Datastore: "ldap", RequireLocalRecord: true}
	records := config.Backend{Datastore: "config"}
	strictRecords := config.Backend{Datastore: "config", RequireLocalRecord: true}

	ownCloud := config.Backend{Datastore: "owncloud"}

	for name, tc := range map[string]struct {
		backends []config.Backend
		wantErr  bool
	}{
		"unset":                                   {[]config.Backend{proxy, records}, false},
		"on the proxy":                            {[]config.Backend{strictProxy, records}, false},
		"on the backend with records":             {[]config.Backend{proxy, strictRecords}, true},
		"on a proxy that is not first":            {[]config.Backend{records, strictProxy}, true},
		"without any other backend":               {[]config.Backend{strictProxy}, true},
		"with only backends that hold no records": {[]config.Backend{strictProxy, proxy, ownCloud}, true},
		"with records in the last of several":     {[]config.Backend{strictProxy, ownCloud, records}, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Backends: tc.backends}
			cfg.LDAP.Enabled = true
			cfg.LDAP.Listen = "127.0.0.1:3893"
			if _, err := validateConfig(cfg); (err != nil) != tc.wantErr {
				t.Errorf("validateConfig error = %v, want error: %v", err, tc.wantErr)
			}
		})
	}
}
