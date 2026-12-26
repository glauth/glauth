package handler

import (
	"net"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

// An account disabled while its connection is open must lose search access,
// whichever backend reports it (GHSA-2xm6-24cj-jh9x).
func TestDisabledUserCannotSearchOnOpenConnection(t *testing.T) {
	for _, tc := range []struct {
		disabled bool
		want     ldap.LDAPResultCode
	}{
		{false, ldap.LDAPResultSuccess},
		{true, ldap.LDAPResultInvalidCredentials},
	} {
		h := &bindTestHandler{
			backend: config.Backend{BaseDN: "dc=glauth,dc=com", NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}},
			user: config.User{
				Name:         "alice",
				Disabled:     tc.disabled,
				Capabilities: []config.Capability{{Action: "search", Object: "*"}},
			},
			log: zerolog.Nop(),
		}
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()

		result, _ := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("search-test")).Search(
			t.Context(), h, "cn=alice,dc=glauth,dc=com",
			ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Scope: ldap.ScopeWholeSubtree, Filter: "(objectClass=posixAccount)"}, conn)
		if result.ResultCode != tc.want {
			t.Errorf("disabled=%v: search = %d, want %d", tc.disabled, result.ResultCode, tc.want)
		}
	}
}
