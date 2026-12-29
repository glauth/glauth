package handler

import (
	"net"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

// A search that starts at a user or a group must find the same entries as one
// that starts at the top, whatever object classes the filter names and however
// the names are capitalized in the configuration.
func TestSearchBelowUserOrGroup(t *testing.T) {
	const (
		alice  = "cn=alice,ou=staff,ou=users,dc=glauth,dc=com"
		staff  = "ou=staff,ou=users,dc=glauth,dc=com"
		bob    = "cn=Bob,ou=Admins,ou=users,dc=glauth,dc=com"
		admins = "ou=Admins,ou=users,dc=glauth,dc=com"
	)

	for _, tc := range []struct {
		name   string
		baseDN string
		filter string
		want   []string
	}{
		{"user, posixAccount last", alice, "(|(objectClass=inetOrgPerson)(objectClass=posixAccount))", []string{alice}},
		{"user, posixAccount first", alice, "(|(objectClass=posixAccount)(objectClass=inetOrgPerson))", []string{alice}},
		{"user, not a group", alice, "(&(cn=alice)(!(objectClass=posixGroup)))", []string{alice}},
		{"user, other class", alice, "(objectClass=inetOrgPerson)", nil},
		{"short group DN", "ou=staff,dc=glauth,dc=com", "(&(|(objectClass=posixAccount)(objectClass=inetOrgPerson))(cn=alice))", []string{"cn=alice,ou=staff,dc=glauth,dc=com"}},
		{"group, by class", staff, "(objectClass=posixGroup)", []string{staff}},
		{"group, by member", staff, "(&(objectClass=posixGroup)(memberUid=alice))", []string{staff}},
		{"group, everything", staff, "(objectClass=*)", []string{staff, alice}},
		{"group, not a group", staff, "(!(objectClass=posixGroup))", []string{alice}},
		{"group below ou=groups", "ou=staff,ou=groups,dc=glauth,dc=com", "(objectClass=groupOfUniqueNames)", []string{"ou=staff,ou=groups,dc=glauth,dc=com"}},
		{"user with capital letters", bob, "(objectClass=*)", []string{bob}},
		{"group with capital letters", admins, "(objectClass=*)", []string{admins, bob}},
		{"group with capital letters, short DN", "ou=Admins,dc=glauth,dc=com", "(cn=bob)", []string{"cn=Bob,ou=Admins,dc=glauth,dc=com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := searchTestDirectory(t, "dc=glauth,dc=com", "*", tc.baseDN, tc.filter)
			if result.ResultCode != ldap.LDAPResultSuccess {
				t.Fatalf("search = %d, want success", result.ResultCode)
			}
			if got := matchingDNs(t, result.Entries, tc.filter); !slices.Equal(got, tc.want) {
				t.Errorf("search found %q, want %q", got, tc.want)
			}
		})
	}
}

// The base DN and the capabilities may hold capital letters as well.
func TestSearchBaseDNWithCapitalLetters(t *testing.T) {
	const baseDN = "DC=Example,DC=com"
	const staff = "ou=staff,ou=users," + baseDN

	for _, tc := range []struct {
		capability string
		want       ldap.LDAPResultCode
	}{
		{"*", ldap.LDAPResultSuccess},
		{staff, ldap.LDAPResultSuccess},
		{"ou=Admins,ou=users," + baseDN, ldap.LDAPResultInsufficientAccessRights},
	} {
		result := searchTestDirectory(t, baseDN, tc.capability, staff, "(cn=alice)")
		if result.ResultCode != tc.want {
			t.Errorf("capability %q: search = %d, want %d", tc.capability, result.ResultCode, tc.want)
		}
		if tc.want != ldap.LDAPResultSuccess {
			continue
		}
		if got, want := matchingDNs(t, result.Entries, "(cn=alice)"), []string{"cn=alice," + staff}; !slices.Equal(got, want) {
			t.Errorf("capability %q: search found %q, want %q", tc.capability, got, want)
		}
	}
}

func searchTestDirectory(t *testing.T, baseDN, capability, searchBaseDN, filter string) ldap.ServerSearchResult {
	t.Helper()
	logger := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("search-test")
	h := NewConfigHandler(
		Backend(config.Backend{BaseDN: baseDN, NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}),
		Logger(&logger),
		Config(&config.Config{
			Users: []config.User{
				{Name: "alice", UIDNumber: 5001, PrimaryGroup: 5501, Capabilities: []config.Capability{{Action: "search", Object: capability}}},
				{Name: "Bob", UIDNumber: 5002, PrimaryGroup: 5502},
			},
			Groups: []config.Group{{Name: "staff", GIDNumber: 5501}, {Name: "Admins", GIDNumber: 5502}},
		}),
		LDAPHelper(NewLDAPOpsHelper(tracer)),
		Monitor(ownCloudTestMonitor{}),
		Tracer(tracer),
	)
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	result, _ := h.Search("cn=alice,"+baseDN, ldap.SearchRequest{BaseDN: searchBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: filter}, conn)
	return result
}

// matchingDNs applies the filter like the LDAP library does before it answers.
func matchingDNs(t *testing.T, entries []*ldap.Entry, filter string) []string {
	t.Helper()
	compiled, err := ldap.CompileFilter(filter)
	if err != nil {
		t.Fatal(err)
	}
	var dns []string
	for _, entry := range entries {
		if ok, _ := ldap.ServerApplyFilter(compiled, entry); ok {
			dns = append(dns, entry.DN)
		}
	}
	return dns
}
