package handler

import (
	"testing"

	"github.com/glauth/ldap"
)

// The upstream here accepts an empty password, as RFC 4513 lets it: that grants
// an anonymous session and says nothing about the named user
// (GHSA-668m-rr42-c47q).
func TestProxyRefusesNamedBindWithEmptyPassword(t *testing.T) {
	bind := proxyTo(t, func(_, password string) ldap.LDAPResultCode {
		if password == "" || password == "secret" {
			return ldap.LDAPResultSuccess
		}
		return ldap.LDAPResultInvalidCredentials
	}, nil)

	for _, tc := range []struct {
		name, bindDN, password string
		want                   ldap.LDAPResultCode
	}{
		{"named user, empty password", "cn=alice,dc=glauth,dc=com", "", ldap.LDAPResultUnwillingToPerform},
		{"named user, right password", "cn=alice,dc=glauth,dc=com", "secret", ldap.LDAPResultSuccess},
		{"named user, wrong password", "cn=alice,dc=glauth,dc=com", "wrong", ldap.LDAPResultInvalidCredentials},
		{"anonymous bind is still the upstream's decision", "", "", ldap.LDAPResultSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bind(tc.bindDN, tc.password); got != tc.want {
				t.Errorf("bind = %d, want %d", got, tc.want)
			}
		})
	}
}
