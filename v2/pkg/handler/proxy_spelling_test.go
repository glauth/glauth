package handler

import (
	"testing"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

// The upstream here takes the right password for any spelling, as a directory
// server does for spellings it considers equal. Whether the local record is
// enforced is then entirely up to the proxy (GHSA-6mh5-4wwv-wqrx).
func acceptSecret(_, password string) ldap.LDAPResultCode {
	if password == "secret" {
		return ldap.LDAPResultSuccess
	}
	return ldap.LDAPResultInvalidCredentials
}

const testSuffix = ",ou=superheros,dc=glauth,dc=com"

func TestProxyEnforcesLocalRecordForEquivalentSpellings(t *testing.T) {
	bind := proxyTo(t, acceptSecret, []config.User{
		{Name: "otpuser", Mail: "otpuser@glauth.com", OTPSecret: "3hnvnk4ycv44glzigd6s25j4dougs3rk"},
		{Name: "otp user", OTPSecret: "3hnvnk4ycv44glzigd6s25j4dougs3rk"},
		{Name: "strasse", OTPSecret: "3hnvnk4ycv44glzigd6s25j4dougs3rk"},
		{Name: "gone", Disabled: true},
	})

	for name, bindDN := range map[string]string{
		"plain":                        "cn=otpuser" + testSuffix,
		"escaped trailing space":       `cn=otpuser\20` + testSuffix,
		"escaped leading space":        `cn=\20otpuser` + testSuffix,
		"backslash-space":              `cn=\ otpuser` + testSuffix,
		"unescaped leading space":      "cn= otpuser" + testSuffix,
		"unescaped trailing space":     "cn=otpuser " + testSuffix,
		"repeated inner space":         `cn=otp\20\20user` + testSuffix,
		"full-width letter":            "cn=\uff4ftpuser" + testSuffix,
		"long s":                       "cn=otpu\u017fer" + testSuffix,
		"zero-width space":             "cn=otp\u200buser" + testSuffix,
		"variation selector":           "cn=otpu\ufe0fser" + testSuffix,
		"combining grapheme joiner":    "cn=otpu\u034fser" + testSuffix,
		"sharp s":                      "cn=stra\u00dfe" + testSuffix,
		"capital sharp s":              "cn=STRA\u1e9eE" + testSuffix,
		"escaped uppercase":            `cn=\4ftpuser` + testSuffix,
		"quoted value":                 `cn="otpuser"` + testSuffix,
		"semicolon separator":          "cn=otpuser;ou=superheros,dc=glauth,dc=com",
		"attribute long name":          "commonName=otpuser" + testSuffix,
		"attribute OID":                "2.5.4.3=otpuser" + testSuffix,
		"attribute OID with prefix":    "OID.2.5.4.3=otpuser" + testSuffix,
		"unknown attribute OID":        "2.5.4.99=otpuser" + testSuffix,
		"attribute option":             "cn;lang-en=otpuser" + testSuffix,
		"hexstring after a space":      "cn= #0c076f747075736572" + testSuffix,
		"hexstring, long-form length":  "cn=#0c81076f747075736572" + testSuffix,
		"disabled, trailing space":     `cn=gone\20` + testSuffix,
		"address, trailing space":      "otpuser@glauth.com ",
		"address, full-width letter":   "\uff4ftpuser@glauth.com",
		"DOMAIN\\user, trailing space": `GLAUTH\otpuser `,
		"AD display name":              "Otp User Display",
		"AD display name with a comma": "User, Otp",
		"AD SID":                       "S-1-5-21-1-2-3-1104",
		"AD GUID":                      "{4fa050f0-f561-11cf-bdd9-00aa003a77b6}",
		"AD GUID in DN form":           "<GUID=4fa050f0f56111cfbdd900aa003a77b6>",
		"AD canonical name":            "glauth.com/Users/otpuser",
	} {
		t.Run(name, func(t *testing.T) {
			if got := bind(bindDN, "secret"); got != ldap.LDAPResultInvalidCredentials {
				t.Errorf("password-only bind as %q = %d, want InvalidCredentials", bindDN, got)
			}
		})
	}
}

// Users we hold no record for must still reach the upstream when their name is
// one we can look up.
func TestProxyStillWaivesForUsersWithoutLocalRecord(t *testing.T) {
	bind := proxyTo(t, acceptSecret, []config.User{{Name: "otpuser", OTPSecret: "3hnvnk4ycv44glzigd6s25j4dougs3rk"}})

	for _, bindDN := range []string{
		"",
		"cn=nobody" + testSuffix,
		"cn = nobody, ou=superheros, dc=glauth, dc=com",
		"cn=J\u00fcrgen M\u00fcller" + testSuffix,
		`cn=Doe\, John` + testSuffix,
		`cn=a\"b\;c` + testSuffix,
		"employeeNumber=1234" + testSuffix,
		"nobody@glauth.com",
		"j\u00fcrgen@glauth.com",
		`GLAUTH\nobody`,
	} {
		if got := bind(bindDN, "secret"); got != ldap.LDAPResultSuccess {
			t.Errorf("bind as %q = %d, want Success", bindDN, got)
		}
	}
}

// With no overlay there is nothing to bypass, so every spelling is the
// upstream's business.
func TestPureProxyForwardsEverySpelling(t *testing.T) {
	bind := proxyTo(t, acceptSecret, nil)

	for _, bindDN := range []string{"Otp User Display", `cn="otpuser"` + testSuffix, "2.5.4.99=otpuser" + testSuffix} {
		if got := bind(bindDN, "secret"); got != ldap.LDAPResultSuccess {
			t.Errorf("bind as %q = %d, want Success", bindDN, got)
		}
	}
}

// Active Directory accepts user@domain whatever the account's mail is, which we
// cannot link to a record. Requiring one is what closes that.
func TestProxyRequireLocalRecord(t *testing.T) {
	users := []config.User{
		{Name: "otpuser", Mail: "otpuser@glauth.com", OTPSecret: "3hnvnk4ycv44glzigd6s25j4dougs3rk"},
		{Name: "plain"},
	}
	lax := proxyTo(t, acceptSecret, users)
	strict := proxyTo(t, acceptSecret, users, func(o *Options) { o.Backend.RequireLocalRecord = true })

	for _, tc := range []struct {
		bindDN                string
		wantLax, wantRequired ldap.LDAPResultCode
	}{
		{"otpuser@corp.local", ldap.LDAPResultSuccess, ldap.LDAPResultInvalidCredentials},
		{"cn=nobody" + testSuffix, ldap.LDAPResultSuccess, ldap.LDAPResultInvalidCredentials},
		{"employeeNumber=1234" + testSuffix, ldap.LDAPResultSuccess, ldap.LDAPResultInvalidCredentials},
		{"cn=plain" + testSuffix, ldap.LDAPResultSuccess, ldap.LDAPResultSuccess},
		{"cn=otpuser" + testSuffix, ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInvalidCredentials},
		{"", ldap.LDAPResultSuccess, ldap.LDAPResultSuccess},
	} {
		if got := lax(tc.bindDN, "secret"); got != tc.wantLax {
			t.Errorf("default: bind as %q = %d, want %d", tc.bindDN, got, tc.wantLax)
		}
		if got := strict(tc.bindDN, "secret"); got != tc.wantRequired {
			t.Errorf("requirelocalrecord: bind as %q = %d, want %d", tc.bindDN, got, tc.wantRequired)
		}
	}
}
