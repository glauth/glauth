package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/GeertJohan/yubigo"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

// A Yubikey-only overlay record must not be treated as factorless just because
// it has no TOTP secret. With no verifier configured its factor cannot be
// satisfied, so the bind is refused rather than waived down to the password
// alone (GHSA-f72g-m968-87pr).
func TestCheckSecondFactor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		user   config.User
		pw     string
		wantOK bool
		wantPw string
	}{
		{"no factor configured is waived", config.User{}, "secret", true, "secret"},
		{"yubikey-only without a verifier is refused", config.User{Yubikey: "ccccccbtbhtb"}, "secret", false, "secret"},
		{"otp-only is not waived", config.User{OTPSecret: "JBSWY3DPEHPK3PXP"}, "pw", false, "pw"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, pw := checkSecondFactor(tc.user, tc.pw, nil)
			if ok != tc.wantOK || pw != tc.wantPw {
				t.Fatalf("checkSecondFactor = (%v, %q), want (%v, %q)", ok, pw, tc.wantOK, tc.wantPw)
			}
		})
	}
}

// The proxy has to accept a Yubikey code that the verification service accepts,
// and forward the password without it.
func TestProxyChecksYubikeyAndForwardsPassword(t *testing.T) {
	const (
		key      = "ccccccbtbhtb"
		otherKey = "ccccccbtbhtc"
	)
	good, bad := strings.Repeat("c", 32), strings.Repeat("d", 32)

	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otp, status := r.FormValue("otp"), "BAD_OTP"
		if strings.HasSuffix(otp, good) {
			status = "OK"
		}
		fmt.Fprintf(w, "otp=%s\r\nnonce=%s\r\nstatus=%s\r\n", otp, r.FormValue("nonce"), status)
	}))
	defer service.Close()
	yubiAuth, err := yubigo.NewYubiAuth("1", "")
	if err != nil {
		t.Fatal(err)
	}
	yubiAuth.UseHttps(false)
	yubiAuth.SetApiServerList(strings.TrimPrefix(service.URL, "http://"))

	for name, tc := range map[string]struct {
		password      string
		want          ldap.LDAPResultCode
		wantForwarded []string
	}{
		"valid code":                  {"secret" + key + good, ldap.LDAPResultSuccess, []string{"secret"}},
		"valid code, wrong password":  {"wrong" + key + good, ldap.LDAPResultInvalidCredentials, []string{"wrong"}},
		"code the service refuses":    {"secret" + key + bad, ldap.LDAPResultInvalidCredentials, nil},
		"valid code of another key":   {"secret" + otherKey + good, ldap.LDAPResultInvalidCredentials, nil},
		"password without a code":     {"secret", ldap.LDAPResultInvalidCredentials, nil},
		"valid code without password": {key + good, ldap.LDAPResultInvalidCredentials, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var forwarded []string
			bind := proxyTo(t, func(_, password string) ldap.LDAPResultCode {
				forwarded = append(forwarded, password)
				if password == "secret" {
					return ldap.LDAPResultSuccess
				}
				return ldap.LDAPResultInvalidCredentials
			}, []config.User{{Name: "alice", Yubikey: key}}, YubiAuth(yubiAuth))

			if got := bind("cn=alice,dc=glauth,dc=com", tc.password); got != tc.want {
				t.Errorf("bind = %d, want %d", got, tc.want)
			}
			if !slices.Equal(forwarded, tc.wantForwarded) {
				t.Errorf("upstream received %q, want %q", forwarded, tc.wantForwarded)
			}
		})
	}
}
