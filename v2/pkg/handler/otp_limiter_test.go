package handler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

const limiterTestSecret = "3hnvnk4ycv44glzigd6s25j4dougs3rk"

// expectLimited fails to bind three times, which has to block a bind that would
// otherwise succeed.
func expectLimited(t *testing.T, bind func(password string) ldap.LDAPResultCode, wrong, right string) {
	t.Helper()
	if got := bind(right); got != ldap.LDAPResultSuccess {
		t.Fatalf("bind before any failure = %d, want Success", got)
	}
	for range 3 {
		if got := bind(wrong); got != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("failed bind = %d, want InvalidCredentials", got)
		}
	}
	if got := bind(right); got != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("bind after three failures = %d, want UnwillingToPerform", got)
	}
}

func currentCode(t *testing.T) string {
	t.Helper()
	code, err := totp.GenerateCode(limiterTestSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// Someone who knows the password must not get unlimited tries at the code
// (GHSA-v5mw-mwmj-5wgm).
func TestWrongOTPCountsAsFailedBind(t *testing.T) {
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
	h := limitedHandler()
	h.user.OTPSecret = limiterTestSecret

	expectLimited(t, func(password string) ldap.LDAPResultCode {
		code, _ := helper.Bind(t.Context(), h, "cn=alice,dc=glauth,dc=com", password, connFrom{ip: "10.0.0.1"})
		return code
	}, "secretabcdef", "secret"+currentCode(t))
}

func TestFailedCustomAuthCountsAsFailedBind(t *testing.T) {
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
	h := limitedHandler()
	h.user.PassAppCustom = func(_ *config.User, password string) error {
		if password != "secret" {
			return errors.New("wrong password")
		}
		return nil
	}

	expectLimited(t, func(password string) ldap.LDAPResultCode {
		code, _ := helper.Bind(t.Context(), h, "cn=alice,dc=glauth,dc=com", password, connFrom{ip: "10.0.0.1"})
		return code
	}, "wrong", "secret")
}

func TestProxyWrongOTPCountsAsFailedBind(t *testing.T) {
	bind := proxyTo(t, func(_, password string) ldap.LDAPResultCode {
		if password == "secret" {
			return ldap.LDAPResultSuccess
		}
		return ldap.LDAPResultInvalidCredentials
	}, []config.User{{Name: "alice", OTPSecret: limiterTestSecret}},
		Config(limitedHandler().GetCfg()),
		LDAPHelper(NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))))

	expectLimited(t, func(password string) ldap.LDAPResultCode {
		return bind("cn=alice,dc=glauth,dc=com", password)
	}, "secretabcdef", "secret"+currentCode(t))
}

// burst starts 40 wrong guesses and a right one so that all of them pass the
// first limiter check, by holding every user lookup until the last has begun.
// The right guess, "guess40", is held until the wrong ones have an answer.
type burst struct {
	begun            sync.WaitGroup
	once             [41]sync.Once
	wrongGo, rightGo chan struct{}
}

func newBurst() *burst {
	b := &burst{wrongGo: make(chan struct{}), rightGo: make(chan struct{})}
	b.begun.Add(len(b.once))
	return b
}

func (b *burst) find(user config.User) func(string, bool) (bool, config.User, error) {
	return func(name string, _ bool) (bool, config.User, error) {
		var i int
		if _, err := fmt.Sscanf(name, "guess%d", &i); err != nil {
			return false, config.User{}, nil
		}
		b.once[i].Do(b.begun.Done)
		if i == 40 {
			<-b.rightGo
		} else {
			<-b.wrongGo
		}
		return true, user, nil
	}
}

func (b *burst) expectRefused(t *testing.T, bind func(bindDN, password string) ldap.LDAPResultCode) {
	t.Helper()
	wrong, right := make(chan ldap.LDAPResultCode, 40), make(chan ldap.LDAPResultCode, 1)
	for i := range 40 {
		go func() { wrong <- bind(fmt.Sprintf("cn=guess%d,dc=glauth,dc=com", i), "secretabcdef") }()
	}
	password := "secret" + currentCode(t)
	go func() { right <- bind("cn=guess40,dc=glauth,dc=com", password) }()
	b.begun.Wait()

	close(b.wrongGo)
	told := 0
	for range 40 {
		if <-wrong == ldap.LDAPResultInvalidCredentials {
			told++
		}
	}
	if told != 3 {
		t.Errorf("%d parallel guesses were told that they were wrong, want 3", told)
	}
	close(b.rightGo)
	if got := <-right; got != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("right code in the same burst = %d, want UnwillingToPerform", got)
	}
}

type burstHandler struct {
	*bindTestHandler
	find func(string, bool) (bool, config.User, error)
}

func (h burstHandler) FindUser(_ context.Context, name string, byUPN bool) (bool, config.User, error) {
	return h.find(name, byUPN)
}

func TestParallelGuessesAreLimited(t *testing.T) {
	password := config.User{PassSHA256: sha256Password("secret"), OTPSecret: limiterTestSecret}
	appPassword := config.User{PassAppCustom: func(_ *config.User, password string) error {
		if password == "secretabcdef" {
			return errors.New("wrong password")
		}
		return nil
	}}
	for name, user := range map[string]config.User{"wrong code": password, "wrong app password": appPassword} {
		t.Run(name, func(t *testing.T) {
			helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
			b := newBurst()
			h := burstHandler{limitedHandler(), b.find(user)}
			b.expectRefused(t, func(bindDN, password string) ldap.LDAPResultCode {
				code, _ := helper.Bind(t.Context(), h, bindDN, password, connFrom{ip: "10.0.0.1"})
				return code
			})
		})
	}
}

func TestProxyParallelGuessesAreLimited(t *testing.T) {
	var upstreamBinds atomic.Int32
	b := newBurst()
	bind := proxyTo(t, func(_, _ string) ldap.LDAPResultCode {
		upstreamBinds.Add(1)
		return ldap.LDAPResultSuccess
	}, []config.User{},
		Handlers(wrap(finderFor(), fakeFinder{find: b.find(config.User{OTPSecret: limiterTestSecret})})),
		Config(limitedHandler().GetCfg()),
		LDAPHelper(NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))))

	b.expectRefused(t, bind)
	if n := upstreamBinds.Load(); n != 0 {
		t.Errorf("%d binds reached the upstream server, want 0", n)
	}
}

// Many valid binds at once from one address, such as an application server's,
// must not run into the limit.
func TestParallelValidBindsAreNotLimited(t *testing.T) {
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
	h := limitedHandler()
	codes := make(chan ldap.LDAPResultCode, 50)
	for range 50 {
		go func() {
			code, _ := helper.Bind(t.Context(), h, "cn=alice,dc=glauth,dc=com", "secret", connFrom{ip: "10.0.0.1"})
			codes <- code
		}()
	}
	for range 50 {
		if got := <-codes; got != ldap.LDAPResultSuccess {
			t.Fatalf("valid bind = %d, want Success", got)
		}
	}
}
