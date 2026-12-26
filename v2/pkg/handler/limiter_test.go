package handler

import (
	"fmt"
	"net"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

// connFrom is a connection of which only the source address matters.
type connFrom struct {
	net.Conn
	ip string
}

func (c connFrom) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 1234}
}

func limitedHandler() *bindTestHandler {
	h := &bindTestHandler{
		backend: config.Backend{BaseDN: "dc=glauth,dc=com", NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}},
		user:    config.User{Name: "alice", PassSHA256: sha256Password("secret")},
		log:     zerolog.Nop(),
	}
	h.cfg.Behaviors.LimitFailedBinds = true
	h.cfg.Behaviors.NumberOfFailedBinds = 3
	h.cfg.Behaviors.PeriodOfFailedBinds = 10
	h.cfg.Behaviors.BlockFailedBindsFor = 60
	h.cfg.Behaviors.PruneSourceTableEvery = 600
	h.cfg.Behaviors.PruneSourcesOlderThan = 600
	return h
}

// Before the limiter was locked this ended the whole test process with
// "fatal error: concurrent map writes" (GHSA-q4p3-535j-qv7p).
func TestLimiterSurvivesConcurrentSources(t *testing.T) {
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
	h := limitedHandler()

	var wg sync.WaitGroup
	for i := range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn := connFrom{ip: fmt.Sprintf("10.0.%d.%d", i/250, i%250)}
			helper.Bind(t.Context(), h, "", "", conn)
			helper.Bind(t.Context(), h, "cn=alice,dc=glauth,dc=com", "wrong", conn)
		}()
	}
	wg.Wait()
}

func TestLimiterBlocksOnlyTheFailingSource(t *testing.T) {
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
	h := limitedHandler()
	bind := func(ip, password string) ldap.LDAPResultCode {
		code, _ := helper.Bind(t.Context(), h, "cn=alice,dc=glauth,dc=com", password, connFrom{ip: ip})
		return code
	}

	for range 3 {
		if got := bind("10.0.0.1", "wrong"); got != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("failed bind = %d, want InvalidCredentials", got)
		}
	}
	if got := bind("10.0.0.1", "secret"); got != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("source over the limit = %d, want UnwillingToPerform", got)
	}
	if got := bind("10.0.0.2", "secret"); got != ldap.LDAPResultSuccess {
		t.Errorf("another source = %d, want Success", got)
	}
}

func TestLimiterForgetsClientsThatNeverFailed(t *testing.T) {
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("limiter-test"))
	helper.Bind(t.Context(), limitedHandler(), "", "", connFrom{ip: "10.0.0.1"})
	if n := len(helper.limiter.sources); n != 0 {
		t.Errorf("an anonymous bind left %d entries in the table, want 0", n)
	}
}
