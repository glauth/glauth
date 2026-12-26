package handler

import (
	"net"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/ldap"
)

// upstreamFunc is an upstream LDAP server reduced to its bind decision.
type upstreamFunc func(bindDN, password string) ldap.LDAPResultCode

func (f upstreamFunc) Bind(bindDN, password string, _ net.Conn) (ldap.LDAPResultCode, error) {
	return f(bindDN, password), nil
}

// proxyTo starts upstream and returns the Bind of an LDAP proxy in front of it.
// Any users given are local records held by a second, overlay backend.
func proxyTo(t *testing.T, upstream upstreamFunc, users []config.User, opts ...Option) func(bindDN, password string) ldap.LDAPResultCode {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := ldap.NewServer()
	server.BindFunc("", upstream)
	go server.Serve(listener)
	t.Cleanup(server.Close)

	// As in a real server, the first slot is the proxy itself, which holds no
	// records of its own.
	overlays := []fakeFinder{finderFor()}
	if users != nil {
		overlays = append(overlays, finderFor(users...))
	}
	logger := zerolog.Nop()
	h := NewLdapHandler(append([]Option{
		Backend(config.Backend{
			BaseDN:            "dc=glauth,dc=com",
			Servers:           []string{"ldap://" + listener.Addr().String()},
			NameFormatAsArray: []string{"cn", "uid"},
		}),
		Handlers(wrap(overlays...)),
		Logger(&logger),
		Monitor(disabledBindTestMonitor{}),
		Tracer(noop.NewTracerProvider().Tracer("proxy-test")),
	}, opts...)...)

	client, conn := net.Pipe()
	t.Cleanup(func() { client.Close(); conn.Close() })
	return func(bindDN, password string) ldap.LDAPResultCode {
		code, _ := h.Bind(bindDN, password, conn)
		return code
	}
}
