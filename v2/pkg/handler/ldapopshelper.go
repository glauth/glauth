package handler

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace"

	"github.com/GeertJohan/yubigo"
	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/glauth/v2/pkg/stats"
	"github.com/glauth/ldap"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var configattributematcher = regexp.MustCompile(`(?i)\((?P<attribute>[a-zA-Z0-9]+)\s*=\s*(?P<value>.*)\)`)
var emailmatcher = regexp.MustCompile("^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")

// bindDNCandidate is one way a bind DN may name a user: the value to look up,
// and whether it should be matched against the user's mail rather than name.
type bindDNCandidate struct {
	name  string
	byUPN bool
}

// identityAttributes are the RDN attributes whose value may legitimately name a
// user, mapped to whether that value is matched against the record's mail
// rather than its name.
//
// The allow-list is the point. A value carried by any other attribute -
// employeeNumber, description - must never be taken for a username: one user's
// DN would then resolve a different user's local record, and so a different
// user's second factor. A backend's configured nameformat attributes are added
// to this set at lookup time.
var identityAttributes = map[string]bool{
	"cn":                false,
	"uid":               false,
	"samaccountname":    false,
	"mail":              true,
	"userprincipalname": true,

	// The same attributes under their other schema names and their OIDs, which
	// a directory server accepts in a DN just as well.
	"commonname":                false,
	"2.5.4.3":                   false,
	"userid":                    false,
	"0.9.2342.19200300.100.1.1": false,
	"1.2.840.113556.1.4.221":    false,
	"rfc822mailbox":             true,
	"0.9.2342.19200300.100.1.3": true,
	"1.2.840.113556.1.4.656":    true,
}

// attributeName matches an attribute written by name rather than by OID.
var attributeName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// rdnAttribute canonicalizes the attribute of a lowercased AVA.
func rdnAttribute(attr string) string {
	return strings.TrimPrefix(strings.TrimSpace(attr), "oid.")
}

// identityAttributesFor returns identityAttributes plus the backend's own
// naming attributes, which are identities for that backend.
func identityAttributesFor(backend *config.Backend) map[string]bool {
	identity := make(map[string]bool, len(identityAttributes)+len(backend.NameFormatAsArray))
	for attr, byMail := range identityAttributes {
		identity[attr] = byMail
	}
	for _, nameFormat := range backend.NameFormatAsArray {
		// Never let configuration downgrade an address attribute to a name
		// one: nameformat = "mail" must still resolve against mail.
		attr := strings.ToLower(strings.TrimSpace(nameFormat))
		if _, known := identity[attr]; !known && attr != "" {
			identity[attr] = false
		}
	}
	return identity
}

// normalizeName prepares a value the way directory servers do before they
// compare names (RFC 4518): compatibility characters are folded, invisible ones
// dropped, case folded (so that a sharp s equals "ss"), and surrounding or
// repeated spaces insignificant.
//
// ponytail: only the bind DN is normalized. A local record whose own name has
// repeated spaces, compatibility characters or a sharp s matches just its exact
// spelling.
func normalizeName(value string) string {
	value = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point),
			r == '\u1806', r == '\ufffc': // Mongolian soft hyphen, object replacement
			return -1
		}
		return r
	}, norm.NFKC.String(value))
	// Folding can leave a decomposed sequence behind.
	value = norm.NFKC.String(cases.Fold().String(value))
	return strings.Join(strings.Fields(value), " ")
}

// unresolvableBindName reports whether a bind names its user in a form we
// cannot look up, while a directory server might: finding no local record then
// says nothing about whether one exists (GHSA-6mh5-4wwv-wqrx).
//
// That covers Active Directory's display names, SIDs, GUIDs and canonical
// names, quoted values and ";" separators from before RFC 4514, attributes
// given by an OID we do not know, and hexstrings we do not decode.
func unresolvableBindName(backend *config.Backend, bindDN string) bool {
	if bindDN == "" {
		return false // anonymous: there is no user to look up
	}
	if emailmatcher.MatchString(normalizeName(bindDN)) || !strings.Contains(bindDN, "=") {
		// An address or a DOMAIN\user logon name can be looked up. A "/" belongs
		// in neither, but does in a canonical name.
		return strings.Contains(bindDN, "/") || !strings.ContainsAny(bindDN, "@\\")
	}

	rdn := firstRDN(strings.ToLower(bindDN))
	for i := 0; i < len(rdn); i++ {
		switch rdn[i] {
		case '\\':
			i++
		case '"', ';':
			return true
		}
	}

	identity := identityAttributesFor(backend)
	for _, ava := range splitAVAs(rdn) {
		attr, value, hasValue := strings.Cut(ava, "=")
		attr = rdnAttribute(attr)
		if _, known := identity[attr]; !hasValue || (!known && !attributeName.MatchString(attr)) {
			return true
		}
		if rest, isHex := strings.CutPrefix(strings.TrimSpace(value), "#"); isHex {
			if _, ok := decodeBERString(rest); !ok {
				return true
			}
		}
	}
	return false
}

// firstRDN returns the leading relative DN of a distinguished name, honouring
// RFC 4514 escaping so a value holding an escaped comma is not split through.
func firstRDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++ // skip whatever the backslash escapes
		case ',':
			return dn[:i]
		}
	}
	return dn
}

// splitAVAs splits a relative DN into its attribute-value assertions. A
// multi-valued RDN joins them with "+", as in cn=alice+uid=alice, and each has
// to be considered or a DN spelled that way resolves to nobody.
func splitAVAs(rdn string) []string {
	var avas []string
	start := 0
	for i := 0; i < len(rdn); i++ {
		switch rdn[i] {
		case '\\':
			i++
		case '+':
			avas = append(avas, rdn[start:i])
			start = i + 1
		}
	}
	return append(avas, rdn[start:])
}

// unescapeRDNValue resolves RFC 4514 escapes: \XX for a hex byte, \X for a
// literal X.
func unescapeRDNValue(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' || i+1 >= len(value) {
			out.WriteByte(value[i])
			continue
		}
		if i+2 < len(value) {
			if b, err := strconv.ParseUint(value[i+1:i+3], 16, 8); err == nil {
				out.WriteByte(byte(b))
				i += 2
				continue
			}
		}
		out.WriteByte(value[i+1])
		i++
	}
	return out.String()
}

// decodeBERString decodes the hex of a DER-encoded string value - the form
// RFC 4514 writes as a "#"-prefixed hexstring - back to its text.
func decodeBERString(hexed string) (string, bool) {
	raw, err := hex.DecodeString(hexed)
	if err != nil || len(raw) < 2 {
		return "", false
	}
	switch raw[0] {
	case 0x0c, 0x12, 0x13, 0x14, 0x16, 0x1a: // UTF8String, Numeric, Printable, T61, IA5, Visible
	default:
		return "", false
	}
	length := int(raw[1])
	if length&0x80 != 0 || 2+length != len(raw) {
		return "", false // long-form or truncated length: not a simple string
	}
	return string(raw[2:]), true
}

// decodeRDNValue resolves an attribute value written in either RFC 4514 form:
// a "#"-prefixed BER hexstring, or a string carrying backslash escapes.
func decodeRDNValue(value string) string {
	if rest, ok := strings.CutPrefix(value, "#"); ok {
		if decoded, ok := decodeBERString(rest); ok {
			return decoded
		}
		return value
	}
	return unescapeRDNValue(value)
}

// lookupFailed reports whether a FindUser error means the lookup itself
// failed, as opposed to a backend's way of saying "no such user": the SQL
// backends surface sql.ErrNoRows and the PAM backend an UnknownUserError.
func lookupFailed(err error) bool {
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		return false
	}
	var unknownUser osuser.UnknownUserError
	return !errors.As(err, &unknownUser)
}

// findLocalRecord resolves the local record a bind refers to, trying every
// candidate against every active handler.
//
// It prefers a record that carries a second factor: where a DN is ambiguous
// enough to resolve more than one record, it must not be able to select the
// one with no factor set, whichever candidate or handler yields it first.
//
// A lookup that fails is an error, never "not found". The caller waives the
// second factor for users with no local record, so mistaking a database outage
// for an absent record would silently switch the factor off for everyone.
func findLocalRecord(ctx context.Context, handlers HandlerWrapper, candidates []bindDNCandidate) (user config.User, found bool, err error) {
	for _, candidate := range candidates {
		for i, handler := range handlers.Handlers {
			// Count marks the last active slot; the slots past it are empty.
			if handlers.Count != nil && i > *handlers.Count {
				break
			}
			if handler == nil {
				if handlers.Count == nil {
					continue // no bound to go by: skip the gap, keep looking
				}
				// An empty slot among the active ones is a backend that failed
				// to load. Stopping here would hide every handler after it and
				// report "no record", which waives the second factor.
				return config.User{}, false, fmt.Errorf("backend %d is not available", i)
			}
			resolved, candidateUser, lookupErr := handler.FindUser(ctx, candidate.name, candidate.byUPN)
			if lookupFailed(lookupErr) {
				return config.User{}, false, lookupErr
			}
			if !resolved {
				continue
			}
			// A disabled record for ANY spelling of this DN is the most
			// restrictive outcome and wins over every other candidate,
			// OTP-bearing or not: otherwise a multi-valued RDN such as
			// cn=enabled+uid=disabled resolves the enabled record and the
			// disabled account still binds upstream (GHSA-2wj6-h65w-v37c).
			if candidateUser.Disabled {
				return candidateUser, true, nil
			}
			// Otherwise prefer a record that carries a second factor - TOTP or
			// Yubikey - over a bare one, so a spelling that resolves to a
			// factorless record cannot waive a factor another spelling would
			// have enforced (GHSA-hx8m-chmx-x2j3, GHSA-f72g-m968-87pr). We do
			// not stop at the first factor-bearing match: a later candidate may
			// still be disabled, and that has to win.
			if !found || (!hasSecondFactor(user) && hasSecondFactor(candidateUser)) {
				user, found = candidateUser, true
			}
		}
	}
	return user, found, nil
}

// bindDNCandidates lists every identity a bind DN could legitimately refer to:
// a UPN, a DOMAIN\user logon name, or the value of an identity attribute in
// the first RDN - each AVA of it, if the RDN is multi-valued.
//
// Anything deciding "do we hold a local record for this user" must try all of
// them. Resolving fewer spellings than the authenticating party accepts is what
// GHSA-hx8m-chmx-x2j3 turned into an OTP bypass: the proxy waived the second
// factor because it could not resolve a DN the upstream server resolved fine.
//
// It must not resolve MORE than the authenticating party would, either. Only
// identityAttributes and the backend's own nameformat attributes are read, so a
// DN such as employeeNumber=bob cannot make one user's bind resolve another
// user's record.
//
// Only the first RDN is examined, so the number, order and naming of the
// remaining components - and groupformat - cannot affect the result.
func bindDNCandidates(backend *config.Backend, bindDN string) []bindDNCandidate {
	lowerBindDN := strings.ToLower(bindDN)

	var candidates []bindDNCandidate
	seen := make(map[bindDNCandidate]bool)
	add := func(name string, byUPN bool) {
		// The value as written, then as a directory server would compare it.
		for _, name := range []string{name, normalizeName(name)} {
			c := bindDNCandidate{name: name, byUPN: byUPN}
			if name != "" && !seen[c] {
				seen[c] = true
				candidates = append(candidates, c)
			}
		}
	}

	// The whole DN is an address: an AD-style UPN bind. Match it against mail,
	// as the backend does, and against name, for a record named by its address.
	if emailmatcher.MatchString(normalizeName(lowerBindDN)) {
		add(lowerBindDN, true)
		add(lowerBindDN, false)
		return candidates
	}

	// DOMAIN\user, which Active Directory accepts. Carrying no "=" rules out a
	// distinguished name.
	if !strings.Contains(lowerBindDN, "=") {
		if i := strings.LastIndex(lowerBindDN, "\\"); i >= 0 {
			add(lowerBindDN[i+1:], false)
		}
		add(lowerBindDN, false)
		// An address emailmatcher is too strict for, such as a non-ASCII one.
		if strings.Contains(lowerBindDN, "@") {
			add(lowerBindDN, true)
		}
		return candidates
	}

	identity := identityAttributesFor(backend)
	baseDN := strings.ToLower("," + backend.BaseDN)
	for _, ava := range splitAVAs(firstRDN(strings.TrimSuffix(lowerBindDN, baseDN))) {
		attr, value, hasValue := strings.Cut(ava, "=")
		if !hasValue {
			add(unescapeRDNValue(ava), false)
			continue
		}
		byMail, isIdentity := identity[rdnAttribute(attr)]
		if !isIdentity {
			continue
		}
		// Unescaped spaces around the value are not part of it.
		value = decodeRDNValue(strings.TrimLeft(value, " "))
		add(value, byMail)
		// A naming attribute may still hold an address.
		if !byMail && emailmatcher.MatchString(normalizeName(value)) {
			add(value, true)
		}
	}

	return candidates
}

type LDAPOpsHandler interface {
	GetBackend() config.Backend
	GetLog() *zerolog.Logger
	GetCfg() *config.Config
	GetYubikeyAuth() *yubigo.YubiAuth

	FindUser(ctx context.Context, userName string, searchByUPN bool) (f bool, u config.User, err error)
	FindGroup(ctx context.Context, groupName string) (f bool, g config.Group, err error)
	FindPosixAccounts(ctx context.Context, hierarchy string) (entrylist []*ldap.Entry, err error)
	FindPosixGroups(ctx context.Context, hierarchy string) (entrylist []*ldap.Entry, err error)
}

type sourceInfo struct {
	lastSeen  time.Time
	failures  []time.Time
	waitUntil time.Time
}

// bindLimiter tracks sources that recently failed to bind. Every connection
// has its own goroutine, so all access goes through the lock: unsynchronized
// map access is a fatal error that no recover() can catch
// (GHSA-q4p3-535j-qv7p).
type bindLimiter struct {
	sync.Mutex
	sources     map[string]*sourceInfo
	nextPruning time.Time
}

// LDAPOpsHelper is copied into every handler; the limiter is a pointer so that
// all the copies share one.
type LDAPOpsHelper struct {
	limiter *bindLimiter

	tracer trace.Tracer
}

// hasSecondFactor reports whether a local record configures any second factor.
func hasSecondFactor(user config.User) bool {
	return len(user.OTPSecret) > 0 || len(user.Yubikey) > 0
}

// checkSecondFactor reports whether the local record's second factor is
// satisfied by the trailing characters of the bind password, and returns the
// password with those characters removed so the rest can be checked (the proxy
// forwards that remainder upstream). A record with neither a Yubikey nor a TOTP
// secret has no second factor of ours and is accepted: the deliberate waiver.
//
// ponytail: LDAPOpsHelper.Bind keeps its own inline copy of this. There it is
// interleaved with app-password handling (an untouchedBindSimplePw captured
// between the two strips) that the proxy path does not have, and the Yubikey
// branch cannot be unit-tested (concrete yubigo verifier), so the tested auth
// path is left untouched here rather than refactored under a security fix.
func checkSecondFactor(user config.User, bindPw string, yubiAuth *yubigo.YubiAuth) (validotp bool, strippedPw string) {
	validotp = len(user.Yubikey) == 0 && len(user.OTPSecret) == 0

	if len(user.Yubikey) > 0 && yubiAuth != nil && len(bindPw) > 44 {
		otp := bindPw[len(bindPw)-44:]
		bindPw = bindPw[:len(bindPw)-44]
		if user.Yubikey == otp[0:12] {
			if _, ok, _ := yubiAuth.Verify(otp); ok {
				validotp = true
			}
		}
	}

	if len(user.OTPSecret) > 0 && !validotp && len(bindPw) > 6 {
		otp := bindPw[len(bindPw)-6:]
		bindPw = bindPw[:len(bindPw)-6]
		validotp = totp.Validate(otp, user.OTPSecret)
	}

	return validotp, bindPw
}

func NewLDAPOpsHelper(tracer trace.Tracer) LDAPOpsHelper {
	helper := LDAPOpsHelper{
		limiter: &bindLimiter{sources: make(map[string]*sourceInfo)},
		tracer:  tracer,
	}
	return helper
}

func isUnauthenticatedSimpleBind(bindDN, bindSimplePw string) bool {
	return bindDN != "" && bindSimplePw == ""
}

func (l LDAPOpsHelper) Bind(ctx context.Context, h LDAPOpsHandler, bindDN, bindSimplePw string, conn net.Conn) (resultCode ldap.LDAPResultCode, err error) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.Bind")
	defer span.End()

	if l.isInTimeout(ctx, h.GetCfg(), conn) {
		return ldap.LDAPResultUnwillingToPerform, nil
	}
	// Binds sent in parallel all pass the check above. Check again before one
	// is told that it succeeded, so that a burst gains nothing.
	defer func() {
		if resultCode == ldap.LDAPResultSuccess && bindDN != "" && l.isInTimeout(ctx, h.GetCfg(), conn) {
			h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Bind refused: too many failed binds from this source in the meantime")
			resultCode = ldap.LDAPResultUnwillingToPerform
		}
	}()

	bindDN = strings.ToLower(bindDN)

	h.GetLog().Info().Str("binddn", bindDN).Str("basedn", h.GetBackend().BaseDN).Str("src", conn.RemoteAddr().String()).Msg("Bind request")

	stats.Frontend.Add("bind_reqs", 1)

	// Special Case: bind as anonymous
	if bindDN == "" && bindSimplePw == "" {
		stats.Frontend.Add("bind_successes", 1)
		h.GetLog().Info().Str("src", conn.RemoteAddr().String()).Msg("Anonymous Bind success")
		return ldap.LDAPResultSuccess, nil
	}

	// A non-empty DN with an empty password is LDAP's unauthenticated bind
	// mechanism. It must not establish the named user's authorization state.
	if isUnauthenticatedSimpleBind(bindDN, bindSimplePw) {
		h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("unauthenticated bind rejected")
		return ldap.LDAPResultUnwillingToPerform, nil
	}

	user, ldapcode := l.findUser(ctx, h, bindDN, true /* checkGroup */)
	if ldapcode != ldap.LDAPResultSuccess {
		return ldapcode, nil
	}

	// a disabled account must never authenticate, on any backend
	if user.Disabled {
		h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Bind attempt on disabled account")
		return ldap.LDAPResultInvalidCredentials, nil
	}

	validotp := false

	if len(user.Yubikey) == 0 && len(user.OTPSecret) == 0 {
		validotp = true
	}

	if len(user.Yubikey) > 0 && h.GetYubikeyAuth() != nil {
		if len(bindSimplePw) > 44 {
			otp := bindSimplePw[len(bindSimplePw)-44:]
			yubikeyid := otp[0:12]
			bindSimplePw = bindSimplePw[:len(bindSimplePw)-44]

			if user.Yubikey == yubikeyid {
				_, ok, _ := h.GetYubikeyAuth().Verify(otp)

				if ok {
					validotp = true
				}
			}
		}
	}

	// Store the full bind password provided before possibly modifying
	// in the otp check
	untouchedBindSimplePw := bindSimplePw

	// Test OTP if is exists
	if len(user.OTPSecret) > 0 && !validotp {
		if len(bindSimplePw) > 6 {
			otp := bindSimplePw[len(bindSimplePw)-6:]
			bindSimplePw = bindSimplePw[:len(bindSimplePw)-6]

			validotp = totp.Validate(otp, user.OTPSecret)
		}
	}

	// finally, validate user's pw

	// check app passwords first
	if user.PassAppBcrypt != nil {
		for index, appPw := range user.PassAppBcrypt {
			decoded, err := hex.DecodeString(appPw)
			if err != nil {
				h.GetLog().Info().Str("incorrect stored hash", "(omitted)").Msg("invalid app credentials")
			} else {
				if bcrypt.CompareHashAndPassword(decoded, []byte(untouchedBindSimplePw)) == nil {
					stats.Frontend.Add("bind_successes", 1)
					h.GetLog().Info().Int("index", index).Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Bind success using app pw")
					return ldap.LDAPResultSuccess, nil
				}
			}
		}
	}
	if user.PassAppSHA256 != nil {
		hashFull := sha256.New()
		hashFull.Write([]byte(untouchedBindSimplePw))
		for index, appPw := range user.PassAppSHA256 {
			if appPw != hex.EncodeToString(hashFull.Sum(nil)) {
				h.GetLog().Info().Int("index", index).Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Attempt to bind app pw failed")
			} else {
				stats.Frontend.Add("bind_successes", 1)
				h.GetLog().Info().Int("index", index).Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Bind success using app pw")
				return ldap.LDAPResultSuccess, nil
			}
		}
	}
	if user.PassAppCustom != nil {
		err := user.PassAppCustom(user, untouchedBindSimplePw)
		if err != nil {
			h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Str("error", err.Error()).Msg("Attempt to bind app custom auth failed")
			return l.failedBind(ctx, h.GetCfg(), conn), nil
		}

		stats.Frontend.Add("bind_successes", 1)
		h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Bind success using app custom auth")
		return ldap.LDAPResultSuccess, nil
	}

	// A blocked source gets the same answer, just as fast, for a right and a
	// wrong code. The password check below would take noticeably longer.
	if l.isInTimeout(ctx, h.GetCfg(), conn) {
		return ldap.LDAPResultUnwillingToPerform, nil
	}

	// Then ensure the OTP is valid before checking
	if !validotp {
		h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("invalid OTP token")
		// Count it like a wrong password, or whoever knows the password can try
		// codes until one fits (GHSA-v5mw-mwmj-5wgm).
		return l.failedBind(ctx, h.GetCfg(), conn), nil
	}

	// Reaching this point without a configured primary password verifier must
	// not be treated as successful authentication. App-password matches and
	// custom authentication return above when they succeed.
	if user.PassBcrypt == "" && user.PassSHA256 == "" {
		h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("invalid credentials")
		return l.failedBind(ctx, h.GetCfg(), conn), nil
	}

	// Now, check the pasword hash
	if user.PassBcrypt != "" {
		decoded, err := hex.DecodeString(user.PassBcrypt)
		if err != nil {
			h.GetLog().Info().Str("incorrect stored hash", "(omitted)").Msg("invalid credentials")
			return ldap.LDAPResultInvalidCredentials, nil
		}
		if bcrypt.CompareHashAndPassword(decoded, []byte(bindSimplePw)) != nil {
			h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("invalid credentials")
			return l.failedBind(ctx, h.GetCfg(), conn), nil
		}
	}
	if user.PassSHA256 != "" {
		hash := sha256.New()
		hash.Write([]byte(bindSimplePw))
		if user.PassSHA256 != hex.EncodeToString(hash.Sum(nil)) {
			h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("invalid credentials")
			return l.failedBind(ctx, h.GetCfg(), conn), nil
		}
	}

	stats.Frontend.Add("bind_successes", 1)
	h.GetLog().Info().Str("binddn", bindDN).Str("src", conn.RemoteAddr().String()).Msg("Bind success")
	return ldap.LDAPResultSuccess, nil
}

/*
 * TODO #1:
 * Is it possible to map, on-the-fly, ou= -> cn= to maintain backware compatibility? Could be a switch...
 * Or maybe sinmply configure in the .cfg file using the nameformat and groupformat settings?
 * In 3.0 we could change default from cn to ou
 * TODO #2: DONE
 * Returns values when scope==base or scope==sub on a group entry
 * TODO #3: DONE
 * Make sure that when scope==sub, we do not always return, but augment results instead
 * TODO #4: DONE
 * Handle groups as two distinct objectclasses like OLDAP does
 * Q: Does OLDAP return the groups twice when querying root+sub?
 * TODO #5:
 * Document roll out of schemas
 */
func (l LDAPOpsHelper) Search(ctx context.Context, h LDAPOpsHandler, bindDN string, searchReq ldap.SearchRequest, conn net.Conn) (result ldap.ServerSearchResult, err error) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.Search")
	defer span.End()

	if l.isInTimeout(ctx, h.GetCfg(), conn) {
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultUnwillingToPerform}, fmt.Errorf("Source is in a timeout")
	}

	bindDN = strings.ToLower(bindDN)
	baseDN := strings.ToLower(h.GetBackend().BaseDN)
	searchBaseDN := strings.ToLower(searchReq.BaseDN)

	anonymous := len(bindDN) < 1

	var boundUser *config.User
	var ldapcode ldap.LDAPResultCode

	if !anonymous {
		if bindDN, boundUser, ldapcode = l.searchCheckBindDN(ctx, h, baseDN, bindDN, anonymous); ldapcode != ldap.LDAPResultSuccess {
			return ldap.ServerSearchResult{ResultCode: ldapcode}, fmt.Errorf("Search Error: Potential bypass of BindDN %s", bindDN)
		}
	}

	h.GetLog().Info().Str("binddn", bindDN).Str("basedn", baseDN).Str("searchbasedn", searchBaseDN).Str("src", conn.RemoteAddr().String()).Int("scope", searchReq.Scope).Str("filter", searchReq.Filter).Msg("Search request")
	stats.Frontend.Add("search_reqs", 1)

	switch entries, ldapcode := l.searchMaybeRootDSEQuery(ctx, h, baseDN, searchBaseDN, searchReq, anonymous); ldapcode {
	case ldap.LDAPResultUnwillingToPerform:
		return ldap.ServerSearchResult{ResultCode: ldapcode}, fmt.Errorf("Search Error: No BaseDN provided")
	case ldap.LDAPResultInsufficientAccessRights:
		return ldap.ServerSearchResult{ResultCode: ldapcode}, fmt.Errorf("Root DSE Search Error: Anonymous BindDN not allowed %s", bindDN)
	case ldap.LDAPResultSuccess:
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	// Past this point, there is no reason to allow anonymous searches
	if anonymous {
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultInsufficientAccessRights}, fmt.Errorf("Search Error: Anonymous BindDN not allowed %s", bindDN)
	}

	switch entries, ldapcode, attributename := l.searchMaybeSchemaQuery(ctx, h, baseDN, searchBaseDN, searchReq, anonymous); ldapcode {
	case ldap.LDAPResultOperationsError:
		return ldap.ServerSearchResult{ResultCode: ldapcode}, fmt.Errorf("Schema Error: attribute %s cannot be read", *attributename)
	case ldap.LDAPResultSuccess:
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	// Past this further point, we are looking at tree searches... not all standard searches yet, though

	// But first, let's only allow legal searches
	if !strings.HasSuffix(bindDN, fmt.Sprintf(",%s", baseDN)) {
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultInsufficientAccessRights}, fmt.Errorf("Search Error: BindDN %s not in our BaseDN %s", bindDN, h.GetBackend().BaseDN)
	}
	if !strings.HasSuffix(searchBaseDN, h.GetBackend().BaseDN) {
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultInsufficientAccessRights}, fmt.Errorf("Search Error: search BaseDN %s is not in our BaseDN %s", searchBaseDN, h.GetBackend().BaseDN)
	}
	// Unless globally ignored, we will check that a user has capabilities allowing them to perform a search in the requested BaseDN
	if !h.GetCfg().Behaviors.IgnoreCapabilities && !l.checkCapability(ctx, *boundUser, "search", []string{"*", searchBaseDN}) {
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultInsufficientAccessRights}, fmt.Errorf("Search Error: no capability allowing BindDN %s to perform search in %s", bindDN, searchBaseDN)
	}

	switch entries, ldapcode := l.searchMaybeTopLevelNodes(ctx, h, baseDN, searchBaseDN, searchReq); ldapcode {
	case ldap.LDAPResultSuccess:
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	switch entries, ldapcode := l.searchMaybeTopLevelGroupsNode(ctx, h, baseDN, searchBaseDN, searchReq); ldapcode {
	case ldap.LDAPResultSuccess:
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	switch entries, ldapcode := l.searchMaybeTopLevelUsersNode(ctx, h, baseDN, searchBaseDN, searchReq); ldapcode {
	case ldap.LDAPResultSuccess:
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	filterEntity, err := ldap.GetFilterObjectClass(searchReq.Filter)
	if err != nil {
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultOperationsError}, fmt.Errorf("Search Error: error parsing filter: %s", searchReq.Filter)
	}

	switch entries, ldapcode := l.searchMaybePosixGroups(ctx, h, baseDN, searchBaseDN, searchReq, filterEntity); ldapcode {
	case ldap.LDAPResultSuccess:
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	switch entries, ldapcode := l.searchMaybePosixAccounts(ctx, h, baseDN, searchBaseDN, searchReq, filterEntity); ldapcode {
	case ldap.LDAPResultSuccess:
		stats.Frontend.Add("search_successes", 1)
		h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Search OK")
		return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldapcode}, nil
	}

	// So, this should be an ERROR condition! Right..?
	entries := []*ldap.Entry{}
	return ldap.ServerSearchResult{Entries: entries, Referrals: []string{}, Controls: []ldap.Control{}, ResultCode: ldap.LDAPResultSuccess}, nil
}

// Returns: LDAPResultSuccess or any ldap code returned by findUser
func (l LDAPOpsHelper) searchCheckBindDN(ctx context.Context, h LDAPOpsHandler, baseDN string, bindDN string, anonymous bool) (newBindDN string, boundUser *config.User, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchCheckBindDN")
	defer span.End()

	boundUser, ldapcode := l.findUser(ctx, h, bindDN, false /* checkGroup */)
	if ldapcode != ldap.LDAPResultSuccess {
		return "", nil, ldapcode
	}
	// The account may have been disabled since this connection was bound.
	if boundUser.Disabled {
		return "", nil, ldap.LDAPResultInvalidCredentials
	}
	// What if this user was bound using their UPN? We still want to enforce baseDN etc so we
	// have to rewire them to their original DN which is of course a waste of cycles.
	// TODO Down the road we would want to perform lightweight memoization of DNs to UPNs
	if emailmatcher.MatchString(bindDN) {
		// cn=serviceuser,ou=svcaccts,dc=glauth,dc=com
		bindDN = fmt.Sprintf("cn=%s,%s", boundUser.Name, baseDN)
	}
	return bindDN, boundUser, ldap.LDAPResultSuccess
}

// Search RootDSE and return information on the server
// Returns: LDAPResultSuccess, LDAPResultOther, LDAPResultUnwillingToPerform, LDAPResultInsufficientAccessRights
func (l LDAPOpsHelper) searchMaybeRootDSEQuery(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest, anonymous bool) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybeRootDSEQuery")
	defer span.End()

	if searchBaseDN != "" {
		return nil, ldap.LDAPResultOther // OK
	}
	/// Only base scope searches allowed if no basedn is provided
	if searchReq.Scope != ldap.ScopeBaseObject {
		h.GetLog().Info().Interface("src", searchReq.Controls).Msg("Search Error: No BaseDN provided")
		return nil, ldap.LDAPResultUnwillingToPerform // KO
	}
	if anonymous && !h.GetBackend().AnonymousDSE {
		return nil, ldap.LDAPResultInsufficientAccessRights // KO
	}

	h.GetLog().Info().Str("special case", "root DSE").Msg("Search request")
	entries := []*ldap.Entry{}
	attrs := []*ldap.EntryAttribute{}
	// unfortunately, objectClass is not to be included so we will respect that
	// attrs = append(attrs, &ldap.EntryAttribute{Name: "objectClass", Values: []string{"*"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "supportedSASLMechanisms", Values: []string{}})
	//attrs = append(attrs, &ldap.EntryAttribute{Name: "supportedSASLMechanisms", Values: []string{"GSSAPI", "PLAIN", "EXTERNAL"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "supportedLDAPVersion", Values: []string{"3"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "supportedControl", Values: []string{}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "supportedCapabilities", Values: []string{}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "subschemaSubentry", Values: []string{"cn=schema"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "serverName", Values: []string{"unknown"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "namingContexts", Values: []string{baseDN}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "defaultNamingContext", Values: []string{baseDN}})
	attrs = l.collectRequestedAttributesBack(ctx, attrs, searchReq)
	entries = append(entries, &ldap.Entry{DN: searchBaseDN, Attributes: attrs})
	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Root Search OK")
	return entries, ldap.LDAPResultSuccess
}

// Search and return the information, after indirection from the RootDSE
// Returns: LDAPResultSuccess, LDAPResultOther, LDAPResultOperationsError
func (l LDAPOpsHelper) searchMaybeSchemaQuery(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest, anonymous bool) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode, attributename *string) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybeSchemaQuery")
	defer span.End()

	if searchBaseDN != "cn=schema" {
		return nil, ldap.LDAPResultOther, nil // OK
	}

	h.GetLog().Info().Str("special case", "schema discovery").Msg("Search request")
	entries := []*ldap.Entry{}
	attrs := []*ldap.EntryAttribute{}
	attrs = append(attrs, &ldap.EntryAttribute{Name: "cn", Values: []string{"schema"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "hasSubordinates", Values: []string{"false"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "modifiersName", Values: []string{"cn=Directory Manager"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "modifyTimeStamp", Values: []string{"Mar 8, 2021, 12:46:29 PM PST (20210308204629Z)"}})
	// Iterate through schema attributes provided in schema/ directory
	filenames, _ := os.ReadDir("schema")
	for _, filename := range filenames {
		attributename := new(string)
		*attributename = filename.Name()
		file, err := os.Open(filepath.Join("schema", *attributename))
		if err != nil {
			return nil, ldap.LDAPResultOperationsError, attributename
		}
		defer file.Close()
		values := []string{}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Text()
			values = append(values, line)
		}
		attrs = append(attrs, &ldap.EntryAttribute{Name: filename.Name(), Values: values})
	}
	attrs = l.collectRequestedAttributesBack(ctx, attrs, searchReq)
	entries = append(entries, &ldap.Entry{DN: searchBaseDN, Attributes: attrs})
	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Schema Discovery OK")
	return entries, ldap.LDAPResultSuccess, nil
}

// Retrieve the top-levell nodes, i.e. the baseDN, groups, members...
// Returns: LDAPResultSuccess, LDAPResultOther
func (l LDAPOpsHelper) searchMaybeTopLevelNodes(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybeTopLevelNodes")
	defer span.End()

	if baseDN != searchBaseDN {
		return nil, ldap.LDAPResultOther // OK
	}
	h.GetLog().Info().Str("special case", "top-level browse").Msg("Search request")
	entries := []*ldap.Entry{}
	if searchReq.Scope == ldap.ScopeBaseObject || searchReq.Scope == ldap.ScopeWholeSubtree {
		entries = append(entries, l.topLevelRootNode(ctx, searchBaseDN))
	}
	entries = append(entries, l.topLevelGroupsNode(ctx, searchBaseDN, "groups"))
	entries = append(entries, l.topLevelUsersNode(ctx, searchBaseDN))
	if searchReq.Scope == ldap.ScopeWholeSubtree {
		groupentries, err := h.FindPosixGroups(ctx, "ou=users")
		if err != nil {
			return nil, ldap.LDAPResultOperationsError
		}
		entries = append(entries, groupentries...)

		userentries, err := h.FindPosixAccounts(ctx, "ou=users")
		if err != nil {
			return nil, ldap.LDAPResultOperationsError
		}
		entries = append(entries, userentries...)
	}
	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Top-Level Browse OK")
	return entries, ldap.LDAPResultSuccess
}

// Search starting from and including the ou=groups node
// Returns: LDAPResultSuccess, LDAPResultOther
func (l LDAPOpsHelper) searchMaybeTopLevelGroupsNode(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybeTopLevelGroupsNode")
	defer span.End()

	if searchBaseDN != fmt.Sprintf("ou=groups,%s", baseDN) {
		return nil, ldap.LDAPResultOther // OK
	}
	h.GetLog().Info().Str("special case", "top-level groups node").Msg("Search request")
	entries := []*ldap.Entry{}
	if searchReq.Scope == ldap.ScopeBaseObject || searchReq.Scope == ldap.ScopeWholeSubtree {
		entries = append(entries, l.topLevelGroupsNode(ctx, searchBaseDN, "groups"))
	}
	if searchReq.Scope == ldap.ScopeSingleLevel || searchReq.Scope == ldap.ScopeWholeSubtree {
		groupentries, err := h.FindPosixGroups(ctx, "ou=groups")
		if err != nil {
			return nil, ldap.LDAPResultOperationsError
		}
		entries = append(entries, groupentries...)
	}
	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Top-Level Groups Browse OK")
	return entries, ldap.LDAPResultSuccess
}

// Search starting from and including the ou=users node
// Returns: LDAPResultSuccess, LDAPResultOther
func (l LDAPOpsHelper) searchMaybeTopLevelUsersNode(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybeTopLevelUsersNode")
	defer span.End()

	if searchBaseDN != fmt.Sprintf("ou=users,%s", baseDN) {
		return nil, ldap.LDAPResultOther // OK
	}
	h.GetLog().Info().Str("special case", "top-level users node").Msg("Search request")
	entries := []*ldap.Entry{}
	if searchReq.Scope == ldap.ScopeBaseObject || searchReq.Scope == ldap.ScopeWholeSubtree {
		entries = append(entries, l.topLevelUsersNode(ctx, searchBaseDN))
	}
	if searchReq.Scope == ldap.ScopeSingleLevel || searchReq.Scope == ldap.ScopeWholeSubtree {
		groupentries, err := h.FindPosixGroups(ctx, "ou=users")
		if err != nil {
			return nil, ldap.LDAPResultOperationsError
		}
		entries = append(entries, groupentries...)
	}
	if searchReq.Scope == ldap.ScopeWholeSubtree {
		userentries, err := h.FindPosixAccounts(ctx, "ou=users")
		if err != nil {
			return nil, ldap.LDAPResultOperationsError
		}
		entries = append(entries, userentries...)
	}
	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Top-Level Users Browse OK")
	return entries, ldap.LDAPResultSuccess
}

// Look up posixgroup entries, either through objectlass or parent is ou=groups or ou=users
// Returns: LDAPResultSuccess, LDAPResultOther, LDAPResultOperationsError
func (l LDAPOpsHelper) searchMaybePosixGroups(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest, filterEntity string) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybePosixGroups")
	defer span.End()

	hierarchy := "ou=groups"
	if filterEntity != "posixgroup" {
		bits := strings.Split(strings.Replace(searchBaseDN, baseDN, "", 1), ",")
		if len(bits) != 3 || (bits[1] != "ou=groups" && bits[1] != "ou=users") {
			return nil, ldap.LDAPResultOther // OK
		}
		hierarchy = bits[1]
	}
	h.GetLog().Info().Str("special case", "posix groups").Msg("Search request")
	entries := []*ldap.Entry{}
	if searchReq.Scope == ldap.ScopeBaseObject || searchReq.Scope == ldap.ScopeWholeSubtree {
		groupentries, err := h.FindPosixGroups(ctx, hierarchy)
		if err != nil {
			return nil, ldap.LDAPResultOperationsError
		}
		entries = append(entries, l.preFilterEntries(ctx, searchBaseDN, groupentries)...)
	}
	if searchReq.Scope == ldap.ScopeSingleLevel || searchReq.Scope == ldap.ScopeWholeSubtree {
		if hierarchy == "ou=users" {
			userentries, err := h.FindPosixAccounts(ctx, "ou=users")
			if err != nil {
				return nil, ldap.LDAPResultOperationsError
			}
			entries = append(entries, l.preFilterEntries(ctx, searchBaseDN, userentries)...)
		}
	}
	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Posix Groups Search OK")
	return entries, ldap.LDAPResultSuccess
}

// Lookup posixaccount entries
// Returns: LDAPResultSuccess, LDAPResultOther, LDAPResultOperationsError
// This function ignores scopes... for now
func (l LDAPOpsHelper) searchMaybePosixAccounts(ctx context.Context, h LDAPOpsHandler, baseDN string, searchBaseDN string, searchReq ldap.SearchRequest, filterEntity string) (resultentries []*ldap.Entry, ldapresultcode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.searchMaybePosixAccounts")
	defer span.End()

	switch filterEntity {
	case "posixaccount", "shadowaccount", "":
		h.GetLog().Info().Str("default case", filterEntity).Msg("Search request")
	default:
		return nil, ldap.LDAPResultOther // OK
	}

	// FixUp: we may be in the process of browsing users from a group ou
	hierarchyString := ""
	if strings.HasSuffix(searchBaseDN, fmt.Sprintf("ou=users,%s", baseDN)) {
		hierarchyString = "ou=users"
	}

	unscopedEntries, err := h.FindPosixAccounts(ctx, hierarchyString)
	if err != nil {
		return nil, ldap.LDAPResultOperationsError
	}

	// Filter out entries, that are not in the search base dn
	entries := []*ldap.Entry{}
	for _, e := range unscopedEntries {
		if strings.HasSuffix(e.DN, searchBaseDN) {
			entries = append(entries, e)
		}
	}

	stats.Frontend.Add("search_successes", 1)
	h.GetLog().Info().Str("filter", searchReq.Filter).Msg("AP: Account Search OK")
	return entries, ldap.LDAPResultSuccess
}

func (l LDAPOpsHelper) topLevelRootNode(ctx context.Context, searchBaseDN string) *ldap.Entry {
	attrs := []*ldap.EntryAttribute{}
	dnBits := strings.Split(searchBaseDN, ",")
	for _, dnBit := range dnBits {
		chunk := strings.Split(dnBit, "=")
		attrs = append(attrs, &ldap.EntryAttribute{Name: chunk[0], Values: []string{chunk[1]}})
	}
	attrs = append(attrs, &ldap.EntryAttribute{Name: "objectClass", Values: []string{"organizationalUnit", "dcObject", "top"}})
	return &ldap.Entry{DN: searchBaseDN, Attributes: attrs}
}

func (l LDAPOpsHelper) topLevelGroupsNode(ctx context.Context, searchBaseDN string, hierarchy string) *ldap.Entry {
	attrs := []*ldap.EntryAttribute{}
	attrs = append(attrs, &ldap.EntryAttribute{Name: "ou", Values: []string{"groups"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "objectClass", Values: []string{"organizationalUnit", "top"}})
	hierarchyStringPrefix := fmt.Sprintf("ou=%s,", hierarchy)
	dn := searchBaseDN
	if !strings.HasPrefix(dn, hierarchyStringPrefix) {
		dn = fmt.Sprintf("%s%s", hierarchyStringPrefix, dn)
	}
	return &ldap.Entry{DN: dn, Attributes: attrs}
}

func (l LDAPOpsHelper) topLevelUsersNode(ctx context.Context, searchBaseDN string) *ldap.Entry {
	attrs := []*ldap.EntryAttribute{}
	attrs = append(attrs, &ldap.EntryAttribute{Name: "ou", Values: []string{"users"}})
	attrs = append(attrs, &ldap.EntryAttribute{Name: "objectClass", Values: []string{"organizationalUnit", "top"}})
	dn := searchBaseDN
	if !strings.HasPrefix(dn, "ou=users,") {
		dn = fmt.Sprintf("ou=users,%s", dn)
	}
	return &ldap.Entry{DN: dn, Attributes: attrs}
}

// I am not quite sure why but I found out that, maybe due to my playing around with their DN,
// querying groups and users under a certain node (e.g. ou=users) with a scope of "sub"
// (and only in this scenario!) will defeat the LDAP library's filtering capabilities.
// Some day, hopefully, I'll fix this directly in the library.
func (l LDAPOpsHelper) preFilterEntries(ctx context.Context, searchBaseDN string, entries []*ldap.Entry) (resultentries []*ldap.Entry) {
	filteredEntries := []*ldap.Entry{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.DN, searchBaseDN) {
			filteredEntries = append(filteredEntries, entry)
		}
	}
	return filteredEntries
}

func (l LDAPOpsHelper) findUser(ctx context.Context, h LDAPOpsHandler, bindDN string, checkGroup bool) (userWhenFound *config.User, resultCode ldap.LDAPResultCode) {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.findUser")
	defer span.End()

	var user config.User

	baseDN := strings.ToLower("," + h.GetBackend().BaseDN)

	// Special Case: bind using UPN
	// Not using mail.ParseAddress/1 because we would allow incorrectly formatted UPNs
	if emailmatcher.MatchString(bindDN) {
		var foundUser bool // = false
		foundUser, user, _ = h.FindUser(ctx, bindDN, true)
		if !foundUser {
			h.GetLog().Info().Str("userprincipalname", bindDN).Msg("User not found")
			return nil, ldap.LDAPResultInvalidCredentials
		}
	} else {
		// parse the bindDN - ensure that the bindDN ends with the BaseDN
		if !strings.HasSuffix(bindDN, baseDN) {
			h.GetLog().Info().Str("binddn", bindDN).Str("basedn", h.GetBackend().BaseDN).Msg("BindDN not part of our BaseDN")
			// h.GetLog().Warning(fmt.Sprintf("Bind Error: BindDN %s not our BaseDN %s", bindDN, baseDN))
			return nil, ldap.LDAPResultInvalidCredentials
		}
		parts := strings.Split(strings.TrimSuffix(bindDN, baseDN), ",")
		groupName := ""
		userName := ""
		if len(parts) == 1 {
			userName = strings.TrimPrefix(parts[0], h.GetBackend().NameFormatAsArray[0]+"=")
		} else if len(parts) == 2 || (len(parts) == 3 && parts[2] == "ou=users") {
			userName = strings.TrimPrefix(parts[0], h.GetBackend().NameFormatAsArray[0]+"=")
			groupName = strings.TrimPrefix(parts[1], h.GetBackend().GroupFormatAsArray[0]+"=")
		} else {
			h.GetLog().Info().Str("binddn", bindDN).Int("numparts", len(parts)).Msg("BindDN should have only one or two parts")
			for _, part := range parts {
				h.GetLog().Info().Str("part", part).Msg("Parts")
			}
			return nil, ldap.LDAPResultInvalidCredentials
		}

		// find the user
		var foundUser bool // = false
		foundUser, user, _ = h.FindUser(ctx, userName, false)
		if !foundUser {
			h.GetLog().Info().Str("username", userName).Msg("User not found")
			return nil, ldap.LDAPResultInvalidCredentials
		}
		if checkGroup {
			// find the group
			var group config.Group // = nil
			var foundGroup bool    // = false
			if groupName != "" {
				foundGroup, group, _ = h.FindGroup(ctx, groupName)
				if !foundGroup {
					h.GetLog().Info().Str("groupname", groupName).Msg("Group not found")
					return nil, ldap.LDAPResultInvalidCredentials
				}
			}
			// validate group membership
			if foundGroup {
				if user.PrimaryGroup != group.GIDNumber {
					h.GetLog().Info().Str("username", userName).Int("primarygroup", user.PrimaryGroup).Int("groupid", group.GIDNumber).Msg("primary group mismatch")
					return nil, ldap.LDAPResultInvalidCredentials
				}
			}
		}
	}
	return &user, ldap.LDAPResultSuccess
}

func (l LDAPOpsHelper) checkCapability(ctx context.Context, user config.User, action string, objects []string) bool {
	// User-level?
	for _, capability := range user.Capabilities {
		if capability.Action == action {
			for _, object := range objects {
				if capability.Object == object {
					return true
				}
			}
		}
	}
	return false
}

// If your query is for, say 'objectClass', then our LDAP
// library will weed out this entry since it does *not* contain an objectclass attribute
// so we are going to re-inject it to keep the LDAP library happy
func (l LDAPOpsHelper) collectRequestedAttributesBack(ctx context.Context, attrs []*ldap.EntryAttribute, searchReq ldap.SearchRequest) []*ldap.EntryAttribute {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.collectRequestedAttributesBack")
	defer span.End()

	attbits := configattributematcher.FindStringSubmatch(searchReq.Filter)
	if len(attbits) == 3 {
		foundattname := false
		for _, attr := range attrs {
			if strings.ToLower(attr.Name) == strings.ToLower(attbits[1]) {
				foundattname = true
				break
			}
		}
		// the ugly hack: we are going to pretend that the requested attribute is in there
		if !foundattname {
			attrs = append(attrs, &ldap.EntryAttribute{Name: attbits[1], Values: []string{attbits[2]}})
		}
	}
	return attrs
}

// return true if we should not process the current operation
func (l LDAPOpsHelper) isInTimeout(ctx context.Context, cfg *config.Config, conn net.Conn) bool {
	if cfg == nil || !cfg.Behaviors.LimitFailedBinds {
		return false
	}

	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.isInTimeout")
	defer span.End()

	l.limiter.Lock()
	defer l.limiter.Unlock()

	// Only a failed bind creates an entry, so clients that merely connect
	// cannot grow the table.
	info, ok := l.limiter.sources[l.getAddr(ctx, conn)]
	if !ok {
		return false
	}
	// update so that this source does not get pruned
	now := time.Now()
	info.lastSeen = now
	// if we are in a time out...
	return info.waitUntil.After(now)
}

// failedBind counts a failed bind and returns the result to send. Once the
// source is blocked, that no longer says whether the credentials were right.
func (l LDAPOpsHelper) failedBind(ctx context.Context, cfg *config.Config, conn net.Conn) ldap.LDAPResultCode {
	if l.maybePutInTimeout(ctx, cfg, conn, true) {
		return ldap.LDAPResultUnwillingToPerform
	}
	return ldap.LDAPResultInvalidCredentials
}

// maybePutInTimeout returns true if the source was blocked already, in which
// case the failure is not counted again.
func (l LDAPOpsHelper) maybePutInTimeout(ctx context.Context, cfg *config.Config, conn net.Conn, noteFailure bool) bool {
	if cfg == nil || !cfg.Behaviors.LimitFailedBinds {
		return false
	}

	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.maybePutInTimeout")
	defer span.End()

	l.limiter.Lock()
	defer l.limiter.Unlock()

	remoteAddr := l.getAddr(ctx, conn)
	now := time.Now()
	// if we have a failed bind...
	if noteFailure {
		info, ok := l.limiter.sources[remoteAddr]
		if !ok {
			info = &sourceInfo{}
			l.limiter.sources[remoteAddr] = info
		}
		info.lastSeen = now
		if info.waitUntil.After(now) {
			return true
		}
		info.failures = append(info.failures, now)
		// if we now have 3 failed binds in a row
		if len(info.failures) >= cfg.Behaviors.NumberOfFailedBinds {
			// we cannot have more than 3 failed binds in our list so pop the oldest one
			oldest := info.failures[0]
			info.failures = info.failures[1:]
			// if we have 3 failed bind in a row in less than 3 seconds
			if oldest.Add(cfg.Behaviors.PeriodOfFailedBinds * time.Second).After(now) {
				// we will wait for 'n' seconds no matter what happens next
				info.waitUntil = now.Add(cfg.Behaviors.BlockFailedBindsFor * time.Second)
				// purge our failure queue until we resume accepting operations
				info.failures = nil
			}
		}
	}
	// Prune old IPs
	// TODO We should ensure that the time between prunings is bigger than the time to determine rapid failed binds
	if l.limiter.nextPruning.Before(now) {
		for sourceIP, sourceInfo := range l.limiter.sources {
			if sourceInfo.lastSeen.Add(cfg.Behaviors.PruneSourcesOlderThan * time.Second).Before(now) {
				delete(l.limiter.sources, sourceIP)
			}
		}
		l.limiter.nextPruning = now.Add(cfg.Behaviors.PruneSourceTableEvery * time.Second)
	}
	return false
}

func (l LDAPOpsHelper) getAddr(ctx context.Context, conn net.Conn) string {
	ctx, span := l.tracer.Start(ctx, "handler.LDAPOpsHelper.getAddr")
	defer span.End()

	fullAddr := conn.RemoteAddr().String()
	sep := strings.LastIndex(fullAddr, ":")
	if sep == -1 {
		return fullAddr
	}
	return fullAddr[0:sep]
}
