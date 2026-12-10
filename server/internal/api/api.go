// Package api is the duckdb-secrets/1 HTTP surface of the reference server (specs/003,
// website/docs/protocol.md). Every decision uses the caller's own principals - under a delegation grant, the
// actor's for `use` (specs/009); nothing here logs a token or a secret's material.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hugr-lab/tresor/server/internal/auth"
	"github.com/hugr-lab/tresor/server/internal/config"
	"github.com/hugr-lab/tresor/server/internal/store"
)

// Protocol is the discovery document's protocol string.
const Protocol = "duckdb-secrets/1"

// the per-secret verbs, in the protocol's order (specs/009): `use` from a grant to a role or group; the
// management verbs are the admins'
var (
	allVerbs    = []string{"use", "update", "delete", "annotate", "grant"}
	manageVerbs = []string{"update", "delete", "annotate", "grant"}
)

// Server serves the protocol.
type Server struct {
	cfg      *config.Config
	verifier *auth.Verifier
	store    *store.Store
	vars     *store.Variables // specs/018
	log      *slog.Logger
	now      func() time.Time
	grants   grants
	direct   directCache // tokens minted for callers reading directly (specs/010)
}

// New wires a server; the verifier and the store are the caller's.
func New(cfg *config.Config, verifier *auth.Verifier, st *store.Store, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, verifier: verifier, store: st, vars: st.Variables(), log: log, now: time.Now}
	// a store from before specs/009 may hold grants the model no longer honours: say so, once, by name
	for _, sec := range st.List() {
		for _, g := range sec.Grants {
			if !roleOrGroup(g.Principal) || !slices.Equal(g.Verbs, []string{"use"}) {
				log.Warn("a grant from before specs/009 is ignored: grants give use to roles and groups only",
					"secret", sec.Name, "grant", g.ID)
			}
		}
	}
	return s
}

// Handler returns the routes, under the path of public_url (a service may live below a base path: the
// client asks <base>/.well-known/duckdb-secrets and appends /v1/... to `api`).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/duckdb-secrets", s.discovery)
	mux.HandleFunc("GET /v1/whoami", s.authed(s.whoami))
	mux.HandleFunc("GET /v1/secrets", s.authed(s.listSecrets))
	mux.HandleFunc("GET /v1/secrets/{name}", s.authed(s.getSecret))
	mux.HandleFunc("PUT /v1/secrets/{name}", s.authed(s.putSecret))
	mux.HandleFunc("DELETE /v1/secrets/{name}", s.authed(s.deleteSecret))
	mux.HandleFunc("PATCH /v1/secrets/{name}", s.authed(s.patchSecret))
	// specs/048: a computed parameter, from the caller's input (unwrap.go)
	mux.HandleFunc("POST /v1/secrets/{name}/mint", s.authed(s.mintSecret))
	mux.HandleFunc("GET /v1/secrets/{name}/grants", s.authed(s.listGrants))
	mux.HandleFunc("PUT /v1/secrets/{name}/grants/{id}", s.authed(s.putGrant))
	mux.HandleFunc("DELETE /v1/secrets/{name}/grants/{id}", s.authed(s.deleteGrant))
	// specs/018: variables - the secrets' rules (names, grants, conditional writes), their own namespace
	mux.HandleFunc("GET /v1/variables", s.authed(s.listVariables))
	mux.HandleFunc("GET /v1/variables/{name}", s.authed(s.getVariable))
	mux.HandleFunc("PUT /v1/variables/{name}", s.authed(s.putVariable))
	mux.HandleFunc("DELETE /v1/variables/{name}", s.authed(s.deleteSecret))
	mux.HandleFunc("PATCH /v1/variables/{name}", s.authed(s.patchSecret))
	mux.HandleFunc("GET /v1/variables/{name}/grants", s.authed(s.listGrants))
	mux.HandleFunc("PUT /v1/variables/{name}/grants/{id}", s.authed(s.putGrant))
	mux.HandleFunc("DELETE /v1/variables/{name}/grants/{id}", s.authed(s.deleteGrant))
	mux.HandleFunc("POST /v1/delegations", s.authed(s.exchange))
	mux.HandleFunc("DELETE /v1/delegations/{id}", s.authed(s.revokeGrant))
	mux.HandleFunc("DELETE /v1/delegations", s.authed(s.revokeGrants))
	// anything else - an unknown path, a known path with another method - is a problem document too
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		problem(w, http.StatusNotFound, "not_found", "no such resource: "+r.Method+" "+r.URL.Path)
	})
	var h http.Handler = mux
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && strings.TrimRight(u.Path, "/") != "" {
		h = http.StripPrefix(strings.TrimRight(u.Path, "/"), mux)
	}
	return s.logged(s.cors(h))
}

// cors answers the browsers of the configured origins (tresor specs/020): the page's DuckDB-wasm calls the API with
// a bearer token - no cookies, so no Allow-Credentials. A preflight is answered here, before the routes; any other
// origin gets no CORS header, and the browser refuses the answer.
func (s *Server) cors(next http.Handler) http.Handler {
	if len(s.cfg.CORSOrigins) == 0 {
		return next
	}
	allowed := map[string]bool{}
	for _, origin := range s.cfg.CORSOrigins {
		allowed[origin] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" || !allowed[origin] {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Expose-Headers", "ETag")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Add("Vary", "Access-Control-Request-Method")
			w.Header().Add("Vary", "Access-Control-Request-Headers")
			w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, PATCH, DELETE, POST")
			w.Header().Set("Access-Control-Allow-Headers",
				"Authorization, Content-Type, Accept, Delegation, If-Match, If-None-Match, traceparent, X-Correlation-Id")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- plumbing --------------------------------------------------------------------------------------

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

type callerKey struct{}

func callerOf(r *http.Request) *auth.Caller {
	c, _ := r.Context().Value(callerKey{}).(*auth.Caller)
	return c
}

// logged is the request log: method, path, status, subject, and the trace ids and correlation id a well-formed
// traceparent / X-Correlation-Id names - never a header as it came, nor a body.
func (s *Server) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		start := time.Now()
		holder := &auth.Caller{}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), loggedCallerKey{}, holder)))
		attrs := []any{"method", r.Method, "path", loggedPath(r.URL.Path), "status", rec.status,
			"subject", holder.Subject, "ms", time.Since(start).Milliseconds()}
		// the caller's trace (protocol, Tracing): its ids, so the line can be found from the client's trace
		if traceID, spanID, ok := traceIDs(r.Header.Get("traceparent")); ok {
			attrs = append(attrs, "trace_id", traceID, "parent_span_id", spanID)
		}
		if id, ok := correlationID(r.Header.Get("X-Correlation-Id")); ok {
			attrs = append(attrs, "correlation_id", id)
		}
		s.log.Info("request", attrs...)
	})
}

// traceIDs reads a W3C traceparent (version 00): the trace id and the parent span id; ok false for anything
// malformed, which is then ignored - never logged as it came.
func traceIDs(header string) (traceID, spanID string, ok bool) {
	parts := strings.Split(header, "-")
	if len(header) != 55 || len(parts) != 4 || parts[0] != "00" || !lowerHex(parts[1], 32) ||
		!lowerHex(parts[2], 16) || !lowerHex(parts[3], 2) {
		return "", "", false
	}
	if parts[1] == strings.Repeat("0", 32) || parts[2] == strings.Repeat("0", 16) {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// correlationID reads an X-Correlation-Id (protocol, Tracing: 1-128 characters of [A-Za-z0-9._:-]); ok false for
// anything else, which is then ignored - never logged as it came.
func correlationID(header string) (string, bool) {
	if len(header) == 0 || len(header) > 128 {
		return "", false
	}
	for i := 0; i < len(header); i++ {
		c := header[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' ||
			c == ':' || c == '-') {
			return "", false
		}
	}
	return header, true
}

func lowerHex(text string, size int) bool {
	if len(text) != size {
		return false
	}
	for _, c := range text {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type loggedCallerKey struct{}

// loggedPath is a request's path as logged: a delegation grant's id is a bearer credential, so the path
// that names one (DELETE /v1/delegations/{id}) is logged without it.
func loggedPath(path string) string {
	if i := strings.Index(path, "/v1/delegations/"); i >= 0 {
		return path[:i] + "/v1/delegations/…"
	}
	return path
}

// authed verifies the bearer token; a failure is 401 unauthenticated with the reason in the log only.
func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// the scheme is case-insensitive (RFC 9110 §11.1)
		header := r.Header.Get("Authorization")
		scheme, raw, ok := strings.Cut(header, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(raw) == "" {
			problem(w, http.StatusUnauthorized, "unauthenticated", "a bearer token is required")
			return
		}
		caller, err := s.verifier.Verify(r.Context(), strings.TrimSpace(raw))
		if err != nil {
			s.log.Warn("token refused", "reason", err.Error())
			problem(w, http.StatusUnauthorized, "unauthenticated", "token missing, invalid or expired")
			return
		}
		if r.Header.Get("Delegation") != "" {
			// a server acting for a user: its own token proved who it is, the grant says for whom
			user, gr, err := s.delegated(r, caller)
			if err != nil {
				s.log.Warn("delegation refused", "actor", caller.Owner(), "reason", err.Error())
				problem(w, http.StatusUnauthorized, "unauthenticated", "the delegation grant is not valid for this caller")
				return
			}
			caller = user
			r = r.WithContext(context.WithValue(r.Context(), grantKey{}, gr))
		}
		if holder, ok := r.Context().Value(loggedCallerKey{}).(*auth.Caller); ok {
			subject := caller.Owner() // never the grant id
			if caller.Actor != "" {
				subject += " via " + caller.Actor
			}
			*holder = auth.Caller{Subject: subject}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller)))
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// problem is an RFC 9457 error with a type from the protocol's list.
func problem(w http.ResponseWriter, status int, kind, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": kind, "title": kind, "status": status, "detail": detail})
}

// readJSON reads one JSON document of at most 1 MiB, with no unknown fields and nothing after it.
func readJSON(r *http.Request, into any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil {
		return err
	}
	if len(body) > 1<<20 {
		return errors.New("the body is larger than 1 MiB")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the JSON document")
	}
	return nil
}

// --- permissions ------------------------------------------------------------------------------------

func (s *Server) isAdmin(c *auth.Caller) bool {
	return slices.ContainsFunc(s.cfg.Policy.Admins, c.Has)
}

// verbs is what the caller may do with sec (specs/009): `use` when a grant names one of its roles or groups,
// and the management verbs for an admin (an admin role implies no `use`). Under a delegation grant `use` is
// the USER's own, through an actor the policy lets pass it (specs/059: nothing of the server's), and a
// management verb passes only for a user who is an admin, when the actor policy lists it - administration
// through a duckdb-acl node.
func (s *Server) verbs(c *auth.Caller, sec *store.Secret) []string {
	out := []string{} // a list, never null
	if c.Actor != "" {
		allowed := s.actorVerbs(c.Actor, c.ActorIssuer)
		if slices.Contains(allowed, "use") && usable(sec, c.Principals) {
			out = append(out, "use")
		}
		// administration through a server: the user's own admin role, and the verbs the policy lets it pass on
		if s.isAdmin(c) {
			for _, v := range manageVerbs {
				if slices.Contains(allowed, v) {
					out = append(out, v)
				}
			}
		}
		return out
	}
	if usable(sec, c.Principals) {
		out = append(out, "use")
	}
	if s.isAdmin(c) {
		out = append(out, manageVerbs...)
	}
	return out
}

// usable: a grant gives `use` to one of these principals - a role: or group: grant only. A grant a store kept
// from before specs/009 (to a subject: or a client:, or of other verbs) gives nothing: it is reported at
// start and ignored.
func usable(sec *store.Secret, principals []string) bool {
	if ownType(sec.Type) {
		return false // a service's own type is never used by anyone (specs/050)
	}
	for _, g := range sec.Grants {
		if roleOrGroup(g.Principal) && slices.Contains(g.Verbs, "use") && slices.Contains(principals, g.Principal) {
			return true
		}
	}
	return false
}

func roleOrGroup(p string) bool {
	role, isRole := strings.CutPrefix(p, "role:")
	group, isGroup := strings.CutPrefix(p, "group:")
	return (isRole && role != "") || (isGroup && group != "")
}

// mayCreate: only admins create - through a server too, when the actor policy lists `create`.
func (s *Server) mayCreate(c *auth.Caller, name string) bool {
	if !s.isAdmin(c) {
		return false
	}
	return c.Actor == "" || slices.Contains(s.actorVerbs(c.Actor, c.ActorIssuer), "create")
}

// namespace is what a route keeps: the secrets, or the variables (specs/018) - the same rules for both.
type namespace interface {
	List() []*store.Secret
	Get(name string) (*store.Secret, error)
	Update(name string, fn func(current *store.Secret) (*store.Secret, error)) (*store.Secret, error)
}

// of answers the namespace a request addresses, and what to call one of its entries - from the route it
// matched, never from its path: a secret's name may hold "/v1/variables" (percent-encoded on the wire).
func (s *Server) of(r *http.Request) (namespace, string) {
	if strings.Contains(r.Pattern, "/v1/variables") {
		return s.vars, "variable"
	}
	return s.store, "secret"
}

// describe is an entry as the protocol describes it: a secret's descriptor, or a variable's.
func (s *Server) describe(r *http.Request, sec *store.Secret, verbs []string) map[string]any {
	if _, kind := s.of(r); kind == "variable" {
		return variableDescriptor(sec, verbs)
	}
	return descriptor(sec, verbs)
}

// visible fetches a secret (or a variable) the caller holds any verb on (under a grant: the actor's use, an
// admin's management through it); an invisible one is the same 404 as a missing one, so a name's existence
// does not leak.
func (s *Server) visible(w http.ResponseWriter, r *http.Request, c *auth.Caller, name string) (*store.Secret, []string, bool) {
	ns, kind := s.of(r)
	sec, err := ns.Get(name)
	if err == nil {
		verbs := s.verbs(c, sec)
		if len(verbs) > 0 {
			return sec, verbs, true
		}
	}
	problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no %s %q", kind, name))
	return nil, nil, false
}

// --- discovery and identity ------------------------------------------------------------------------

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	issuers := make([]map[string]any, 0, len(s.cfg.Issuers))
	for _, is := range s.cfg.Issuers {
		entry := map[string]any{"issuer": is.Issuer, "audience": is.Audience}
		if is.ClientID != "" {
			entry["client_id"] = is.ClientID
		}
		if is.Scopes != nil {
			entry["scopes"] = is.Scopes
		}
		if is.HumanFlows != nil {
			entry["human_flows"] = is.HumanFlows
		}
		if is.ServiceFlows != nil {
			entry["service_flows"] = is.ServiceFlows
		}
		if is.AudienceParameter {
			entry["audience_parameter"] = true
		}
		issuers = append(issuers, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"protocol": Protocol,
		"api":      strings.TrimRight(s.cfg.PublicURL, "/"),
		"issuers":  issuers,
		"capabilities": map[string]bool{
			"write": true, "annotate": true, "dynamic": true, "delegation": true, "variables": true,
			"mint": true, // computed parameters (specs/048, 050): the keys are tresor_unwrap_key secrets
		},
	})
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	// only admins create (specs/009) - through a server only if its actor policy lists create
	create := s.mayCreate(c, "")
	roles := []string{}
	for _, p := range c.Principals {
		if !strings.HasPrefix(p, "subject:") {
			roles = append(roles, p)
		}
	}
	body := map[string]any{
		"issuer":      c.Issuer,
		"subject":     c.Subject,
		"roles":       roles,
		"actor":       nilIfEmpty(c.Actor),
		"expires_at":  c.ExpiresAt.UTC().Format(time.RFC3339),
		"permissions": map[string]any{"create": create},
	}
	if name := displayName(c.Claims); name != "" {
		body["name"] = name // for people to read (tresor specs/041); absent when the token carries none
	}
	writeJSON(w, http.StatusOK, body)
}

// displayName is who a token's subject is, for people to read: preferred_username, else name, else email, else
// upn (Entra's v1 tokens). Never an identity (the protocol forbids deciding anything by it).
func displayName(claims map[string]any) string {
	for _, claim := range []string{"preferred_username", "name", "email", "upn"} {
		if v, ok := claims[claim].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func nilIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// --- secrets -----------------------------------------------------------------------------------------

func descriptor(sec *store.Secret, verbs []string) map[string]any {
	if verbs == nil {
		verbs = []string{}
	}
	scope := sec.Scope
	if scope == nil {
		scope = []string{}
	}
	return map[string]any{
		"name":        sec.Name,
		"type":        sec.Type,
		"provider":    servedProvider(sec), // the consumer's (specs/029)
		"scope":       scope,
		"comment":     sec.Comment,
		"owner":       sec.Owner,
		"created_at":  sec.CreatedAt.UTC().Format(time.RFC3339),
		"updated_at":  sec.UpdatedAt.UTC().Format(time.RFC3339),
		"version":     strconv.FormatInt(sec.Version, 10),
		"dynamic":     isDynamic(sec), // a parameter generated per caller (specs/010, 029)
		"permissions": verbs,
	}
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	typ := r.URL.Query().Get("type")
	out := []map[string]any{}
	for _, sec := range s.store.List() {
		if (typ != "" && !strings.EqualFold(sec.Type, typ)) || ownType(sec.Type) {
			continue // a service's own type is never listed (specs/050), not even asked for by ?type=
		}
		if verbs := s.verbs(c, sec); len(verbs) > 0 {
			out = append(out, descriptor(sec, verbs))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getSecret(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	sec, verbs, ok := s.visible(w, r, c, r.PathValue("name"))
	if !ok {
		return
	}
	if ownType(sec.Type) {
		// a service's own type (specs/050): its material is never served - the answer for a missing secret
		problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no secret %q", sec.Name))
		return
	}
	if !slices.Contains(verbs, "use") {
		s.refuse(w, c, "use")
		return
	}
	body := descriptor(sec, verbs)
	// generated parameters (specs/010, 029): made for the effective caller - the caller's own, or under a
	// grant the grant's user's
	params, redact, expires, refusal := s.material(r, c, sec)
	if refusal != nil {
		problem(w, refusal.status, refusal.kind, refusal.detail)
		return
	}
	body["params"] = params
	body["redact_keys"] = redact
	body["expires_at"] = nil
	if !expires.IsZero() {
		body["expires_at"] = expires.UTC().Format(time.RFC3339)
	}
	w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(sec.Version, 10)))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, body)
}

type secretBody struct {
	Type       string                     `json:"type"`
	Provider   string                     `json:"provider"`
	Scope      []string                   `json:"scope"`
	Params     map[string]json.RawMessage `json:"params"`
	RedactKeys []string                   `json:"redact_keys"`
	Comment    *string                    `json:"comment"`
}

// validParams: every value a string or {type, value} (protocol, Material); no two names equal under case folding
// (DuckDB's keys are case-insensitive, and the mint finds a param in any case).
func validParams(params map[string]json.RawMessage, redact []string) error {
	names := make([]string, 0, len(params))
	for key := range params {
		names = append(names, key)
	}
	slices.Sort(names)
	for i, key := range names { // as the mint compares them: strings.EqualFold
		for _, other := range names[i+1:] {
			if strings.EqualFold(key, other) {
				return fmt.Errorf("parameters %q and %q differ only in case: a secret's parameter names are "+
					"case-insensitive", key, other)
			}
		}
	}
	for key, raw := range params {
		if key == "" {
			return errors.New("an empty parameter name")
		}
		if strings.TrimSpace(string(raw)) == "null" {
			return fmt.Errorf("parameter %q is null", key)
		}
		var str string
		if json.Unmarshal(raw, &str) == nil {
			continue
		}
		var typed struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if dec.Decode(&typed) != nil || typed.Type == "" || typed.Value == nil || string(typed.Value) == "null" {
			return fmt.Errorf("parameter %q is neither a string nor {type, value}", key)
		}
	}
	for _, k := range redact {
		if _, ok := params[k]; !ok {
			return fmt.Errorf("redact key %q is not a parameter", k)
		}
	}
	return nil
}

// protocolName refuses what protocol.md lets a service refuse in a secret's name or a grant's id (specs/016):
// empty, over 200 characters, not UTF-8, whitespace at an edge, a control character.
func protocolName(name string) error {
	if name == "" {
		return errors.New("is empty")
	}
	if !utf8.ValidString(name) {
		return errors.New("is not UTF-8")
	}
	if utf8.RuneCountInString(name) > 200 {
		return errors.New("is longer than 200 characters")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("holds a control character")
		}
	}
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	if unicode.IsSpace(first) || unicode.IsSpace(last) {
		return errors.New("begins or ends with whitespace")
	}
	return nil
}

func (s *Server) putSecret(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	name := r.PathValue("name")
	if err := protocolName(name); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "the secret's name "+err.Error())
		return
	}
	var body secretBody
	if err := readJSON(r, &body); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "the body is not a secret: "+err.Error())
		return
	}
	if body.Type == "" {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "type is required")
		return
	}
	if err := validParams(body.Params, body.RedactKeys); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	if body.Provider == tokenExchangeProvider {
		if err := s.validMinted(body.Type, body.Params); err != nil {
			problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
			return
		}
	}
	// generated parameters (specs/029): well formed; only administrators write any secret at all
	if err := s.validGenerators(body.Type, body.Provider, body.Params); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	// a service's own type (specs/050): a tresor_unwrap_key's keys, RSA of 1024-4096 bits
	if err := validOwnType(nil, body.Type, body.Params); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	// operations (specs/048, 050): each a tresor_unwrap_key secret the writer holds update on - checked for an
	// admin only: anyone else is refused the write itself (403, by upsert), whatever it references
	if err := s.validOperations(c, body.Params); err != nil && s.isAdmin(c) {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", err.Error())
		return
	}
	now := s.now()
	s.upsert(w, r, name, func() *store.Secret {
		return &store.Secret{
			Type: body.Type, Provider: body.Provider, Scope: body.Scope, Params: body.Params,
			RedactKeys: body.RedactKeys, Comment: deref(body.Comment), Owner: c.Owner(),
			CreatedAt: now, UpdatedAt: now, Version: 1,
		}
	}, func(next *store.Secret) error {
		// a replace keeps a secret of the service's own type one, and any other none
		if err := validOwnType(next, body.Type, body.Params); err != nil {
			return err
		}
		next.Type, next.Provider, next.Scope = body.Type, body.Provider, body.Scope
		next.Params, next.RedactKeys = body.Params, body.RedactKeys
		if body.Comment != nil {
			next.Comment = *body.Comment
		}
		return nil
	})
}

// upsert is a PUT of a secret or a variable (specs/005, 018): created under the caller's `create`, or
// replaced under its `update`, as the preconditions allow. If-None-Match: "*" (CREATE) fails on any existing
// entry; with an ETag, on that version only. created builds a new entry; change applies the body to a copy, or
// refuses it (422 invalid_secret, after the permission and the preconditions).
func (s *Server) upsert(w http.ResponseWriter, r *http.Request, name string, created func() *store.Secret,
	change func(next *store.Secret) error) {
	c := callerOf(r)
	ns, kind := s.of(r)
	ifNoneMatch := strings.TrimSpace(r.Header.Get("If-None-Match"))
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	type refusal struct {
		status       int
		kind, detail string
	}
	var refused *refusal
	now := s.now()
	isNew := false
	saved, err := ns.Update(name, func(current *store.Secret) (*store.Secret, error) {
		if current == nil {
			if !s.mayCreate(c, name) {
				kind := "no_verb"
				if c.Actor != "" {
					kind = "actor_not_allowed"
				}
				refused = &refusal{http.StatusForbidden, kind, "the caller may not create " + strconv.Quote(name)}
				return nil, errors.New("refused")
			}
			if ifMatch != "" { // after the permission: a precondition must not tell a name exists
				return nil, store.ErrPrecondition
			}
			isNew = true
			return created(), nil
		}
		verbs := s.verbs(c, current)
		if len(verbs) == 0 || (!slices.Contains(verbs, "update") && !s.mayCreate(c, name)) {
			// invisible, or not ours to create: the same answer as for a missing name the caller may not
			// create - neither tells that the name exists
			kind := "no_verb"
			if c.Actor != "" {
				kind = "actor_not_allowed"
			}
			refused = &refusal{http.StatusForbidden, kind, "the caller may not create " + strconv.Quote(name)}
			return nil, errors.New("refused")
		}
		currentTag := strconv.Quote(strconv.FormatInt(current.Version, 10))
		if ifNoneMatch == "*" || (ifNoneMatch != "" && ifNoneMatch == currentTag) {
			return nil, store.ErrPrecondition
		}
		if ifMatch != "" && ifMatch != currentTag && ifMatch != "*" {
			return nil, store.ErrPrecondition
		}
		if !slices.Contains(verbs, "update") {
			kind := "no_verb"
			if c.Actor != "" {
				kind = "actor_not_allowed" // through a server only for admins, as its policy lists (specs/009)
			}
			refused = &refusal{http.StatusForbidden, kind, "the caller's roles do not hold update"}
			return nil, errors.New("refused")
		}
		next := *current
		if err := change(&next); err != nil {
			refused = &refusal{http.StatusUnprocessableEntity, "invalid_secret", err.Error()}
			return nil, errors.New("refused")
		}
		next.UpdatedAt = now
		next.Version++
		return &next, nil
	})
	switch {
	case refused != nil:
		problem(w, refused.status, refused.kind, refused.detail)
	case errors.Is(err, store.ErrPrecondition):
		problem(w, http.StatusPreconditionFailed, "precondition_failed", "If-None-Match / If-Match not met")
	case err != nil:
		s.log.Error("store write failed", kind, name, "error", err.Error())
		problem(w, http.StatusServiceUnavailable, "service_unavailable", "the store could not be written")
	default:
		w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(saved.Version, 10)))
		status := http.StatusOK
		if isNew {
			status = http.StatusCreated
		}
		writeJSON(w, status, s.describe(r, saved, s.verbs(c, saved)))
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// mutate runs a change that needs `verb` on a visible secret; fn may refuse with a problem of its own.
func (s *Server) mutate(w http.ResponseWriter, r *http.Request, verb string,
	fn func(current *store.Secret) (*store.Secret, error)) (*store.Secret, bool) {
	c := callerOf(r)
	name := r.PathValue("name")
	ns, kind := s.of(r)
	var missing, forbidden bool
	saved, err := ns.Update(name, func(current *store.Secret) (*store.Secret, error) {
		if current == nil {
			missing = true
			return nil, store.ErrNotFound
		}
		verbs := s.verbs(c, current)
		if len(verbs) == 0 {
			missing = true
			return nil, store.ErrNotFound
		}
		if !slices.Contains(verbs, verb) {
			forbidden = true
			return nil, errors.New("refused")
		}
		return fn(current)
	})
	switch {
	case missing:
		problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no %s %q", kind, name))
	case forbidden:
		s.refuse(w, c, verb)
	case errors.Is(err, errNotHeld):
		problem(w, http.StatusForbidden, "no_verb", strings.TrimPrefix(err.Error(), errNotHeld.Error()+": "))
	case errors.Is(err, errInvalid):
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", strings.TrimPrefix(err.Error(), errInvalid.Error()+": "))
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found", "no such grant")
	case err != nil:
		s.log.Error("store write failed", kind, name, "error", err.Error())
		problem(w, http.StatusServiceUnavailable, "service_unavailable", "the store could not be written")
	default:
		return saved, true
	}
	return nil, false
}

var (
	errInvalid = errors.New("invalid")
	errNotHeld = errors.New("not held")
)

func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.mutate(w, r, "delete", func(*store.Secret) (*store.Secret, error) { return nil, nil }); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) patchSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Comment *string `json:"comment"`
	}
	if err := readJSON(r, &body); err != nil || body.Comment == nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "PATCH takes {\"comment\": \"...\"}")
		return
	}
	now := s.now()
	saved, ok := s.mutate(w, r, "annotate", func(current *store.Secret) (*store.Secret, error) {
		current.Comment = *body.Comment
		current.UpdatedAt = now
		current.Version++
		return current, nil
	})
	if ok {
		writeJSON(w, http.StatusOK, s.describe(r, saved, s.verbs(callerOf(r), saved)))
	}
}

// --- grants ------------------------------------------------------------------------------------------

func grantList(sec *store.Secret) []store.Grant {
	if sec.Grants == nil {
		return []store.Grant{}
	}
	return sec.Grants
}

func (s *Server) listGrants(w http.ResponseWriter, r *http.Request) {
	sec, verbs, ok := s.visible(w, r, callerOf(r), r.PathValue("name"))
	if !ok {
		return
	}
	if !slices.Contains(verbs, "grant") {
		s.refuse(w, callerOf(r), "grant")
		return
	}
	writeJSON(w, http.StatusOK, grantList(sec))
}

func (s *Server) putGrant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Principal string   `json:"principal"`
		Verbs     []string `json:"verbs"`
	}
	if err := readJSON(r, &body); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "a grant is {principal, verbs[]}")
		return
	}
	id := r.PathValue("id")
	if err := protocolName(id); err != nil {
		problem(w, http.StatusUnprocessableEntity, "invalid_secret", "the grant's id "+err.Error())
		return
	}
	saved, ok := s.mutate(w, r, "grant", func(current *store.Secret) (*store.Secret, error) {
		// a service's own type is never granted (specs/050)
		if ownType(current.Type) {
			return nil, fmt.Errorf("%w: a %s secret is never granted: the service reads it itself", errInvalid,
				unwrapKeyType)
		}
		// a grant gives `use` to a role or a group (specs/009): never one user, never a management verb
		role, isRole := strings.CutPrefix(body.Principal, "role:")
		group, isGroup := strings.CutPrefix(body.Principal, "group:")
		if !(isRole && role != "") && !(isGroup && group != "") {
			return nil, fmt.Errorf("%w: a grant names a role: or a group: principal", errInvalid)
		}
		if len(body.Verbs) != 1 || body.Verbs[0] != "use" {
			return nil, fmt.Errorf("%w: a grant gives use, and only use", errInvalid)
		}
		grant := store.Grant{ID: id, Principal: body.Principal, Verbs: body.Verbs}
		replaced := false
		for i := range current.Grants {
			if current.Grants[i].ID == id {
				current.Grants[i] = grant
				replaced = true
			}
		}
		if !replaced {
			current.Grants = append(current.Grants, grant)
		}
		current.Version++
		current.UpdatedAt = s.now()
		return current, nil
	})
	if ok {
		writeJSON(w, http.StatusOK, grantList(saved))
	}
}

func (s *Server) deleteGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, ok := s.mutate(w, r, "grant", func(current *store.Secret) (*store.Secret, error) {
		kept := current.Grants[:0]
		found := false
		for _, g := range current.Grants {
			if g.ID == id {
				found = true
				continue
			}
			kept = append(kept, g)
		}
		if !found {
			return nil, store.ErrNotFound
		}
		current.Grants = kept
		current.Version++
		current.UpdatedAt = s.now()
		return current, nil
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func validPrincipal(p string) bool {
	for _, prefix := range []string{"role:", "group:", "subject:", "client:"} {
		if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			return true
		}
	}
	return false
}
