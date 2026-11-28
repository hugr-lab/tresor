// Package config reads and validates the reference server's configuration (specs/003).
package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the whole server configuration.
type Config struct {
	Listen    string   `yaml:"listen"`
	PublicURL string   `yaml:"public_url"`
	TLS       TLS      `yaml:"tls"`
	Store     Store    `yaml:"store"`
	Issuers   []Issuer `yaml:"issuers"`
	Policy    Policy   `yaml:"policy"`
	// CORSOrigins are the web pages' origins allowed to call the API from a browser (tresor specs/020: DuckDB-wasm in
	// a web application). Empty: no CORS answers, browsers refuse every cross-origin call.
	CORSOrigins []string `yaml:"cors_origins"`
	// UnwrapKeys are the RSA private keys a computed parameter `mint+unwrap://key/<name>` unwraps with (tresor
	// specs/048), by name: PEM files, each holding one or more keys (a rotated certificate's keys under one name).
	// Read at load; a secret's certificates choose which of a name's keys may serve it. With any, discovery
	// advertises capabilities.mint.
	UnwrapKeys map[string]PEMFiles `yaml:"unwrap_keys"`
	// Unwrap are UnwrapKeys' keys as loaded, by name.
	Unwrap map[string][]*rsa.PrivateKey `yaml:"-"`
	// PublicParams are, by a secret's type, the params its descriptor shows (tresor specs/048 `public`); a type
	// named here takes this list over the built-in one (mssql_backup_key: certificates and thumbprints, and the
	// singular certificate and thumbprint).
	PublicParams map[string][]string `yaml:"public_params"`
}

// PEMFiles are one or more PEM files: a path, or a list of them.
type PEMFiles []string

// UnmarshalYAML takes a path or a list of paths.
func (p *PEMFiles) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*p = PEMFiles{node.Value}
		return nil
	}
	var list []string
	if err := node.Decode(&list); err != nil {
		return errors.New("a PEM file's path, or a list of paths")
	}
	*p = list
	return nil
}

// builtinPublic are the public params of a type no public_params entry names.
var builtinPublic = map[string][]string{
	"mssql_backup_key": {"certificates", "thumbprints", "certificate", "thumbprint"},
}

// PublicParamsOf are a type's public params: the configuration's for the type, else the built-in ones.
func (c *Config) PublicParamsOf(typ string) []string {
	for t, params := range c.PublicParams {
		if strings.EqualFold(t, typ) {
			return params
		}
	}
	return builtinPublic[strings.ToLower(typ)]
}

// TLS names the certificate the server serves with; empty means plain http (loopback only).
type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Store says where the secrets are kept: memory when Path is empty, else an encrypted file.
type Store struct {
	Path   string `yaml:"path"`
	KeyEnv string `yaml:"key_env"`
}

// Issuer is one identity provider the server accepts tokens from.
type Issuer struct {
	Issuer       string   `yaml:"issuer"`
	Audience     string   `yaml:"audience"`
	ClientID     string   `yaml:"client_id"`
	Scopes       []string `yaml:"scopes"`
	HumanFlows   []string `yaml:"human_flows"`
	ServiceFlows []string `yaml:"service_flows"`
	// AudienceParameter asks clients to send `audience=<audience>` on the IdP's requests: an IdP that picks a
	// token's audience from that parameter rather than its configuration (Auth0; tresor specs/013).
	AudienceParameter bool     `yaml:"audience_parameter"`
	RolesClaim        string   `yaml:"roles_claim"`
	GroupsClaim       string   `yaml:"groups_claim"`
	Algorithms        []string `yaml:"algorithms"`
	// Service says how this issuer's client-credentials tokens are told apart from people's. Without
	// it every caller of the issuer is a person: no claim is a service marker by convention (RFC 9068
	// puts client_id into every access token, a person's included).
	Service *ServiceRule `yaml:"service"`
	// Exchange is the service's own confidential client at this issuer (specs/010): with it the service
	// mints `token_exchange` secrets - a token for the caller - by RFC 8693 token exchange.
	Exchange *ExchangeClient `yaml:"exchange"`
}

// ExchangeClient names the service's client at an issuer; its secret comes from the environment, never
// from the file.
type ExchangeClient struct {
	ClientID        string `yaml:"client_id"`
	ClientSecretEnv string `yaml:"client_secret_env"`
	ClientSecret    string `yaml:"-"` // read from ClientSecretEnv at load
}

// ServiceRule marks a token as a service's: Claim is present (and equals Equals, when set); the
// client's name is ClientClaim (default azp).
type ServiceRule struct {
	Claim       string `yaml:"claim"`
	Equals      string `yaml:"equals"`
	ClientClaim string `yaml:"client_claim"`
}

// Policy is the service-level part of the permissions (specs/009): the admins, who alone manage secrets
// and grant their use, and the servers allowed to act for users.
type Policy struct {
	Admins []string `yaml:"admins"`
	// Actors are the servers allowed to act for users (delegation grants). Under a grant `use` is the actor's
	// own (what an admin granted the server); a management verb listed here passes through the server only for
	// a user who is an admin themselves - administration through a duckdb-acl node (specs/009).
	Actors []ActorRule `yaml:"actors"`
	// Create is gone (specs/009): kept only to refuse a config that still has it, with a word on why
	Create any `yaml:"create"`
}

// ActorRule lets a service (a client: principal) act for users with the verbs listed: `use` (its own grants),
// and the management verbs and `create` it may pass on for admins. Issuer, when set, pins the actor to the
// issuer its token must come from: a client: name is not issuer-qualified, and a same-named client of another
// configured issuer must not pass for it.
type ActorRule struct {
	Principal string   `yaml:"principal"`
	Issuer    string   `yaml:"issuer"`
	Verbs     []string `yaml:"verbs"`
}

// Load reads and validates a YAML file.
func Load(file string) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse validates a YAML document; unknown keys are an error, not ignored.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &cfg, nil
}

var allowedAlgorithms = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true, "EdDSA": true,
}

// the per-secret verbs (specs/009): `use`, granted to roles and groups; the rest are the admins'
var knownVerbs = map[string]bool{
	"use": true, "update": true, "delete": true, "annotate": true, "grant": true,
}

// KnownVerb says whether v is one of the protocol's per-secret verbs.
func KnownVerb(v string) bool { return knownVerbs[v] }

func (c *Config) validate() error {
	if c.Listen == "" {
		return errors.New("listen is required")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return errors.New("tls needs both cert and key")
	}
	if c.TLS.Cert == "" && !IsLoopback(host) {
		return fmt.Errorf("plain http is allowed only on a loopback listen address, not %q - configure tls", host)
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("public_url %q must be an absolute http(s) URL", c.PublicURL)
	}
	if u.Scheme == "http" && !IsLoopback(u.Hostname()) {
		return fmt.Errorf("public_url %q: http only for a loopback host", c.PublicURL)
	}
	if c.Store.Path != "" && c.Store.KeyEnv == "" {
		return errors.New("store.key_env is required with store.path: the store is always encrypted")
	}
	if c.Store.Path == "" && c.Store.KeyEnv != "" {
		return errors.New("store.key_env without store.path: the store would silently be memory only")
	}
	for i, origin := range c.CORSOrigins {
		// an origin exactly as a browser sends it: scheme://host[:port], https - or http on loopback (a dev server)
		ou, err := url.Parse(origin)
		if err != nil || ou.Host == "" || ou.Path != "" || ou.RawQuery != "" || ou.Fragment != "" || ou.User != nil ||
			(ou.Scheme != "https" && !(ou.Scheme == "http" && IsLoopback(ou.Hostname()))) {
			return fmt.Errorf("cors_origins[%d] %q: an origin is https://host[:port] (http only on loopback), "+
				"no path and no wildcard", i, origin)
		}
		// compared exactly with what a browser sends, which is lower case and without a default port
		if origin != strings.ToLower(origin) || (ou.Scheme == "https" && ou.Port() == "443") ||
			(ou.Scheme == "http" && ou.Port() == "80") {
			return fmt.Errorf("cors_origins[%d] %q: write it as a browser sends it - lower case, no default port",
				i, origin)
		}
	}
	if err := c.loadUnwrapKeys(); err != nil {
		return err
	}
	for typ, params := range c.PublicParams {
		if strings.TrimSpace(typ) == "" {
			return errors.New("public_params: a type's name is empty")
		}
		seen := map[string]bool{}
		for _, p := range params {
			if strings.TrimSpace(p) == "" || seen[p] {
				return fmt.Errorf("public_params.%s: a param's name is empty, or given twice", typ)
			}
			seen[p] = true
		}
	}
	if len(c.Issuers) == 0 {
		return errors.New("at least one issuer is required")
	}
	seen := map[string]bool{}
	for i := range c.Issuers {
		is := &c.Issuers[i]
		// kept verbatim: an issuer identifier is compared exactly (RFC 8414), and some end in '/'
		// (Auth0, Entra v1); only the lookup key is normalised (IssuerKey)
		if is.Issuer == "" || is.Audience == "" {
			return fmt.Errorf("issuers[%d]: issuer and audience are required", i)
		}
		iu, err := url.Parse(is.Issuer)
		if err != nil || iu.Host == "" || (iu.Scheme != "https" && !(iu.Scheme == "http" && IsLoopback(iu.Hostname()))) {
			// its discovery and JWKS are fetched from here: over plain http anyone on the path could
			// substitute the signing keys
			return fmt.Errorf("issuer %q must be https (http only for a loopback host)", is.Issuer)
		}
		if seen[IssuerKey(is.Issuer)] {
			return fmt.Errorf("issuer %q listed twice", is.Issuer)
		}
		seen[IssuerKey(is.Issuer)] = true
		if len(is.HumanFlows) > 0 && is.ClientID == "" {
			return fmt.Errorf("issuer %q: human_flows need the public client_id people log in with", is.Issuer)
		}
		if is.Service != nil {
			if is.Service.Claim == "" {
				return fmt.Errorf("issuer %q: service.claim is required", is.Issuer)
			}
			if is.Service.ClientClaim == "" {
				is.Service.ClientClaim = "azp"
			}
		}
		if ex := is.Exchange; ex != nil {
			if ex.ClientID == "" || ex.ClientSecretEnv == "" {
				return fmt.Errorf("issuer %q: exchange needs client_id and client_secret_env", is.Issuer)
			}
			if ex.ClientSecret = os.Getenv(ex.ClientSecretEnv); ex.ClientSecret == "" {
				return fmt.Errorf("issuer %q: exchange: the environment variable %s is empty", is.Issuer, ex.ClientSecretEnv)
			}
		}
		if len(is.Algorithms) == 0 {
			is.Algorithms = []string{"RS256", "ES256"}
		}
		for _, alg := range is.Algorithms {
			if !allowedAlgorithms[alg] {
				return fmt.Errorf("issuer %q: algorithm %q is not allowed (asymmetric only)", is.Issuer, alg)
			}
		}
	}
	if c.Policy.Create != nil {
		return errors.New("policy.create is gone (tresor specs/009): only admins create secrets - list them in " +
			"policy.admins")
	}
	for _, p := range c.Policy.Admins {
		if err := checkPrincipal(p); err != nil {
			return fmt.Errorf("policy.admins: %w", err)
		}
	}
	for _, a := range c.Policy.Actors {
		if !strings.HasPrefix(a.Principal, "client:") || len(a.Principal) <= len("client:") {
			return fmt.Errorf("policy.actors: %q - an actor is a service, client:<id>", a.Principal)
		}
		if len(a.Verbs) == 0 {
			return fmt.Errorf("policy.actors: %s lists no verbs - leave it out instead", a.Principal)
		}
		for _, v := range a.Verbs {
			if !KnownVerb(v) && v != "create" {
				return fmt.Errorf("policy.actors: unknown verb %q", v)
			}
		}
	}
	return nil
}

// loadUnwrapKeys reads unwrap_keys' files: RSA private keys in PEM (PKCS#1 or PKCS#8, unencrypted; a certificate
// beside them is skipped), at least one per name, 1024-4096 bits. An error names the file, never a key's content.
func (c *Config) loadUnwrapKeys() error {
	c.Unwrap = map[string][]*rsa.PrivateKey{}
	for name, files := range c.UnwrapKeys {
		if name == "" || strings.ContainsAny(name, "/?#") || strings.TrimSpace(name) != name {
			return fmt.Errorf("unwrap_keys: %q - a name has no '/', '?', '#' and no whitespace at an edge", name)
		}
		if len(files) == 0 {
			return fmt.Errorf("unwrap_keys.%s: no PEM file", name)
		}
		for _, file := range files {
			keys, err := readRSAKeys(file)
			if err != nil {
				return fmt.Errorf("unwrap_keys.%s: %s %w", name, file, err)
			}
			c.Unwrap[name] = append(c.Unwrap[name], keys...)
		}
	}
	return nil
}

func readRSAKeys(file string) ([]*rsa.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	var keys []*rsa.PrivateKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		var key any
		switch block.Type {
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "CERTIFICATE":
			continue
		default:
			return nil, fmt.Errorf("holds a PEM block %q: unencrypted RSA private keys are expected", block.Type)
		}
		if err != nil {
			return nil, errors.New("holds a private key that does not parse")
		}
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("holds a private key that is not RSA")
		}
		if rsaKey.N.BitLen() < 1024 || rsaKey.Size() > 512 {
			return nil, errors.New("holds an RSA key outside 1024-4096 bits")
		}
		keys = append(keys, rsaKey)
	}
	if len(keys) == 0 {
		return nil, errors.New("holds no PEM private key")
	}
	return keys, nil
}

func checkPrincipal(p string) error {
	for _, prefix := range []string{"role:", "group:", "subject:", "client:"} {
		if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			return nil
		}
	}
	return fmt.Errorf("principal %q: role:, group:, subject: or client: expected", p)
}

// IssuerKey is how an issuer is looked up by a token's iss: without a trailing '/'.
func IssuerKey(issuer string) string { return strings.TrimRight(issuer, "/") }

// IsLoopback says whether host (a name or an IP) is this machine.
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
