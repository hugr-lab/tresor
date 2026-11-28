package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hugr-lab/tresor/server/internal/store"
)

// specs/048: computed parameters - an operation (mint+unwrap://key/<name>), POST /v1/secrets/{name}/mint, public
// params - on mssql-extension's public test vectors (test/data/mint).

const mintData = "../../../test/data/mint"

type unwrapVector struct {
	Name           string `json:"name"`
	Thumbprint     string `json:"thumbprint"`
	Certificate    string `json:"certificate"`
	CertificatePEM string `json:"certificate_pem"`
	Key            string `json:"key"`
	Wrapped        string `json:"wrapped_hex_as_in_backup"`
	Blob           string `json:"plaintextkeyblob_hex"`
}

func unwrapVectors(t *testing.T) []unwrapVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(mintData, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []unwrapVector
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 17 {
		t.Fatalf("17 vectors, not %d", len(out))
	}
	return out
}

func mintFile(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join(mintData, name))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// certificateB64 is a certificate as a secret holds it: base64 DER.
func certificateB64(t *testing.T, file string) string {
	t.Helper()
	der, err := os.ReadFile(mintFile(t, file))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// newMintFixture: a key per certificate of the vectors, and `pair` holding two (a rotated certificate's keys).
func newMintFixture(t *testing.T) *fixture {
	t.Helper()
	extra := "unwrap_keys:\n"
	for _, base := range []string{"sample_enc_cert", "sample_tde_cert", "rsa2048", "rsa3072", "rsa4096"} {
		extra += "  " + base + ": " + mintFile(t, base+".key.pem") + "\n"
	}
	extra += "  pair: [" + mintFile(t, "sample_enc_cert.key.pem") + ", " + mintFile(t, "sample_tde_cert.key.pem") + "]\n"
	return newFixtureConfig(t, "", false, extra)
}

// backupKey is an mssql_backup_key secret's body: its certificates, their thumbprints, the unwrap operation.
func backupKey(t *testing.T, key string, certs []string, thumbprints []string) string {
	t.Helper()
	body := map[string]any{"type": "mssql_backup_key", "provider": "config", "scope": []string{},
		"params": map[string]any{
			"certificates": map[string]any{"type": "VARCHAR[]", "value": certs},
			"thumbprints":  map[string]any{"type": "VARCHAR[]", "value": thumbprints},
			"unwrap":       "mint+unwrap://key/" + key,
		}, "redact_keys": []string{}}
	out, _ := json.Marshal(body)
	return string(out)
}

func mintBody(input []byte, thumbprint string) string {
	body := map[string]any{"param": "unwrap", "input": base64.StdEncoding.EncodeToString(input)}
	if thumbprint != "" {
		body["context"] = map[string]string{"thumbprint": thumbprint}
	}
	out, _ := json.Marshal(body)
	return string(out)
}

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mintValue mints and answers the value's hex, or the reply.
func (f *fixture) mintValue(name, token, body string, headers ...string) (string, reply) {
	f.t.Helper()
	r := f.do("POST", "/v1/secrets/"+name+"/mint", token, body, headers...)
	if r.status != 200 {
		return "", r
	}
	value, err := base64.StdEncoding.DecodeString(r.json(f.t)["value"].(string))
	if err != nil {
		f.t.Fatalf("the value is not base64: %s", r.body)
	}
	if _, has := r.json(f.t)["cache_ttl"]; has {
		f.t.Fatalf("the reference server answers no cache_ttl: %s", r.body)
	}
	return hex.EncodeToString(value), r
}

func (f *fixture) seed(name, body string, roles ...string) {
	f.t.Helper()
	if r := f.do("PUT", "/v1/secrets/"+name, f.admin, body); r.status != 201 {
		f.t.Fatalf("seed %s: %d %s", name, r.status, r.body)
	}
	for _, role := range roles {
		if r := f.do("PUT", "/v1/secrets/"+name+"/grants/"+role, f.admin,
			`{"principal":"role:`+role+`","verbs":["use"]}`); r.status != 200 {
			f.t.Fatalf("grant %s: %d %s", name, r.status, r.body)
		}
	}
}

// all 17 vectors, each by a secret of its certificate: with its thumbprint (any case) and without
func TestUnwrapVectors(t *testing.T) {
	f := newMintFixture(t)
	seeded := map[string]bool{}
	for _, v := range unwrapVectors(t) {
		key := strings.TrimSuffix(v.Key, ".key.pem")
		if !seeded[key] {
			f.seed("bk_"+key, backupKey(t, key, []string{certificateB64(t, v.Certificate)}, []string{v.Thumbprint}),
				"analysts")
			seeded[key] = true
		}
		for _, tp := range []string{v.Thumbprint, strings.ToLower(v.Thumbprint), ""} {
			got, r := f.mintValue("bk_"+key, f.alice, mintBody(mustHex(t, v.Wrapped), tp))
			if got != v.Blob {
				t.Errorf("%s (thumbprint %q): %d %s", v.Name, tp, r.status, r.body)
			}
		}
	}
}

// a secret of two certificates (one key name, two keys): either backup, with its thumbprint and without; a
// certificate as PEM is the same certificate
func TestUnwrapTwoCertificates(t *testing.T) {
	f := newMintFixture(t)
	pem, _ := os.ReadFile(mintFile(t, "sample_tde_cert.cert.pem"))
	enc, tde := unwrapVectors(t)[0], unwrapVectors(t)[1]
	if !strings.HasPrefix(enc.Name, "enc_sample") || !strings.HasPrefix(tde.Name, "tde_sample") {
		t.Fatalf("the vectors' order: %s %s", enc.Name, tde.Name)
	}
	f.seed("pair", backupKey(t, "pair", []string{certificateB64(t, enc.Certificate), string(pem)},
		[]string{enc.Thumbprint, strings.ToLower(tde.Thumbprint)}), "analysts")
	for _, v := range []unwrapVector{enc, tde} {
		for _, tp := range []string{v.Thumbprint, ""} {
			if got, r := f.mintValue("pair", f.alice, mintBody(mustHex(t, v.Wrapped), tp)); got != v.Blob {
				t.Errorf("%s (thumbprint %q): %d %s", v.Name, tp, r.status, r.body)
			}
		}
	}
	// the other certificate's thumbprint: its key is not the one that wrapped it
	if r := f.do("POST", "/v1/secrets/pair/mint", f.alice, mintBody(mustHex(t, enc.Wrapped), tde.Thumbprint)); r.status != 422 {
		t.Fatalf("the other certificate's key: %d %s", r.status, r.body)
	}
	// one certificate of the pair: the key's other key is never used
	f.seed("pair_one", backupKey(t, "pair", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint}),
		"analysts")
	if got, _ := f.mintValue("pair_one", f.alice, mintBody(mustHex(t, enc.Wrapped), "")); got != enc.Blob {
		t.Fatal("the secret's own certificate")
	}
	for _, tp := range []string{tde.Thumbprint, ""} {
		if r := f.do("POST", "/v1/secrets/pair_one/mint", f.alice, mintBody(mustHex(t, tde.Wrapped), tp)); r.status != 422 {
			t.Fatalf("a key no certificate of the secret's is never used (%q): %d %s", tp, r.status, r.body)
		}
	}
}

// every input that does not compute is the same answer: the status, the type and the detail, byte for byte
func TestUnwrapOneFailure(t *testing.T) {
	f := newMintFixture(t)
	vectors := unwrapVectors(t)
	enc := vectors[0]
	f.seed("bk", backupKey(t, "sample_enc_cert", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint}),
		"analysts")
	wrapped := mustHex(t, enc.Wrapped)
	flipped := slices.Clone(wrapped)
	flipped[0] ^= 1
	other := mustHex(t, vectors[6].Wrapped) // rsa3072's: the same size, another key
	b64 := base64.StdEncoding.EncodeToString(wrapped)
	cases := map[string]string{
		"an unknown thumbprint":     mintBody(wrapped, strings.Repeat("AB", 20)),
		"a thumbprint that is none": mintBody(wrapped, "not-a-thumbprint"),
		"a thumbprint not a string": `{"param":"unwrap","input":"` + b64 + `","context":{"thumbprint":7}}`,
		"garbage":                   `{"param":"unwrap","input":"%%%not base64%%%"}`,
		"base64 with a newline":     `{"param":"unwrap","input":"` + b64[:64] + `\n` + b64[64:] + `"}`,
		"unpadded":                  `{"param":"unwrap","input":"` + strings.TrimRight(base64.StdEncoding.EncodeToString(wrapped[:100]), "=") + `"}`,
		"too short":                 mintBody(wrapped[:100], enc.Thumbprint),
		"too long":                  mintBody(append(slices.Clone(wrapped), make([]byte, 200)...), enc.Thumbprint),
		"over 64 KiB":               mintBody(make([]byte, 70<<10), enc.Thumbprint),
		"the key's size, 256":       mintBody(wrapped[:256], ""),
		"a flipped byte":            mintBody(flipped, enc.Thumbprint),
		"another key's":             mintBody(other, ""),
		"not reversed":              mintBody(reversed(wrapped), enc.Thumbprint),
		"empty":                     mintBody(nil, ""),
		"not a body":                `{"param":`,
		"not an object":             `["unwrap"]`,
	}
	var first []byte
	for name, body := range cases {
		r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body)
		if r.status != 422 || r.problemType(t) != "invalid_input" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
			continue
		}
		if first == nil {
			first = r.body
		} else if string(first) != string(r.body) {
			t.Errorf("%s: another answer - %s, not %s", name, r.body, first)
		}
	}
	if strings.Contains(string(first), "thumbprint") || strings.Contains(string(first), "base64") {
		t.Fatalf("the detail tells a cause: %s", first)
	}
	// the audit line: the input's SHA-256, the thumbprint, the outcome - never the input or a value
	logs := f.logs.String()
	if !strings.Contains(logs, "msg=mint") || !strings.Contains(logs, "input=sha256:") ||
		!strings.Contains(logs, "outcome=invalid_input") || !strings.Contains(logs, "thumbprint="+enc.Thumbprint) {
		t.Fatalf("no audit line: %s", logs)
	}
	if strings.Contains(logs, b64[:40]) {
		t.Fatal("the input in the log")
	}
	if got, _ := f.mintValue("bk", f.alice, mintBody(wrapped, enc.Thumbprint)); got != enc.Blob ||
		strings.Contains(f.logs.String(), base64.StdEncoding.EncodeToString(mustHex(t, enc.Blob))[:20]) {
		t.Fatal("the value in the log, or none")
	}
	if !strings.Contains(f.logs.String(), "outcome=ok") {
		t.Fatal("no ok outcome")
	}
}

func reversed(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return out
}

// who may mint: `use` (403 without it, 404 for an invisible secret), a param the secret declares as an operation
// (404 for any other), under a delegation grant the server's own use
func TestUnwrapPermissions(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	f.seed("bk", backupKey(t, "sample_enc_cert", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint}),
		"analysts", "nodes")
	body := mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint)
	// an admin manages it, and uses nothing it is not granted
	if r := f.do("POST", "/v1/secrets/bk/mint", f.admin, body); r.status != 403 || r.problemType(t) != "no_verb" {
		t.Fatalf("an admin without use: %d %s", r.status, r.body)
	}
	// carol sees nothing: 404, as for a missing secret
	for _, name := range []string{"bk", "missing"} {
		if r := f.do("POST", "/v1/secrets/"+name+"/mint", f.carol, body); r.status != 404 || r.problemType(t) != "not_found" {
			t.Fatalf("an invisible secret: %d %s", r.status, r.body)
		}
	}
	if r := f.do("POST", "/v1/secrets/bk/mint", "", body); r.status != 401 {
		t.Fatalf("no token: %d %s", r.status, r.body)
	}
	// a param that is not an operation
	for _, param := range []string{"certificates", "thumbprints", "nope"} { // none: 422 (TestUnwrapParamName)
		r := f.do("POST", "/v1/secrets/bk/mint", f.alice, strings.Replace(body, `"param":"unwrap"`, `"param":"`+param+`"`, 1))
		if r.status != 404 || r.problemType(t) != "not_found" {
			t.Fatalf("param %q: %d %s", param, r.status, r.body)
		}
	}
	// a secret with no operation at all
	f.do("PUT", "/v1/secrets/lake", f.admin, s3Secret)
	f.do("PUT", "/v1/secrets/lake/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r := f.do("POST", "/v1/secrets/lake/mint", f.alice, body); r.status != 404 {
		t.Fatalf("no operation: %d %s", r.status, r.body)
	}
	if got, r := f.mintValue("bk", f.alice, body); got != enc.Blob {
		t.Fatalf("alice: %d %s", r.status, r.body)
	}
	// under a grant: the node's use; another node's grant through it only as the policy allows
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	g, gr := f.grantFor(node, f.carol)
	if g == "" {
		t.Fatalf("exchange: %d %s", gr.status, gr.body)
	}
	if got, r := f.mintValue("bk", node, body, "Delegation", g); got != enc.Blob {
		t.Fatalf("under a grant, the node's use: %d %s", r.status, r.body)
	}
	if !strings.Contains(f.logs.String(), "actor=client:node") {
		t.Fatal("the audit names the actor")
	}
	// revoked: the next mint fails (nothing cached)
	f.do("DELETE", "/v1/secrets/bk/grants/analysts", f.admin, "")
	if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body); r.status != 404 {
		t.Fatalf("a revoked grant: %d %s", r.status, r.body)
	}
}

// the material names the operation and holds nothing of it; the descriptor's public params, with use only
func TestUnwrapMaterialAndPublic(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	cert := certificateB64(t, enc.Certificate)
	var body map[string]any
	_ = json.Unmarshal([]byte(backupKey(t, "sample_enc_cert", []string{cert}, []string{enc.Thumbprint})), &body)
	params := body["params"].(map[string]any)
	params["password"] = "s3cr3t"
	params["note"] = "mint++claim://sub"
	body["redact_keys"] = []string{"password", "unwrap"}
	raw, _ := json.Marshal(body)
	f.seed("bk", string(raw), "analysts")
	r := f.do("GET", "/v1/secrets/bk", f.alice, "")
	if r.status != 200 {
		t.Fatalf("material: %d %s", r.status, r.body)
	}
	material := r.json(t)
	ops, _ := material["operations"].([]any)
	if len(ops) != 1 || ops[0] != "unwrap" {
		t.Fatalf("operations: %v", material["operations"])
	}
	if _, has := material["params"].(map[string]any)["unwrap"]; has || strings.Contains(string(r.body), "mint+unwrap") {
		t.Fatalf("the operation in the params: %s", r.body)
	}
	if keys := redactKeys(material); !slices.Equal(keys, []string{"password"}) {
		t.Fatalf("redact_keys: %v", keys)
	}
	if material["dynamic"] != false {
		t.Fatal("an operation is no generated parameter")
	}
	// public: with use - the type's public params, never the redacted or the operation
	checkPublic := func(d map[string]any, want bool) {
		t.Helper()
		public, has := d["public"].(map[string]any)
		if !want {
			if has {
				t.Fatalf("public without use: %v", d)
			}
			return
		}
		if !has || len(public) != 2 {
			t.Fatalf("public: %v", d["public"])
		}
		tps := public["thumbprints"].(map[string]any)
		if tps["type"] != "VARCHAR[]" || tps["value"].([]any)[0] != enc.Thumbprint {
			t.Fatalf("thumbprints: %v", tps)
		}
		if public["certificates"].(map[string]any)["value"].([]any)[0] != cert {
			t.Fatalf("certificates: %v", public["certificates"])
		}
	}
	checkPublic(material, true)
	list := func(token string) map[string]any {
		var out []map[string]any
		_ = json.Unmarshal(f.do("GET", "/v1/secrets?type=mssql_backup_key", token, "").body, &out)
		if len(out) != 1 {
			t.Fatalf("the list: %v", out)
		}
		return out[0]
	}
	checkPublic(list(f.alice), true)
	checkPublic(list(f.admin), false) // an admin's view: management, no use
	// a write's answer: the admin's, no use
	if r := f.do("PATCH", "/v1/secrets/bk", f.admin, `{"comment":"x"}`); strings.Contains(string(r.body), `"public"`) {
		t.Fatalf("public without use: %s", r.body)
	}
	// public_params by type: another type's, a redacted key never shown, an escaped literal unescaped
	g := newFixtureConfig(t, "", false, "public_params:\n  postgres: [host, password, note, missing]\n")
	g.seed("pg", `{"type":"postgres","provider":"config","params":{"host":"db","password":"p","note":"mint++x",
		"user":"mint+claim://sub"},"redact_keys":["password"]}`, "analysts")
	var pg []map[string]any
	_ = json.Unmarshal(g.do("GET", "/v1/secrets", g.alice, "").body, &pg)
	public := pg[0]["public"].(map[string]any)
	if len(public) != 2 || public["host"] != "db" || public["note"] != "mint+x" {
		t.Fatalf("public by configuration: %v", public)
	}
	// and the built-in type has none in a fixture that overrides another type only: still mssql_backup_key's
	if len(g.srv.cfg.PublicParamsOf("MSSQL_BACKUP_KEY")) != 4 {
		t.Fatal("the built-in public params")
	}
}

// discovery: capabilities.mint with a key configured, false without
func TestUnwrapDiscovery(t *testing.T) {
	for _, tc := range []struct {
		f    *fixture
		want bool
	}{{newMintFixture(t), true}, {newFixture(t, ""), false}} {
		disco := tc.f.do("GET", "/.well-known/duckdb-secrets", "", "").json(t)
		if caps := disco["capabilities"].(map[string]any); caps["mint"] != tc.want {
			t.Fatalf("capabilities: %v", caps)
		}
	}
}

// writes: an operation names a configured key and the secret's certificates its; the marker is never stored
func TestUnwrapWrites(t *testing.T) {
	f := newMintFixture(t)
	vectors := unwrapVectors(t)
	enc, synth := vectors[0], vectors[5]
	cert := certificateB64(t, enc.Certificate)
	good := backupKey(t, "sample_enc_cert", []string{cert}, []string{enc.Thumbprint})
	refused := map[string]string{
		"the marker as unwrap":     strings.Replace(good, `"mint+unwrap://key/sample_enc_cert"`, `"computed"`, 1),
		"the marker, typed":        strings.Replace(good, `"mint+unwrap://key/sample_enc_cert"`, `{"type":"VARCHAR","value":"computed"}`, 1),
		"the marker, backup key":   strings.Replace(good, `"unwrap":`, `"other":"computed","unwrap":`, 1),
		"an unknown key":           strings.Replace(good, "key/sample_enc_cert", "key/nope", 1),
		"a KMS":                    strings.Replace(good, "key/sample_enc_cert", "azkv/vault/key", 1),
		"no name":                  strings.Replace(good, "key/sample_enc_cert", "key/", 1),
		"another key's cert":       strings.Replace(good, "key/sample_enc_cert", "key/rsa2048", 1),
		"a cert of none":           backupKey(t, "sample_enc_cert", []string{cert, certificateB64(t, synth.Certificate)}, []string{enc.Thumbprint, synth.Thumbprint}),
		"a wrong thumbprint":       backupKey(t, "sample_enc_cert", []string{cert}, []string{synth.Thumbprint}),
		"thumbprints, not each":    backupKey(t, "pair", []string{cert, certificateB64(t, vectors[1].Certificate)}, []string{enc.Thumbprint}),
		"no certificates":          `{"type":"mssql_backup_key","provider":"config","params":{"unwrap":"mint+unwrap://key/sample_enc_cert"}}`,
		"a certificate not base64": strings.Replace(good, cert, "%%%", 1),
	}
	for name, body := range refused {
		r := f.do("PUT", "/v1/secrets/w", f.admin, body)
		if r.status != 422 || r.problemType(t) != "invalid_secret" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := f.do("PUT", "/v1/secrets/w", f.admin, good); r.status != 201 || r.json(t)["dynamic"] != false {
		t.Fatalf("a good write: %d %s", r.status, r.body)
	}
	// the singular certificate / thumbprint too
	single := `{"type":"mssql_backup_key","provider":"config","params":{"certificate":"` + cert + `","thumbprint":"` +
		strings.ToLower(enc.Thumbprint) + `","unwrap":"mint+unwrap://key/sample_enc_cert"}}`
	if r := f.do("PUT", "/v1/secrets/single", f.admin, single); r.status != 201 {
		t.Fatalf("certificate, thumbprint: %d %s", r.status, r.body)
	}
	// an operation under another name, of another type: read back and written again with the marker, refused
	f.seed("custom", `{"type":"other","provider":"config","params":{"certificates":"`+cert+`","decrypt":"mint+unwrap://key/sample_enc_cert"}}`)
	if r := f.do("PUT", "/v1/secrets/custom", f.admin, `{"type":"other","provider":"config","params":{"certificates":"`+cert+`","decrypt":"computed"}}`); r.status != 422 {
		t.Fatalf("an operation's param written back as the marker: %d %s", r.status, r.body)
	}
	// ... while another type's param may hold the word
	if r := f.do("PUT", "/v1/secrets/word", f.admin, `{"type":"other","provider":"config","params":{"state":"computed"}}`); r.status != 201 {
		t.Fatalf("the word elsewhere: %d %s", r.status, r.body)
	}
	// an escaped literal is no operation
	if r := f.do("PUT", "/v1/secrets/lit", f.admin, `{"type":"other","provider":"config","params":{"x":"mint++unwrap://key/sample_enc_cert"}}`); r.status != 201 {
		t.Fatalf("an escaped literal: %d %s", r.status, r.body)
	}
	// a user writes nothing
	if r := f.do("PUT", "/v1/secrets/u", f.alice, good); r.status != 403 {
		t.Fatalf("a user's write: %d %s", r.status, r.body)
	}
	// a key that left the configuration: the operator's (500), never an input's failure
	g := newFixtureConfig(t, "", false, "")
	var stored store.Secret
	_ = json.Unmarshal([]byte(good), &stored)
	stored.Version = 1
	stored.Grants = []store.Grant{{ID: "a", Principal: "role:analysts", Verbs: []string{"use"}}}
	if _, err := g.srv.store.Update("gone", func(*store.Secret) (*store.Secret, error) { return &stored, nil }); err != nil {
		t.Fatal(err)
	}
	r := g.do("POST", "/v1/secrets/gone/mint", g.alice, mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint))
	if r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("a key that left the configuration: %d %s", r.status, r.body)
	}
	if ops := g.do("GET", "/v1/secrets/gone", g.alice, "").json(t)["operations"]; ops == nil {
		t.Fatal("the material still names the operation")
	}
}

// the param compares case-insensitively (a client sends it lower-cased); a body naming none is invalid_input
func TestUnwrapParamName(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	f.seed("bk", backupKey(t, "sample_enc_cert", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint}),
		"analysts")
	body := strings.Replace(mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint), `"unwrap"`, `"UnWrap"`, 1)
	if got, r := f.mintValue("bk", f.alice, body); got != enc.Blob {
		t.Fatalf("a param in another case: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, `{"input":"AAAA"}`); r.status != 422 ||
		!strings.Contains(string(r.body), "invalid_input") {
		t.Fatalf("no param: %d %s", r.status, r.body)
	}
}
