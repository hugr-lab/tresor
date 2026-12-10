package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hugr-lab/tresor/server/internal/store"
)

// specs/048, 050: computed parameters - an operation (mint+unwrap://key/<name>, a tresor_unwrap_key secret),
// POST /v1/secrets/{name}/mint - on mssql-extension's public test vectors (test/data/mint: SQL Server 2025's OAEP,
// synthetic OAEP; test/data/mint/v15: SQL Server 2019's and 2022's PKCS#1 v1.5).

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

func readMint(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(mintFile(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// certificateB64 is a certificate as a secret holds it: base64 DER.
func certificateB64(t *testing.T, file string) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(readMint(t, file))
}

// keySecret is a tresor_unwrap_key secret's body: keys as a VARCHAR[] (one item: a VARCHAR), redacted.
func keySecret(keys ...string) string {
	var value any = map[string]any{"type": "VARCHAR[]", "value": keys}
	if len(keys) == 1 {
		value = keys[0]
	}
	out, _ := json.Marshal(map[string]any{"type": "tresor_unwrap_key", "provider": "config",
		"params": map[string]any{"keys": value}, "redact_keys": []string{"keys"}})
	return string(out)
}

// keyPEMs are key files' PEMs.
func keyPEMs(t *testing.T, files ...string) []string {
	t.Helper()
	out := make([]string, 0, len(files))
	for _, file := range files {
		out = append(out, string(readMint(t, file)))
	}
	return out
}

// newMintFixture: a key secret per certificate of the vectors, `pair` holding two keys (a rotated certificate's),
// and each v1.5 version's two keys (v15_2019, v15_2022).
func newMintFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, "")
	for _, base := range []string{"sample_enc_cert", "sample_tde_cert", "rsa2048", "rsa3072", "rsa4096"} {
		f.seed(base, keySecret(keyPEMs(t, base+".key.pem")...))
	}
	f.seed("pair", keySecret(keyPEMs(t, "sample_enc_cert.key.pem", "sample_tde_cert.key.pem")...))
	for _, ver := range []string{"2019", "2022"} {
		f.seed("v15_"+ver, keySecret(keyPEMs(t, "v15/"+ver+"__enc_cert.key.pem", "v15/"+ver+"__tde_cert.key.pem")...))
	}
	return f
}

// backupKey is an mssql_backup_key secret's body: its certificates, their thumbprints, the unwrap operation.
func backupKey(t *testing.T, key string, certs []string, thumbprints []string) string {
	t.Helper()
	params := map[string]any{
		"certificates": map[string]any{"type": "VARCHAR[]", "value": certs},
		"private_key":  "mint+unwrap://key/" + key,
	}
	if thumbprints != nil {
		params["thumbprints"] = map[string]any{"type": "VARCHAR[]", "value": thumbprints}
	}
	body := map[string]any{"type": "mssql_backup_key", "provider": "config", "scope": []string{},
		"params": params, "redact_keys": []string{}}
	out, _ := json.Marshal(body)
	return string(out)
}

// mintBody is a mint's body; context is thumbprint, then padding (each left out when empty).
func mintBody(input []byte, context ...string) string {
	body := map[string]any{"param": "private_key", "operation": "unwrap", "input": base64.StdEncoding.EncodeToString(input)}
	ctx := map[string]string{}
	for i, key := range []string{"thumbprint", "padding"} {
		if i < len(context) && context[i] != "" {
			ctx[key] = context[i]
		}
	}
	if len(ctx) > 0 {
		body["context"] = ctx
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

func reversed(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return out
}

// rsaKey reads a vector's private key.
func rsaKey(t *testing.T, file string) *rsa.PrivateKey {
	t.Helper()
	keys, err := privateKeys(string(readMint(t, file)))
	if err != nil || len(keys) != 1 {
		t.Fatalf("%s: %v", file, err)
	}
	return keys[0]
}

// blob is a valid PLAINTEXTKEYBLOB: AES-128, 16 random bytes, zeros to 44.
func blob(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, plaintextKeyBlobSize)
	copy(b, []byte{0x08, 0x02, 0, 0})
	binary.LittleEndian.PutUint32(b[4:8], 0x660E)
	binary.LittleEndian.PutUint32(b[8:12], 16)
	if _, err := rand.Read(b[12:28]); err != nil {
		t.Fatal(err)
	}
	return b
}

// wrapOAEP / wrapV15 wrap a message as SQL Server stores it: encrypted, then reversed.
func wrapOAEP(t *testing.T, pub *rsa.PublicKey, msg []byte) []byte {
	t.Helper()
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return reversed(ct)
}

func wrapV15(t *testing.T, pub *rsa.PublicKey, msg []byte) []byte {
	t.Helper()
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, msg)
	if err != nil {
		t.Fatal(err)
	}
	return reversed(ct)
}

// decryptions counts the mint's RSA decryptions by padding (decryptHook) while the test runs.
type decryptions struct {
	mu     sync.Mutex
	counts map[string]int
}

func countDecryptions(t *testing.T) *decryptions {
	d := &decryptions{counts: map[string]int{}}
	decryptHook = func(padding string) {
		d.mu.Lock()
		d.counts[padding]++
		d.mu.Unlock()
	}
	t.Cleanup(func() { decryptHook = nil })
	return d
}

// take answers the counts since the last take, and resets them.
func (d *decryptions) take() map[string]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.counts
	d.counts = map[string]int{}
	return out
}

// selfSigned is a certificate for key, base64 DER, and its thumbprint.
func selfSigned(t *testing.T, key *rsa.PrivateKey) (string, string) {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-only"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der), thumbprint(der)
}

func keyPEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// all 17 OAEP vectors, each by a secret of its certificate: with its thumbprint (any case) and without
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
	if !strings.Contains(f.logs.String(), "padding=oaep-sha256") || !strings.Contains(f.logs.String(), "key_bits=3072") {
		t.Fatalf("the audit's key size and padding: %s", f.logs.String())
	}
}

// specs/050: every PKCS#1 v1.5 vector of SQL Server 2019 and 2022 - backup keys by enc_cert, TDE DEKs by tde_cert -
// with the thumbprint, and without it over a secret of both certificates (two keys)
func TestUnwrapV15Vectors(t *testing.T) {
	f := newMintFixture(t)
	wrapped, err := filepath.Glob(filepath.Join(mintData, "v15", "*.wrapped.bin"))
	if err != nil || len(wrapped) != 10 {
		t.Fatalf("10 v1.5 vectors, not %d (%v)", len(wrapped), err)
	}
	type certOf struct{ b64, tp string }
	certs := map[string]certOf{}
	for _, ver := range []string{"2019", "2022"} {
		both := []string{}
		tps := []string{}
		for _, which := range []string{"enc_cert", "tde_cert"} {
			der := readMint(t, "v15/"+ver+"__"+which+".cer")
			c := certOf{base64.StdEncoding.EncodeToString(der), thumbprint(der)}
			certs[ver+which] = c
			f.seed("bk_"+ver+"_"+which, backupKey(t, "v15_"+ver, []string{c.b64}, []string{c.tp}), "analysts")
			both, tps = append(both, c.b64), append(tps, c.tp)
		}
		f.seed("bk_"+ver+"_both", backupKey(t, "v15_"+ver, both, tps), "analysts")
	}
	counts := countDecryptions(t)
	for _, file := range wrapped {
		base := strings.TrimSuffix(filepath.Base(file), ".wrapped.bin")
		ver, rest, _ := strings.Cut(base, "__")
		which := "enc_cert"
		if strings.HasSuffix(rest, "__tde_dek") {
			which = "tde_cert"
		}
		input := readMint(t, "v15/"+base+".wrapped.bin")
		want := hex.EncodeToString(readMint(t, "v15/"+base+".plaintextkeyblob.bin"))
		tp := certs[ver+which].tp
		for _, tc := range []struct {
			secret, body string
			keys         int
		}{
			{"bk_" + ver + "_" + which, mintBody(input, tp), 1},
			{"bk_" + ver + "_" + which, mintBody(input, strings.ToLower(tp), paddingV15), 1},
			{"bk_" + ver + "_" + which, mintBody(input), 1},
			{"bk_" + ver + "_both", mintBody(input), 2}, // no thumbprint, two keys: the blob's check tells
			{"bk_" + ver + "_both", mintBody(input, tp), 1},
		} {
			if got, r := f.mintValue(tc.secret, f.alice, tc.body); got != want {
				t.Errorf("%s by %s (%s): %d %s", base, tc.secret, tc.body[len(tc.body)-60:], r.status, r.body)
			}
			if c := counts.take(); c[paddingOAEP] != tc.keys || c[paddingV15] != tc.keys {
				t.Errorf("%s by %s: decryptions %v, not %d of each", base, tc.secret, c, tc.keys)
			}
		}
		// OAEP only: a v1.5 input does not compute
		if r := f.do("POST", "/v1/secrets/bk_"+ver+"_"+which+"/mint", f.alice, mintBody(input, tp, paddingOAEP)); r.status != 422 {
			t.Errorf("%s under oaep-sha256: %d %s", base, r.status, r.body)
		}
		if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
			t.Errorf("%s under oaep-sha256: decryptions %v", base, c)
		}
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "padding=pkcs1v15") || !strings.Contains(logs, "key_bits=2048") ||
		!strings.Contains(logs, "key_bits=3072") || !strings.Contains(logs, "context_padding=pkcs1v15") {
		t.Fatalf("the audit's key size and padding: %s", logs)
	}
}

// context.padding: a match computes; a mismatch and an unknown value are the one invalid_input
func TestUnwrapPaddingHint(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	f.seed("bk", backupKey(t, "sample_enc_cert", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint}),
		"analysts")
	wrapped := mustHex(t, enc.Wrapped)
	for _, padding := range []string{"", paddingOAEP} {
		if got, r := f.mintValue("bk", f.alice, mintBody(wrapped, enc.Thumbprint, padding)); got != enc.Blob {
			t.Fatalf("padding %q: %d %s", padding, r.status, r.body)
		}
	}
	b64 := base64.StdEncoding.EncodeToString(wrapped)
	counts := countDecryptions(t)
	var first []byte
	for name, body := range map[string]string{
		"a mismatch":       mintBody(wrapped, enc.Thumbprint, paddingV15),
		"unknown":          mintBody(wrapped, enc.Thumbprint, "rsa-oaep"),
		"another case":     mintBody(wrapped, enc.Thumbprint, "OAEP-SHA256"),
		"not a string":     `{"param":"private_key","operation":"unwrap","input":"` + b64 + `","context":{"thumbprint":"` + enc.Thumbprint + `","padding":1}}`,
		"unknown, no tp":   mintBody(wrapped, "", "v15"),
		"mismatch, no tp":  mintBody(wrapped, "", paddingV15),
		"a v1.5 mismatch":  mintBody(wrapV15(t, &rsaKey(t, enc.Key).PublicKey, blob(t)), enc.Thumbprint, paddingOAEP),
		"an OAEP mismatch": mintBody(wrapOAEP(t, &rsaKey(t, enc.Key).PublicKey, blob(t)), enc.Thumbprint, paddingV15),
	} {
		r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body)
		if r.status != 422 || r.problemType(t) != "invalid_input" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if string(first) != string(r.body) {
			t.Errorf("%s: another answer %s", name, r.body)
		}
		if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
			t.Errorf("%s: decryptions %v", name, c)
		}
	}
	// a v1.5 blob with its hint computes
	pub := &rsaKey(t, enc.Key).PublicKey
	value := blob(t)
	if got, r := f.mintValue("bk", f.alice, mintBody(wrapV15(t, pub, value), enc.Thumbprint, paddingV15)); got != hex.EncodeToString(value) {
		t.Fatalf("v1.5 with its hint: %d %s", r.status, r.body)
	}
}

// every input that does not compute is the same answer: the status, the type and the detail, byte for byte - and
// the same work, both paddings for every key it would have tried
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
	pub := &rsaKey(t, enc.Key).PublicKey
	notBlob := make([]byte, plaintextKeyBlobSize)
	badHeader := blob(t)
	badHeader[0] = 0x07
	// a bad padding: a number below the modulus that neither padding accepts
	badPadding := make([]byte, pub.Size())
	if _, err := rand.Read(badPadding[1:]); err != nil {
		t.Fatal(err)
	}
	badPadding[1] = 0x7F // not 0x02: no v1.5; OAEP's first byte 0x00 but its check fails
	cases := map[string]string{
		"a valid OAEP, not a blob":         mintBody(wrapOAEP(t, pub, notBlob), enc.Thumbprint),
		"a valid OAEP, a short message":    mintBody(wrapOAEP(t, pub, []byte("short")), enc.Thumbprint),
		"v1.5, not 44 bytes":               mintBody(wrapV15(t, pub, blob(t)[:32]), enc.Thumbprint),
		"v1.5, 44 bytes, a bad header":     mintBody(wrapV15(t, pub, badHeader), enc.Thumbprint),
		"a bad padding":                    mintBody(reversed(badPadding), enc.Thumbprint),
		"a bad padding, no thumbprint":     mintBody(reversed(badPadding)),
		"an unknown thumbprint":            mintBody(wrapped, strings.Repeat("AB", 20)),
		"a thumbprint that is none":        mintBody(wrapped, "not-a-thumbprint"),
		"a thumbprint not a string":        `{"param":"private_key","operation":"unwrap","input":"` + b64 + `","context":{"thumbprint":7}}`,
		"garbage":                          `{"param":"private_key","operation":"unwrap","input":"%%%not base64%%%"}`,
		"base64 with a newline":            `{"param":"private_key","operation":"unwrap","input":"` + b64[:64] + `\n` + b64[64:] + `"}`,
		"unpadded":                         `{"param":"private_key","operation":"unwrap","input":"` + strings.TrimRight(base64.StdEncoding.EncodeToString(wrapped[:100]), "=") + `"}`,
		"too short":                        mintBody(wrapped[:100], enc.Thumbprint),
		"too long":                         mintBody(append(slices.Clone(wrapped), make([]byte, 200)...), enc.Thumbprint),
		"over 64 KiB":                      mintBody(make([]byte, 70<<10), enc.Thumbprint),
		"the key's size, 256":              mintBody(wrapped[:256], ""),
		"another size than the key's":      mintBody(wrapped[:256], enc.Thumbprint),
		"a flipped byte":                   mintBody(flipped, enc.Thumbprint),
		"another key's":                    mintBody(other, ""),
		"not reversed":                     mintBody(reversed(wrapped), enc.Thumbprint),
		"empty":                            mintBody(nil, ""),
		"a valid OAEP blob, wrong padding": mintBody(wrapped, enc.Thumbprint, paddingV15),
	}
	counts := countDecryptions(t)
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
		if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
			t.Errorf("%s: decryptions %v, not one of each", name, c)
		}
	}
	// a body that is not one: refused before any key
	for name, body := range map[string]string{"not a body": `{"param":`, "not an object": `["unwrap"]`} {
		if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body); string(r.body) != string(first) {
			t.Errorf("%s: %d %s", name, r.status, r.body)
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
	if strings.Contains(logs, b64[:40]) || strings.Contains(logs, "key_bits") {
		t.Fatal("the input, or a failure's key, in the log")
	}
	if got, _ := f.mintValue("bk", f.alice, mintBody(wrapped, enc.Thumbprint)); got != enc.Blob ||
		strings.Contains(f.logs.String(), base64.StdEncoding.EncodeToString(mustHex(t, enc.Blob))[:20]) {
		t.Fatal("the value in the log, or none")
	}
	if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
		t.Errorf("a success: decryptions %v", c)
	}
	if !strings.Contains(f.logs.String(), "outcome=ok") {
		t.Fatal("no ok outcome")
	}
}

// the blob's check, on its own: the header, the algorithm, the size, the key's bytes present, zeros after them
func TestPlaintextKeyBlob(t *testing.T) {
	good := blob(t)
	if !plaintextKeyBlob(good) || !plaintextKeyBlob(good[:28]) {
		t.Fatal("a blob, and one without its padding")
	}
	for name, change := range map[string]func(b []byte) []byte{
		"bType":          func(b []byte) []byte { b[0] = 7; return b },
		"bVersion":       func(b []byte) []byte { b[1] = 3; return b },
		"reserved":       func(b []byte) []byte { b[3] = 1; return b },
		"aiKeyAlg":       func(b []byte) []byte { b[4] = 0x11; return b },
		"dwKeySize":      func(b []byte) []byte { b[8] = 24; return b },
		"a byte padded":  func(b []byte) []byte { b[43] = 1; return b },
		"the key cut":    func(b []byte) []byte { return b[:27] },
		"over 44 bytes":  func(b []byte) []byte { return append(b, 0) },
		"under a header": func(b []byte) []byte { return b[:11] },
	} {
		if plaintextKeyBlob(change(slices.Clone(good))) {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, kl := range keyLengths {
		b := make([]byte, plaintextKeyBlobSize)
		copy(b, []byte{0x08, 0x02, 0, 0})
		binary.LittleEndian.PutUint32(b[4:8], kl[0])
		binary.LittleEndian.PutUint32(b[8:12], kl[1])
		if !plaintextKeyBlob(b) {
			t.Errorf("aiKeyAlg %#x", kl[0])
		}
	}
}

// specs/050: a secret of a 1024-bit and a 2048-bit key: each unwraps, with the thumbprint and without (both keys
// tried, the input's size telling which may decrypt it)
func TestUnwrapMixedKeySizes(t *testing.T) {
	f := newFixture(t, "")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallCert, smallTP := selfSigned(t, small)
	syn := unwrapVectors(t)[5] // a synthetic rsa2048 vector
	if !strings.HasPrefix(syn.Key, "rsa2048") {
		t.Fatalf("the vectors' order: %s", syn.Name)
	}
	f.seed("mixed_keys", keySecret(keyPEM(t, small), string(readMint(t, syn.Key))))
	f.seed("mixed", backupKey(t, "mixed_keys", []string{smallCert, certificateB64(t, syn.Certificate)},
		[]string{smallTP, syn.Thumbprint}), "analysts")
	counts := countDecryptions(t)
	value := blob(t)
	for _, tc := range []struct {
		name  string
		input []byte
		want  string
		tp    string
	}{
		{"1024, OAEP", wrapOAEP(t, &small.PublicKey, value), hex.EncodeToString(value), smallTP},
		{"1024, v1.5", wrapV15(t, &small.PublicKey, value), hex.EncodeToString(value), smallTP},
		{"2048, OAEP", mustHex(t, syn.Wrapped), syn.Blob, syn.Thumbprint},
	} {
		if len(tc.input) != 128 && strings.HasPrefix(tc.name, "1024") {
			t.Fatalf("a 1024-bit key's input is 128 bytes, not %d", len(tc.input))
		}
		for _, tp := range []string{tc.tp, ""} {
			if got, r := f.mintValue("mixed", f.alice, mintBody(tc.input, tp)); got != tc.want {
				t.Errorf("%s (thumbprint %q): %d %s", tc.name, tp, r.status, r.body)
			}
			want := 1
			if tp == "" {
				want = 2
			}
			if c := counts.take(); c[paddingOAEP] != want || c[paddingV15] != want {
				t.Errorf("%s (thumbprint %q): decryptions %v", tc.name, tp, c)
			}
		}
	}
	if !strings.Contains(f.logs.String(), "key_bits=1024") {
		t.Fatal("the audit's key size")
	}
	// the 1024-bit key's input under the 2048-bit key's thumbprint: another size than its modulus
	if r := f.do("POST", "/v1/secrets/mixed/mint", f.alice, mintBody(wrapOAEP(t, &small.PublicKey, value), syn.Thumbprint)); r.status != 422 {
		t.Fatalf("an input of another size than the key's: %d %s", r.status, r.body)
	}
	if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
		t.Errorf("another size: decryptions %v", c)
	}
}

// specs/050: tresor_unwrap_key, the service's own type - its keys checked at write, never listed, never served,
// never granted; written, replaced, annotated and dropped by an admin as any other
func TestUnwrapKeySecret(t *testing.T) {
	f := newFixture(t, "")
	key2048 := string(readMint(t, "rsa2048.key.pem"))
	der := mustPEM(t, key2048)
	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaKey(t, "rsa2048.key.pem"))
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := map[string]string{
		"a PEM, PKCS#8":            keySecret(key2048),
		"a list":                   keySecret(keyPEMs(t, "rsa2048.key.pem", "rsa4096.key.pem")...),
		"a PEM, PKCS#1":            keySecret(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1}))),
		"base64 DER, PKCS#8":       keySecret(base64.StdEncoding.EncodeToString(der)),
		"base64 DER, PKCS#1":       keySecret(base64.StdEncoding.EncodeToString(pkcs1)),
		"typed VARCHAR, any case":  strings.Replace(`{"type":"TRESOR_UNWRAP_KEY","params":{"keys":{"type":"VARCHAR","value":`+jsonText(key2048)+`}}}`, "", "", 1),
		"two PEMs in one":          keySecret(key2048 + string(readMint(t, "rsa3072.key.pem"))),
		"a key named Keys":         `{"type":"tresor_unwrap_key","params":{"Keys":` + jsonText(key2048) + `}}`,
		"a 4096-bit key, the most": keySecret(string(readMint(t, "rsa4096.key.pem"))),
	}
	for name, body := range good {
		if r := f.do("PUT", "/v1/secrets/k", f.admin, body); r.status != 201 && r.status != 200 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		f.do("DELETE", "/v1/secrets/k", f.admin, "")
	}
	refused := map[string]string{
		"no keys":            `{"type":"tresor_unwrap_key","params":{}}`,
		"another param":      `{"type":"tresor_unwrap_key","params":{"keys":` + jsonText(key2048) + `,"other":"x"}}`,
		"an empty list":      `{"type":"tresor_unwrap_key","params":{"keys":{"type":"VARCHAR[]","value":[]}}}`,
		"not a string":       `{"type":"tresor_unwrap_key","params":{"keys":{"type":"INTEGER","value":1}}}`,
		"garbage":            keySecret("not a key"),
		"a broken PEM":       keySecret("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"an encrypted PEM":   keySecret("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"),
		"a certificate":      keySecret(string(readMint(t, "rsa2048.cert.pem"))),
		"an EC key":          keySecret(keyPEM(t, ec)),
		"a good and a bad":   keySecret(key2048, "not a key"),
		"junk after the PEM": keySecret(key2048 + "junk"),
	}
	for name, body := range refused {
		r := f.do("PUT", "/v1/secrets/k", f.admin, body)
		if r.status != 422 || r.problemType(t) != "invalid_secret" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		if strings.Contains(string(r.body), "MII") || strings.Contains(string(r.body), "AAAA") {
			t.Errorf("%s: the refusal quotes a key: %s", name, r.body)
		}
	}
	// a key outside 1024-4096 bits: refused by its size (Go refuses to make or parse one under 1024 without this)
	t.Setenv("GODEBUG", "rsa1024min=0")
	tiny, err := rsa.GenerateKey(rand.Reader, 512)
	if err != nil {
		t.Fatal(err)
	}
	r := f.do("PUT", "/v1/secrets/k", f.admin, keySecret(keyPEM(t, tiny)))
	if r.status != 422 || !strings.Contains(string(r.body), "512 bits") {
		t.Fatalf("a 512-bit key: %d %s", r.status, r.body)
	}
	big, err := rsa.GenerateKey(rand.Reader, 4160)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.do("PUT", "/v1/secrets/k", f.admin, keySecret(keyPEM(t, big))); r.status != 422 ||
		!strings.Contains(string(r.body), "4160 bits") {
		t.Fatalf("a 4160-bit key: %d %s", r.status, r.body)
	}

	f.seed("keys", keySecret(key2048))
	f.seed("lake", s3Secret, "analysts")
	// never listed, not even by its type, for the admin who wrote it or anyone
	for _, path := range []string{"/v1/secrets", "/v1/secrets?type=tresor_unwrap_key", "/v1/secrets?type=TRESOR_UNWRAP_KEY"} {
		for _, token := range []string{f.admin, f.alice} {
			if body := string(f.do("GET", path, token, "").body); strings.Contains(body, `"keys"`) ||
				strings.Contains(body, "tresor_unwrap_key") {
				t.Errorf("listed at %s: %s", path, body)
			}
		}
	}
	// its material is the 404 of a missing secret, for its admin too
	missing := f.do("GET", "/v1/secrets/nokeys", f.admin, "")
	read := f.do("GET", "/v1/secrets/keys", f.admin, "")
	if read.status != 404 || read.problemType(t) != "not_found" ||
		strings.Replace(string(missing.body), "nokeys", "keys", 1) != string(read.body) {
		t.Fatalf("a read: %d %s (missing: %s)", read.status, read.body, missing.body)
	}
	if r := f.do("GET", "/v1/secrets/keys", f.alice, ""); r.status != 404 {
		t.Fatalf("a user's read: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/v1/secrets/keys/mint", f.admin, `{"param":"keys","input":"AAAA"}`); r.status != 404 {
		t.Fatalf("a mint of it: %d %s", r.status, r.body)
	}
	// a grant is refused
	r = f.do("PUT", "/v1/secrets/keys/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	if r.status != 422 || r.problemType(t) != "invalid_secret" {
		t.Fatalf("a grant: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/secrets/keys", f.alice, ""); r.status != 404 {
		t.Fatalf("after a refused grant: %d", r.status)
	}
	// a grant the store kept (written before the type was the service's) gives nothing
	if _, err := f.srv.store.Update("keys", func(cur *store.Secret) (*store.Secret, error) {
		cur.Grants = []store.Grant{{ID: "a", Principal: "role:analysts", Verbs: []string{"use"}}}
		return cur, nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := f.do("GET", "/v1/secrets/keys", f.alice, ""); r.status != 404 {
		t.Fatalf("a stored grant: %d %s", r.status, r.body)
	}
	// written, replaced, annotated, dropped by an admin; never by a user
	if r := f.do("PUT", "/v1/secrets/keys", f.alice, keySecret(key2048)); r.status != 403 {
		t.Fatalf("a user's replace: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/keys", f.admin, keySecret(keyPEMs(t, "rsa2048.key.pem", "rsa3072.key.pem")...)); r.status != 200 ||
		strings.Contains(string(r.body), `"params"`) {
		t.Fatalf("a replace: %d %s", r.status, r.body)
	}
	if r := f.do("PATCH", "/v1/secrets/keys", f.admin, `{"comment":"backup keys"}`); r.status != 200 {
		t.Fatalf("an annotation: %d %s", r.status, r.body)
	}
	// a replace never turns it into a type that is served, nor a served secret into it (its grants would stay)
	if r := f.do("PUT", "/v1/secrets/keys", f.admin, s3Secret); r.status != 422 {
		t.Fatalf("out of its type: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/lake", f.admin, keySecret(key2048)); r.status != 422 {
		t.Fatalf("into its type: %d %s", r.status, r.body)
	}
	if r := f.do("DELETE", "/v1/secrets/keys", f.admin, ""); r.status != 204 {
		t.Fatalf("a drop: %d %s", r.status, r.body)
	}
}

func mustPEM(t *testing.T, text string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatal("no PEM")
	}
	return block.Bytes
}

func jsonText(s string) string {
	out, _ := json.Marshal(s)
	return string(out)
}

// who may mint: `use` (403 without it, 404 for an invisible secret), a param the secret declares as an operation
// (404 for any other), under a delegation grant the user's own use (specs/059)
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
		r := f.do("POST", "/v1/secrets/bk/mint", f.alice, strings.Replace(body, `"param":"private_key"`, `"param":"`+param+`"`, 1))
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
	// under a grant: the user's use (none on the key secret: the service reads it itself), never the node's
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	g, gr := f.grantFor(node, f.alice)
	if g == "" {
		t.Fatalf("exchange: %d %s", gr.status, gr.body)
	}
	if got, r := f.mintValue("bk", node, body, "Delegation", g); got != enc.Blob {
		t.Fatalf("under a grant, the user's use: %d %s", r.status, r.body)
	}
	carolGrant, _ := f.grantFor(node, f.carol)
	if r := f.do("POST", "/v1/secrets/bk/mint", node, body, "Delegation", carolGrant); r.status != 404 {
		t.Fatalf("under carol's grant, the node's use does not pass: %d %s", r.status, r.body)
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

// the material names the operation and holds nothing of it; no descriptor carries parameters (specs/050: no public)
func TestUnwrapMaterialNoPublic(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	cert := certificateB64(t, enc.Certificate)
	var body map[string]any
	_ = json.Unmarshal([]byte(backupKey(t, "sample_enc_cert", []string{cert}, []string{enc.Thumbprint})), &body)
	params := body["params"].(map[string]any)
	params["password"] = "s3cr3t"
	body["redact_keys"] = []string{"password", "private_key"}
	raw, _ := json.Marshal(body)
	f.seed("bk", string(raw), "analysts")
	r := f.do("GET", "/v1/secrets/bk", f.alice, "")
	if r.status != 200 {
		t.Fatalf("material: %d %s", r.status, r.body)
	}
	material := r.json(t)
	if _, has := material["operations"]; has {
		t.Fatalf("operations: %s", r.body)
	}
	// the operation's reference as stored, never resolved; the redact keys as written
	if material["params"].(map[string]any)["private_key"] != "mint+unwrap://key/sample_enc_cert" {
		t.Fatalf("the operation in the params: %s", r.body)
	}
	if keys := redactKeys(material); !slices.Equal(keys, []string{"password", "private_key"}) {
		t.Fatalf("redact_keys: %v", keys)
	}
	if material["dynamic"] != false || material["public"] != nil {
		t.Fatalf("an operation is no generated parameter, and a descriptor has no public: %s", r.body)
	}
	for _, token := range []string{f.alice, f.admin} {
		for _, path := range []string{"/v1/secrets", "/v1/secrets?type=mssql_backup_key"} {
			var list []map[string]any
			_ = json.Unmarshal(f.do("GET", path, token, "").body, &list)
			if len(list) != 1 {
				t.Fatalf("%s: %v", path, list)
			}
			if _, has := list[0]["public"]; has || list[0]["params"] != nil {
				t.Fatalf("a descriptor with parameters: %v", list[0])
			}
		}
	}
	if r := f.do("PATCH", "/v1/secrets/bk", f.admin, `{"comment":"x"}`); strings.Contains(string(r.body), `"public"`) {
		t.Fatalf("public: %s", r.body)
	}
}

// discovery: capabilities.mint, always (the keys are secrets written through the protocol)
func TestUnwrapDiscovery(t *testing.T) {
	disco := newFixture(t, "").do("GET", "/.well-known/duckdb-secrets", "", "").json(t)
	if caps := disco["capabilities"].(map[string]any); caps["mint"] != true {
		t.Fatalf("capabilities: %v", caps)
	}
}

// writes: an operation names a tresor_unwrap_key secret the writer holds update on; the certificates are not
// matched to its keys at write (no value is refused by its content) - an unwrap no key serves is invalid_input
func TestUnwrapWrites(t *testing.T) {
	f := newMintFixture(t)
	vectors := unwrapVectors(t)
	enc, synth := vectors[0], vectors[5]
	cert := certificateB64(t, enc.Certificate)
	good := backupKey(t, "sample_enc_cert", []string{cert}, []string{enc.Thumbprint})
	f.seed("lake", s3Secret)
	refused := map[string]string{
		"no key secret":         strings.Replace(good, "key/sample_enc_cert", "key/nope", 1),
		"another type's secret": strings.Replace(good, "key/sample_enc_cert", "key/lake", 1),
		"a KMS":                 strings.Replace(good, "key/sample_enc_cert", "azkv/vault/key", 1),
		"no name":               strings.Replace(good, "key/sample_enc_cert", "key/", 1),
		"not a reference":       strings.Replace(good, "key/sample_enc_cert", "other/x", 1),
	}
	for name, body := range refused {
		r := f.do("PUT", "/v1/secrets/w", f.admin, body)
		if r.status != 422 || r.problemType(t) != "invalid_secret" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// the referencing secret's own values are its type's, never checked: written, and an unwrap they do not serve is
	// the one invalid_input, at the same cost
	counts := countDecryptions(t)
	var first []byte
	for name, body := range map[string]string{
		"a wrong thumbprint":       backupKey(t, "sample_enc_cert", []string{cert}, []string{synth.Thumbprint}),
		"thumbprints, not each":    backupKey(t, "pair", []string{cert, certificateB64(t, vectors[1].Certificate)}, []string{enc.Thumbprint}),
		"no certificates":          `{"type":"mssql_backup_key","provider":"config","params":{"private_key":"mint+unwrap://key/sample_enc_cert"}}`,
		"a certificate not base64": strings.Replace(good, cert, "%%%", 1),
		"a certificate not DER":    strings.Replace(good, cert, base64.StdEncoding.EncodeToString([]byte("not a certificate")), 1),
		"certificates an integer":  strings.Replace(good, `{"type":"VARCHAR[]","value":["`+cert+`"]}`, `{"type":"INTEGER","value":1}`, 1),
	} {
		secret := "c_" + strings.ReplaceAll(strings.ReplaceAll(name, " ", "_"), ",", "")
		f.seed(secret, body, "analysts")
		r := f.do("POST", "/v1/secrets/"+secret+"/mint", f.alice, mintBody(mustHex(t, synth.Wrapped), synth.Thumbprint))
		if r.status != 422 || r.problemType(t) != "invalid_input" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if string(first) != string(r.body) {
			t.Errorf("%s: another answer %s", name, r.body)
		}
		if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
			t.Errorf("%s: decryptions %v", name, c)
		}
	}
	// a wrong stored thumbprint is not what the service matches: the certificate's own computes
	if got, r := f.mintValue("c_a_wrong_thumbprint", f.alice, mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint)); got != enc.Blob {
		t.Fatalf("the certificate's own thumbprint: %d %s", r.status, r.body)
	}
	counts.take()
	if r := f.do("PUT", "/v1/secrets/w", f.admin, good); r.status != 201 || r.json(t)["dynamic"] != false {
		t.Fatalf("a good write: %d %s", r.status, r.body)
	}
	// the singular certificate / thumbprint too, and any type
	// the singular certificate / thumbprint too, any type, and a computed param of any name, typed too
	single := `{"type":"other","provider":"config","params":{"certificate":"` + cert + `","thumbprint":"` +
		strings.ToLower(enc.Thumbprint) + `","Decrypt":{"type":"VARCHAR","value":"mint+unwrap://key/sample_enc_cert"}}}`
	if r := f.do("PUT", "/v1/secrets/single", f.admin, single); r.status != 201 {
		t.Fatalf("certificate, thumbprint, another type: %d %s", r.status, r.body)
	}
	f.do("PUT", "/v1/secrets/single/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	singleBody := strings.Replace(mintBody(mustHex(t, enc.Wrapped)), `"param":"private_key"`, `"param":"decrypt"`, 1)
	if got, r := f.mintValue("single", f.alice, singleBody); got != enc.Blob {
		t.Fatalf("a typed reference, under another name: %d %s", r.status, r.body)
	}
	if p := f.do("GET", "/v1/secrets/single", f.alice, "").json(t)["params"].(map[string]any)["Decrypt"].(map[string]any); p["value"] != "mint+unwrap://key/sample_enc_cert" {
		t.Fatalf("a typed reference served as stored: %v", p)
	}
	// a typed reference is checked as a bare one
	if r := f.do("PUT", "/v1/secrets/w", f.admin, strings.Replace(single, "key/sample_enc_cert", "key/nope", 1)); r.status != 422 {
		t.Fatalf("a typed reference to no key secret: %d %s", r.status, r.body)
	}
	// the reserved form mint+<op>://… (any op): what would be served as it without being a reference this service
	// computes is refused, naming the param, never the value - an escaped literal of any op (served unescaped), a
	// typed VARCHAR of an op it does not serve (a literal, served as written)
	for name, value := range map[string]string{
		"an escaped unwrap":       `"mint++unwrap://key/sample_enc_cert"`,
		"an escaped unwrap, junk": `"mint++unwrap://anything"`,
		"an escaped claim":        `"mint++claim://sub"`,
		"an escaped login":        `"mint++login://x"`,
		"an escaped op of digits": `"mint++a-b_9://x"`,
		"a typed sign":            `{"type":"VARCHAR","value":"mint+sign://key/k"}`,
		"a typed login":           `{"type":"varchar","value":"mint+login://x"}`,
		"a typed claim":           `{"type":"VARCHAR","value":"mint+claim://sub"}`,
	} {
		r := f.do("PUT", "/v1/secrets/w", f.admin, `{"type":"other","provider":"config","params":{"note":`+value+`}}`)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), `\"note\"`) {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		op := value[strings.Index(value, "mint+")+5 : strings.Index(value, "://")]
		if strings.Contains(string(r.body), strings.TrimLeft(op, "+")+"://") {
			t.Errorf("%s: the refusal quotes the value: %s", name, r.body)
		}
	}
	// the service stores any other value: the former marker, an escape that is not of the reserved form, a typed
	// escape (never unescaped), a typed reference's text in a list, upper case (no op)
	for name, body := range map[string]string{
		"the marker":        strings.Replace(good, `"mint+unwrap://key/sample_enc_cert"`, `"computed"`, 1),
		"typed marker":      strings.Replace(good, `"mint+unwrap://key/sample_enc_cert"`, `{"type":"VARCHAR","value":"computed"}`, 1),
		"another type":      `{"type":"other","provider":"config","params":{"certificate":"` + cert + `","unwrap":"computed"}}`,
		"another escape":    `{"type":"other","provider":"config","params":{"y":"mint+++unwrap://k","z":"mint++Claim://x","w":"mint++x"}}`,
		"a typed escape":    `{"type":"other","provider":"config","params":{"x":{"type":"VARCHAR","value":"mint++unwrap://k"}}}`,
		"typed, no op":      `{"type":"other","provider":"config","params":{"x":{"type":"VARCHAR","value":"mint+Sign://k"}}}`,
		"another VARCHAR[]": `{"type":"other","provider":"config","params":{"x":{"type":"VARCHAR[]","value":["mint+unwrap://key/nope"]}}}`,
	} {
		if r := f.do("PUT", "/v1/secrets/m_"+strings.ReplaceAll(name, " ", "_"), f.admin, body); r.status != 201 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := f.do("PUT", "/v1/secrets/w", f.admin, `{"type":"other","provider":"config","params":{"x":"mint+sign://key/k"}}`); r.status != 422 {
		t.Fatalf("an operation the service does not serve: %d %s", r.status, r.body)
	}
	// a user writes nothing
	if r := f.do("PUT", "/v1/secrets/u", f.alice, good); r.status != 403 {
		t.Fatalf("a user's write: %d %s", r.status, r.body)
	}
	// a certificate none of the key secret's keys serves: written, and its unwrap does not compute
	f.seed("nomatch", backupKey(t, "sample_enc_cert", []string{cert, certificateB64(t, synth.Certificate)},
		[]string{enc.Thumbprint, synth.Thumbprint}), "analysts")
	f.seed("nokey", backupKey(t, "rsa2048", []string{cert}, []string{enc.Thumbprint}), "analysts")
	counts.take()
	for _, tc := range []struct{ secret, body string }{
		{"nomatch", mintBody(mustHex(t, synth.Wrapped), synth.Thumbprint)},
		{"nokey", mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint)},
		{"nokey", mintBody(mustHex(t, enc.Wrapped))},
	} {
		r := f.do("POST", "/v1/secrets/"+tc.secret+"/mint", f.alice, tc.body)
		if r.status != 422 || r.problemType(t) != "invalid_input" {
			t.Errorf("%s: %d %s", tc.secret, r.status, r.body)
		}
		if c := counts.take(); c[paddingOAEP] != 1 || c[paddingV15] != 1 {
			t.Errorf("%s: decryptions %v", tc.secret, c)
		}
	}
	if got, r := f.mintValue("nomatch", f.alice, mintBody(mustHex(t, enc.Wrapped), "")); got != enc.Blob {
		t.Fatalf("the certificate a key serves: %d %s", r.status, r.body)
	}
	// a key secret dropped later, or made unreadable: the operator's (500), never an input's failure
	f.seed("bk", good, "analysts")
	body := mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint)
	if _, err := f.srv.store.Update("sample_enc_cert", func(cur *store.Secret) (*store.Secret, error) {
		cur.Params = map[string]json.RawMessage{"keys": json.RawMessage(`"not a key"`)}
		return cur, nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body); r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("a key secret whose keys do not load: %d %s", r.status, r.body)
	}
	f.do("DELETE", "/v1/secrets/sample_enc_cert", f.admin, "")
	if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body); r.status != 500 || r.problemType(t) != "service_error" {
		t.Fatalf("a key secret dropped: %d %s", r.status, r.body)
	}
	if params := f.do("GET", "/v1/secrets/bk", f.alice, "").json(t)["params"].(map[string]any); params["private_key"] != "mint+unwrap://key/sample_enc_cert" {
		t.Fatalf("the material still serves the reference: %v", params)
	}
	if strings.Contains(f.logs.String(), "MII") {
		t.Fatal("a key in the log")
	}
}

// a write that references a key secret needs `update` on it, as the permissions compute it for the writer: an
// admin through a server whose policy passes create and annotate, not update, cannot
func TestUnwrapWriteNeedsUpdate(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	good := backupKey(t, "sample_enc_cert", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint})
	node := f.idp.Service(t, "duckdb-secrets", "create-node")
	g, gr := f.grantFor(node, f.admin)
	if g == "" {
		t.Fatalf("exchange: %d %s", gr.status, gr.body)
	}
	r := f.do("PUT", "/v1/secrets/w", node, good, "Delegation", g)
	if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), "update") {
		t.Fatalf("without update on the key secret: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/w", node, s3Secret, "Delegation", g); r.status != 201 {
		t.Fatalf("its create otherwise: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/w2", f.admin, good); r.status != 201 {
		t.Fatalf("the admin directly: %d %s", r.status, r.body)
	}
}

// the param compares case-insensitively (a client sends it lower-cased); a body naming none is invalid_input
func TestUnwrapParamName(t *testing.T) {
	f := newMintFixture(t)
	enc := unwrapVectors(t)[0]
	f.seed("bk", backupKey(t, "sample_enc_cert", []string{certificateB64(t, enc.Certificate)}, []string{enc.Thumbprint}),
		"analysts")
	body := strings.Replace(mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint), `"param":"private_key"`, `"param":"Private_Key"`, 1)
	if got, r := f.mintValue("bk", f.alice, body); got != enc.Blob {
		t.Fatalf("a param in another case: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, `{"input":"AAAA"}`); r.status != 422 ||
		!strings.Contains(string(r.body), "invalid_input") {
		t.Fatalf("no param: %d %s", r.status, r.body)
	}
	if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, `{"param":"private_key","operation":"unwrap","input":7}`); r.status != 422 ||
		r.problemType(t) != "invalid_input" {
		t.Fatalf("an input not a string: %d %s", r.status, r.body)
	}
	// a body without its operation is incomplete: the one invalid_input, as one without its param
	good := mintBody(mustHex(t, enc.Wrapped), enc.Thumbprint)
	for name, body := range map[string]string{
		"no operation": strings.Replace(good, `"operation":"unwrap",`, "", 1),
		"an empty one": strings.Replace(good, `"operation":"unwrap"`, `"operation":""`, 1),
	} {
		if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body); r.status != 422 || r.problemType(t) != "invalid_input" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// the request's operation must be the one the param's value names: another, or another case, is 404
	for name, body := range map[string]string{
		"another operation": strings.Replace(good, `"operation":"unwrap"`, `"operation":"sign"`, 1),
		"another case":      strings.Replace(good, `"operation":"unwrap"`, `"operation":"UNWRAP"`, 1),
		"a plain param":     strings.Replace(good, `"param":"private_key"`, `"param":"unwrap"`, 1),
		"certificates":      strings.Replace(good, `"param":"private_key"`, `"param":"certificates"`, 1),
	} {
		if r := f.do("POST", "/v1/secrets/bk/mint", f.alice, body); r.status != 404 || r.problemType(t) != "not_found" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// a param named unwrap holding a plain value is no computed param
	f.seed("plain", `{"type":"mssql_backup_key","provider":"config","params":{"certificate":"`+
		certificateB64(t, enc.Certificate)+`","unwrap":"a plain value","private_key":"not a reference"}}`, "analysts")
	for _, param := range []string{"unwrap", "private_key"} {
		body := strings.Replace(good, `"param":"private_key"`, `"param":"`+param+`"`, 1)
		if r := f.do("POST", "/v1/secrets/plain/mint", f.alice, body); r.status != 404 || r.problemType(t) != "not_found" {
			t.Errorf("a plain %s: %d %s", param, r.status, r.body)
		}
	}
	if !strings.Contains(f.logs.String(), "operation=sign") {
		t.Fatal("the audit names the request's operation")
	}
	// two params equal under case folding: refused at PUT, since the mint finds a param in any case
	for name, params := range map[string]string{
		"a reference and a value": `"private_key":"mint+unwrap://key/sample_enc_cert","Private_Key":"x"`,
		"two values":              `"host":"a","HOST":"b"`,
	} {
		r := f.do("PUT", "/v1/secrets/dup", f.admin, `{"type":"mssql_backup_key","provider":"config","params":{`+params+`}}`)
		if r.status != 422 || r.problemType(t) != "invalid_secret" || !strings.Contains(string(r.body), "differ only in case") {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
}

// specs/050: keys as one VARCHAR holding several PEM blocks one after another (as tresor sends KEYS) - every key
// loads, and one secret of two certificates unwraps either backup, with the thumbprint and without
func TestUnwrapKeysOneText(t *testing.T) {
	f := newFixture(t, "")
	vectors := unwrapVectors(t)
	enc, tde := vectors[0], vectors[1]
	if !strings.HasPrefix(enc.Name, "enc_sample") || !strings.HasPrefix(tde.Name, "tde_sample") {
		t.Fatalf("the vectors' order: %s %s", enc.Name, tde.Name)
	}
	pems := keyPEMs(t, enc.Key, tde.Key)
	f.seed("both_keys", keySecret(pems[0]+pems[1]))
	keys, err := unwrapKeysOf(map[string]json.RawMessage{"keys": json.RawMessage(jsonText(pems[0] + "\n" + pems[1]))})
	if err != nil || len(keys) != 2 {
		t.Fatalf("two PEM blocks in one text: %d keys, %v", len(keys), err)
	}
	pemCert := string(readMint(t, tde.CertificatePEM))
	f.seed("pair", backupKey(t, "both_keys", []string{certificateB64(t, enc.Certificate), pemCert},
		[]string{enc.Thumbprint, tde.Thumbprint}), "analysts")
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
	// a mint against the key secret's own name: 404 as a missing secret, with an audit line
	if r := f.do("POST", "/v1/secrets/both_keys/mint", f.admin, mintBody(mustHex(t, enc.Wrapped))); r.status != 404 {
		t.Fatalf("a mint of the key secret: %d %s", r.status, r.body)
	}
	if !strings.Contains(f.logs.String(), "secret=both_keys") {
		t.Fatal("no audit line for a mint of the key secret")
	}
}

// specs/050: the server does not start under GODEBUG=fips140=only (v1.5 and 1024-bit keys would fail at a mint)
func TestFIPSOnlyRefused(t *testing.T) {
	if err := fipsRefusal(true); err == nil || !strings.Contains(err.Error(), "fips140=only") {
		t.Fatalf("enforced: %v", err)
	}
	if fipsRefusal(false) != nil || RuntimeSupported() != nil {
		t.Fatal("the test runtime is not FIPS-only")
	}
}
