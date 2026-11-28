package api

// Computed parameters (tresor specs/048, 050): a parameter of any name whose value (a VARCHAR, bare or typed) is
// `mint+unwrap://key/<name>` - a backup key's private_key - is computed by POST /v1/secrets/{name}/mint with the
// caller's input and the operation its value names; the material serves the reference as stored, never resolved.
// <name> is a secret of the service's own type
// tresor_unwrap_key (its `keys`: RSA private keys, never listed, served or granted); of its keys, only those whose
// public key is one of the referencing secret's certificates' are ever used. The operation is `unwrap`: SQL Server's
// wrapped key (a backup's, a TDE database's), reversed from CryptoAPI's little-endian order, decrypted with RSA-OAEP
// (SHA-256, MGF1-SHA-256, no label) or else PKCS#1 v1.5 with implicit rejection, and checked as a PLAINTEXTKEYBLOB.
// Every failure of the computation is the one 422 invalid_input, after the same work (both paddings for every key
// tried); nothing here logs or answers an input, a key or what it unwraps (the audit line has the input's SHA-256).

import (
	"bytes"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hugr-lab/tresor/server/internal/auth"
	"github.com/hugr-lab/tresor/server/internal/store"
)

const (
	unwrapOperation = "unwrap"
	maxMintInput    = 64 << 10 // the protocol's bound on any operation's input
	minUnwrapInput  = 128      // an RSA-1024 key's wrapped key ...
	maxUnwrapInput  = 512      // ... to an RSA-4096 key's
	maxMintBody     = 128 << 10
	// invalidInput is the one detail of every computation's failure: no cause, no step, nothing echoed
	invalidInput = "the input does not compute for this operation"
	// plaintextKeyBlobSize is a PLAINTEXTKEYBLOB as SQL Server writes it, whatever its key's length: the size v1.5's
	// implicit rejection decrypts to
	plaintextKeyBlobSize = 44
	// unwrapKeyType is the service's own type that holds unwrap's private keys (specs/050)
	unwrapKeyType = "tresor_unwrap_key"
	// the RSA keys unwrap takes, in bits
	minUnwrapBits, maxUnwrapBits = 1024, 4096
	// the paddings, as context.padding and the audit name them
	paddingOAEP = "oaep-sha256"
	paddingV15  = "pkcs1v15"
)

// unwrapKMS are the key management services' references tresor-server reads (mint+unwrap://azkv/…): refused here.
var unwrapKMS = []string{"azkv/", "aws/", "gcp/", "vault/"}

// keyLengths are a PLAINTEXTKEYBLOB's algorithms (aiKeyAlg) and their keys' lengths.
var keyLengths = [][2]uint32{
	{0x660E, 16}, // CALG_AES_128
	{0x660F, 24}, // CALG_AES_192
	{0x6610, 32}, // CALG_AES_256
	{0x6603, 24}, // CALG_3DES
}

// thumbprintText is a SHA-1 thumbprint as a context sends it: 40 hex digits, any case.
var thumbprintText = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)

// decryptHook, when set (tests only), is told of every RSA decryption the mint performs, by padding.
var decryptHook func(padding string)

// RuntimeSupported refuses to serve under a Go runtime that enforces FIPS 140-3 only (GODEBUG=fips140=only, by the
// environment, go.mod or a //go:debug line): it refuses PKCS#1 v1.5 and RSA keys under 2048 bits, which unwrap
// serves (specs/050), so the server would fail at the first mint instead of at its start.
func RuntimeSupported() error {
	return fipsRefusal(fips140.Enforced())
}

func fipsRefusal(enforced bool) error {
	if enforced {
		return errors.New("GODEBUG fips140=only is set: the reference server does not run under it - unwrap decrypts " +
			"PKCS#1 v1.5 and RSA keys of 1024 bits, which FIPS-only mode refuses (tresor specs/050); unset it, or use " +
			"fips140=on")
	}
	return nil
}

// ownType: a type of the service's own (protocol: Descriptor) - never listed, never served as material, never
// granted; an administrator writes, replaces, annotates and drops it as any other.
func ownType(typ string) bool {
	return strings.EqualFold(typ, unwrapKeyType)
}

// servedOperations are the operations this service computes: a param whose value is mint+<operation>://… for one of
// them is computed, whatever its name (a backup key's private_key = 'mint+unwrap://key/<name>').
var servedOperations = []string{unwrapOperation}

// operationPrefix is an operation's reference's beginning: mint+<operation>://.
func operationPrefix(operation string) string {
	return "mint+" + operation + "://"
}

// varcharText is a param's text when it is a VARCHAR: a JSON string, or a typed {"type": "VARCHAR", "value": "…"}.
func varcharText(raw json.RawMessage) (string, bool) {
	if str, ok := stringParam(raw); ok {
		return str, true
	}
	var typed struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &typed) != nil || !strings.EqualFold(strings.TrimSpace(typed.Type), "VARCHAR") {
		return "", false
	}
	return stringParam(typed.Value)
}

// operationText reads a text as an operation's reference: mint+<operation>://… for an operation the service serves.
func operationText(text string) (operation string, ok bool) {
	for _, op := range servedOperations {
		if strings.HasPrefix(text, operationPrefix(op)) {
			return op, true
		}
	}
	return "", false
}

// operationRef is a param's operation reference, of any param: a VARCHAR (bare or typed) beginning with
// mint+<operation>:// for an operation the service serves. It is served as stored and never a generator;
// `mint++unwrap://…` is an escaped literal, which a write may not store (validOperations).
func operationRef(raw json.RawMessage) (operation, ref string, ok bool) {
	text, isText := varcharText(raw)
	if !isText {
		return "", "", false
	}
	operation, ok = operationText(text)
	return operation, text, ok
}

// reservedForm is the text a client takes for a computed param's reference, whatever the operation (the protocol
// reserves it): mint+<op>://….
var reservedForm = regexp.MustCompile(`^mint\+[a-z0-9_-]+://`)

// reservedServed refuses a param that would be served as the reserved form without being a reference to an
// operation this service serves: a bare escaped literal (mint++<op>://…, served unescaped), or a typed VARCHAR
// (a literal, served as written) of an operation it does not serve. A bare mint+<op>://… is a generator, resolved
// at read and never served as written (or refused at PUT as an unknown one); a reference to a served operation is
// a computed param. The refusal names the param, never its value.
func reservedServed(key string, raw json.RawMessage) error {
	if str, ok := stringParam(raw); ok {
		if !strings.HasPrefix(str, generatorPrefix+"+") {
			return nil
		}
		if _, literal, _ := parseValue(str); reservedForm.MatchString(literal) {
			return fmt.Errorf("parameter %q is an escaped literal served as mint+<operation>://…, the form a client "+
				"takes for a computed parameter: write a reference to an operation the service serves (%s), or "+
				"another value", key, strings.Join(servedOperations, ", "))
		}
		return nil
	}
	text, ok := varcharText(raw)
	if !ok || !reservedForm.MatchString(text) {
		return nil
	}
	if _, served := operationText(text); !served {
		return fmt.Errorf("parameter %q is a VARCHAR of the form mint+<operation>://…, which a client takes for a "+
			"computed parameter, for an operation this service does not serve (it serves %s)", key,
			strings.Join(servedOperations, ", "))
	}
	return nil
}

// opRef is one param's operation and its reference.
type opRef struct{ operation, ref string }

// operationsOf are a secret's computed params: param -> its operation and reference.
func operationsOf(params map[string]json.RawMessage) map[string]opRef {
	out := map[string]opRef{}
	for key, raw := range params {
		if op, ref, ok := operationRef(raw); ok {
			out[key] = opRef{op, ref}
		}
	}
	return out
}

// parseUnwrapRef reads mint+unwrap://key/<name>: the key secret's name.
func parseUnwrapRef(ref string) (string, error) {
	rest := strings.TrimPrefix(ref, operationPrefix(unwrapOperation))
	for _, kind := range unwrapKMS {
		if strings.HasPrefix(rest, kind) {
			return "", fmt.Errorf("names a key in a key management service (mint+unwrap://%s…), which the reference "+
				"server does not implement: mint+unwrap://key/<name>, a %s secret", kind, unwrapKeyType)
		}
	}
	name, ok := strings.CutPrefix(rest, "key/")
	if !ok || name == "" {
		return "", errors.New("is no mint+unwrap://key/<name> reference")
	}
	return name, nil
}

// paramTexts are a param's strings: a VARCHAR (a JSON string, or typed), or a VARCHAR[] / LIST(VARCHAR).
func paramTexts(raw json.RawMessage) ([]string, error) {
	if str, ok := stringParam(raw); ok {
		return []string{str}, nil
	}
	var typed struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &typed) != nil {
		return nil, errors.New("is neither a string nor {type, value}")
	}
	switch strings.ToUpper(strings.ReplaceAll(typed.Type, " ", "")) {
	case "VARCHAR":
		var str string
		if json.Unmarshal(typed.Value, &str) != nil {
			return nil, errors.New("is not a string")
		}
		return []string{str}, nil
	case "VARCHAR[]", "LIST(VARCHAR)":
		var list []string
		if json.Unmarshal(typed.Value, &list) != nil {
			return nil, errors.New("is not a list of strings")
		}
		return list, nil
	}
	return nil, errors.New("is not VARCHAR or VARCHAR[]")
}

// --- the key secret (tresor_unwrap_key) ------------------------------------------------------------------------

// unwrapKeysOf reads a tresor_unwrap_key's params: one param, `keys`, a VARCHAR or a VARCHAR[] of RSA private keys
// (PEM, PKCS#8 or PKCS#1, unencrypted; or base64 DER of either), each of 1024-4096 bits. An error names the param
// and the key's place, never a key's content.
func unwrapKeysOf(params map[string]json.RawMessage) ([]*rsa.PrivateKey, error) {
	var raw json.RawMessage
	for key, value := range params {
		if !strings.EqualFold(key, "keys") {
			return nil, fmt.Errorf("a %s holds one parameter, keys: not %q", unwrapKeyType, key)
		}
		raw = value
	}
	if raw == nil {
		return nil, fmt.Errorf("a %s holds its private keys in the parameter keys", unwrapKeyType)
	}
	texts, err := paramTexts(raw)
	if err != nil {
		return nil, fmt.Errorf("parameter \"keys\" %v", err)
	}
	var out []*rsa.PrivateKey
	for i, text := range texts {
		keys, err := privateKeys(text)
		if err != nil {
			return nil, fmt.Errorf("parameter \"keys\": its %d. key %v", i+1, err)
		}
		out = append(out, keys...)
	}
	if len(out) == 0 {
		return nil, errors.New("parameter \"keys\" holds no key")
	}
	return out, nil
}

// privateKeys reads one item of `keys`: one or more PEM blocks of RSA private keys, or base64 DER.
func privateKeys(text string) ([]*rsa.PrivateKey, error) {
	var ders [][]byte
	var pkcs1 []bool
	rest := []byte(text)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "RSA PRIVATE KEY":
			if _, encrypted := block.Headers["Proc-Type"]; encrypted {
				return nil, errors.New("is an encrypted PEM: an unencrypted private key is expected")
			}
			ders, pkcs1 = append(ders, block.Bytes), append(pkcs1, true)
		case "PRIVATE KEY":
			ders, pkcs1 = append(ders, block.Bytes), append(pkcs1, false)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("is an encrypted PEM: an unencrypted private key is expected")
		default:
			return nil, fmt.Errorf("holds a PEM block %q: an RSA private key (PRIVATE KEY, RSA PRIVATE KEY) is "+
				"expected", block.Type)
		}
		rest = next
	}
	if len(ders) == 0 {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		if err != nil || len(der) == 0 {
			return nil, errors.New("is neither a PEM nor base64 DER")
		}
		ders, pkcs1 = [][]byte{der}, []bool{false}
	} else if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("holds something after its PEM blocks")
	}
	out := make([]*rsa.PrivateKey, 0, len(ders))
	for i, der := range ders {
		key, err := parsePrivateKey(der, pkcs1[i])
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, nil
}

// parsePrivateKey: PKCS#8, else PKCS#1 (DER of either, when not told by a PEM block's type); RSA of 1024-4096 bits.
func parsePrivateKey(der []byte, pkcs1 bool) (*rsa.PrivateKey, error) {
	var key any
	var err error
	if pkcs1 {
		key, err = x509.ParsePKCS1PrivateKey(der)
	} else if key, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		if k1, err1 := x509.ParsePKCS1PrivateKey(der); err1 == nil {
			key, err = k1, nil
		}
	}
	if err != nil {
		return nil, errors.New("does not parse as a PKCS#8 or PKCS#1 private key")
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("is not an RSA key: unwrap takes RSA keys")
	}
	if bits := rsaKey.N.BitLen(); bits < minUnwrapBits || bits > maxUnwrapBits {
		return nil, fmt.Errorf("is RSA of %d bits: unwrap takes %d to %d", bits, minUnwrapBits, maxUnwrapBits)
	}
	rsaKey.Precompute()
	return rsaKey, nil
}

// --- the referencing secret ------------------------------------------------------------------------------------

// certificateDER is one certificate's text: base64 DER, or a PEM.
func certificateDER(text string) ([]byte, error) {
	if block, _ := pem.Decode([]byte(text)); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("holds a PEM that is not a CERTIFICATE")
		}
		return block.Bytes, nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		return nil, errors.New("holds a certificate that is not base64 DER")
	}
	return der, nil
}

// secretCertificates are the certificates a secret names (certificate, certificates: a VARCHAR or a VARCHAR[], each
// base64 DER or a PEM), each once, in order: the only keys its operations use. They are read at the mint, never
// checked at write (a service checks only its own types' values): what does not parse is no certificate, and an
// unwrap that none serves is the one invalid_input.
func secretCertificates(params map[string]json.RawMessage) []*x509.Certificate {
	var out []*x509.Certificate
	for _, name := range []string{"certificate", "certificates"} {
		raw, ok := params[name]
		if !ok {
			continue
		}
		texts, err := paramTexts(raw)
		if err != nil {
			continue
		}
		for _, text := range texts {
			der, err := certificateDER(text)
			if err != nil {
				continue
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			if !slices.ContainsFunc(out, func(c *x509.Certificate) bool { return bytes.Equal(c.Raw, cert.Raw) }) {
				out = append(out, cert)
			}
		}
	}
	return out
}

// thumbprint is a certificate's, as SQL Server shows it: the upper-case hex SHA-1 of its DER.
func thumbprint(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// unwrapKey is a key that may serve a secret: one of its certificates', by public key, with the paddings its
// source decrypts with.
type unwrapKey struct {
	thumbprint string
	key        *rsa.PrivateKey
	paddings   []string
}

// knownPaddings are the context's paddings the service knows.
var knownPaddings = []string{paddingOAEP, paddingV15}

// readKeyPaddings are the paddings of a key the service reads and decrypts with itself (a tresor_unwrap_key's), in
// order: OAEP with SHA-256 (SQL Server 2025), then PKCS#1 v1.5 with implicit rejection (2017-2022). A key in a key
// management service would name its own (Key Vault's EKM keys: OAEP with SHA-1, there, only); the reference
// server has none.
var readKeyPaddings = []string{paddingOAEP, paddingV15}

// decrypt is one RSA decryption under one padding; ok false when it does not decrypt. Both are free of a padding
// oracle: OAEP's check is constant-time, and v1.5's implicit rejection leaves a fresh random decoy where the
// padding fails (or the message is not a PLAINTEXTKEYBLOB's 44 bytes), which the blob's check refuses like any
// wrong blob.
func decrypt(padding string, key *rsa.PrivateKey, ciphertext []byte) ([]byte, bool) {
	if decryptHook != nil {
		defer decryptHook(padding)
	}
	switch padding {
	case paddingOAEP:
		plain, err := rsa.DecryptOAEP(sha256.New(), nil, key, ciphertext, nil)
		return plain, err == nil
	case paddingV15:
		session := make([]byte, plaintextKeyBlobSize)
		if _, err := rand.Read(session); err != nil {
			return nil, false
		}
		err := rsa.DecryptPKCS1v15SessionKey(nil, key, ciphertext, session)
		return session, err == nil
	}
	return nil, false
}

// unwrapKeysFor are the key secret's keys that serve the secret's certificates, in the certificates' order; a
// certificate none of them serves has none.
func unwrapKeysFor(keys []*rsa.PrivateKey, certs []*x509.Certificate) []unwrapKey {
	var out []unwrapKey
	for _, cert := range certs {
		for _, key := range keys {
			if key.PublicKey.Equal(cert.PublicKey) {
				out = append(out, unwrapKey{thumbprint(cert.Raw), key, readKeyPaddings})
				break
			}
		}
	}
	return out
}

// validOperations checks a write's operations (specs/048, 050): each a mint+unwrap://key/<name> reference (the
// service's own syntax) to a tresor_unwrap_key secret the writer holds `update` on (as the permissions compute it for
// this caller: a key secret it cannot manage is not its to compute with). Nothing else of the secret's values is
// checked - its certificates and thumbprints are its type's, not the service's: an unwrap they do not serve is the
// mint's invalid_input. Nor may a param store what would be served as the reserved form mint+<op>://… without being
// a reference this service computes (reservedServed): a client takes any such text for a computed param. The
// refusal names params, never values.
func (s *Server) validOperations(c *auth.Caller, params map[string]json.RawMessage) error {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := reservedServed(key, params[key]); err != nil {
			return err
		}
	}
	ops := operationsOf(params)
	for _, key := range keys {
		op, ok := ops[key]
		if !ok {
			continue
		}
		name, err := parseUnwrapRef(op.ref)
		if err != nil {
			return fmt.Errorf("parameter %q %v", key, err)
		}
		ksec, err := s.store.Get(name)
		var verbs []string
		if err == nil && ownType(ksec.Type) {
			verbs = s.verbs(c, ksec)
		}
		if len(verbs) == 0 { // missing, of another type, or invisible to the writer: the same refusal
			return fmt.Errorf("parameter %q: there is no %s secret %q", key, unwrapKeyType, name)
		}
		if !slices.Contains(verbs, "update") {
			return fmt.Errorf("parameter %q: the writer does not hold update on the %s secret %q", key,
				unwrapKeyType, name)
		}
	}
	return nil
}

// validOwnType checks a write of a service's own type: its params (a tresor_unwrap_key's keys); and that a replace
// does not turn a secret into one or out of one - its grants would stay, or its keys would become material.
func validOwnType(current *store.Secret, typ string, params map[string]json.RawMessage) error {
	if current != nil && ownType(current.Type) != ownType(typ) {
		return fmt.Errorf("a secret becomes or stops being a %s only by a DELETE and a new PUT", unwrapKeyType)
	}
	if !ownType(typ) {
		return nil
	}
	_, err := unwrapKeysOf(params)
	return err
}

// --- the mint --------------------------------------------------------------------------------------------------

type mintRequest struct {
	Param     string                     `json:"param"`
	Operation string                     `json:"operation"`
	Input     string                     `json:"input"`
	Context   map[string]json.RawMessage `json:"context"`
}

// mintSecret is POST /v1/secrets/{name}/mint: `use` as for the material (under a delegation grant the server's
// own), a param whose value is the reference mint+<operation>://… to the request's operation (any other is 404), and
// the operation's value for the input - or the one invalid_input. No cache_ttl: every use is a request, so a revoked grant fails the next.
func (s *Server) mintSecret(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	sec, verbs, ok := s.visible(w, r, c, r.PathValue("name"))
	if !ok {
		return
	}
	audit := mintAudit{secret: sec.Name}
	defer func() { s.auditMint(c, &audit) }()
	if ownType(sec.Type) { // the service's own: as a missing secret, as its material read is
		audit.outcome, audit.reason = "not_found", "a secret of the service's own type"
		problem(w, http.StatusNotFound, "not_found", fmt.Sprintf("no secret %q", sec.Name))
		return
	}
	if !slices.Contains(verbs, "use") {
		audit.outcome = "denied"
		s.refuse(w, c, "use")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxMintBody+1))
	var req mintRequest
	if err != nil || len(raw) > maxMintBody || json.Unmarshal(raw, &req) != nil {
		audit.outcome, audit.reason = "invalid_input", "the body is not {param, operation, input, context?}"
		problem(w, http.StatusUnprocessableEntity, "invalid_input", invalidInput)
		return
	}
	if req.Param == "" || req.Operation == "" {
		audit.outcome, audit.reason = "invalid_input", "the body names no param or no operation"
		problem(w, http.StatusUnprocessableEntity, "invalid_input", invalidInput)
		return
	}
	// params compare as DuckDB's keys do: case-insensitively (a client sends them lower-cased); the param's value must
	// be the reference to the request's operation, which this service serves - anything else (no operation, another,
	// a param that is not computed) is not found
	var ref string
	declared := false
	for key, value := range operationsOf(sec.Params) {
		if strings.EqualFold(key, req.Param) {
			ref, declared = value.ref, value.operation == req.Operation
			break
		}
	}
	audit.param, audit.operation = req.Param, req.Operation
	if !declared {
		audit.outcome = "not_found"
		problem(w, http.StatusNotFound, "not_found", "the secret has no such computed parameter")
		return
	}
	name, err := parseUnwrapRef(ref)
	if err != nil {
		audit.outcome, audit.reason = "error", "the stored operation does not parse"
		problem(w, http.StatusInternalServerError, "service_error", "the operation cannot be served")
		return
	}
	// the key secret: gone, replaced by another type, or holding keys that no longer load - an operator's
	ksec, err := s.store.Get(name)
	var all []*rsa.PrivateKey
	if err == nil && ownType(ksec.Type) {
		all, err = unwrapKeysOf(ksec.Params)
	} else if err == nil {
		err = errors.New("another type")
	}
	if err != nil || len(all) == 0 {
		audit.outcome, audit.reason = "error", "the operation's "+unwrapKeyType+" secret is gone or holds no usable key"
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key is not available")
		return
	}
	// the secret's certificates choose the keys; none that parses, or none a key serves, is the one invalid_input
	value, reason := unwrap(unwrapKeysFor(all, secretCertificates(sec.Params)), all, req.Input, req.Context, &audit)
	if value == nil {
		audit.outcome, audit.reason = "invalid_input", reason
		problem(w, http.StatusUnprocessableEntity, "invalid_input", invalidInput)
		return
	}
	defer clear(value)
	audit.outcome = "ok"
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"value": base64.StdEncoding.EncodeToString(value)})
}

// mintAudit is a mint's audit line (protocol: Computed parameters): never the input or the value.
type mintAudit struct {
	secret, param, operation, input, thumbprint, hint, outcome, reason string
	// on ok: the key's size and the padding that decrypted it
	keyBits int
	padding string
}

func (s *Server) auditMint(c *auth.Caller, a *mintAudit) {
	attrs := []any{"secret", a.secret, "subject", c.Owner(), "param", a.param, "operation", a.operation,
		"input", a.input, "thumbprint", a.thumbprint, "outcome", a.outcome}
	if a.hint != "" {
		attrs = append(attrs, "context_padding", a.hint)
	}
	if c.Actor != "" {
		attrs = append(attrs, "actor", c.Actor)
	}
	if a.outcome == "ok" {
		attrs = append(attrs, "key_bits", a.keyBits, "padding", a.padding)
	}
	if a.reason != "" {
		attrs = append(attrs, "reason", a.reason) // the step, for the operator: never a byte
	}
	s.log.Info("mint", attrs...)
}

// unwrap computes the operation, or answers nil and the step that failed (for the log only). keys are those that
// serve the secret's certificates; all are the key secret's, for a decoy when none serves. Every failure costs the
// same: both paddings, OAEP and PKCS#1 v1.5, for every key it would have tried (a decoy when the input or the
// thumbprint is no good), so neither the answer nor its time tells the causes or the step apart. Without a
// thumbprint every key of the secret is tried (the blob's check tells the right one).
func unwrap(keys []unwrapKey, all []*rsa.PrivateKey, input string, mintContext map[string]json.RawMessage,
	audit *mintAudit) ([]byte, string) {
	reason := ""
	fail := func(why string) {
		if reason == "" {
			reason = why
		}
	}
	var wrapped []byte
	sum := sha256.Sum256([]byte(input))
	switch decoded, err := base64.StdEncoding.Strict().DecodeString(input); {
	case len(input) > base64.StdEncoding.EncodedLen(maxMintInput):
		fail("the input is larger than 64 KiB")
	case err != nil || strings.ContainsAny(input, "\r\n"):
		fail("the input is not base64")
	default:
		sum = sha256.Sum256(decoded)
		wrapped = decoded
		if len(wrapped) < minUnwrapInput || len(wrapped) > maxUnwrapInput {
			fail("the input's size")
		}
	}
	audit.input = "sha256:" + hex.EncodeToString(sum[:])
	// context.padding: one padding only - a padding the key's source does not decrypt with, or an unknown one,
	// does not compute (after the same work)
	hint := ""
	if rawPad, has := mintContext["padding"]; has {
		if json.Unmarshal(rawPad, &hint) != nil || !slices.Contains(knownPaddings, hint) {
			hint = "(not a padding)"
			fail("the context's padding is not one")
		}
		audit.hint = hint
	}
	// a decoy for an input that names no usable key: one of the input's size when there is one, so the time of the
	// answer does not tell an unknown thumbprint from a bad input
	decoy := []unwrapKey{{key: all[0], paddings: readKeyPaddings}}
	for _, k := range all {
		if k.Size() == len(wrapped) {
			decoy = []unwrapKey{{key: k, paddings: readKeyPaddings}}
			break
		}
	}
	plan := keys
	if len(plan) == 0 {
		fail("no key of the key secret serves the secret's certificates")
		plan = decoy
	}
	if rawTP, has := mintContext["thumbprint"]; has {
		var tp string
		if json.Unmarshal(rawTP, &tp) != nil || !thumbprintText.MatchString(tp) {
			audit.thumbprint = "(not a thumbprint)"
			fail("the context's thumbprint is not one")
			plan = decoy
		} else {
			tp = strings.ToUpper(tp)
			audit.thumbprint = tp
			i := slices.IndexFunc(keys, func(k unwrapKey) bool { return k.thumbprint == tp })
			if i < 0 {
				fail("the context's thumbprint is none of the secret's certificates served by a key")
				plan = decoy
			} else {
				plan = keys[i : i+1]
			}
		}
	}
	var value []byte
	for _, k := range plan {
		size := k.key.Size()
		real := reason == "" && len(wrapped) == size
		ciphertext := make([]byte, size)
		if real {
			for i, b := range wrapped { // CryptoAPI's little-endian order, reversed
				ciphertext[size-1-i] = b
			}
		} else {
			ciphertext[size-1] = 1 // a decoy below every modulus: decrypted, and refused by the blob's check
		}
		// every padding of the key's source, always, whatever the hint: so a failure costs the same at every step
		for _, padding := range k.paddings {
			plain, ok := decrypt(padding, k.key, ciphertext)
			isBlob := ok && plaintextKeyBlob(plain)
			if real && value == nil && isBlob && (hint == "" || hint == padding) {
				value, plain = plain, nil
				audit.keyBits, audit.padding = k.key.N.BitLen(), padding
			}
			clear(plain)
		}
	}
	if value == nil {
		fail("the input does not decrypt to a PLAINTEXTKEYBLOB with the key")
		return nil, reason
	}
	return value, ""
}

// plaintextKeyBlob checks a PLAINTEXTKEYBLOB: a 12-byte header - bType 0x08, bVersion 0x02, reserved 0, a known
// aiKeyAlg, dwKeySize its key's length, every integer little-endian - the key's bytes present, and what follows them
// zeros up to SQL Server's 44 bytes. It is answered as decrypted. Only the length is branched on: the content (a
// v1.5 decoy's, for one) is checked in constant time.
func plaintextKeyBlob(b []byte) bool {
	if len(b) < 12 || len(b) > plaintextKeyBlobSize {
		return false
	}
	var buf [plaintextKeyBlobSize]byte
	copy(buf[:], b)
	defer clear(buf[:])
	ok := subtle.ConstantTimeByteEq(buf[0], 0x08) & subtle.ConstantTimeByteEq(buf[1], 0x02) &
		subtle.ConstantTimeByteEq(buf[2], 0) & subtle.ConstantTimeByteEq(buf[3], 0)
	alg := binary.LittleEndian.Uint32(buf[4:8])
	size := binary.LittleEndian.Uint32(buf[8:12])
	want := 0
	for _, kl := range keyLengths {
		want = subtle.ConstantTimeSelect(ctEq32(alg, kl[0]), int(kl[1]), want)
	}
	ok &= 1 ^ subtle.ConstantTimeEq(int32(want), 0)
	ok &= ctEq32(size, uint32(want))
	ok &= subtle.ConstantTimeLessOrEq(12+want, len(b))
	pad := 0
	for i := 12; i < plaintextKeyBlobSize; i++ {
		pad |= subtle.ConstantTimeSelect(subtle.ConstantTimeLessOrEq(12+want, i), int(buf[i]), 0)
	}
	ok &= subtle.ConstantTimeEq(int32(pad), 0)
	return ok == 1
}

// ctEq32 is 1 when a == b, in constant time.
func ctEq32(a, b uint32) int {
	return subtle.ConstantTimeCompare(binary.LittleEndian.AppendUint32(nil, a), binary.LittleEndian.AppendUint32(nil, b))
}
