package api

// Computed parameters (tresor specs/048): a parameter whose whole value (a JSON string, a VARCHAR) is
// `mint+unwrap://key/<name>` is an operation - served only by POST /v1/secrets/{name}/mint with the caller's input,
// never in the material, which names it in `operations`. <name> is one of the configuration's unwrap_keys (RSA
// private keys from PEM files); of its keys, only those whose public key is one of the secret's certificates' are
// ever used. The operation is `unwrap`: SQL Server's wrapped key (a backup's, a TDE database's), reversed from
// CryptoAPI's little-endian order, decrypted with RSA-OAEP (SHA-256, MGF1-SHA-256, no label) and checked as a
// PLAINTEXTKEYBLOB. Every failure of the computation is the one 422 invalid_input, after the same work; nothing here
// logs or answers an input, a key or what it unwraps (the audit line has the input's SHA-256).

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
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
	operationPrefix = "mint+unwrap://"
	// computedMarker is what a client shows for an operation's param in the DuckDB secret: never stored
	computedMarker = "computed"
	maxMintInput   = 64 << 10 // the protocol's bound on any operation's input
	minUnwrapInput = 128      // an RSA-1024 key's wrapped key ...
	maxUnwrapInput = 512      // ... to an RSA-4096 key's
	maxMintBody    = 128 << 10
	// invalidInput is the one detail of every computation's failure: no cause, no step, nothing echoed
	invalidInput = "the input does not compute for this operation"
	// plaintextKeyBlobSize is a PLAINTEXTKEYBLOB as SQL Server writes it, whatever its key's length
	plaintextKeyBlobSize = 44
)

// unwrapKMS are the key management services' references tresor-server reads (mint+unwrap://azkv/…): refused here.
var unwrapKMS = []string{"azkv/", "aws/", "gcp/", "vault/"}

// keyLengths are a PLAINTEXTKEYBLOB's algorithms (aiKeyAlg) and their keys' lengths.
var keyLengths = map[uint32]uint32{
	0x660E: 16, // CALG_AES_128
	0x660F: 24, // CALG_AES_192
	0x6610: 32, // CALG_AES_256
	0x6603: 24, // CALG_3DES
}

// thumbprintText is a SHA-1 thumbprint as a context sends it: 40 hex digits, any case.
var thumbprintText = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)

// operationRef is a param's operation reference: a JSON string beginning with mint+unwrap:// (a typed value is a
// literal, as for generators; `mint++unwrap://…` is the escaped literal).
func operationRef(raw json.RawMessage) (string, bool) {
	str, ok := stringParam(raw)
	return str, ok && strings.HasPrefix(str, operationPrefix)
}

// operationsOf are a secret's operations: param -> reference.
func operationsOf(params map[string]json.RawMessage) map[string]string {
	out := map[string]string{}
	for key, raw := range params {
		if ref, ok := operationRef(raw); ok {
			out[key] = ref
		}
	}
	return out
}

// operationNames are a secret's operations, sorted: the material's `operations`.
func operationNames(params map[string]json.RawMessage) []string {
	out := []string{}
	for key := range operationsOf(params) {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// parseUnwrapRef reads mint+unwrap://key/<name>: the configured key's name.
func parseUnwrapRef(ref string) (string, error) {
	rest := strings.TrimPrefix(ref, operationPrefix)
	for _, kind := range unwrapKMS {
		if strings.HasPrefix(rest, kind) {
			return "", fmt.Errorf("names a key in a key management service (mint+unwrap://%s…), which the reference "+
				"server does not implement: mint+unwrap://key/<name>, a key of its unwrap_keys", kind)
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

// certificateParams are where a secret names its certificates, each with its thumbprints' param.
var certificateParams = [][2]string{{"certificate", "thumbprint"}, {"certificates", "thumbprints"}}

// certificatesIn reads one param's certificates, in its order (none: the param is absent).
func certificatesIn(params map[string]json.RawMessage, name string) ([]*x509.Certificate, error) {
	raw, ok := params[name]
	if !ok {
		return nil, nil
	}
	texts, err := paramTexts(raw)
	if err != nil {
		return nil, fmt.Errorf("parameter %q %v", name, err)
	}
	out := make([]*x509.Certificate, 0, len(texts))
	for _, text := range texts {
		der, err := certificateDER(text)
		if err != nil {
			return nil, fmt.Errorf("parameter %q %v", name, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parameter %q holds a certificate that does not parse", name)
		}
		out = append(out, cert)
	}
	return out, nil
}

// secretCertificates are the certificates a secret names (certificate, certificates), each once: the only keys
// its operations use.
func secretCertificates(params map[string]json.RawMessage) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, pair := range certificateParams {
		certs, err := certificatesIn(params, pair[0])
		if err != nil {
			return nil, err
		}
		for _, cert := range certs {
			if !slices.ContainsFunc(out, func(c *x509.Certificate) bool { return bytes.Equal(c.Raw, cert.Raw) }) {
				out = append(out, cert)
			}
		}
	}
	return out, nil
}

// thumbprint is a certificate's, as SQL Server shows it: the upper-case hex SHA-1 of its DER.
func thumbprint(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// unwrapKey is a key that may serve a secret: one of its certificates', by public key.
type unwrapKey struct {
	thumbprint string
	key        *rsa.PrivateKey
}

// unwrapKeysFor are the configured key's keys that serve the secret's certificates, in the certificates' order.
func (s *Server) unwrapKeysFor(name string, certs []*x509.Certificate) []unwrapKey {
	var out []unwrapKey
	for _, cert := range certs {
		for _, key := range s.cfg.Unwrap[name] {
			if key.PublicKey.Equal(cert.PublicKey) {
				out = append(out, unwrapKey{thumbprint(cert.Raw), key})
				break
			}
		}
	}
	return out
}

// isMarker: a param stored as the marker a client shows for an operation (a string, or a typed VARCHAR).
func isMarker(raw json.RawMessage) bool {
	if str, ok := stringParam(raw); ok {
		return str == computedMarker
	}
	var typed struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	return json.Unmarshal(raw, &typed) == nil && strings.EqualFold(typed.Type, "VARCHAR") && typed.Value == computedMarker
}

// validOperations checks a write's operations: no marker stored as an operation's param (a secret read back and
// written again) - a param named unwrap, any param of an mssql_backup_key, or a param the stored secret serves by
// an operation; each operation a reference to a configured key; the secret's certificates named, each one of that
// key's; its thumbprints, when given, its certificates', in their order. The refusal names params, never values.
func (s *Server) validOperations(current *store.Secret, typ string, params map[string]json.RawMessage) error {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !isMarker(params[key]) {
			continue
		}
		wasOperation := false
		if current != nil {
			if raw, ok := current.Params[key]; ok {
				_, wasOperation = operationRef(raw)
			}
		}
		if strings.EqualFold(key, "unwrap") || strings.EqualFold(typ, "mssql_backup_key") || wasOperation {
			return fmt.Errorf("parameter %q is %q, the marker a client shows for an operation, never stored: write "+
				"what computes it (mint+unwrap://key/<name>)", key, computedMarker)
		}
	}
	ops := operationsOf(params)
	if len(ops) == 0 {
		return nil
	}
	certs, err := secretCertificates(params)
	if err != nil {
		return err
	}
	if len(certs) == 0 {
		return errors.New("a secret with an operation names its certificates (certificates, or certificate)")
	}
	for _, key := range keys {
		ref, ok := ops[key]
		if !ok {
			continue
		}
		name, err := parseUnwrapRef(ref)
		if err != nil {
			return fmt.Errorf("parameter %q %v", key, err)
		}
		if _, ok := s.cfg.Unwrap[name]; !ok {
			return fmt.Errorf("parameter %q: no unwrap key %q is configured (unwrap_keys)", key, name)
		}
		for _, cert := range certs {
			if len(s.unwrapKeysFor(name, []*x509.Certificate{cert})) == 0 {
				return fmt.Errorf("parameter %q: the certificate %s is not one of the unwrap key %q's", key,
					thumbprint(cert.Raw), name)
			}
		}
	}
	for _, pair := range certificateParams {
		raw, ok := params[pair[1]]
		if !ok {
			continue
		}
		tps, err := paramTexts(raw)
		if err != nil {
			return fmt.Errorf("parameter %q %v", pair[1], err)
		}
		certs, _ := certificatesIn(params, pair[0])
		if len(tps) != len(certs) {
			return fmt.Errorf("parameter %q lists the thumbprint of each of %q, in its order", pair[1], pair[0])
		}
		for i, cert := range certs {
			if !strings.EqualFold(strings.TrimSpace(tps[i]), thumbprint(cert.Raw)) {
				return fmt.Errorf("parameter %q: its %d. is not the thumbprint of %q's certificate", pair[1], i+1, pair[0])
			}
		}
	}
	return nil
}

// publicParams are a descriptor's `public` (tresor specs/048): the type's public params, as the material serves
// them, for a caller who holds `use` only - never a key the secret redacts, generates or serves by an operation.
func (s *Server) publicParams(sec *store.Secret, verbs []string) map[string]json.RawMessage {
	names := s.cfg.PublicParamsOf(sec.Type)
	if len(names) == 0 || !slices.Contains(verbs, "use") {
		return nil
	}
	gens, err := generatorsOf(sec.Type, sec.Provider, sec.Params)
	if err != nil {
		return nil
	}
	out := map[string]json.RawMessage{}
	for _, key := range names {
		raw, ok := sec.Params[key]
		redacted := slices.ContainsFunc(sec.RedactKeys, func(k string) bool { return strings.EqualFold(k, key) })
		_, operation := operationRef(raw)
		if !ok || redacted || operation || gens[key] != nil {
			continue
		}
		if str, ok := stringParam(raw); ok && strings.HasPrefix(str, generatorPrefix) {
			_, literal, _ := parseValue(str) // an escaped literal, served unescaped as in the material
			raw, _ = json.Marshal(literal)
		}
		out[key] = raw
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// secretDescriptor is a secret's descriptor with its public params.
func (s *Server) secretDescriptor(sec *store.Secret, verbs []string) map[string]any {
	body := descriptor(sec, verbs)
	if public := s.publicParams(sec, verbs); public != nil {
		body["public"] = public
	}
	return body
}

// --- the mint --------------------------------------------------------------------------------------------------

type mintRequest struct {
	Param   string                     `json:"param"`
	Input   string                     `json:"input"`
	Context map[string]json.RawMessage `json:"context"`
}

// mintSecret is POST /v1/secrets/{name}/mint: `use` as for the material (under a delegation grant the server's
// own), a param the secret declares in `operations`, and the operation's value for the input - or the one
// invalid_input. No cache_ttl: every use is a request, so a revoked grant fails the next.
func (s *Server) mintSecret(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	sec, verbs, ok := s.visible(w, r, c, r.PathValue("name"))
	if !ok {
		return
	}
	audit := mintAudit{secret: sec.Name}
	defer func() { s.auditMint(c, &audit) }()
	if !slices.Contains(verbs, "use") {
		audit.outcome = "denied"
		s.refuse(w, c, "use")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxMintBody+1))
	var req mintRequest
	if err != nil || len(raw) > maxMintBody || json.Unmarshal(raw, &req) != nil {
		audit.outcome, audit.reason = "invalid_input", "the body is not {param, input, context?}"
		problem(w, http.StatusUnprocessableEntity, "invalid_input", invalidInput)
		return
	}
	if req.Param == "" {
		audit.outcome, audit.reason = "invalid_input", "the body names no param"
		problem(w, http.StatusUnprocessableEntity, "invalid_input", invalidInput)
		return
	}
	// params compare as DuckDB's keys do: case-insensitively (a client sends them lower-cased)
	var ref string
	declared := false
	for key, value := range operationsOf(sec.Params) {
		if strings.EqualFold(key, req.Param) {
			ref, declared = value, true
			break
		}
	}
	if !declared {
		audit.outcome = "not_found"
		problem(w, http.StatusNotFound, "not_found", "the secret declares no such operation")
		return
	}
	audit.param = req.Param
	name, err := parseUnwrapRef(ref)
	if err != nil {
		audit.outcome, audit.reason = "error", "the stored operation does not parse"
		problem(w, http.StatusInternalServerError, "service_error", "the operation cannot be served")
		return
	}
	certs, err := secretCertificates(sec.Params)
	keys := s.unwrapKeysFor(name, certs)
	if err != nil || len(keys) == 0 {
		// the key left the configuration, or none of its keys serves the secret's certificates: an operator's
		audit.outcome, audit.reason = "error", "no configured key serves the secret's certificates"
		problem(w, http.StatusInternalServerError, "service_error", "the operation's key is not configured")
		return
	}
	value, reason := unwrap(keys, req.Input, req.Context, &audit)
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
	secret, param, input, thumbprint, outcome, reason string
}

func (s *Server) auditMint(c *auth.Caller, a *mintAudit) {
	attrs := []any{"secret", a.secret, "subject", c.Owner(), "param", a.param, "input", a.input,
		"thumbprint", a.thumbprint, "outcome", a.outcome}
	if c.Actor != "" {
		attrs = append(attrs, "actor", c.Actor)
	}
	if a.reason != "" {
		attrs = append(attrs, "reason", a.reason) // the step, for the operator: never a byte
	}
	s.log.Info("mint", attrs...)
}

// unwrap computes the operation, or answers nil and the step that failed (for the log only). Every failure costs
// the same: one RSA decryption per key it would have tried (a decoy when the input or the thumbprint is no good),
// so neither the answer nor its time tells the causes apart. Without a thumbprint every key of the secret is tried
// (OAEP's check tells the right one).
func unwrap(keys []unwrapKey, input string, mintContext map[string]json.RawMessage, audit *mintAudit) ([]byte, string) {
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
	plan := keys
	// a decoy for an input that names no usable key: one of the input's size when there is one, so the time of the
	// answer does not tell an unknown thumbprint from a bad input
	decoy := keys[:1]
	for i, k := range keys {
		if k.key.Size() == len(wrapped) {
			decoy = keys[i : i+1]
			break
		}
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
				fail("the context's thumbprint is none of the secret's certificates")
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
			ciphertext[size-1] = 1 // a decoy below every modulus: decrypted, and refused by OAEP's check
		}
		blob, err := rsa.DecryptOAEP(sha256.New(), nil, k.key, ciphertext, nil)
		if real && err == nil && value == nil && plaintextKeyBlob(blob) {
			value = blob
			continue
		}
		clear(blob)
	}
	if value == nil {
		fail("the input does not decrypt to a PLAINTEXTKEYBLOB with the key")
		return nil, reason
	}
	return value, ""
}

// plaintextKeyBlob checks a PLAINTEXTKEYBLOB: a 12-byte header - bType 0x08, bVersion 0x02, reserved 0, a known
// aiKeyAlg, dwKeySize its key's length, every integer little-endian - the key's bytes present, and what follows them
// zeros up to SQL Server's 44 bytes. It is answered as decrypted.
func plaintextKeyBlob(b []byte) bool {
	if len(b) < 12 || len(b) > plaintextKeyBlobSize || b[0] != 0x08 || b[1] != 0x02 ||
		binary.LittleEndian.Uint16(b[2:4]) != 0 {
		return false
	}
	want, ok := keyLengths[binary.LittleEndian.Uint32(b[4:8])]
	if !ok || binary.LittleEndian.Uint32(b[8:12]) != want || len(b) < 12+int(want) {
		return false
	}
	pad := byte(0)
	for _, c := range b[12+want:] {
		pad |= c
	}
	return pad == 0
}
