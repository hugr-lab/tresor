package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hugr-lab/tresor/server/internal/testidp"
)

// grantFor exchanges `user`'s token for a grant held by the actor `actorToken`; the id, or "" on refusal.
func (f *fixture) grantFor(actorToken, userToken string) (string, reply) {
	f.t.Helper()
	r := f.do("POST", "/v1/delegations", actorToken, `{"subject_token":"`+userToken+`","ttl":3600}`)
	if r.status != 201 {
		return "", r
	}
	return r.json(f.t)["id"].(string), r
}

func TestDelegation(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	other := f.idp.Service(t, "duckdb-secrets", "other-node")
	rogue := f.idp.Service(t, "duckdb-secrets", "rogue", "nodes")

	// an admin creates what the node serves, and grants it to the node's role; another only to analysts
	f.do("PUT", "/v1/secrets/lake", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/lake/grants/nodes", f.etl, `{"principal":"role:nodes","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/analysts_only", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/analysts_only/grants/a", f.etl, `{"principal":"role:analysts","verbs":["use"]}`)

	// the node uses its own, as itself
	if r := f.do("GET", "/v1/secrets/lake", node, ""); r.status != 200 {
		t.Fatalf("the node's own: %d", r.status)
	}

	// the exchange: only a service the policy lets act for users
	if _, r := f.grantFor(f.alice, f.alice); r.status != 403 || r.problemType(t) != "actor_not_allowed" {
		t.Fatalf("a person as actor: %d", r.status)
	}
	if _, r := f.grantFor(rogue, f.alice); r.status != 403 || r.problemType(t) != "actor_not_allowed" {
		t.Fatalf("an actor not in the policy: %d", r.status)
	}
	if _, r := f.grantFor(node, "not-a-token"); r.status != 401 {
		t.Fatalf("a bad subject token: %d", r.status)
	}
	aliceGrant, r := f.grantFor(node, f.alice)
	if aliceGrant == "" {
		t.Fatalf("exchange: %d %s", r.status, r.body)
	}
	if r.json(t)["actor"] != "client:node" || r.json(t)["subject"] != "alice-id" {
		t.Fatalf("grant: %s", r.body)
	}
	carolGrant, _ := f.grantFor(node, f.carol)

	// under a grant the user's own rights apply (tresor specs/059): what an administrator granted the user,
	// never what the node was granted
	if r := f.do("GET", "/v1/secrets/analysts_only", f.alice, ""); r.status != 200 {
		t.Fatalf("alice alone: %d", r.status)
	}
	if m := f.do("GET", "/v1/secrets/analysts_only", node, "", "Delegation", aliceGrant); m.status != 200 ||
		m.json(t)["params"] == nil {
		t.Fatalf("alice's own through the node: %d %s", m.status, m.body)
	}
	for name, g := range map[string]string{"alice": aliceGrant, "carol": carolGrant} {
		if r := f.do("GET", "/v1/secrets/lake", node, "", "Delegation", g); r.status != 404 {
			t.Fatalf("the node's own for %s through the node: %d", name, r.status)
		}
	}
	// carol holds no role: nothing through the node, the node's own included
	if r := f.do("GET", "/v1/secrets/analysts_only", node, "", "Delegation", carolGrant); r.status != 404 {
		t.Fatalf("alice's for carol through the node: %d", r.status)
	}
	// a grant presented by another actor is no grant
	if r := f.do("GET", "/v1/secrets/lake", other, "", "Delegation", aliceGrant); r.status != 401 {
		t.Fatalf("a stolen grant: %d", r.status)
	}

	// whoami and the listing under the grant: the user, with the actor named; the user's secrets
	w := f.do("GET", "/v1/whoami", node, "", "Delegation", aliceGrant).json(t)
	if w["subject"] != "alice-id" || w["actor"] != "client:node" || w["permissions"].(map[string]any)["create"] != false {
		t.Fatalf("whoami: %v", w)
	}
	var list []map[string]any
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", node, "", "Delegation", aliceGrant).body, &list)
	if len(list) != 1 || list[0]["name"] != "analysts_only" || list[0]["permissions"].([]any)[0] != "use" {
		t.Fatalf("listing: %v", list)
	}

	// nothing is managed through a server that may not pass it on - not even for an admin. The secret is one both
	// users may use, so the refusal is the actor policy's, not an invisible secret's 404
	f.do("PUT", "/v1/secrets/lake/grants/a", f.etl, `{"principal":"role:analysts","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/lake/grants/adm", f.etl, `{"principal":"role:secrets_admin","verbs":["use"]}`)
	adminGrant, _ := f.grantFor(node, f.admin)
	for _, g := range []string{aliceGrant, adminGrant} {
		for _, probe := range [][3]string{
			{"PATCH", "/v1/secrets/lake", `{"comment":"x"}`},
			{"PUT", "/v1/secrets/lake", s3Secret},
			{"PUT", "/v1/secrets/new", s3Secret},
			{"PUT", "/v1/secrets/lake/grants/x", `{"principal":"role:x","verbs":["use"]}`},
			{"DELETE", "/v1/secrets/lake", ""},
		} {
			if r := f.do(probe[0], probe[1], node, probe[2], "Delegation", g); r.status != 403 ||
				r.problemType(t) != "actor_not_allowed" {
				t.Errorf("%s %s under a grant: %d %s", probe[0], probe[1], r.status, r.body)
			}
		}
	}
	// administration through a server that may pass it on (specs/009): only for a user who is an admin
	adminNode := f.idp.Service(t, "duckdb-secrets", "admin-node")
	viaAdmin, _ := f.grantFor(adminNode, f.admin)
	viaAlice, _ := f.grantFor(adminNode, f.alice)
	if w := f.do("GET", "/v1/whoami", adminNode, "", "Delegation", viaAdmin).json(t); w["permissions"].(map[string]any)["create"] != true {
		t.Fatalf("an admin through an admin node may create: %v", w)
	}
	if r := f.do("PUT", "/v1/secrets/made_via_node", adminNode, s3Secret, "Delegation", viaAdmin); r.status != 201 ||
		r.json(t)["owner"] != "subject:"+f.idp.URL+"|bob-id" {
		t.Fatalf("create through the node, owned by the admin: %d %s", r.status, r.body)
	}
	if r := f.do("PUT", "/v1/secrets/made_via_node/grants/n", adminNode, `{"principal":"role:nodes","verbs":["use"]}`,
		"Delegation", viaAdmin); r.status != 200 {
		t.Fatalf("grant through the node: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/secrets/made_via_node", node, ""); r.status != 200 {
		t.Fatalf("the grant took: %d", r.status)
	}
	for _, probe := range [][3]string{
		{"PUT", "/v1/secrets/by_alice", s3Secret},
		{"PUT", "/v1/secrets/made_via_node/grants/x", `{"principal":"role:x","verbs":["use"]}`},
		{"DELETE", "/v1/secrets/made_via_node", ""},
	} {
		if r := f.do(probe[0], probe[1], adminNode, probe[2], "Delegation", viaAlice); r.status != 403 && r.status != 404 {
			t.Errorf("a user who is no admin, through an admin node, %s %s: %d %s", probe[0], probe[1], r.status, r.body)
		}
	}

	// the node may pass create on; alice holds no admin role: hers is the refusal (no_verb), not the node's
	if r := f.do("PUT", "/v1/secrets/by_alice", adminNode, s3Secret, "Delegation", viaAlice); r.status != 403 ||
		r.problemType(t) != "no_verb" {
		t.Fatalf("a create by a user who is no admin, through a node that passes create: %d %s", r.status, r.body)
	}

	// a grant cannot mint grants
	if r := f.do("POST", "/v1/delegations", node, `{"subject_token":"`+f.carol+`"}`, "Delegation", aliceGrant); r.status != 403 {
		t.Fatalf("an exchange under a grant: %d", r.status)
	}

	// revoke: by its actor; afterwards the grant is gone
	if r := f.do("DELETE", "/v1/delegations/"+aliceGrant, other, ""); r.status != 404 {
		t.Fatalf("revoke by another actor: %d", r.status)
	}
	if r := f.do("DELETE", "/v1/delegations/"+aliceGrant, node, ""); r.status != 204 {
		t.Fatalf("revoke: %d", r.status)
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", aliceGrant); r.status != 401 {
		t.Fatalf("a revoked grant: %d", r.status)
	}
	if strings.Contains(f.logs.String(), aliceGrant) || strings.Contains(f.logs.String(), carolGrant) {
		t.Fatal("a grant id reached the log")
	}
}

func TestExchangeRefusals(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node")
	pinned := f.idp.Service(t, "duckdb-secrets", "pinned")
	if _, r := f.grantFor(node, node); r.status != 422 {
		t.Fatalf("self-exchange: %d", r.status)
	}
	if _, r := f.grantFor(pinned, f.alice); r.status != 403 {
		t.Fatalf("an actor pinned to another issuer: %d", r.status)
	}
	// a huge ttl is capped, not wrapped into the past
	r := f.do("POST", "/v1/delegations", node, `{"subject_token":"`+f.alice+`","ttl":9223372036854775807}`)
	if r.status != 201 {
		t.Fatalf("huge ttl: %d", r.status)
	}
	expires, _ := time.Parse(time.RFC3339, r.json(t)["expires_at"].(string))
	if d := time.Until(expires); d < 7*time.Hour || d > 8*time.Hour+time.Minute {
		t.Fatalf("the cap: %v", d)
	}
}

// rolesOf is a whoami answer's roles.
func rolesOf(t *testing.T, r reply) []string {
	t.Helper()
	var body struct{ Roles []string }
	if err := json.Unmarshal([]byte(r.body), &body); err != nil {
		t.Fatal(err)
	}
	return body.Roles
}

// A service that opens a session on a node is a subject as a person is (specs/065): its own grants, never the
// node's, and management where it is an administrator and the node may pass it.
func TestServiceSubject(t *testing.T) {
	f := newFixture(t, "")
	body := `{"type":"http","scope":["https://x.example"],"params":{"bearer_token":"x"}}`
	for name, principal := range map[string]string{"jobs_own": "role:jobs", "nodes_own": "role:nodes"} {
		if r := f.do("PUT", "/v1/secrets/"+name, f.etl, body); r.status/100 != 2 {
			t.Fatalf("PUT %s: %d %s", name, r.status, r.body)
		}
		if r := f.do("PUT", "/v1/secrets/"+name+"/grants/g", f.etl,
			`{"principal":"`+principal+`","verbs":["use"]}`); r.status/100 != 2 {
			t.Fatalf("grant %s: %d %s", name, r.status, r.body)
		}
	}
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	job := f.idp.Service(t, "duckdb-secrets", "job", "jobs")
	grant, r := f.grantFor(node, job)
	if grant == "" {
		t.Fatalf("a service as the subject: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/secrets/jobs_own", node, "", "Delegation", grant); r.status != 200 {
		t.Fatalf("the service's own secret: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/secrets/nodes_own", node, "", "Delegation", grant); r.status != 404 {
		t.Fatalf("the node's secret under the service's grant: %d", r.status)
	}
	if r := f.do("PUT", "/v1/secrets/by_job", node, body, "Delegation", grant); r.status != 403 {
		t.Fatalf("a write for a service that is no administrator: %d", r.status)
	}
	// exchanged by the node with client_id kept (a Keycloak client setting): azp is the node, the service is not
	kept := f.idp.Token(t, testidp.Claims{"sub": "sa-job", "aud": "duckdb-secrets", "azp": "node", "client_id": "job"})
	grant, _ = f.grantFor(node, kept)
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", grant); r.status != 200 ||
		!strings.Contains(string(r.body), `"client:job"`) || slices.Contains(rolesOf(t, r), "client:node") {
		t.Fatalf("a service whose exchanged token names the node in azp: %d %s", r.status, r.body)
	}
	adminNode := f.idp.Service(t, "duckdb-secrets", "admin-node")
	for actor, want := range map[string]int{node: 403, adminNode: 201} {
		grant, r := f.grantFor(actor, f.etl)
		if grant == "" {
			t.Fatalf("an administrator service as the subject: %d %s", r.status, r.body)
		}
		if r := f.do("PUT", "/v1/secrets/by_etl", actor, body, "Delegation", grant); r.status != want {
			t.Fatalf("a write for an administrator service: %d, want %d: %s", r.status, want, r.body)
		}
	}
}

func TestRevocation(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node")
	a1, _ := f.grantFor(node, f.alice)
	a2, _ := f.grantFor(node, f.alice)
	c1, _ := f.grantFor(node, f.carol)
	// a user ends every grant a server holds for them
	r := f.do("DELETE", "/v1/delegations", f.alice, "")
	if r.status != 200 || r.json(t)["revoked"] != float64(2) {
		t.Fatalf("self revoke: %d %s", r.status, r.body)
	}
	for _, g := range []string{a1, a2} {
		if r := f.do("GET", "/v1/whoami", node, "", "Delegation", g); r.status != 401 {
			t.Fatalf("revoked grant: %d", r.status)
		}
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", c1); r.status != 200 {
		t.Fatalf("carol's grant is untouched: %d", r.status)
	}
	// an admin cuts a node off; a filter is required
	if r := f.do("DELETE", "/v1/delegations", f.admin, ""); r.status != 422 {
		t.Fatalf("an unfiltered admin revoke: %d", r.status)
	}
	if r := f.do("DELETE", "/v1/delegations?actor=client:node", f.admin, ""); r.status != 200 || r.json(t)["revoked"] != float64(1) {
		t.Fatalf("admin by actor: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", c1); r.status != 401 {
		t.Fatalf("after the admin's revoke: %d", r.status)
	}
}

func TestUnderAGrant(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node", "nodes")
	f.do("PUT", "/v1/secrets/lent", f.etl, s3Secret)
	f.do("PUT", "/v1/secrets/lent/grants/n", f.etl, `{"principal":"role:nodes","verbs":["use"]}`)
	f.do("PUT", "/v1/secrets/lent/grants/a", f.etl, `{"principal":"role:analysts","verbs":["use"]}`)
	g, _ := f.grantFor(node, f.alice)
	var list []map[string]any
	_ = json.Unmarshal(f.do("GET", "/v1/secrets", node, "", "Delegation", g).body, &list)
	if len(list) != 1 || list[0]["name"] != "lent" {
		t.Fatalf("alice's listing through the node: %v", list)
	}
	for _, d := range list {
		if d["permissions"] == nil {
			t.Fatalf("permissions null: %v", d)
		}
	}
	// variables follow the same rule (specs/059): the user's, never the node's
	f.do("PUT", "/v1/variables/hers", f.admin, `{"value":"for-alice"}`)
	f.do("PUT", "/v1/variables/hers/grants/a", f.admin, `{"principal":"role:analysts","verbs":["use"]}`)
	f.do("PUT", "/v1/variables/nodes", f.admin, `{"value":"for-nodes"}`)
	f.do("PUT", "/v1/variables/nodes/grants/n", f.admin, `{"principal":"role:nodes","verbs":["use"]}`)
	if r := f.do("GET", "/v1/variables/hers", node, "", "Delegation", g); r.status != 200 {
		t.Fatalf("alice's variable through the node: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/variables/nodes", node, "", "Delegation", g); r.status != 404 {
		t.Fatalf("the node's variable for alice: %d %s", r.status, r.body)
	}
	if r := f.do("GET", "/v1/variables/nodes", node, ""); r.status != 200 {
		t.Fatalf("the node's variable, as itself: %d %s", r.status, r.body)
	}
	// use passes only through an actor whose policy lists it: create-node's does not
	createNode := f.idp.Service(t, "duckdb-secrets", "create-node")
	cg, _ := f.grantFor(createNode, f.alice)
	if r := f.do("GET", "/v1/secrets/lent", createNode, "", "Delegation", cg); r.status != 404 {
		t.Fatalf("alice's own through an actor without use: %d %s", r.status, r.body)
	}
	// a secret an admin manages without holding use: through a node that passes use, the refusal is the user's
	// (no_verb), not the node's
	adminNode := f.idp.Service(t, "duckdb-secrets", "admin-node")
	ag, _ := f.grantFor(adminNode, f.admin)
	if r := f.do("GET", "/v1/secrets/lent", adminNode, "", "Delegation", ag); r.status != 403 ||
		r.problemType(t) != "no_verb" {
		t.Fatalf("an admin without use, through a node that passes use: %d %s", r.status, r.body)
	}
	// expiry: move the server's clock past the grant
	f.srv.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if r := f.do("GET", "/v1/whoami", node, "", "Delegation", g); r.status != 401 {
		t.Fatalf("an expired grant: %d", r.status)
	}
}

func TestGrantExpiry(t *testing.T) {
	f := newFixture(t, "")
	node := f.idp.Service(t, "duckdb-secrets", "node")
	id, r := f.grantFor(node, f.alice)
	if id == "" {
		t.Fatalf("exchange: %d", r.status)
	}
	// the ttl is capped at 8 hours
	big := f.do("POST", "/v1/delegations", node, `{"subject_token":"`+f.alice+`","ttl":999999}`).json(t)
	if !strings.HasPrefix(big["expires_at"].(string), "20") {
		t.Fatalf("expires: %v", big)
	}
}
