#!/usr/bin/env python3
"""A fake duckdb-secrets/1 service and its identity provider, on one loopback port (specs/002).

Enough of both for the attach tests: the service's discovery and whoami, the IdP's discovery,
/authorize (auto-approves: 302 to the redirect_uri with a code and the state, PKCE checked at the
exchange), /token (authorization_code, refresh_token, client_credentials, the device code) and
/device. Plain http on 127.0.0.1 - the client allows that only with INSECURE_HTTP. With --tls-cert/--tls-key the
same service and IdP also answer https on a second port (--tls-port-file): a certificate from a private CA the
test run made, for the CA bundle tests (specs/030).

The service lives under a *realm* - the base path of the ATTACH - which picks its behaviour, since
a sqllogictest can only steer the fake through what it attaches:

    ''         the ordinary service: one issuer, /idp
    multi      two issuers (/idp and /idp2)
    wrong      speaks duckdb-secrets/2
    expiring   whoami accepts a token as first issued only twice, then answers 401 until the
               client renews it (a renewed token is accepted for good)
    revoking   like expiring, and its issuer (/idp-revoking) refuses every refresh: invalid_grant
    noflows    lists human_flows and service_flows, both empty: a client attempts no login at all
    broken     logs in and lists its secrets, but every material fetch answers 503: a lookup that picks
               one of them fails closed, and nothing else is disturbed
    nolist     logs in, but its secrets list answers 503: nothing to attach
    acting     the actor's service (specs/008, 009): its secrets (node_lake, shared_lake, and stats, whose
               comment counts exchanges, grants, revocations and live grants) and delegation grants - one listing
               for the node and every grant alike (whose grants apply is the service's: the user's, specs/059;
               the client only carries the grant); writes under a grant are refused. specs/061: the lists and
               material fetches are counted, under a grant and as the node (/_stats: delegated_lists,
               delegated_fetches, node_fetches); /_acting_down (/_acting_up) makes the list under a grant answer
               503; /_acting_refuse_material (/_acting_allow_material) makes a material fetch under a grant answer
               403 actor_not_allowed; /_revoke_grants?user=<subject> drops that user's grants
    shifty     like acting, but its discovery names another audience ("payroll-api") than the node's token has
    mint       computed params (specs/048): its own secrets (MINT_SECRETS) with an `unwrap` operation computed as a
               known function of the input (no crypto: the client only carries bytes), cache_ttl, and
               every answer of the mint route on demand; mint2 is a second service of the same secrets, computing
               another function; nomint serves the same secrets without capabilities.mint
    consumers  its own secrets (consumer_secrets, specs/033), for the extensions that consume them: an s3 secret for
               the fake's S3 (/cbucket, which checks the SigV4 signature), http secrets for /chttp and /chttp-dyn
               (which answer what reached them), postgres logins, iceberg secrets for the fake REST catalog (/cice)

Every realm serves the same secrets (SECRETS below) to every identity - but bob (OTHER_PERSON), who may not
use alice_lake (NOT_FOR_OTHER_PERSON). A descriptor's comment counts
how often its material was fetched ("fetched N") - the only window a sqllogictest has into caching.

    fake_service.py --port-file PATH     # binds a free port and writes it to PATH
        [--tls-port-file PATH --tls-cert CERT --tls-key KEY]   # and an https one
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
TOKENS = {}    # access token -> {"identity": ..., "uses": n, "renewed": bool}
REFRESH = {}   # refresh token -> identity
PAGE_LOGIN_SHAPE = {"refresh_token": "rt-" + "x" * 16}  # /_page_login's answer, for its size (specs/020)
PAGE_TOKEN_SIZE = 2048  # /_page_token's answer, padded to it: httpfs asks HEAD for the size first (specs/043)
CODES = {}     # authorization code -> (challenge, redirect_uri, identity)
DEVICES = {}   # device code -> pending polls left before approval
DEVICE_CHALLENGES = {}  # device code -> its PKCE challenge (S256)

# a scoped administrator of two types (specs/057): whoami's permissions.create as {"types": [...]}
PERSON = {"subject": "alice", "name": "alice@corp.example", "roles": ["role:analysts", "group:sales"],
          "create": {"types": ["http", "s3"]}}
# specs/025: who logs in when the IdP is asked to pick the account (prompt=select_account) - another person
OTHER_PERSON = {"subject": "bob", "name": "Bob", "roles": ["role:analysts"], "create": False}
# ...who may not use alice_lake: a kept catalog that takes up bob's login must not serve it (specs/025)
NOT_FOR_OTHER_PERSON = {"alice_lake"}
SERVICE = {"subject": "client:etl", "roles": ["role:etl"], "create": True}
CLIENTS = {"etl": "s3cr3t"}
# specs/042: a directory served under /web/ - DuckDB-wasm's shell and tresor's wasm build, on the service's own origin
WEB_DIR = None
WEB_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".wasm": "application/wasm"}
STATIC_TOKENS = {"static-token": {"subject": "client:static", "roles": [], "create": False}}
SVID_USES = {}  # specs/047: a JWT-SVID taken as the bearer -> how often whoami took it
REALMS = {"", "multi", "wrong", "expiring", "revoking", "noflows", "broken", "nolist", "acting", "shifty", "picky",
          "second", "auth0", "novars", "consumers", "mint", "mint2", "nomint", "actmint"}
ISSUERS = {"idp", "idp2", "idp-revoking"}
FIRST_USES = 2  # expiring/revoking: how many whoami calls a token as first issued survives


SECRETS = {
    "crm_ro": {
        "type": "mssql", "scope": ["mssql://crm.corp.example"], "permissions": ["use", "annotate"],
        "params": {
            "host": "crm.corp.example",
            "user": "crm_reader",
            "password": {"type": "VARCHAR", "value": "p@ss-word"},
            "port": {"type": "INTEGER", "value": 1433},
            "encrypt": {"type": "BOOLEAN", "value": True},
            "extra_http_headers": {"type": "MAP(VARCHAR, VARCHAR)", "value": {"X-Tenant": "sales"}},
            "limits": {"type": "STRUCT(max_rows BIGINT, ratio DOUBLE)", "value": {"max_rows": 1000, "ratio": 0.5}},
            "replicas": {"type": "VARCHAR[]", "value": ["crm-a", "crm-b"]},
            "big": {"type": "HUGEINT", "value": 123456789012345678901234567890},
            "amount": {"type": "DECIMAL(38,2)", "value": "12345678901234567890.12"},
        },
        "redact_keys": ["password"],
    },
    "lake": {
        "type": "s3", "scope": ["s3://lake"], "permissions": ["use"],
        "params": {"key_id": "AKIA-LAKE", "secret": {"type": "VARCHAR", "value": "hunter2"}, "region": "eu-west-1"},
        "redact_keys": ["secret"],
    },
    # specs/025: alice's own, which bob may not use (NOT_FOR_OTHER_PERSON) - login.test's alone
    "alice_lake": {
        "type": "s3", "scope": ["s3://alice-lake"], "owner": "role:other", "permissions": ["use"],
        "params": {"key_id": "AKIA-ALICE"}, "redact_keys": [],
    },
    "lake_team_a": {
        "type": "s3", "scope": ["s3://lake/team-a"], "permissions": ["use"],
        "params": {"key_id": "AKIA-TEAM-A", "secret": {"type": "VARCHAR", "value": "x"}},
        "redact_keys": ["secret"],
    },
    "seen_not_used": {
        "type": "s3", "scope": ["s3://lake/restricted"], "permissions": ["annotate"],
        "params": {"key_id": "NEVER"}, "redact_keys": [],
    },
    "dyn": {  # expires 20 s after each fetch: served from the cache for half of that
        "type": "s3", "scope": ["s3://dyn"], "permissions": ["use"], "dynamic": True, "lifetime": 20,
        "params": {"key_id": "DYN"}, "redact_keys": [],
    },
    "dyn_expired": {  # already expired when served: never reused
        "type": "s3", "scope": ["s3://dyn-expired"], "permissions": ["use"], "dynamic": True, "lifetime": -60,
        "params": {"key_id": "DYN"}, "redact_keys": [],
    },
    # a login a service must never be able to plant: it covers every loopback ATTACH
    "planted": {
        "type": "tresor", "scope": ["tresor:127.0.0.1"], "permissions": ["use"],
        "params": {"flow": "token", "token": "planted-token"}, "redact_keys": ["token"],
    },
    "bare_number": {
        "type": "mssql", "scope": ["mssql://bare"], "permissions": ["use"],
        "params": {"port": 1433}, "redact_keys": [],
    },
    # a dynamic s3 secret for the REFRESH auto path (specs/006): each mint is a new key valid for 600 s (so the
    # client caches it), the endpoint is this fake's S3, which refuses the first mint; its comment counts the
    # writes the service received for it
    "dyn_s3": {
        "type": "s3", "scope": ["s3://dynbucket"], "owner": "role:other", "permissions": ["use"], "dynamic": True,
        "lifetime": 600, "params": {"key_id": "DYN-S3"}, "redact_keys": ["secret"],
    },
    # a static s3 secret someone stored with httpfs's refresh recipe: the client must drop it
    "static_with_refresh": {
        "type": "s3", "scope": ["s3://staticbucket"], "owner": "role:other", "permissions": ["use"],
        "params": {"key_id": "STATIC", "refresh": "auto",
                   "refresh_info": {"type": "STRUCT(key_id VARCHAR)", "value": {"key_id": "STATIC"}}},
        "redact_keys": [],
    },
    # a name another tool gave, in mixed case: the service compares names exactly
    "Mixed_Case": {
        "type": "http", "scope": ["https://mixed.example"], "owner": "role:other",
        "permissions": ["use", "update", "delete", "annotate", "grant"],
        "params": {"bearer_token": "m"}, "redact_keys": ["bearer_token"],
    },
    # specs/029: dynamic secrets of any type - a parameter the service generates on each read, the secret's
    # provider the consumer's (never the service's mechanism), the generated key added to redact_keys
    "dyn_http": {
        "type": "http", "provider": "config", "scope": ["https://dyn-http.example"], "owner": "role:other",
        "permissions": ["use"], "dynamic": True, "lifetime": 600, "generate": {"bearer_token": "GEN-HTTP"},
        "params": {"extra_http_headers": {"type": "MAP(VARCHAR, VARCHAR)", "value": {"X-Tenant": "sales"}}},
        "redact_keys": [],
    },
    "dyn_access": {
        "type": "mssql", "provider": "access_token", "scope": ["mssql://dyn-access"], "owner": "role:other",
        "permissions": ["use"], "dynamic": True, "lifetime": 600,
        "generate": {"access_token": "GEN-AAD", "user": "GEN-USER"},  # user: no name-based redaction covers it
        "params": {"host": "sql.corp.example"}, "redact_keys": [],
    },
    # specs/032: of a type an extension registers with a class of its own (typed_secret_stub) - its class redacts
    # project_key, which the service does not; typed values go through the type's deserializer
    "typed_seed": {
        "type": "typed_stub", "scope": ["stub://seed"], "owner": "role:other", "permissions": ["use"],
        "params": {
            "project": "seed-project",
            "project_key": {"type": "VARCHAR", "value": "pk-seed"},
            "big": {"type": "HUGEINT", "value": 123456789012345678901234567890},
            "limits": {"type": "STRUCT(max_rows BIGINT, ratio DOUBLE)", "value": {"max_rows": 1000, "ratio": 0.5}},
            "replicas": {"type": "VARCHAR[]", "value": ["a", "b"]},
        },
        "redact_keys": [],
    },
    "bad_value": {
        "type": "mssql", "scope": ["mssql://bad"], "permissions": ["use"],
        "params": {"port": {"type": "INTEGER", "value": "not-a-number"}}, "redact_keys": [],
    },
}
FETCHED = {}  # secret name -> material fetches

# --- computed params (specs/048) ----------------------------------------------------------------------------
MINT_REALMS = {"mint", "mint2", "nomint"}
CERTS = {"type": "VARCHAR[]", "value": ["MIIC-ONE", "MIIC-TWO"]}
THUMBS = {"type": "VARCHAR[]", "value": ["9A1F00", "3C0700"]}
UNWRAP = "mint+unwrap://key/fake"  # a computed param holds its reference (specs/050)
MINT_SECRETS = {
    # the backup key: unwrap computed; a consumer chooses it by scope, then checks the material's thumbprints
    "bk": {"type": "mssql_backup_key", "scope": ["az://backups/"], "permissions": ["use"], 
           "params": {"certificates": CERTS, "thumbprints": THUMBS, "private_key": UNWRAP}},
    # the same certificate under a shorter scope: never a candidate where bk's scope matches (specs/050)
    "bk_shallow": {"type": "mssql_backup_key", "scope": ["az://"], "permissions": ["use"], 
                   "params": {"certificates": CERTS, "thumbprints": THUMBS, "private_key": UNWRAP}},
    # the same, and the service lets a client reuse a value for 60 s
    "bk_cached": {"type": "mssql_backup_key", "scope": [], "permissions": ["use"], 
                  "params": {"certificates": CERTS, "private_key": UNWRAP}, "cache_ttl": 60},
    # an administrator's view: no use
    "bk_admin": {"type": "mssql_backup_key", "scope": [], "permissions": ["annotate"], 
                 "params": {"certificates": CERTS, "private_key": UNWRAP}},
    # a key in the param, not a reference: nothing to compute (mode B)
    "bk_key": {"type": "mssql_backup_key", "scope": [], "permissions": ["use"],
               "params": {"certificates": CERTS, "private_key": "LS0tLS1CRUdJTi1mYWtlLWtleQ=="}},
    # a plain secret: nothing computed
    "plain": {"type": "mssql_backup_key", "scope": [], "permissions": ["use"], "params": {"certificates": CERTS}},
    # the mint's answers on demand: the input names one (below)
    "bk_answers": {"type": "mssql_backup_key", "scope": [], "permissions": ["use"], 
                   "params": {"private_key": UNWRAP}},
    # its material is never let in (401, also after the client renews its login): the login is over for it
    "bk_unauth": {"type": "mssql_backup_key", "scope": [], "permissions": ["use"],
                  "params": {"private_key": UNWRAP}},
    # the test's controls, through a mint: revoke:<name>, grant:<name>, bump:<name> (its version)
    "ctl": {"type": "mssql_backup_key", "scope": [], "permissions": ["use"], "params": {"private_key": UNWRAP}},
}
MINTS = {}        # secret name -> mint requests
MINT_STATE = {}   # secret name -> {"revoked": bool, "version": n}
ANSWERS = {  # bk_answers: an input that names an answer gets it
    b"401": (401, "unauthenticated"), b"403": (403, "no_verb"), b"403-actor": (403, "actor_not_allowed"),
    b"403-mint": (403, "mint_refused"), b"404": (404, "not_found"), b"422": (422, "invalid_input"),
    b"429": (429, "rate_limited"), b"500": (500, "service_error"), b"503": (503, "service_unavailable"),
    b"418": (418, "teapot"), b"403-other": (403, "a_type_of_its_own"),
}

# --- the consumers' realm (specs/033) ---------------------------------------------------------------------
# what the consumers' endpoints saw (GET /_consumers): the extensions' requests, never tresor's
SEEN = {"s3_key_id": "", "s3_signature": "", "iceberg_auth": [], "iceberg_token_requests": 0}
S3_SECRETS = {"AKIA-CONSUMER": "consumer-s3-secret"}  # the fake S3 verifies a signature with the key's secret
ICEBERG_CLIENT = ("ice-client", "ice-client-secret")  # the REST catalog's OAuth2 client (client_credentials)
PG_LOGIN = {"user": "tresor_pg", "password": "pg-s3cret"}  # the test Postgres (TRESOR_TEST_PG_PORT)


def consumer_secrets(port):
    """The consumers realm's secrets: their endpoints are this fake's, on its port."""
    base = "http://127.0.0.1:%d" % port
    pg = {"user": PG_LOGIN["user"], "password": {"type": "VARCHAR", "value": PG_LOGIN["password"]}}
    ice = {"uri": base + "/cice"}
    oauth = {"client_id": ICEBERG_CLIENT[0], "client_secret": {"type": "VARCHAR", "value": ICEBERG_CLIENT[1]},
             "oauth2_server_uri": base + "/cice/v1/oauth/tokens"}
    return {
        # httpfs, s3: a path-style read from the fake S3, which verifies the SigV4 signature with the secret
        "c_s3": {"type": "s3", "scope": ["s3://cbucket"], "params": {
            "key_id": "AKIA-CONSUMER", "secret": {"type": "VARCHAR", "value": S3_SECRETS["AKIA-CONSUMER"]},
            "region": "us-east-1", "endpoint": "127.0.0.1:%d" % port, "url_style": "path",
            "use_ssl": {"type": "BOOLEAN", "value": False}}, "redact_keys": ["secret"]},
        # httpfs, http: a bearer token and a header on every request under the scope
        "c_http": {"type": "http", "scope": [base + "/chttp/"], "params": {
            "bearer_token": "consumer-bearer",
            "extra_http_headers": {"type": "MAP(VARCHAR, VARCHAR)", "value": {"X-Tenant": "sales-consumer"}}},
            "redact_keys": ["bearer_token"]},
        # ... and one generated on each read (specs/029)
        "c_http_dyn": {"type": "http", "scope": [base + "/chttp-dyn/"], "dynamic": True, "lifetime": 600,
                       "generate": {"bearer_token": "GEN-BEARER"}, "params": {}, "redact_keys": []},
        # postgres_scanner: by name (SECRET c_pg), the unnamed default (__default_postgres), a wrong password, and
        # libpq's user under CREATE SECRET's alias (username) - which a served secret keeps as it is
        "c_pg": {"type": "postgres", "scope": [], "params": dict(pg), "redact_keys": ["password"]},
        "__default_postgres": {"type": "postgres", "scope": [], "params": dict(pg, dbname="postgres"),
                               "redact_keys": ["password"]},
        "c_pg_wrong": {"type": "postgres", "scope": [],
                       "params": dict(pg, password={"type": "VARCHAR", "value": "not-the-password"}),
                       "redact_keys": ["password"]},
        "c_pg_alias": {"type": "postgres", "scope": [], "params": {"username": PG_LOGIN["user"],
                                                                   "password": pg["password"]},
                       "redact_keys": ["password"]},
        # iceberg: the only unscoped one - iceberg's unnamed lookup is LookupSecret("", "iceberg"), which only an
        # empty scope matches; with a token, as iceberg's own CREATE SECRET stores one (a stored secret is used as is)
        "c_ice": {"type": "iceberg", "scope": [], "params": dict(ice, token="ICE-STATIC"), "redact_keys": ["token"]},
        "c_ice_dyn": {"type": "iceberg", "scope": ["iceberg://dyn"], "dynamic": True, "lifetime": 600,
                      "generate": {"token": "GEN-ICE"}, "params": dict(ice), "redact_keys": []},
        # the client's credentials alone: iceberg's CREATE SECRET would log in, a stored secret is not logged in
        "c_ice_login": {"type": "iceberg", "scope": ["iceberg://login"], "params": dict(ice, **oauth),
                        "redact_keys": ["client_secret"]},
        # expires_in as iceberg reads it, an INTEGER: past it, iceberg logs in itself with the client's credentials
        "c_ice_short": {"type": "iceberg", "scope": ["iceberg://short"],
                        "params": dict(ice, token="ICE-SHORT", expires_in={"type": "INTEGER", "value": 4}, **oauth),
                        "redact_keys": ["token", "client_secret"]},
        # ... and as a string, as a generated value always is: iceberg ignores it - the token is never renewed
        "c_ice_short_text": {"type": "iceberg", "scope": ["iceberg://short-text"],
                             "params": dict(ice, token="ICE-SHORT-TEXT", expires_in="4", **oauth),
                             "redact_keys": ["token", "client_secret"]},
    }


def sigv4_valid(method, path, query, headers, auth):
    """A SigV4 Authorization header checked as S3 would: the canonical request rebuilt from what arrived, signed with
    the secret of the key it names, for the served region (us-east-1) and service s3 only, with host and x-amz-date
    among the signed headers. The canonical query is the query as it arrived (raw): right for the query-less GET and
    HEAD of an object read - canonicalise it (sorted, encoded pairs) before testing a listing or a multipart upload."""
    try:
        fields = dict(part.strip().split("=", 1) for part in auth[len("AWS4-HMAC-SHA256 "):].split(","))
        key_id, date, region, service, _ = fields["Credential"].split("/")
        signed = fields["SignedHeaders"].split(";")
    except (KeyError, ValueError):
        return False
    if key_id not in S3_SECRETS or region != "us-east-1" or service != "s3":
        return False
    if "host" not in signed or "x-amz-date" not in signed:
        return False
    canonical = "\n".join([method, path, query] + ["%s:%s" % (h, (headers.get(h) or "").strip()) for h in signed] +
                          ["", fields["SignedHeaders"], headers.get("x-amz-content-sha256") or ""])
    scope = "/".join([date, region, service, "aws4_request"])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", headers.get("x-amz-date") or "", scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + S3_SECRETS[key_id]).encode()
    for part in (date, region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return hmac.compare_digest(hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest(), fields.get("Signature", ""))


FAIL_REFRESH = [0]  # specs/025: how many refresh grants still fail with a transient error (/_fail_refresh)
WRITES = {}  # secret name -> PUT / DELETE / PATCH the service received for it

# --- acting for acl sessions (specs/008) ---------------------------------------------------------------
# tokens an acl node received from its users: meant for the node (never accepted by the service), exchanged
# at the IdP by the etl client for tokens meant for the service
NODE_TOKENS = {
    "node-token-alice": {"subject": "alice", "roles": ["role:analysts"], "create": False},
    "node-token-norefresh": {"subject": "alice", "roles": ["role:analysts"], "create": False},  # no refresh by exchange
    "node-token-carol": {"subject": "carol", "roles": ["role:interns"], "create": False},  # the grant is refused
    "node-token-erin": {"subject": "erin", "roles": ["role:analysts"], "create": False},  # a grant living 1 s
    "node-token-slow": {"subject": "alice", "roles": ["role:analysts"], "create": False},  # exchanged after 3 s
    "node-token-mallory": {"subject": "mallory", "roles": [], "create": False},  # exchanged for payroll-api
    "node-token-stranger": {"subject": "stranger", "roles": [], "create": False},  # specs/063: exchanged, then refused
    "node-token-gina": {"subject": "gina", "roles": ["role:analysts"], "create": False},  # specs/064: whoami is slow
    "node-token-frank": {"subject": "frank", "roles": ["role:analysts"], "create": False},  # specs/048: another user
}
REFUSED_NODE_TOKEN = "node-token-dave"  # the IdP refuses to exchange it
GRANTS = {}  # grant id -> {"actor": subject, "user": identity, "expires": epoch}
STATS = {"exchanges": 0, "grants": 0, "revoked": 0, "refresh_asked": 0}
# the IdP's side of a person's remembered login (specs/012): browser visits, refreshes (and the scope asked),
# revocations - read by the tests at GET /_stats
IDP_STATS = {"authorize": 0, "refresh": 0, "refresh_scope": "", "revoked_tokens": 0,
             # specs/020: headers of DuckDB's that reached the IdP or the API, and the discovery's client
             "leaked": 0, "discovery_agent": "",
             # specs/013: what the audience parameter, the platform endpoints and the assertions carried
             "authorize_audience": "", "authorize_prompt": "", "cc_audience": "", "mi_resource": "", "gh_audience": "", "assertions": 0,
             "device_audience": "", "last_federated": "", "last_kid": "", "last_x5t": "",
             "variable_requests": 0,  # specs/018: every /v1/variables request, whatever the realm
             # specs/061: what the acting realms answered under a delegation grant - lists, material fetches
             "delegated_lists": 0, "delegated_fetches": 0, "node_fetches": 0,
             # specs/063: token exchanges asked of the IdP, subject tokens the service received, and those of them
             # that were a session's own (for the nodes' audience)
             "exchange_requests": 0, "subject_tokens": 0, "own_subject_tokens": 0}
# specs/061: the acting realms' secrets list under a grant answers 503 - the service down for a session's statements
# (/_acting_down, /_acting_up); /_revoke_grants?user=<subject> drops that user's grants, as an administrator would
ACTING_DOWN = [False]
# specs/061: a material fetch under a grant answers 403 actor_not_allowed (/_acting_refuse_material,
# /_acting_allow_material) - the service will not pass on `use` for the user through this node
ACTING_REFUSE_MATERIAL = [False]
CONTROL_ANSWER = {"ok": True}
# specs/013: services that prove themselves without a secret - public keys from the test script's key directory
KEYS = os.environ.get("TRESOR_TEST_KEYS", "")
KEY_CLIENTS = {"keynode": "keynode.pub", "eckeynode": "eckeynode.pub"}
# federated tokens the fake's "federation" trusts: JWT-shaped, as a platform's are (tresor sends nothing else)
FEDERATED = {"fednode": {"eyJhbGciOiJub25lIn0.eyJzdWIiOiJmZWRub2RlIn0.c2ln", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJmZWRub2RlMiJ9.c2ln", "github-jwt"}}
# specs/046: a JWT-SVID, which the fake's Keycloak-like SPIFFE authentication takes only as jwt-spiffe
SPIFFE = {"spiffenode": "spiffe://tresor.test/node/spiffenode"}  # the client's federated subject
JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
JWT_SPIFFE = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"
SEEN_JTI = set()
# realms that serve a node acting for acl sessions (specs/008); auth0 too, for the pinned audience (specs/015)
ACTING_REALMS = ("acting", "shifty", "auth0", "actmint")  # actmint: acting, and a computed param (specs/048)
MI_ASSERTIONS = set()  # specs/015: tokens /msi/token issued for api://AzureADTokenExchange
# specs/018: variables, in every realm but novars (no capability), as the protocol describes them:
# - db_password is a reference the service resolves (sensitive); broken_ref one that does not resolve (503);
# - hidden is invisible to the caller (no verb): not listed, and 404 like a missing one;
# - admin_only is visible to an administrator without use: listed, and 403;
# - whoami_var answers whom it was read for.
VARIABLES = {
    "lake_bucket": {"value": "s3://corp-lake", "comment": "the lake", "version": 1, "permissions": ["use"]},
    "db_password": {"value": "ref+fake://db-pass", "comment": "", "version": 1, "permissions": ["use"]},
    "broken_ref": {"value": "ref+fake-down://x", "comment": "", "version": 1, "permissions": ["use"]},
    "hidden": {"value": "nope", "comment": "", "version": 1, "permissions": []},
    "admin_only": {"value": "nope", "comment": "", "version": 1, "permissions": ["update", "delete", "annotate", "grant"]},
    "whoami_var": {"value": "", "comment": "", "version": 1, "permissions": ["use"]},
    # specs/037: a value generated on each read (the service's own syntax, here mint+fake://), with its expiry
    "minted_var": {"value": "mint+fake://md", "comment": "", "version": 1, "permissions": ["use"], "lifetime": 600},
    "minted_short": {"value": "mint+fake://short", "comment": "", "version": 1, "permissions": ["use"], "lifetime": 6},
    "minted_expired": {"value": "mint+fake://expired", "comment": "", "version": 1, "permissions": ["use"],
                       "lifetime": -60},
    "minted_unreadable": {"value": "mint+fake://unreadable", "comment": "", "version": 1, "permissions": ["use"],
                          "expires_at": "not-a-time"},
}
MINTED_VARS = {}  # specs/037: variable name -> values generated


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def jwt_claims(token):
    """A JWT's payload, unverified ({} for anything else) - the fake reads, it does not verify."""
    try:
        return json.loads(b64url_decode(token.split(".")[1]))
    except (IndexError, ValueError):
        return {}


def held_identity(token, count=False):
    """A token held (FLOW 'token'), or a JWT as the bearer itself (specs/047: a JWT-SVID, path B - the service trusts
    SPIRE as an issuer - or a Kubernetes token; other JWTs are the IdP's, in TOKENS) - read, not verified, like every token here: from /idp or no issuer,
    for duckdb-secrets, alive. A claim `uses` caps how often whoami (count=True) takes it, as a platform's token
    rotated away; `roles` are the test's. Called under LOCK."""
    if token in STATIC_TOKENS:
        return STATIC_TOKENS[token]
    claims = jwt_claims(token)
    sub, aud = claims.get("sub", ""), claims.get("aud", [])
    aud = [aud] if isinstance(aud, str) else aud
    platform = isinstance(sub, str) and sub.startswith(("spiffe://", "system:serviceaccount:"))  # an SVID, a k8s token
    if not platform or "duckdb-secrets" not in aud \
            or not str(claims.get("iss", "/idp")).endswith("/idp") or claims.get("exp", 0) <= time.time():
        return None
    if count:
        SVID_USES[token] = SVID_USES.get(token, 0) + 1
    if "uses" in claims and SVID_USES.get(token, 0) > claims["uses"]:
        return None
    return {"subject": "client:" + sub, "roles": claims.get("roles", []), "create": False}


def der_ecdsa(raw):
    """JWS r||s to the DER ECDSA-Sig-Value openssl verifies."""
    def integer(value):
        value = value.lstrip(b"\x00") or b"\x00"
        if value[0] & 0x80:
            value = b"\x00" + value
        return b"\x02" + bytes([len(value)]) + value
    body = integer(raw[:32]) + integer(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


def verify_assertion(client, jwt, token_endpoint):
    """A private_key_jwt client assertion (RFC 7523): its signature against the client's public key (openssl),
    iss = sub = the client, aud = the token endpoint, a live exp, a jti never seen."""
    if client not in KEY_CLIENTS or not KEYS:
        return False
    try:
        head, body, signature = jwt.split(".")
        header = json.loads(b64url_decode(head))
        claims = json.loads(b64url_decode(body))
        raw = b64url_decode(signature)
    except Exception:
        return False
    if claims.get("iss") != client or claims.get("sub") != client or claims.get("aud") != token_endpoint:
        return False
    if not (time.time() < claims.get("exp", 0) <= time.time() + 330):
        return False
    IDP_STATS["last_kid"] = header.get("kid", "")
    IDP_STATS["last_x5t"] = "yes" if header.get("x5t") and header.get("x5t#S256") else "no"
    alg = header.get("alg")
    if alg == "ES256":
        raw = der_ecdsa(raw)
    elif alg != "RS256":
        return False
    with tempfile.TemporaryDirectory() as work:
        data, sig = os.path.join(work, "data"), os.path.join(work, "sig")
        with open(data, "wb") as out:
            out.write((head + "." + body).encode())
        with open(sig, "wb") as out:
            out.write(raw)
        verified = subprocess.run(["openssl", "dgst", "-sha256", "-verify", os.path.join(KEYS, KEY_CLIENTS[client]),
                                   "-signature", sig, data], capture_output=True).returncode == 0
    jti = claims.get("jti")
    if not verified or not jti or jti in SEEN_JTI:
        return False
    SEEN_JTI.add(jti)
    return True


def client_ok(form, token_endpoint):
    """A confidential client's proof: its secret, a signed assertion, or a federated one (specs/013)."""
    client = form.get("client_id")
    assertion = form.get("client_assertion")
    if assertion is not None:
        if form.get("client_assertion_type") != (JWT_SPIFFE if client in SPIFFE else JWT_BEARER):
            return False
        IDP_STATS["assertions"] += 1
        if client in SPIFFE:  # the SVID's sub names the client (its signature: not the fake's business)
            return jwt_claims(assertion).get("sub") == SPIFFE[client]
        if client == "minode":  # specs/015: a managed identity's token as the federated credential
            return assertion in MI_ASSERTIONS
        if client in FEDERATED:
            IDP_STATS["last_federated"] = assertion  # a test token, not a credential: the rotation is read here
            return assertion in FEDERATED[client]
        return verify_assertion(client, assertion, token_endpoint)
    return client in CLIENTS and CLIENTS.get(client) == form.get("client_secret")


def service_identity(client):
    """Who a service login is: etl is the ordinary service; the new ones are nodes (specs/013)."""
    if client == "etl":
        return SERVICE
    return {"subject": "client:" + client, "roles": ["role:nodes"], "create": False}


def descriptor(name, sec):
    # a written secret carries its own comment and version; the seeded ones count their material fetches
    return {
        "name": name, "type": sec["type"], "provider": sec.get("provider", "config"), "scope": sec["scope"],
        "comment": sec["comment"] if "comment" in sec else (
            "writes %d" % WRITES.get(name, 0) if name == "dyn_s3" else "fetched %d" % FETCHED.get(name, 0)),
        "owner": sec.get("owner", "role:admins"),
        "created_at": "2026-09-01T10:00:00Z", "updated_at": "2026-09-10T08:30:00Z",
        "version": str(sec.get("version", 7)),
        "dynamic": sec.get("dynamic", False), "permissions": sec["permissions"],
    }


def s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def jwt_shaped(aud, **claims):
    """An unsigned JWT-shaped access token: the fake checks tokens by lookup, the client reads `aud` (specs/008)."""
    part = lambda obj: base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return part({"alg": "none"}) + "." + part(dict({"aud": aud, "jti": secrets.token_urlsafe(9)}, **claims)) + ".x"


def issue(identity, with_refresh, renewed=False, aud="duckdb-secrets"):
    token = jwt_shaped(aud)
    TOKENS[token] = {"identity": identity, "uses": 0, "renewed": renewed}
    body = {"access_token": token, "token_type": "Bearer", "expires_in": 300}
    if with_refresh:
        refresh = "rt-" + secrets.token_urlsafe(12)
        REFRESH[refresh] = identity
        body["refresh_token"] = refresh
    return body


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def base(self):
        return "%s://127.0.0.1:%d" % (getattr(self.server, "scheme", "http"), self.server.server_address[1])

    def send(self, status, body, content_type="application/json", headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def problem(self, status, kind, detail):
        self.send(status, {"type": kind, "title": kind, "detail": detail}, "application/problem+json")

    def form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(length).decode()).items()}

    @staticmethod
    def split(path):
        """'/<realm>/rest' -> (realm, '/rest'); the root realm is ''."""
        parts = path.split("/", 2)
        if len(parts) > 1 and parts[1] in REALMS | ISSUERS:
            return parts[1], "/" + (parts[2] if len(parts) > 2 else "")
        return "", path

    # --- a minimal S3 (specs/006): /dynbucket/<key>, refusing dyn_s3's first mint (DYN-S3-1) -------------
    S3_OBJECT = b"hello from s3\n"

    def s3(self, head):
        auth = self.headers.get("Authorization", "")
        key_id = auth.split("Credential=")[1].split("/")[0] if "Credential=" in auth else ""
        if not key_id or key_id == "DYN-S3-1":
            body = b"<Error><Code>AccessDenied</Code><Message>expired</Message></Error>"
            self.send_response(403)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)
            return
        data = self.S3_OBJECT
        status, start, end = 200, 0, len(data) - 1
        rng = self.headers.get("Range", "")
        if rng.startswith("bytes="):
            first, _, last = rng[len("bytes="):].partition("-")
            start, end = int(first or 0), min(int(last) if last else len(data) - 1, len(data) - 1)
            status = 206
        chunk = data[start:end + 1]
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(chunk) if not head else len(data)))
        self.send_header("Last-Modified", "Wed, 01 Jan 2026 00:00:00 GMT")
        self.send_header("ETag", '"s3-object"')
        if status == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(chunk)

    # --- the consumers' endpoints (specs/033): what reached them, as the data they answer ----------------
    CONSUMER_PATHS = ("/cbucket/", "/chttp/", "/chttp-dyn/", "/cice/")

    def serve_bytes(self, data, head, content_type="text/csv"):
        """A file as httpfs reads one: HEAD for the size, then GETs of byte ranges."""
        status, start, end = 200, 0, len(data) - 1
        rng = self.headers.get("Range", "")
        if rng.startswith("bytes=") and not head:
            first, _, last = rng[len("bytes="):].partition("-")
            start, end = int(first or 0), min(int(last) if last else len(data) - 1, len(data) - 1)
            status = 206
        chunk = data[start:end + 1]
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(chunk) if not head else len(data)))
        self.send_header("Last-Modified", "Wed, 01 Jan 2026 00:00:00 GMT")
        if status == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(chunk)

    def consumer(self, method):
        url = urllib.parse.urlparse(self.path)
        if url.path.startswith("/cbucket/"):
            # S3: the key the request was signed with, and whether the signature holds for that key's secret
            auth = self.headers.get("Authorization", "")
            key_id = auth.split("Credential=")[1].split("/")[0] if "Credential=" in auth else ""
            valid = auth.startswith("AWS4-HMAC-SHA256 ") and sigv4_valid(method, url.path, url.query, self.headers, auth)
            with LOCK:
                SEEN["s3_key_id"], SEEN["s3_signature"] = key_id, "valid" if valid else "invalid"
            if not valid:
                body = b"<Error><Code>SignatureDoesNotMatch</Code><Message>bad signature</Message></Error>"
                self.send(403, body, "application/xml")
                return
            self.serve_bytes(("key_id,signature\n%s,valid\n" % key_id).encode(), method == "HEAD")
            return
        if url.path.startswith("/chttp/") or url.path.startswith("/chttp-dyn/"):
            # an http endpoint: the Authorization and X-Tenant headers that reached it, as CSV
            row = (self.headers.get("Authorization", ""), self.headers.get("X-Tenant", ""))
            self.serve_bytes(("auth,tenant\n%s,%s\n" % row).encode(), method == "HEAD")
            return
        self.iceberg(method, url)

    def iceberg(self, method, url):
        """A minimal Iceberg REST catalog: config, its OAuth2 token endpoint (client_credentials), and namespaces -
        one, named after the bearer token the request carried."""
        rest = url.path[len("/cice"):]
        if rest == "/v1/oauth/tokens" and method == "POST":
            form = self.form()
            basic = "Basic " + base64.b64encode(("%s:%s" % ICEBERG_CLIENT).encode()).decode()
            if form.get("grant_type") != "client_credentials" or self.headers.get("Authorization") != basic:
                self.send(401, {"error": "invalid_client", "error_description": "bad client credentials"})
                return
            with LOCK:
                SEEN["iceberg_token_requests"] += 1
                token = "ICE-RENEWED-%d" % SEEN["iceberg_token_requests"]
            self.send(200, {"access_token": token, "token_type": "bearer", "expires_in": 3600,
                            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"})
            return
        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        with LOCK:
            SEEN["iceberg_auth"].append(token)
        if not token.startswith(("ICE-", "GEN-ICE-")):
            self.send(401, {"error": {"message": "not authorized", "type": "NotAuthorizedException", "code": 401}})
            return
        if rest == "/v1/config" and method == "GET":
            self.send(200, {"defaults": {}, "overrides": {}})
        elif rest == "/v1/namespaces" and method == "GET":
            self.send(200, {"namespaces": [["seen_" + token.lower().replace("-", "_")]]})
        else:
            self.send(404, {"error": {"message": "no such route", "type": "NoSuchNamespaceException", "code": 404}})

    def parse_request(self):
        # specs/020: what reached the IdP and the API besides what tresor means to send - an `http` secret's bearer
        # token or extra_http_headers of DuckDB's - and which client asked for the discovery (its User-Agent).
        # The test's own reads (/_stats, /_page_login, the dynamic bucket) are not tresor's requests.
        ok = super().parse_request()
        path = urllib.parse.urlparse(self.path).path
        if ok and not path.startswith("/_") and not path.startswith("/dynbucket") and \
                not path.startswith(self.CONSUMER_PATHS):
            with LOCK:
                if self.headers.get("X-Tresor-Leak") or self.headers.get("Authorization") == "Bearer leak-token":
                    IDP_STATS["leaked"] += 1
                if path.endswith("/.well-known/duckdb-secrets"):
                    IDP_STATS["discovery_agent"] = (self.headers.get("User-Agent") or "").split("/")[0]
        return ok

    def do_HEAD(self):
        if urllib.parse.urlparse(self.path).path.startswith(self.CONSUMER_PATHS):
            self.consumer("HEAD")
            return
        if urllib.parse.urlparse(self.path).path in ("/_stats", "/_forget", "/_page_login", "/_fail_refresh",
                                                     "/_consumers", "/_acting_down", "/_acting_up",
                                                     "/_acting_refuse_material", "/_acting_allow_material",
                                                     "/_revoke_grants"):
            # httpfs asks HEAD first: the size of what GET will answer (the stats are read under the lock there)
            with LOCK:
                if urllib.parse.urlparse(self.path).path in ("/_acting_down", "/_acting_up", "/_acting_refuse_material",
                                                             "/_acting_allow_material", "/_revoke_grants"):
                    size = len(json.dumps(CONTROL_ANSWER).encode())
                elif self.path == "/_consumers":
                    size = len(json.dumps(SEEN).encode())
                elif self.path == "/_page_login":
                    size = len(json.dumps(PAGE_LOGIN_SHAPE).encode())
                elif self.path == "/_fail_refresh":
                    size = len(json.dumps({"armed": True}).encode())
                else:
                    size = len(json.dumps(dict(IDP_STATS) if self.path == "/_stats" else {"forgotten": True}).encode())
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            return
        if urllib.parse.urlparse(self.path).path == "/_page_token":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(PAGE_TOKEN_SIZE))
            self.end_headers()
            return
        if urllib.parse.urlparse(self.path).path.startswith("/dynbucket/"):
            self.s3(True)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        if WEB_DIR and url.path.startswith("/web/"):
            path = os.path.realpath(os.path.join(WEB_DIR, url.path[len("/web/") :] or "index.html"))
            if not path.startswith(os.path.realpath(WEB_DIR) + os.sep) or not os.path.isfile(path):
                self.send(404, b"", "text/plain")
                return
            with open(path, "rb") as f:
                self.send(200, f.read(), WEB_TYPES.get(os.path.splitext(path)[1], "application/octet-stream"))
            return
        if url.path == "/_page_login":  # specs/020: the login a web page made with the IdP - its refresh token
            with LOCK:
                refresh = issue(PERSON, True)["refresh_token"]
            self.send(200, {"refresh_token": refresh})
            return
        if url.path == "/_page_token":  # specs/043: the access token a web page holds - its claims as asked
            query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
            identity = OTHER_PERSON if query.get("who") == "bob" else PERSON
            claims = {"iss": query.get("iss", self.base() + "/idp"), "exp": int(time.time()) + int(query.get("ttl", 300)),
                      "sub": identity["subject"]}
            if query.get("opaque"):
                token = "opaque-" + secrets.token_urlsafe(12)
            else:
                token = jwt_shaped(query.get("aud", "duckdb-secrets"), **claims)
            if not query.get("unknown"):  # unknown: a token the service will refuse (401)
                with LOCK:
                    TOKENS[token] = {"identity": identity, "uses": 0, "renewed": False}
            self.send(200, json.dumps({"access_token": token}).encode().ljust(PAGE_TOKEN_SIZE))
            return
        if url.path == "/_stats":  # specs/012: what the IdP saw, for the tests
            with LOCK:
                self.send(200, dict(IDP_STATS))
            return
        if url.path == "/_consumers":  # specs/033: what the consumers' endpoints saw
            with LOCK:
                self.send(200, SEEN)
            return
        if url.path.startswith(self.CONSUMER_PATHS):
            self.consumer("GET")
            return
        if url.path == "/msi/token":  # specs/013: Azure's App Service identity endpoint (IDENTITY_ENDPOINT)
            query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
            if self.headers.get("X-IDENTITY-HEADER") != "test-mi" or query.get("api-version") != "2019-08-01":
                self.send(401, {"error": "unauthorized", "error_description": "no identity header"})
                return
            resource = query.get("resource", "")
            with LOCK:
                IDP_STATS["mi_resource"] = resource
                IDP_STATS["mi_client_id"] = query.get("client_id", "")
                # a user-assigned identity called "mismatch" gets a token for another audience: never sent on
                aud = "other" if query.get("client_id") == "mismatch" else resource
                if query.get("client_id") == "v1" and resource == "api://AzureADTokenExchange":
                    # Azure's identity endpoints answer a v1 token: aud is the app id of AzureADTokenExchange
                    aud = "fb60f99c-7a34-4190-8149-302f77469936"
                token = jwt_shaped(aud)
                if resource == "api://AzureADTokenExchange":
                    MI_ASSERTIONS.add(token)  # specs/015: what the IdP takes as minode's client assertion
                TOKENS[token] = {"identity": service_identity("mi"), "uses": 0, "renewed": False}
            self.send(200, {"access_token": token, "expires_in": "300", "resource": resource})
            return
        if url.path == "/gh":  # specs/013: GitHub Actions' OIDC token service (ACTIONS_ID_TOKEN_REQUEST_URL)
            query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
            if self.headers.get("Authorization") != "bearer test-gh":
                self.send(401, {"message": "bad token"})
                return
            with LOCK:
                IDP_STATS["gh_audience"] = query.get("audience", "")
            self.send(200, {"count": 1, "value": "github-jwt"})
            return
        if url.path == "/_fail_refresh":  # specs/025: the IdP's next refresh fails, as an outage would (503)
            with LOCK:
                FAIL_REFRESH[0] += 1
            self.send(200, {"armed": True})
            return
        if url.path in ("/_acting_down", "/_acting_up"):  # specs/061
            with LOCK:
                ACTING_DOWN[0] = url.path == "/_acting_down"
            self.send(200, CONTROL_ANSWER)
            return
        if url.path in ("/_acting_refuse_material", "/_acting_allow_material"):  # specs/061
            with LOCK:
                ACTING_REFUSE_MATERIAL[0] = url.path == "/_acting_refuse_material"
            self.send(200, CONTROL_ANSWER)
            return
        if url.path == "/_revoke_grants":  # specs/061: an administrator revokes a user's grants at the service
            user = urllib.parse.parse_qs(url.query).get("user", [""])[0]
            with LOCK:
                for grant_id in [g for g, grant in GRANTS.items() if grant["user"]["subject"] == user]:
                    del GRANTS[grant_id]
            self.send(200, CONTROL_ANSWER)
            return
        if url.path == "/_forget":  # specs/012: the IdP forgets every refresh token (a session ended there)
            with LOCK:
                REFRESH.clear()
            self.send(200, {"forgotten": True})
            return
        if url.path.startswith("/dynbucket/"):
            self.s3(False)
            return
        query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        base = self.base()
        realm, rest = self.split(url.path)
        if self.variables("GET", realm, rest):  # specs/018
            return

        if realm in ISSUERS:
            if rest == "/.well-known/openid-configuration":
                self.send(200, {
                    "issuer": base + "/" + realm,
                    "authorization_endpoint": base + "/" + realm + "/authorize",
                    "token_endpoint": base + "/" + realm + "/token",
                    "device_authorization_endpoint": base + "/" + realm + "/device",
                    "revocation_endpoint": base + "/" + realm + "/revoke",
                    # as Keycloak: S256 listed, and the device flow then requires it (duckdb-ext-common spec 017)
                    "code_challenge_methods_supported": ["plain", "S256"],
                })
            elif rest == "/authorize":
                if query.get("client_id") != "duckdb" or query.get("code_challenge_method") != "S256":
                    self.send(400, {"error": "invalid_request"})
                    return
                prompt = query.get("prompt", "")
                code = "code-" + secrets.token_urlsafe(8)
                with LOCK:
                    CODES[code] = (query.get("code_challenge"), query.get("redirect_uri"),
                                   OTHER_PERSON if prompt == "select_account" else PERSON)
                    IDP_STATS["authorize"] += 1
                    IDP_STATS["authorize_audience"] = query.get("audience", "")
                    IDP_STATS["authorize_prompt"] = prompt  # specs/025
                answer = {"code": code, "state": query.get("state", "")}
                if prompt == "none":  # no session to log in silently with: OIDC's login_required
                    answer = {"error": "login_required", "state": query.get("state", "")}
                target = query["redirect_uri"] + "?" + urllib.parse.urlencode(answer)
                self.send(302, b"", "text/plain", {"Location": target})
            else:
                self.send(404, {"error": "not_found"})
            return

        prefix = base + ("/" + realm if realm else "")
        if rest == "/.well-known/duckdb-secrets":
            issuer = {
                "issuer": base + ("/idp-revoking" if realm == "revoking" else "/idp"),
                "client_id": "duckdb",
                "scopes": ["openid", "offline_access", "duckdb-secrets"],
                "audience": "payroll-api" if realm == "shifty" else "duckdb-secrets",
                "human_flows": ["authorization_code", "device_code"],
                "service_flows": ["client_credentials", "private_key_jwt", "federated", "managed_identity"],
            }
            if realm == "auth0":  # specs/013: an IdP that takes the audience from a request parameter
                issuer = dict(issuer, audience="https://api.auth0.example", audience_parameter=True)
            if realm == "noflows":
                issuer = dict(issuer, human_flows=[], service_flows=[])
            issuers = [issuer] + ([dict(issuer, issuer=base + "/idp2")] if realm == "multi" else [])
            self.send(200, {
                "protocol": "duckdb-secrets/2" if realm == "wrong" else "duckdb-secrets/1",
                "api": prefix,
                "issuers": issuers,
                # delegation is offered everywhere but the expiring realm (specs/007: the client checks it)
                "capabilities": {"write": True, "annotate": True, "dynamic": True,
                                 "delegation": realm != "expiring", "variables": realm != "novars",
                                 "mint": realm in ("mint", "mint2", "actmint")},
            })
            return
        if realm in ACTING_REALMS and rest.startswith("/v1/"):
            self.acting_get(rest, realm)
            return
        if rest == "/v1/whoami":
            auth = self.headers.get("Authorization", "")
            token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
            with LOCK:
                entry = TOKENS.get(token)
                identity = entry["identity"] if entry else held_identity(token, count=True)
                if entry:
                    entry["uses"] += 1
                    if realm == "picky" and entry["renewed"]:
                        identity = None  # specs/012: a service that takes no refreshed token - a login is due
                    if realm in ("expiring", "revoking") and not entry["renewed"] and entry["uses"] > FIRST_USES:
                        identity = None
            if identity is None:
                self.problem(401, "unauthenticated", "token missing, invalid or expired")
                return
            self.send(200, {
                "issuer": base + ("/idp-revoking" if realm == "revoking" else "/idp"),
                "subject": identity["subject"],
                **({"name": identity["name"]} if identity.get("name") else {}),  # specs/041: optional
                "roles": identity["roles"],
                "actor": None,
                "expires_at": "2030-01-01T00:00:00Z",
                "permissions": {"create": identity["create"]},
            })
            return
        if realm == "consumers" and rest.startswith("/v1/secrets"):
            self.consumers_get(rest)
            return
        if realm in MINT_REALMS and rest.startswith("/v1/secrets"):
            self.mint_get(realm, rest)
            return
        if rest == "/v1/secrets" or rest.startswith("/v1/secrets/"):
            auth = self.headers.get("Authorization", "")
            token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
            with LOCK:
                known = token in TOKENS or held_identity(token) is not None
                caller = TOKENS[token]["identity"]["subject"] if token in TOKENS else ""
            if not known:
                self.problem(401, "unauthenticated", "token missing, invalid or expired")
                return
            hidden = NOT_FOR_OTHER_PERSON if caller == OTHER_PERSON["subject"] else set()
            if realm == "nolist" or (realm == "broken" and rest != "/v1/secrets"):
                self.problem(503, "service_unavailable", "the store is down")
                return
            if rest == "/v1/secrets":
                with LOCK:
                    self.send(200, [descriptor(n, s) for n, s in SECRETS.items() if n not in hidden])
                return
            if rest.endswith("/grants"):
                sec = SECRETS.get(urllib.parse.unquote(rest[len("/v1/secrets/"):-len("/grants")]))
                if sec is None:
                    self.problem(404, "not_found", "no secret")
                    return
                with LOCK:
                    self.send(200, list(sec.get("grants", {}).values()))
                return
            name = urllib.parse.unquote(rest[len("/v1/secrets/"):])
            sec = SECRETS.get(name) if name not in hidden else None
            if sec is None:
                self.problem(404, "not_found", "no secret %s" % name)
                return
            if "use" not in sec["permissions"]:
                self.problem(403, "no_verb", "the caller's roles do not hold use")
                return
            with LOCK:
                FETCHED[name] = FETCHED.get(name, 0) + 1
                body = dict(descriptor(name, sec), params=dict(sec["params"]), redact_keys=sec["redact_keys"],
                            expires_at=None)
                if name == "dyn_s3":
                    body["params"].update({
                        "key_id": "DYN-S3-%d" % FETCHED[name], "secret": {"type": "VARCHAR", "value": "s"},
                        "region": "us-east-1", "endpoint": "127.0.0.1:%d" % self.server.server_address[1],
                        "url_style": "path", "use_ssl": {"type": "BOOLEAN", "value": False}})
                    body["expires_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                       time.gmtime(time.time() + sec["lifetime"]))
                elif sec.get("generate"):
                    for key, prefix in sec["generate"].items():
                        body["params"][key] = "%s-%d" % (prefix, FETCHED[name])
                    body["redact_keys"] = list(sec["redact_keys"]) + list(sec["generate"])
                    body["expires_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                       time.gmtime(time.time() + sec["lifetime"]))
                elif sec.get("dynamic"):
                    body["params"]["key_id"] = "DYN-%d" % FETCHED[name]
                    body["expires_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                       time.gmtime(time.time() + sec["lifetime"]))
            self.send(200, body)
            return
        self.send(404, {"type": "not_found"})

    # --- computed params (specs/048) -------------------------------------------------------------------
    def mint_descriptor(self, name, sec):
        with LOCK:
            state = MINT_STATE.get(name, {})
            mints = MINTS.get(name, 0)
        d = dict(descriptor(name, sec), comment="fetched %d mints %d" % (FETCHED.get(name, 0), mints),
                 version=str(7 + state.get("version", 0)))
        if state.get("revoked"):
            d["permissions"] = []
        return d

    def mint_get(self, realm, rest):
        if self.bearer_identity() is None:
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return
        if rest == "/v1/secrets":
            self.send(200, [self.mint_descriptor(n, s) for n, s in MINT_SECRETS.items()])
            return
        name = urllib.parse.unquote(rest[len("/v1/secrets/"):])
        sec = MINT_SECRETS.get(name)
        if sec is None:
            self.problem(404, "not_found", "no secret %s" % name)
            return
        if name == "bk_unauth":
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return
        d = self.mint_descriptor(name, sec)
        if "use" not in d["permissions"]:
            self.problem(403, "no_verb", "the caller's roles do not hold use")
            return
        with LOCK:
            FETCHED[name] = FETCHED.get(name, 0) + 1
        body = dict(d, params=dict(sec["params"]), redact_keys=[], expires_at=None)
        self.send(200, body)

    def mint_post(self, realm, rest):
        length = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(length) or b"{}")
        if self.bearer_identity() is None:
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return
        name = urllib.parse.unquote(rest[len("/v1/secrets/"):-len("/mint")])
        sec = MINT_SECRETS.get(name)
        if sec is None or realm == "nomint":
            self.problem(404, "not_found", "no secret %s" % name)
            return
        with LOCK:
            MINTS[name] = MINTS.get(name, 0) + 1
            revoked = MINT_STATE.get(name, {}).get("revoked")
        if revoked or "use" not in sec["permissions"]:
            self.problem(403, "no_verb", "the caller's roles do not hold use")
            return
        param, operation = request.get("param") or "", request.get("operation") or ""
        if not param or not operation:  # an incomplete body: the one invalid_input (specs/050)
            self.problem(422, "invalid_input", "the input does not compute")
            return
        # the param's value names the operation that computes it (specs/050); the request must name the same
        if operation != "unwrap" or not str(sec["params"].get(param, "")).startswith("mint+%s://" % operation):
            self.problem(404, "not_found", "no such operation")
            return
        try:
            data = base64.b64decode(request.get("input", ""), validate=True)
        except Exception:
            self.problem(422, "invalid_input", "the input does not compute")
            return
        context = request.get("context") or {}
        if name == "ctl":
            verb, _, target = data.decode().partition(":")
            with LOCK:
                state = MINT_STATE.setdefault(target, {})
                if verb == "revoke":
                    state["revoked"] = True
                elif verb == "grant":
                    state["revoked"] = False
                elif verb == "bump":
                    state["version"] = state.get("version", 0) + 1
                elif verb == "reset":
                    MINTS.clear()
                    MINT_STATE.clear()
                    FETCHED.clear()
            self.send(200, {"value": base64.b64encode(b"ok").decode()})
            return
        if name == "bk_answers":
            if data in ANSWERS:
                status, kind = ANSWERS[data]
                self.problem(status, kind, "answered %s on demand" % kind)
                return
            if data == b"not-base64":
                self.send(200, {"value": "%%%"})
                return
            if data == b"empty":
                self.send(200, {"value": ""})
                return
            if data == b"huge":
                self.send(200, {"value": base64.b64encode(b"x" * 513).decode()})
                return
        if data.startswith(b"bad") or (context.get("thumbprint") and context["thumbprint"].upper() not in
                                       THUMBS["value"]):
            self.problem(422, "invalid_input", "the input does not compute")
            return
        value = (b"L:" if realm == "mint2" else b"K:") + data[::-1]
        if context.get("thumbprint"):
            value += b"|" + context["thumbprint"].encode()
        answer = {"value": base64.b64encode(value).decode()}
        if sec.get("cache_ttl"):
            answer["cache_ttl"] = sec["cache_ttl"]
        self.send(200, answer)

    # --- the consumers realm (specs/033): its own secrets, read only ------------------------------------
    def consumers_get(self, rest):
        if self.bearer_identity() is None:
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return
        listing = consumer_secrets(self.server.server_address[1])
        for sec in listing.values():
            sec.setdefault("permissions", ["use"])
            sec.setdefault("owner", "role:consumers")
        if rest == "/v1/secrets":
            with LOCK:
                self.send(200, [descriptor(n, s) for n, s in listing.items()])
            return
        name = urllib.parse.unquote(rest[len("/v1/secrets/"):])
        sec = listing.get(name)
        if sec is None:
            self.problem(404, "not_found", "no secret %s" % name)
            return
        with LOCK:
            FETCHED[name] = FETCHED.get(name, 0) + 1
            body = dict(descriptor(name, sec), params=dict(sec["params"]), redact_keys=list(sec["redact_keys"]),
                        expires_at=None)
            for key, prefix in sec.get("generate", {}).items():
                body["params"][key] = "%s-%d" % (prefix, FETCHED[name])
                body["redact_keys"].append(key)
            if sec.get("dynamic"):
                body["expires_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + sec["lifetime"]))
        self.send(200, body)

    # --- acting (specs/008): grants, the Delegation header ---------------------------------------------
    def bearer_identity(self):
        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        with LOCK:
            entry = TOKENS.get(token)
        return entry["identity"] if entry else None

    def effective(self):
        """(identity the service answers as, actor subject or None); (None, None) after a 401 was sent."""
        caller = self.bearer_identity()
        if caller is None:
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return None, None
        grant_id = self.headers.get("Delegation")
        if not grant_id:
            return caller, None
        with LOCK:
            grant = GRANTS.get(grant_id)
            alive = grant and grant["expires"] > time.time() and grant["actor"] == caller["subject"]
        if not alive:
            self.problem(401, "unauthenticated", "the delegation grant is not valid for this actor")
            return None, None
        return grant["user"], caller["subject"]

    def acting_get(self, rest, realm=""):
        identity, actor = self.effective()
        if identity is None:
            return
        if rest == "/v1/whoami" and identity["subject"] == "gina":
            # specs/064: slow, and the grant judged at the end - one replaced and revoked meanwhile is a 401
            time.sleep(3)
            identity, actor = self.effective()
            if identity is None:
                return
        if rest == "/v1/whoami":
            self.send(200, {"issuer": self.base() + "/idp", "subject": identity["subject"],
                            **({"name": identity["name"]} if identity.get("name") else {}), "roles": identity["roles"],
                            "actor": actor, "expires_at": "2030-01-01T00:00:00Z",
                            "permissions": {"create": identity["create"]}})
            return
        # one listing for the node and its grants alike: the client only carries the grant (whose rights apply is the
        # service's - the user's own, specs/059 - proven against the reference server, reference_server/actor.test)
        with LOCK:
            stats = "exchanges %d refresh-asked %d grants %d revoked %d live %d" % (
                STATS["exchanges"], STATS["refresh_asked"], STATS["grants"], STATS["revoked"], len(GRANTS))
        listing = {
            "node_lake": {"type": "s3", "scope": ["s3://acting"], "permissions": ["use"],
                          "params": {"key_id": "NODE"}, "redact_keys": []},
            "shared_lake": {"type": "s3", "scope": ["s3://shared"], "permissions": ["use"],
                            "params": {"key_id": "NODE-SHARED"}, "redact_keys": []},
            # a token for the caller the IdP refuses to mint (specs/010): its material is 403 mint_refused
            "refused_mint": {"type": "http", "provider": "token_exchange", "scope": ["https://refused.example"],
                             "permissions": ["use"], "dynamic": True, "params": {"audience": "refused-api"},
                             "redact_keys": [], "mint_refused": True},
            "stats": {"type": "http", "scope": ["https://stats.invalid"], "permissions": [], "comment": stats,
                      "params": {}, "redact_keys": []},
            # listed, but gone by the time its material is asked for: 404 with a detail that quotes it
            "vanishing": {"type": "http", "scope": ["https://vanishing.example"], "permissions": ["use"],
                          "params": {}, "redact_keys": [], "gone": True},
            # the trace context this very request came with (specs/011): dynamic, so never served from cache
            "traced": {"type": "http", "scope": ["https://traced.example"], "permissions": ["use"], "dynamic": True,
                       "params": {"trace_seen": self.headers.get("traceparent", "none"),
                                  "correlation_seen": self.headers.get("X-Correlation-Id", "none"),
                                  # whom the read went as (specs/056): the grant's user, or the node itself
                                  "as_seen": identity["subject"]},
                       "redact_keys": []},
        }
        if realm == "actmint":  # specs/048: computed for the effective user, a value reusable for 60 s
            listing["sess_bk"] = {"type": "mssql_backup_key", "scope": [], "permissions": ["use"],
                                  "params": {"private_key": UNWRAP}, "redact_keys": []}
        if rest == "/v1/secrets":
            if actor:
                with LOCK:
                    IDP_STATS["delegated_lists"] += 1
                    down = ACTING_DOWN[0]
                if down:
                    self.problem(503, "service_unavailable", "the store is down")
                    return
            self.send(200, [descriptor(n, sec) for n, sec in listing.items()])
            return
        if rest.endswith("/grants"):  # managing grants is an admin's; nothing is managed through the node here
            if actor:
                self.problem(403, "actor_not_allowed", "this server may not grant for users")
            else:
                self.send(200, [])
            return
        name = urllib.parse.unquote(rest[len("/v1/secrets/"):]) if rest.startswith("/v1/secrets/") else None
        if name not in listing or "use" not in listing[name]["permissions"] or listing[name].get("gone"):
            self.problem(404, "not_found", "no secret")
            return
        if listing[name].get("mint_refused"):
            self.problem(403, "mint_refused", "the identity provider refused to mint a token for the caller: "
                                              "invalid_grant: the user's session has ended")
            return
        sec = listing[name]
        with LOCK:
            refuse = actor and ACTING_REFUSE_MATERIAL[0]
        if refuse:
            self.problem(403, "actor_not_allowed", "this server may not pass on use for this user")
            return
        with LOCK:
            IDP_STATS["delegated_fetches" if actor else "node_fetches"] += 1
        body = dict(descriptor(name, sec), params=sec["params"], redact_keys=[], expires_at=None)
        self.send(200, body)

    def actmint_post(self, rest):
        """specs/048: a mint for the effective user (under a grant, the grant's user), reusable for 60 s."""
        length = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(length) or b"{}")
        identity, actor = self.effective()
        if identity is None:
            return
        data = base64.b64decode(request.get("input", ""))
        with LOCK:
            MINTS["sess_bk"] = MINTS.get("sess_bk", 0) + 1
            count = MINTS["sess_bk"]
        value = ("S:%s:%d:" % (identity["subject"], count)).encode() + data[::-1]
        self.send(200, {"value": base64.b64encode(value).decode(), "cache_ttl": 60})

    def acting_post_grant(self):
        caller = self.bearer_identity()
        if caller is None:
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return
        if not caller["subject"].startswith("client:"):
            self.problem(403, "actor_not_allowed", "only a service acts for users")
            return
        body = self.body()
        subject_token = body.get("subject_token", "")
        with LOCK:
            entry = TOKENS.get(subject_token)
            IDP_STATS["subject_tokens"] += 1
        user = entry["identity"] if entry else None
        # specs/063: a session's own token, for the nodes' audience - a service configured to take it; `stranger` is
        # one it refuses, quoting the token as a careless service might
        claims = jwt_claims(subject_token)
        if user is None and claims.get("aud") == "duckdb-nodes":
            with LOCK:
                IDP_STATS["own_subject_tokens"] += 1
            user = {"subject": claims.get("sub"), "roles": ["role:analysts"], "create": False}
        if user is not None and user["subject"] == "stranger":
            self.problem(401, "unauthenticated", "not taken: %s" % subject_token)
            return
        if user is None or user["subject"].startswith("client:"):
            self.problem(401, "unauthenticated", "the subject token is not a user's token for this service")
            return
        if user["subject"] == "carol":
            self.problem(403, "actor_not_allowed", "this actor may not act for carol")
            return
        ttl = 1 if user["subject"] == "erin" else min(int(body.get("ttl") or 3600), 8 * 3600)
        grant_id = "dg-" + secrets.token_urlsafe(12)
        expires = time.time() + ttl
        with LOCK:
            GRANTS[grant_id] = {"actor": caller["subject"], "user": user, "expires": expires}
            STATS["grants"] += 1
        # erin's grant claims an hour but the service drops it after a second: the client learns it from a 401
        shown = expires + 3600 if user["subject"] == "erin" else expires
        self.send(201, {"id": grant_id, "subject": user["subject"], "actor": caller["subject"],
                        "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(shown))})

    def acting_delete_grant(self, grant_id):
        caller = self.bearer_identity()
        if caller is None:
            self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return
        with LOCK:
            grant = GRANTS.get(grant_id)
            if grant is None or grant["actor"] != caller["subject"]:
                self.problem(404, "not_found", "no such grant")
                return
            del GRANTS[grant_id]
            STATS["revoked"] += 1
        self.send(204, b"", "text/plain")

    # --- writes (specs/005): any realm, any authenticated caller; names starting forbidden_ are refused ---
    # --- variables (specs/018) ---------------------------------------------------------------------------
    @staticmethod
    def variable_view(name, var):
        sensitive = var["value"].startswith("ref+") or var["value"].startswith("mint+")
        return {"name": name, "comment": var["comment"], "owner": "client:etl", "version": str(var["version"]),
                "created_at": "2026-10-01T10:00:00Z", "updated_at": "2026-10-01T10:00:00Z",
                "sensitive": sensitive, "permissions": var["permissions"]}

    def variables(self, method, realm, rest):
        """True when the request was a variable's (answered here)."""
        if not (rest == "/v1/variables" or rest.startswith("/v1/variables/")):
            return False
        with LOCK:
            IDP_STATS["variable_requests"] += 1
        if realm == "novars":
            self.problem(404, "not_found", "this service holds no variables")
            return True
        identity, actor = self.effective() if realm in ACTING_REALMS else (self.bearer_identity(), None)
        if identity is None:
            if realm not in ACTING_REALMS:
                self.problem(401, "unauthenticated", "token missing, invalid or expired")
            return True
        if method != "GET" and actor is not None:
            self.problem(403, "actor_not_allowed", "this actor may not write for users")
            return True
        parts = [urllib.parse.unquote(p) for p in rest[len("/v1/variables/"):].split("/")] if rest != "/v1/variables" else []
        body = self.body() if method in ("PUT", "PATCH") else None
        with LOCK:
            if not parts:
                self.send(200, [self.variable_view(n, v) for n, v in sorted(VARIABLES.items()) if v["permissions"]])
                return True
            name = parts[0]
            var = VARIABLES.get(name)
            if len(parts) >= 2 and parts[1] == "grants":
                if var is None:
                    self.problem(404, "not_found", "no variable")
                    return True
                grants = var.setdefault("grants", {})
                if method == "GET":
                    self.send(200, list(grants.values()))
                elif method == "PUT":
                    grants[parts[2]] = {"id": parts[2], "principal": body["principal"], "verbs": body["verbs"]}
                    self.send(200, list(grants.values()))
                elif parts[2] in grants:
                    del grants[parts[2]]
                    self.send(204, b"", "text/plain")
                else:
                    self.problem(404, "not_found", "no grant")
                return True
            if method == "GET":
                if var is None or not var["permissions"]:
                    self.problem(404, "not_found", "no variable %s" % name)  # invisible: as a missing one
                elif "use" not in var["permissions"]:
                    self.problem(403, "no_verb", "the caller's roles do not hold use")
                elif var["value"].startswith("ref+fake-down://"):
                    self.problem(503, "service_unavailable", "the vault the reference names does not answer")
                else:
                    value = var["value"]
                    if value.startswith("ref+fake://"):
                        value = "resolved:" + value[len("ref+fake://"):]  # a reference, resolved on read
                    if name == "whoami_var":
                        value = "for:" + identity["subject"]
                    extra = {}
                    if value.startswith("mint+fake://"):  # under LOCK already
                        MINTED_VARS[name] = MINTED_VARS.get(name, 0) + 1
                        value = "MINT-%s-%d" % (value[len("mint+fake://"):], MINTED_VARS[name])
                        extra["expires_at"] = var.get("expires_at") or time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + var["lifetime"]))
                    self.send(200, dict(self.variable_view(name, var), value=value, **extra))
                return True
            if name.startswith("forbidden_"):
                self.problem(403, "no_verb", "the caller may not write this variable")
                return True
            if method == "PUT":
                if not isinstance(body, dict) or not isinstance(body.get("value"), str):
                    self.problem(422, "invalid_secret", "a variable is {value, comment?}")
                    return True
                if var is not None and self.headers.get("If-None-Match") == "*":
                    self.problem(412, "precondition_failed", "the variable exists")
                    return True
                VARIABLES[name] = {"value": body["value"], "comment": body.get("comment", (var or {}).get("comment", "")),
                                   "version": (var or {}).get("version", 0) + 1,
                                   "permissions": ["use", "update", "delete", "annotate", "grant"],
                                   "grants": (var or {}).get("grants", {})}
                self.send(201 if var is None else 200, self.variable_view(name, VARIABLES[name]))
                return True
            if var is None:
                self.problem(404, "not_found", "no variable %s" % name)
                return True
            if method == "PATCH":
                var["comment"] = body["comment"]
                var["version"] += 1
                self.send(200, self.variable_view(name, var))
            else:  # DELETE
                del VARIABLES[name]
                self.send(204, b"", "text/plain")
            return True

    def authorised(self):
        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        with LOCK:
            if token in TOKENS or held_identity(token) is not None:
                return True
        self.problem(401, "unauthenticated", "token missing, invalid or expired")
        return False

    def body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"null")

    def refuse_consumers_write(self, realm):
        """consumers (specs/033) is read only: a write there would land in the other realms' SECRETS / VARIABLES."""
        if realm != "consumers":
            return False
        self.problem(403, "no_verb", "the consumers realm is read only")
        return True

    def refuse_delegated_write(self, realm):
        """acting: a write carrying a grant is the actor policy's refusal (as the reference server's default)."""
        if realm not in ACTING_REALMS or not self.headers.get("Delegation"):
            return False
        identity, actor = self.effective()
        if identity is not None:
            self.problem(403, "actor_not_allowed", "this actor may not write for users")
        return True

    def do_PUT(self):
        realm, rest = self.split(urllib.parse.urlparse(self.path).path)
        if self.refuse_consumers_write(realm):
            return
        if self.variables("PUT", realm, rest):  # specs/018
            return
        if self.refuse_delegated_write(realm):
            return
        if not rest.startswith("/v1/secrets/") or not self.authorised():
            if rest.startswith("/v1/secrets/"):
                return
            self.send(404, {"type": "not_found"})
            return
        parts = [urllib.parse.unquote(p) for p in rest[len("/v1/secrets/"):].split("/")]
        body = self.body()
        with LOCK:
            WRITES[parts[0]] = WRITES.get(parts[0], 0) + 1
            if len(parts) == 3 and parts[1] == "grants":
                sec = SECRETS.get(parts[0])
                if sec is None:
                    self.problem(404, "not_found", "no secret")
                    return
                grants = sec.setdefault("grants", {})
                grants[parts[2]] = {"id": parts[2], "principal": body["principal"], "verbs": body["verbs"]}
                self.send(200, list(grants.values()))
                return
            name = parts[0]
            if name.startswith("forbidden_"):
                self.problem(403, "no_verb", "the caller may not create this secret")
                return
            params = body.get("params", {})
            if any(v is None or (isinstance(v, dict) and v.get("value") is None) for v in params.values()):
                self.problem(422, "invalid_secret", "a parameter is null")  # as the reference server
                return
            if any(k not in params for k in body.get("redact_keys", [])):
                self.problem(422, "invalid_secret", "a redact key is not a parameter")  # as the reference server
                return
            exists = name in SECRETS
            if exists and self.headers.get("If-None-Match") == "*":
                self.problem(412, "precondition_failed", "the secret exists")
                return
            old = SECRETS.get(name, {})
            SECRETS[name] = {
                "type": body["type"], "provider": body.get("provider") or "config", "scope": body.get("scope", []),
                "permissions": ["use", "update", "delete", "annotate", "grant"],
                "params": body.get("params", {}), "redact_keys": body.get("redact_keys", []),
                "comment": old.get("comment", ""), "owner": "client:etl",
                "version": old.get("version", 0) + 1, "grants": old.get("grants", {}),
            }
            self.send(200 if exists else 201, descriptor(name, SECRETS[name]))

    def do_DELETE(self):
        realm, rest = self.split(urllib.parse.urlparse(self.path).path)
        if self.refuse_consumers_write(realm):
            return
        if self.variables("DELETE", realm, rest):  # specs/018
            return
        if realm in ACTING_REALMS and rest.startswith("/v1/delegations/"):
            self.acting_delete_grant(urllib.parse.unquote(rest[len("/v1/delegations/"):]))
            return
        if self.refuse_delegated_write(realm):
            return
        if not rest.startswith("/v1/secrets/"):
            self.send(404, {"type": "not_found"})
            return
        if not self.authorised():
            return
        parts = [urllib.parse.unquote(p) for p in rest[len("/v1/secrets/"):].split("/")]
        with LOCK:
            sec = SECRETS.get(parts[0])
            if sec is None or (len(parts) == 3 and parts[2] not in sec.get("grants", {})):
                self.problem(404, "not_found", "no such secret or grant")
                return
            if parts[0].startswith("protected_"):
                self.problem(403, "no_verb", "the caller's roles do not hold delete")
                return
            WRITES[parts[0]] = WRITES.get(parts[0], 0) + 1
            if len(parts) == 3:
                del sec["grants"][parts[2]]
            else:
                del SECRETS[parts[0]]
        self.send(204, b"", "text/plain")

    def do_PATCH(self):
        realm, rest = self.split(urllib.parse.urlparse(self.path).path)
        if self.refuse_consumers_write(realm):
            return
        if self.variables("PATCH", realm, rest):  # specs/018
            return
        if self.refuse_delegated_write(realm):
            return
        if not rest.startswith("/v1/secrets/"):
            self.send(404, {"type": "not_found"})
            return
        if not self.authorised():
            return
        name = urllib.parse.unquote(rest[len("/v1/secrets/"):])
        body = self.body()
        with LOCK:
            WRITES[name] = WRITES.get(name, 0) + 1
            sec = SECRETS.get(name)
            if sec is None:
                self.problem(404, "not_found", "no secret")
                return
            sec["comment"] = body["comment"]
            sec["version"] = int(sec.get("version", 7)) + 1
            self.send(200, descriptor(name, sec))

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        if url.path.startswith(self.CONSUMER_PATHS):
            self.consumer("POST")
            return
        realm, rest = self.split(url.path)
        if realm in MINT_REALMS and rest.startswith("/v1/secrets/") and rest.endswith("/mint"):
            self.mint_post(realm, rest)
            return
        if realm == "actmint" and rest == "/v1/secrets/sess_bk/mint":
            self.actmint_post(rest)
            return
        if realm in ACTING_REALMS and rest == "/v1/delegations":
            self.acting_post_grant()
            return
        if rest.startswith("/v1/secrets/") and self.refuse_delegated_write(realm):
            return
        form = self.form()
        if realm not in ISSUERS:
            self.send(404, {"type": "not_found"})
            return
        if rest == "/device":
            # as Keycloak with PKCE enforced (tresor specs/040): an S256 challenge is required, its verifier checked
            if form.get("code_challenge_method") != "S256" or not form.get("code_challenge"):
                self.send(400, {"error": "invalid_request",
                                "error_description": "Missing parameter: code_challenge_method"})
                return
            code = "dev-" + secrets.token_urlsafe(8)
            with LOCK:
                IDP_STATS["device_audience"] = form.get("audience", "")
                DEVICES[code] = 1  # one authorization_pending, then approved
                DEVICE_CHALLENGES[code] = form["code_challenge"]
            self.send(200, {
                "device_code": code, "user_code": "ABCD-EFGH",
                "verification_uri": self.base() + "/" + realm + "/activate", "interval": 1, "expires_in": 60,
            })
            return
        if rest == "/revoke":
            # RFC 7009: 200 whatever the token; a known refresh token is dead from here on
            with LOCK:
                if REFRESH.pop(form.get("token", ""), None) is not None:
                    IDP_STATS["revoked_tokens"] += 1
            self.send(200, b"", "text/plain")
            return
        if rest != "/token":
            self.send(404, {"error": "not_found"})
            return
        grant = form.get("grant_type")
        if grant == "urn:ietf:params:oauth:grant-type:token-exchange" and form.get("subject_token") == "node-token-slow":
            time.sleep(3)  # outside the lock: the fake keeps answering everyone else
        with LOCK:
            if grant == "authorization_code":
                entry = CODES.pop(form.get("code"), None)
                if not entry or entry[1] != form.get("redirect_uri"):
                    self.send(400, {"error": "invalid_grant", "error_description": "unknown code"})
                elif s256(form.get("code_verifier", "")) != entry[0]:
                    self.send(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
                else:
                    self.send(200, issue(entry[2], True))
            elif grant == "refresh_token":
                IDP_STATS["refresh"] += 1
                IDP_STATS["refresh_scope"] = form.get("scope", "")
                identity = REFRESH.get(form.get("refresh_token"))
                if FAIL_REFRESH[0] > 0:
                    FAIL_REFRESH[0] -= 1
                    self.send(503, {"error": "temporarily_unavailable", "error_description": "the IdP is down"})
                elif identity is None or realm == "idp-revoking":
                    self.send(400, {"error": "invalid_grant", "error_description": "refresh token revoked"})
                else:
                    self.send(200, issue(identity, False, renewed=True))  # no rotation: keep the old one
            elif grant == "client_credentials":
                IDP_STATS["cc_audience"] = form.get("audience", "")
                if not client_ok(form, self.base() + "/" + realm + "/token"):
                    self.send(401, {"error": "invalid_client", "error_description": "bad client credentials"})
                else:
                    self.send(200, issue(service_identity(form.get("client_id")), False))
            elif grant == "urn:ietf:params:oauth:grant-type:token-exchange":
                at = "urn:ietf:params:oauth:token-type:access_token"
                subject = form.get("subject_token")
                IDP_STATS["exchange_requests"] += 1
                IDP_STATS["exchange_audience"] = form.get("audience", "")  # specs/015: the node's pinned one
                if not client_ok(form, self.base() + "/" + realm + "/token"):
                    self.send(401, {"error": "invalid_client", "error_description": "bad client credentials"})
                elif form.get("audience") != "duckdb-secrets" or form.get("subject_token_type") != at:
                    self.send(400, {"error": "invalid_target", "error_description": "not an audience of this IdP"})
                elif subject not in NODE_TOKENS:
                    self.send(400, {"error": "invalid_grant",
                                    "error_description": "the subject token %s is not valid" % subject})
                elif subject == "node-token-norefresh" and form.get("requested_token_type", "").endswith("refresh_token"):
                    # an IdP that issues no refresh token by exchange (specs/010): the client asks again, plainly
                    self.send(400, {"error": "invalid_request", "error_description": "requested_token_type unsupported"})
                else:
                    STATS["exchanges"] += 1
                    aud = "payroll-api" if subject == "node-token-mallory" else "duckdb-secrets"
                    if form.get("requested_token_type", "").endswith("refresh_token"):
                        # Keycloak's shape: asked for, a refresh token beside the access token (specs/010)
                        STATS["refresh_asked"] += 1
                        self.send(200, dict(issue(NODE_TOKENS[subject], True, aud=aud),
                                            issued_token_type="urn:ietf:params:oauth:token-type:refresh_token"))
                    else:
                        self.send(200, dict(issue(NODE_TOKENS[subject], False, aud=aud), issued_token_type=at))
            elif grant == "urn:ietf:params:oauth:grant-type:device_code":
                code = form.get("device_code")
                verifier = form.get("code_verifier", "")
                if code not in DEVICES:
                    self.send(400, {"error": "access_denied"})
                elif base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode() \
                        != DEVICE_CHALLENGES.get(code):
                    self.send(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
                elif DEVICES[code] > 0:
                    DEVICES[code] -= 1
                    self.send(400, {"error": "authorization_pending"})
                else:
                    del DEVICES[code]
                    self.send(200, issue(PERSON, True))
            else:
                self.send(400, {"error": "unsupported_grant_type"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--tls-port-file")
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--web-dir")
    args = parser.parse_args()
    global WEB_DIR
    WEB_DIR = args.web_dir
    if args.tls_port_file:
        # the same handler over https (specs/030): its base URLs say https, so every endpoint it names does too
        tls = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls.scheme = "https"
        tls.handle_error = lambda request, address: None  # a refused certificate is what some tests mean to see
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.tls_cert, args.tls_key)
        # the handshake on the handler's thread, not the accept loop's: a client that refuses the certificate
        # must not hold the listener up
        tls.socket = context.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=tls.serve_forever, daemon=True).start()
        with open(args.tls_port_file, "w") as f:
            f.write(str(tls.server_address[1]))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(args.port_file, "w") as f:
        f.write(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()
