#!/usr/bin/env bash
# The reference server next to a real Keycloak (specs/003): start Keycloak with the test realm
# (server/docker-compose.yml), build and start ref-server, then run the conformance suite
# (test/sql/conformance/*) and the reference server's own tests (test/sql/reference_server/*) against
# the pair - a service login with client credentials, and a person's browser login played by
# test/keycloak/browser.py. Needs docker, and go unless TRESOR_SERVER_CMD is set.
#
#   scripts/ci/test_keycloak.sh [unittest binary]      # KEEP_KEYCLOAK=1 leaves Keycloak running
#
# Another duckdb-secrets/1 service under the same tests (tresor-server's CI):
#   TRESOR_SERVER_CMD     one simple command that is the server itself, in the foreground, instead of
#                         building ref-server - run as `exec`, so no `&&`, no `VAR=` prefix, no wrapper
#                         (`go run`, `docker run`): the pid checked and killed must be the server's. Its
#                         environment: TRESOR_TEST_SERVER_CONFIG (the config, on this run's ports),
#                         KEYCLOAK_PORT, TRESOR_SERVER_PORT, TRESOR_EXCHANGE_SECRET
#   TRESOR_SERVER_CONFIG  the config it is given (default server/testdata/keycloak/server.yaml); the
#                         literal 127.0.0.1:18480 and 127.0.0.1:18443 in it become this run's ports
#   TRESOR_SERVER_WAIT    seconds it may take to answer the discovery (default 10)
# What such a service must match:
# - plain http on 127.0.0.1:$TRESOR_SERVER_PORT (the tests ATTACH with INSECURE_HTTP true);
# - server.yaml's issuer, roles claim, admins (client:etl seeds secrets and grants), the actor
#   client:acl-node and the exchange client: test/sql/reference_server/* runs against it too, no skips;
# - the duckdb-acl part (run whenever an acl extension is found: TRESOR_ACL_EXTENSION, or a build with
#   TRESOR_TEST_ACL_DIR) reads request lines from its log as ref-server writes them (slog text):
#   `method=POST path=/v1/delegations status=201` and `method=DELETE path=/v1/delegations/<id> status=204`.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
unittest="${1:-$root/build/release/test/unittest}"
work="$(mktemp -d)"
kc_port="${KEYCLOAK_PORT:-18480}"
server_port="${TRESOR_SERVER_PORT:-18443}"
issuer="http://127.0.0.1:$kc_port/realms/tresor"
# a project of its own: `docker compose -p tresor-kc` is the developer's standing Keycloak, left alone
compose=(docker compose -p tresor-kc-test -f "$root/server/docker-compose.yml")

for port in "$kc_port" "$server_port"; do
	if curl -s -o /dev/null "http://127.0.0.1:$port/"; then
		echo "test_keycloak: 127.0.0.1:$port is taken - set KEYCLOAK_PORT / TRESOR_SERVER_PORT" >&2
		exit 1
	fi
done

cleanup() {
	[ -n "${server_pid:-}" ] && kill "$server_pid" 2>/dev/null || true
	[ -n "${echo_pid:-}" ] && kill "$echo_pid" 2>/dev/null || true
	[ -n "${device_pid:-}" ] && kill "$device_pid" 2>/dev/null || true
	[ "${KEEP_KEYCLOAK:-0}" = "1" ] || "${compose[@]}" down >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

echo "test_keycloak: starting Keycloak on 127.0.0.1:$kc_port"
KEYCLOAK_PORT="$kc_port" "${compose[@]}" up -d
for _ in $(seq 120); do curl -sf "$issuer/.well-known/openid-configuration" >/dev/null && break; sleep 2; done
curl -sf "$issuer/.well-known/openid-configuration" >/dev/null || {
	"${compose[@]}" logs --tail 50 >&2
	echo "test_keycloak: Keycloak did not come up" >&2
	exit 1
}

# the test config, on the ports of this run
sed -e "s/127.0.0.1:18480/127.0.0.1:$kc_port/g" -e "s/127.0.0.1:18443/127.0.0.1:$server_port/g" \
	-e "s|@ROOT@|$root|g" \
	"${TRESOR_SERVER_CONFIG:-$root/server/testdata/keycloak/server.yaml}" >"$work/server.yaml"
# the service's exchange client secret (specs/010): from the environment, as the config names it
if [ -n "${TRESOR_SERVER_CMD:-}" ]; then
	server_name="the service under test"
	echo "test_keycloak: starting $server_name"
	# exec: the pid is the server's own, for the checks and the cleanup
	TRESOR_TEST_SERVER_CONFIG="$work/server.yaml" KEYCLOAK_PORT="$kc_port" TRESOR_SERVER_PORT="$server_port" \
		TRESOR_EXCHANGE_SECRET=svc-secret bash -c "exec $TRESOR_SERVER_CMD" >"$work/server.log" 2>&1 &
else
	server_name="ref-server"
	echo "test_keycloak: building and starting ref-server"
	(cd "$root/server" && GOWORK=off go build -o "$work/ref-server" ./cmd/ref-server)
	TRESOR_EXCHANGE_SECRET=svc-secret "$work/ref-server" -config "$work/server.yaml" >"$work/server.log" 2>&1 &
fi
server_pid=$!
# a downstream http API that answers whom a bearer token was minted for (specs/010)
python3 "$root/test/keycloak/echo.py" --port-file "$work/echo.port" &
echo_pid=$!
for _ in $(seq 50); do [ -s "$work/echo.port" ] && break; sleep 0.1; done
export TRESOR_KC_ECHO="127.0.0.1:$(cat "$work/echo.port")"
for _ in $(seq $((${TRESOR_SERVER_WAIT:-10} * 5))); do
	curl -sf "http://127.0.0.1:$server_port/.well-known/duckdb-secrets" >/dev/null && break
	sleep 0.2
done
if ! kill -0 "$server_pid" 2>/dev/null || ! curl -sf "http://127.0.0.1:$server_port/.well-known/duckdb-secrets" >/dev/null; then
	cat "$work/server.log" >&2
	echo "test_keycloak: $server_name did not come up" >&2
	exit 1
fi

# a secret for the conformance suite to find, put through the protocol by the etl service itself
etl_token="$(curl -sf -d grant_type=client_credentials -d client_id=etl -d client_secret=etl-secret \
	"$issuer/protocol/openid-connect/token" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' ||
	true)"
[ -n "$etl_token" ] || {
	echo "test_keycloak: no token for the etl service - cannot seed the conformance secret" >&2
	exit 1
}
curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/conformance_lake" \
	-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' -H 'If-None-Match: *' \
	-d '{"type":"s3","provider":"config","scope":["s3://conformance-lake"],
	     "params":{"key_id":"AKIA-CONFORMANCE","secret":{"type":"VARCHAR","value":"s3cr3t"}},"redact_keys":["secret"]}' || {
	echo "test_keycloak: seeding the conformance secret failed" >&2
	exit 1
}
# creating is not using (specs/009): the etl service's role is granted use, as an admin grants it
curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/conformance_lake/grants/etl" \
	-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' \
	-d '{"principal":"role:etl","verbs":["use"]}' || {
	echo "test_keycloak: granting the conformance secret failed" >&2
	exit 1
}
# a token-for-the-caller secret (specs/010): an http secret for the echo API, minted per caller; the node's role
# and the analysts may use it. Put through the protocol: DuckDB's own CREATE SECRET knows no such provider
curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/kc_echo" \
	-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' -H 'If-None-Match: *' \
	-d '{"type":"http","provider":"token_exchange","scope":["http://'"$TRESOR_KC_ECHO"'"],
	     "params":{"audience":"echo-api"},"redact_keys":[]}' || {
	echo "test_keycloak: seeding the minted secret failed" >&2
	exit 1
}
for role in nodes analysts; do
	curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/kc_echo/grants/$role" \
		-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' \
		-d '{"principal":"role:'"$role"'","verbs":["use"]}' || {
		echo "test_keycloak: granting the minted secret failed" >&2
		exit 1
	}
done
# computed parameters (specs/048, 050): the reference server serves them, and v1.5 (another service under test says so
# itself, with TRESOR_CONFORMANCE_MINT=1 and TRESOR_CONFORMANCE_MINT_V15=1). The keys go first, as a secret of the
# services' own type tresor_unwrap_key (never listed, never material); then mssql_backup_key secrets that reference
# it: one certificate, two, one the etl service may not use, and SQL Server 2019/2022's four (v1.5)
[ -z "${TRESOR_SERVER_CMD:-}" ] && export TRESOR_CONFORMANCE_MINT=1 TRESOR_CONFORMANCE_MINT_V15=1
if [ "${TRESOR_CONFORMANCE_MINT:-0}" = "1" ]; then
	keys_secret=conformance_backup_keys
	mint_ref="${TRESOR_CONFORMANCE_MINT_REF:-mint+unwrap://key/$keys_secret}"
	python3 -I - "$root/test/data/mint" <<-'EOF' >"$work/$keys_secret.json"
		import glob, json, sys
		pems = [open(f).read() for f in sorted(glob.glob(f"{sys.argv[1]}/*.key.pem") + glob.glob(f"{sys.argv[1]}/v15/*.key.pem"))]
		print(json.dumps({"type": "tresor_unwrap_key", "provider": "config", "scope": [], "redact_keys": ["keys"],
		                  "params": {"keys": {"type": "VARCHAR[]", "value": pems}}}))
	EOF
	curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/$keys_secret" \
		-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' -H 'If-None-Match: *' \
		--data-binary "@$work/$keys_secret.json" || {
		echo "test_keycloak: seeding the key secret failed" >&2
		exit 1
	}
	rm -f "$work/$keys_secret.json"
	export TRESOR_CONFORMANCE_MINT_KEYS=$keys_secret
	backup_key() { # $1: the secret, $2: the role granted use (or none), $3...: certificates of test/data/mint
		local name="$1" role="$2"
		shift 2
		python3 -I - "$root/test/data/mint" "$mint_ref" "$@" <<-'EOF' >"$work/$name.json"
			import base64, hashlib, json, sys
			data, ref, certs = sys.argv[1], sys.argv[2], sys.argv[3:]
			ders = [open(f"{data}/{c}.cer", "rb").read() for c in certs]
			print(json.dumps({"type": "mssql_backup_key", "provider": "config", "scope": [], "redact_keys": [], "params": {
			    "certificates": {"type": "VARCHAR[]", "value": [base64.b64encode(d).decode() for d in ders]},
			    "thumbprints": {"type": "VARCHAR[]", "value": [hashlib.sha1(d).hexdigest().upper() for d in ders]},
			    "private_key": ref}}))
		EOF
		curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/$name" \
			-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' -H 'If-None-Match: *' \
			--data-binary "@$work/$name.json" || {
			echo "test_keycloak: seeding $name failed" >&2
			exit 1
		}
		[ "$role" = none ] || curl -sf -o /dev/null -X PUT "http://127.0.0.1:$server_port/v1/secrets/$name/grants/$role" \
			-H "Authorization: Bearer $etl_token" -H 'Content-Type: application/json' \
			-d '{"principal":"role:'"$role"'","verbs":["use"]}' || {
			echo "test_keycloak: granting $name failed" >&2
			exit 1
		}
	}
	backup_key conformance_backup_key etl sample_enc_cert
	backup_key conformance_backup_pair etl sample_enc_cert sample_tde_cert
	backup_key conformance_backup_nouse none sample_enc_cert
	if [ "${TRESOR_CONFORMANCE_MINT_V15:-0}" = "1" ]; then
		backup_key conformance_backup_v15 etl v15/2019__enc_cert v15/2019__tde_cert v15/2022__enc_cert v15/2022__tde_cert
		export TRESOR_CONFORMANCE_MINT_V15_SECRET=conformance_backup_v15 TRESOR_CONFORMANCE_MINT_V15_DIR="$root/test/data/mint/v15"
	fi
	export TRESOR_CONFORMANCE_MINT_SECRET=conformance_backup_key TRESOR_CONFORMANCE_MINT_PAIR=conformance_backup_pair
	export TRESOR_CONFORMANCE_MINT_NOUSE=conformance_backup_nouse
	# the vectors (hex): the wrapped key as the backup stores it, the PLAINTEXTKEYBLOB it unwraps to, the thumbprint;
	# the first the sample backup's key (sample_enc_cert), the second a TDE database's DEK (sample_tde_cert)
	vector() { # $1: the vector's name, $2: thumbprint | wrapped_hex_as_in_backup | plaintextkeyblob_hex
		python3 -I -c 'import json, sys; print(next(v[sys.argv[3]] for v in json.load(open(sys.argv[1])) if v["name"] == sys.argv[2]))' \
			"$root/test/data/mint/vectors.json" "$1" "$2"
	}
	TRESOR_CONFORMANCE_MINT_THUMBPRINT="$(vector enc_sample__backup_key__20 thumbprint)"
	TRESOR_CONFORMANCE_MINT_INPUT="$(vector enc_sample__backup_key__20 wrapped_hex_as_in_backup)"
	TRESOR_CONFORMANCE_MINT_VALUE="$(vector enc_sample__backup_key__20 plaintextkeyblob_hex)"
	TRESOR_CONFORMANCE_MINT_THUMBPRINT2="$(vector tde_sample__tde_dek__11460 thumbprint)"
	TRESOR_CONFORMANCE_MINT_INPUT2="$(vector tde_sample__tde_dek__11460 wrapped_hex_as_in_backup)"
	TRESOR_CONFORMANCE_MINT_VALUE2="$(vector tde_sample__tde_dek__11460 plaintextkeyblob_hex)"
	export TRESOR_CONFORMANCE_MINT_THUMBPRINT TRESOR_CONFORMANCE_MINT_INPUT TRESOR_CONFORMANCE_MINT_VALUE
	export TRESOR_CONFORMANCE_MINT_THUMBPRINT2 TRESOR_CONFORMANCE_MINT_INPUT2 TRESOR_CONFORMANCE_MINT_VALUE2
fi
export TRESOR_CONFORMANCE_SECRET=conformance_lake TRESOR_CONFORMANCE_SECRET_TYPE=s3
export TRESOR_CONFORMANCE_SECRET_PATH=s3://conformance-lake/x.parquet
export TRESOR_CONFORMANCE_SECRET_KEY=key_id TRESOR_CONFORMANCE_SECRET_VALUE=AKIA-CONFORMANCE

export TRESOR_CONFORMANCE_HOST=127.0.0.1:$server_port TRESOR_CONFORMANCE_INSECURE=true
export TRESOR_CONFORMANCE_ISSUER="$issuer" TRESOR_CONFORMANCE_CLIENT_ID=etl TRESOR_CONFORMANCE_CLIENT_SECRET=etl-secret
export TRESOR_CONFORMANCE_PERSON=1 TRESOR_KC_HOST=127.0.0.1:$server_port TRESOR_KC_ISSUER="$issuer"
# variables are optional (specs/018): the reference server holds them; another service under test says so itself
[ -z "${TRESOR_SERVER_CMD:-}" ] && export TRESOR_CONFORMANCE_VARIABLES=1
# generated parameters in the services' shared mint+ syntax (specs/029): the reference server has them (another
# service under test says so itself); the echo API, an audience Keycloak exchanges etl's token for, a claim of it
[ -z "${TRESOR_SERVER_CMD:-}" ] && export TRESOR_CONFORMANCE_GENERATORS=1
export TRESOR_CONFORMANCE_ECHO="$TRESOR_KC_ECHO" TRESOR_CONFORMANCE_EXCHANGE_AUDIENCE=echo-api
export TRESOR_CONFORMANCE_CLAIM=azp TRESOR_CONFORMANCE_CLAIM_VALUE=etl TRESOR_CONFORMANCE_EXCHANGE_USER=service-account-etl
export BROWSER="$root/test/keycloak/browser.py" TRESOR_KC_USER=alice TRESOR_KC_PASS=alice-pass
# a person's login is remembered in this instance's memory only (specs/012): the suite never touches the OS keychain
export TRESOR_KEYCHAIN=memory
cd "$root"
# a user's token as a duckdb-acl node receives it (specs/008): alice through the acl-door client, whose
# tokens are meant for acl-node only - the actor test exchanges it at Keycloak for one meant for the service.
# Fetched last, right before the tests: it lives Keycloak's default five minutes
TRESOR_KC_DOOR_TOKEN="$(curl -sf -d grant_type=password -d client_id=acl-door -d username=alice \
	-d password=alice-pass -d scope=openid "$issuer/protocol/openid-connect/token" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' || true)"
[ -n "$TRESOR_KC_DOOR_TOKEN" ] || {
	echo "test_keycloak: no token for alice through acl-door - cannot run the actor test" >&2
	exit 1
}
# ... and bob's, an admin: administration through the node (specs/009)
TRESOR_KC_DOOR_TOKEN_ADMIN="$(curl -sf -d grant_type=password -d client_id=acl-door -d username=bob \
	-d password=bob-pass -d scope=openid "$issuer/protocol/openid-connect/token" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' || true)"
[ -n "$TRESOR_KC_DOOR_TOKEN_ADMIN" ] || {
	echo "test_keycloak: no token for bob through acl-door - cannot run the actor test" >&2
	exit 1
}
# ... and a service's own, as an ETL job opens a session on the node (specs/065)
TRESOR_KC_DOOR_TOKEN_SERVICE="$(curl -sf -d grant_type=client_credentials -d client_id=acl-job \
	-d client_secret=job-secret "$issuer/protocol/openid-connect/token" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' || true)"
[ -n "$TRESOR_KC_DOOR_TOKEN_SERVICE" ] || {
	echo "test_keycloak: no token for the service acl-job - cannot run the actor test" >&2
	exit 1
}
export TRESOR_KC_DOOR_TOKEN TRESOR_KC_DOOR_TOKEN_ADMIN TRESOR_KC_DOOR_TOKEN_SERVICE

status=0
# the reference server's own tests first, so the conformance run's summary is the last one printed
# (scripts/ci/assert_ran.sh reads the last); both must pass
"$unittest" --skip-error-messages '' 'test/sql/reference_server/*' >"$work/reference.log" 2>&1 || status=1
if ! grep -q "All tests passed" "$work/reference.log" || grep -q "skipped" "$work/reference.log"; then
	cat "$work/reference.log" >&2
	status=1
else
	# not in the runner's summary format: assert_ran must only ever read the conformance run's line
	echo "test_keycloak: the reference server's tests passed"
fi
# with duckdb-acl itself (specs/008): TRESOR_ACL_EXTENSION names an acl.duckdb_extension built at this
# repository's duckdb commit - a real acl session's statements run as its user, through the grant
# (or the test build carries one: TRESOR_TEST_ACL_DIR, extension_config.cmake)
built_acl="$(dirname "$unittest")/../extension/acl/acl.duckdb_extension"
if [ -z "${TRESOR_ACL_EXTENSION:-}" ] && [ -f "$built_acl" ]; then
	TRESOR_ACL_EXTENSION="$built_acl"
fi
if [ -n "${TRESOR_ACL_EXTENSION:-}" ]; then
	cli="${TRESOR_CLI:-$(dirname "$unittest")/../duckdb}"
	door_token="$(curl -sf -d grant_type=password -d client_id=acl-door -d username=alice -d password=alice-pass \
		-d scope=openid "$issuer/protocol/openid-connect/token" |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
	admin_token="$(curl -sf -d grant_type=password -d client_id=acl-door -d username=bob -d password=bob-pass \
		-d scope=openid "$issuer/protocol/openid-connect/token" |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
	sed -e "s|@ACL_EXTENSION@|$TRESOR_ACL_EXTENSION|" \
		-e "s|@TRESOR_EXTENSION@|$(dirname "$unittest")/../extension/tresor/tresor.duckdb_extension|" \
		-e "s|@HOST@|127.0.0.1:$server_port|g" -e "s|@ISSUER@|$issuer|g" -e "s|@WORK@|$work|g" \
		-e "s|@TOKEN@|$door_token|" -e "s|@ADMIN_TOKEN@|$admin_token|" \
		"$root/test/acl/actor.sql" >"$work/acl.sql"
	logged="$(wc -l <"$work/server.log")" # the reference tests made and revoked grants too: only the new lines count
	# the stub linked into the test CLI must not mark acl's hooks: the real duckdb-acl is what must (ACLC 2)
	ACL_STUB_NO_MARK=1 "$cli" -no-agent -unsigned <"$work/acl.sql" >"$work/acl.log" 2>&1 || true
	[ -n "${TRESOR_ACL_DEBUG:-}" ] && sed -E -e 's/eyJ[A-Za-z0-9._-]*/<token>/g' -e 's/[0-9A-Fa-f]{32}/<handle>/g' \
		"$work/acl.log" >"$TRESOR_ACL_DEBUG"
	tail -n +"$((logged + 1))" "$work/server.log" >"$work/acl_server.log"
	[ -n "${TRESOR_ACL_DEBUG:-}" ] && cp "$work/acl_server.log" "$TRESOR_ACL_DEBUG.server"
	checks=(
		'^check:refused-before-acl 0$'
		'^check:acting true$'
		'^check:node [0-9a-f-]{36}\|NULL$'
		'^check:node-lake 1$'
		'^check:opened true$'
		'^check:session [0-9a-f-]{36}\|client:acl-node$'
		'^check:session-lake acl_lake$'
		'^check:session-door-lake acl_door_lake$'
		'^check:never-reached-tresor 0 of true$'
		'^check:closed true$'
		'^check:admin-made 1$'
		'^check:admin-granted role:analysts$'
		'^check:nonadmin-granted role:analysts$'
		'^check:nonadmin-made 0$'
		'^check:admin-closed true$'
		'^check:admin-dropped 0$'
	)
	acl_ok=1
	for check in "${checks[@]}"; do
		grep -Eq "$check" "$work/acl.log" || { echo "test_keycloak: acl: no line matching $check" >&2; acl_ok=0; }
	done
	# act_for_sessions() under a session: refused by duckdb-acl's never set, so no row came back
	if grep -q '^check:acl-never' "$work/acl.log"; then
		echo "test_keycloak: acl: act_for_sessions() ran under an acl session" >&2
		acl_ok=0
	fi
	grep -q 'method=POST path=/v1/delegations status=201' "$work/acl_server.log" || {
		echo "test_keycloak: acl: no grant was made" >&2
		acl_ok=0
	}
	grep -q 'method=DELETE path=/v1/delegations/.* status=204' "$work/acl_server.log" || {
		echo "test_keycloak: acl: no grant was revoked" >&2
		acl_ok=0
	}
	if [ "$acl_ok" = 1 ]; then
		echo "test_keycloak: with duckdb-acl, a session's statements were served, its lookups as the node, and its grant was revoked;" \
			"an admin managed secrets through the node, a user who is none could not;" \
			"act_for_sessions() under a session stopped by acl's never set"
	else
		# the checks and the errors only, and never a token (even a cut-off one) or a session handle: an error
		# may quote a statement with alice's token or the handle in it
		grep -E '^check:|Error' "$work/acl.log" |
			sed -E -e 's/eyJ[A-Za-z0-9._-]*/<token>/g' -e 's/[0-9A-Fa-f]{32}/<handle>/g' >&2 || true
		status=1
	fi
fi
# a person's login remembered in the OS keychain, across DuckDB processes (specs/012) - only where a store
# answers and the run asks for it (TRESOR_KC_KEYCHAIN=1; CI: gnome-keyring on the step's session bus)
if [ "${TRESOR_KC_KEYCHAIN:-0}" = "1" ]; then
	cli="${TRESOR_CLI:-$(dirname "$unittest")/../duckdb}"
	ext="$(dirname "$unittest")/../extension/tresor/tresor.duckdb_extension"
	attach="ATTACH 'tresor:127.0.0.1:$server_port' AS k (INSECURE_HTTP true, LOGIN 'browser', LOGIN_TIMEOUT 15)"
	person() { # $1: the browser, $2: what to run after the ATTACH; the OS store, whatever the suite's default
		printf "LOAD '%s';\n%s;\n%s\n" "$ext" "$attach" "$2" |
			TRESOR_KEYCHAIN=auto BROWSER="$1" "$cli" -no-agent -unsigned -list -noheader 2>&1 || true
	}
	kc_ok=1
	# 1. alice logs in through the browser: remembered
	person "$BROWSER" "SELECT 'kc:' || login FROM k.whoami();" | grep -q '^kc:browser$' ||
		{ echo "test_keycloak: keychain: the first login did not happen" >&2; kc_ok=0; }
	# 2. another process, and no browser at all ('false' would fail the login): the remembered login
	person false "SELECT 'kc:' || login || '|' || subject FROM k.whoami();" | grep -Eq '^kc:remembered\|[0-9a-f-]{36}$' ||
		{ echo "test_keycloak: keychain: a second process was not logged in by the remembered login" >&2; kc_ok=0; }
	# 3. logoff: removed, and revoked at Keycloak (RFC 7009)
	person false "SELECT 'kc:' || removed || '|' || revoked FROM tresor_logoff('k');" | grep -q '^kc:true|true$' ||
		{ echo "test_keycloak: keychain: tresor_logoff did not remove and revoke" >&2; kc_ok=0; }
	# 4. forgotten: without a browser there is no login any more
	if person false "SELECT 'kc:' || login FROM k.whoami();" | grep -q '^kc:'; then
		echo "test_keycloak: keychain: a login survived tresor_logoff" >&2
		kc_ok=0
	fi
	if [ "$kc_ok" = 1 ]; then
		echo "test_keycloak: keychain: a second process logged in without a browser; tresor_logoff removed and revoked it"
	else
		status=1
	fi
fi
# a person's device login (RFC 8628) at a Keycloak whose public client enforces PKCE (the test realm's duckdb client):
# the device request must carry a code_challenge, the poll its verifier (duckdb-ext-common spec 017). The person
# approves through test/keycloak/device.py with the code tresor printed.
cli="${TRESOR_CLI:-$(dirname "$unittest")/../duckdb}"
ext="$(dirname "$unittest")/../extension/tresor/tresor.duckdb_extension"
device_out="$work/device.out"
printf "LOAD '%s';\nATTACH 'tresor:127.0.0.1:%s' AS dv (INSECURE_HTTP true, LOGIN 'device', LOGIN_TIMEOUT 60);\nSELECT 'kc:' || login FROM dv.whoami();\n" \
	"$ext" "$server_port" | TRESOR_KEYCHAIN=memory "$cli" -no-agent -unsigned -list -noheader >"$device_out" 2>&1 &
device_pid=$!
for _ in $(seq 30); do
	grep -q "enter the code" "$device_out" && break
	kill -0 "$device_pid" 2>/dev/null || break # the ATTACH ended early: nothing to wait for
	sleep 1
done
# the link with the code (verification_uri_complete), as the person follows it; Keycloak's own form takes no code
# outside a browser session
device_uri="$(sed -nE 's/.*or open ([^ ]+).*/\1/p' "$device_out" | head -1)"
[ -n "$device_uri" ] || device_uri="$(sed -nE 's/.*visit ([^ ]+) and enter the code .*/\1/p' "$device_out" | head -1)"
device_code="$(sed -nE 's/.*enter the code ([A-Z0-9-]+).*/\1/p' "$device_out" | head -1)"
if [ -n "$device_uri" ] && [ -n "$device_code" ] && python3 "$root/test/keycloak/device.py" "$device_uri" "$device_code"; then
	wait "$device_pid" || true
	if grep -q '^kc:device$' "$device_out"; then
		echo "test_keycloak: a device login with PKCE (Keycloak enforcing it) logged the person in"
	else
		echo "test_keycloak: the device login was approved, but the ATTACH did not log in:" >&2
		grep -E 'Error|tresor:' "$device_out" >&2 || true
		status=1
	fi
else
	kill "$device_pid" 2>/dev/null || true
	wait "$device_pid" 2>/dev/null || true
	echo "test_keycloak: the device login did not start or was not approved:" >&2
	grep -E 'Error|tresor:' "$device_out" >&2 || true
	status=1
fi
# a node that proves itself with a key (specs/013): a key and certificate made for this run, registered on Keycloak's
# keynode client (client-jwt) through the admin API, then a login from a DuckDB process with PRIVATE_KEY_FILE
kc_admin="$(curl -sf -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin \
	"http://127.0.0.1:$kc_port/realms/master/protocol/openid-connect/token" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' || true)"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/keynode.pem" 2>/dev/null
chmod 600 "$work/keynode.pem"
openssl req -x509 -new -key "$work/keynode.pem" -subj /CN=keynode -days 1 -out "$work/keynode.crt" 2>/dev/null
cert="$(openssl x509 -in "$work/keynode.crt" -outform der | base64 | tr -d '\n')"
admin_api="http://127.0.0.1:$kc_port/admin/realms/tresor/clients"
keynode_uuid="$(curl -sf -H "Authorization: Bearer $kc_admin" "$admin_api?clientId=keynode" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])' || true)"
key_ok=0
if [ -n "$keynode_uuid" ] && curl -sf -o /dev/null -X PUT -H "Authorization: Bearer $kc_admin" \
	-H 'Content-Type: application/json' "$admin_api/$keynode_uuid" \
	-d '{"clientId":"keynode","clientAuthenticatorType":"client-jwt","attributes":{"jwt.credential.certificate":"'"$cert"'","use.jwks.url":"false"}}'; then
	cli="${TRESOR_CLI:-$(dirname "$unittest")/../duckdb}"
	printf "LOAD '%s';\nCREATE SECRET kn (TYPE tresor, SCOPE 'tresor:127.0.0.1:%s', FLOW 'client_credentials', CLIENT_ID 'keynode', ISSUER '%s', PRIVATE_KEY_FILE '%s');\nATTACH 'tresor:127.0.0.1:%s' AS kn (INSECURE_HTTP true, SECRET kn);\nSELECT 'key:' || login || '|' || subject FROM kn.whoami();\n" \
		"$(dirname "$unittest")/../extension/tresor/tresor.duckdb_extension" "$server_port" "$issuer" \
		"$work/keynode.pem" "$server_port" | "$cli" -no-agent -unsigned -list -noheader >"$work/key.log" 2>&1 || true
	grep -Eq '^key:private_key_jwt\|' "$work/key.log" && key_ok=1
fi
if [ "$key_ok" = 1 ]; then
	echo "test_keycloak: private_key_jwt: a node logged in to Keycloak with its key, no secret"
else
	sed -E 's/eyJ[A-Za-z0-9._-]*/<token>/g' "$work/key.log" 2>/dev/null >&2 || true
	echo "test_keycloak: private_key_jwt: the node's key login did not happen" >&2
	status=1
fi
"$unittest" --skip-error-messages '' 'test/sql/conformance/*' || status=1
if [ "$status" != 0 ]; then
	echo "--- $server_name log ---" >&2
	cat "$work/server.log" >&2
fi
exit "$status"
