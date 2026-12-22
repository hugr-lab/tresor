#include "tresor_login.hpp"
#include "tresor_actor.hpp"
#include "tresor_http.hpp"
#include "tresor_page_tokens.hpp"
#include "tresor_pending.hpp"
#include "tresor_remember.hpp"

#include <algorithm>

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/printer.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "yyjson.hpp"

#include <cctype>
#include <chrono>

// The attach's login (specs/002): the service's discovery names the identity provider; the login is
// directly with it (never through the service); the service's whoami proves the token is accepted.

namespace duckdb {
namespace tresor {

using namespace duckdb_yyjson; // NOLINT

namespace {

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

string Str(yyjson_val *obj, const char *key) {
	auto value = obj && yyjson_is_obj(obj) ? yyjson_obj_get(obj, key) : nullptr;
	return value && yyjson_is_str(value) ? yyjson_get_str(value) : "";
}

//! The strings of an array member; `present` tells an empty list from a missing one.
vector<string> StrList(yyjson_val *obj, const char *key, bool *present = nullptr) {
	vector<string> out;
	auto value = obj && yyjson_is_obj(obj) ? yyjson_obj_get(obj, key) : nullptr;
	if (present) {
		*present = value && yyjson_is_arr(value);
	}
	if (value && yyjson_is_arr(value)) {
		size_t idx, max;
		yyjson_val *item;
		yyjson_arr_foreach(value, idx, max, item) {
			if (yyjson_is_str(item)) {
				out.emplace_back(yyjson_get_str(item));
			}
		}
	}
	return out;
}

bool Contains(const vector<string> &list, const string &value) {
	return std::find(list.begin(), list.end(), value) != list.end();
}

string StripSlashes(string url) {
	while (!url.empty() && url.back() == '/') {
		url.pop_back();
	}
	return url;
}

//! The host part of host[:port][/base] (brackets of an IPv6 literal removed).
string HostName(const string &host) {
	auto authority = host.substr(0, host.find('/'));
	if (!authority.empty() && authority[0] == '[') {
		auto close = authority.find(']');
		return close == string::npos ? authority : authority.substr(1, close - 1);
	}
	return authority.substr(0, authority.find(':'));
}

//! The host of an absolute URL, for the loopback check of what discovery points at.
string UrlHost(const string &url) {
	auto scheme = url.find("://");
	return scheme == string::npos ? "" : HostName(url.substr(scheme + 3));
}

bool IsLoopbackName(const string &name) {
	return name == "127.0.0.1" || name == "::1" || StringUtil::CIEquals(name, "localhost");
}

//! An endpoint the discovery named: https, or http to loopback when the user explicitly allowed it.
void CheckTransport(const AttachRequest &request, const string &what, const string &url) {
	if (url.rfind("https://", 0) == 0) {
		return;
	}
	if (url.rfind("http://", 0) == 0 && request.insecure_http && IsLoopbackName(UrlHost(url))) {
		return;
	}
	throw InvalidInputException("tresor: the %s of %s is not https (%s) - refused", what, request.host, url);
}

struct Discovered {
	string api;
	unordered_map<string, bool> capabilities;
	struct Issuer {
		string issuer;
		string client_id;
		string audience;
		bool audience_parameter = false; // send `audience=` on the IdP's requests (Auth0; specs/013)
		vector<string> scopes;
		vector<string> human_flows; // when present (even empty), a client attempts no others (protocol)
		vector<string> service_flows;
		bool has_human_flows = false;
		bool has_service_flows = false;

		bool OffersHuman(const char *flow) const {
			return !has_human_flows || Contains(human_flows, flow);
		}
		bool OffersService(const char *flow) const {
			return !has_service_flows || Contains(service_flows, flow);
		}
	};
	vector<Issuer> issuers;
};

Discovered Discover(const AttachRequest &request, string &discovery_url) {
	discovery_url = (request.insecure_http ? "http://" : "https://") + request.host + "/.well-known/duckdb-secrets";
	auto response = oidc::HttpGet(discovery_url);
	if (!response.error.empty()) {
		throw IOException("tresor: discovery of %s failed: %s", request.host, response.error);
	}
	if (response.status != 200) {
		throw IOException("tresor: discovery of %s answered HTTP %d - is it a duckdb-secrets service?", request.host,
		                  response.status);
	}
	JsonDoc json(response.body);
	auto root = json.Root();
	if (!root || !yyjson_is_obj(root)) {
		throw IOException("tresor: the discovery document of %s is not a JSON object", request.host);
	}
	auto protocol = Str(root, "protocol");
	if (protocol != "duckdb-secrets/1") {
		throw InvalidInputException("tresor: %s speaks \"%s\", this client speaks duckdb-secrets/1", request.host,
		                            protocol);
	}
	Discovered out;
	out.api = StripSlashes(Str(root, "api"));
	auto capabilities = yyjson_obj_get(root, "capabilities");
	if (capabilities && yyjson_is_obj(capabilities)) {
		size_t cidx, cmax;
		yyjson_val *ckey, *cvalue;
		yyjson_obj_foreach(capabilities, cidx, cmax, ckey, cvalue) {
			out.capabilities[yyjson_get_str(ckey)] = yyjson_is_true(cvalue);
		}
	}
	if (out.api.empty()) {
		throw IOException("tresor: the discovery document of %s names no api", request.host);
	}
	CheckTransport(request, "api", out.api);
	auto issuers = yyjson_obj_get(root, "issuers");
	if (issuers && yyjson_is_arr(issuers)) {
		size_t idx, max;
		yyjson_val *item;
		yyjson_arr_foreach(issuers, idx, max, item) {
			Discovered::Issuer issuer;
			issuer.issuer = StripSlashes(Str(item, "issuer"));
			issuer.client_id = Str(item, "client_id");
			issuer.audience = Str(item, "audience");
			auto audience_parameter = yyjson_obj_get(item, "audience_parameter");
			issuer.audience_parameter = audience_parameter && yyjson_is_true(audience_parameter);
			issuer.scopes = StrList(item, "scopes");
			issuer.human_flows = StrList(item, "human_flows", &issuer.has_human_flows);
			issuer.service_flows = StrList(item, "service_flows", &issuer.has_service_flows);
			if (!issuer.issuer.empty()) {
				out.issuers.push_back(std::move(issuer));
			}
		}
	}
	if (out.issuers.empty()) {
		throw IOException("tresor: the discovery document of %s lists no issuers", request.host);
	}
	return out;
}

const Discovered::Issuer &ChooseIssuer(const AttachRequest &request, const Discovered &discovered,
                                       const string &asked) {
	if (!asked.empty()) {
		for (auto &issuer : discovered.issuers) {
			if (issuer.issuer == StripSlashes(asked)) {
				return issuer;
			}
		}
	} else if (discovered.issuers.size() == 1) {
		return discovered.issuers[0];
	}
	vector<string> listed;
	for (auto &issuer : discovered.issuers) {
		listed.push_back("'" + issuer.issuer + "'");
	}
	if (!asked.empty()) {
		throw InvalidInputException("tresor: %s does not accept the issuer '%s' - it lists %s", request.host, asked,
		                            StringUtil::Join(listed, ", "));
	}
	// several issuers and none named: which identity to log in with is the user's decision, not list order
	throw InvalidInputException("tresor: %s accepts several identity providers - name one with ISSUER: %s",
	                            request.host, StringUtil::Join(listed, ", "));
}

//! Does a secret's SCOPE cover the ATTACH path at a host boundary: the path itself, a path under it
//! ('/'), or - for a scope that names no port - the same host on any port (':'). A plain prefix would
//! let 'tresor:secrets.corp' cover 'tresor:secrets.corp.attacker.net' and hand it the credential.
//! Compared case-insensitively, like host names.
bool ScopeCovers(const string &scope_p, const string &path_p) {
	auto scope = StringUtil::Lower(StripSlashes(scope_p));
	auto path = StringUtil::Lower(path_p);
	if (!StringUtil::StartsWith(scope, "tresor:") || scope.size() <= 7 || !StringUtil::StartsWith(path, scope)) {
		return false;
	}
	if (path.size() == scope.size() || path[scope.size()] == '/') {
		return true;
	}
	if (path[scope.size()] != ':') {
		return false;
	}
	auto authority = scope.substr(7);
	if (authority.find('/') != string::npos) {
		return false;
	}
	auto bracket = authority.rfind(']');
	return authority.find(':', bracket == string::npos ? 0 : bracket) == string::npos;
}

unique_ptr<KeyValueSecret> AsTresorSecret(const BaseSecret &secret, const string &name) {
	auto key_value = dynamic_cast<const KeyValueSecret *>(&secret);
	if (secret.GetType() != Identifier("tresor") || !key_value) {
		throw InvalidInputException("tresor: the secret '%s' is of type %s, not tresor", name,
		                            secret.GetType().GetIdentifierName());
	}
	return make_uniq<KeyValueSecret>(*key_value);
}

//! The service's login, read from a `tresor` secret: the one ATTACH named, or the one whose SCOPE covers
//! the path most specifically. Null when there is none - a person logs in. Two secrets equally specific
//! are an error: which credential to present is not a guess.
unique_ptr<KeyValueSecret> FindServiceSecret(ClientContext &context, const AttachRequest &request) {
	auto &manager = SecretManager::Get(context);
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	if (!request.secret_name.empty()) {
		auto entry = manager.GetSecretByName(transaction, request.secret_name);
		if (!entry) {
			throw InvalidInputException("tresor: no secret named '%s'", request.secret_name);
		}
		return AsTresorSecret(*entry->secret, request.secret_name);
	}
	auto path = "tresor:" + request.host;
	optional_ptr<const BaseSecret> best;
	idx_t best_length = 0;
	bool tie = false;
	auto secrets = manager.AllSecrets(transaction);
	for (auto &entry : secrets) {
		if (entry.secret->GetType() != Identifier("tresor")) {
			continue;
		}
		// an unscoped secret covers nothing here (duckdb's own lookup would let it cover everything)
		for (auto &scope : entry.secret->GetScope()) {
			if (!ScopeCovers(scope, path)) {
				continue;
			}
			if (scope.size() > best_length) {
				best = entry.secret.get();
				best_length = scope.size();
				tie = false;
			} else if (scope.size() == best_length && best.get() != entry.secret.get()) {
				tie = true;
			}
		}
	}
	if (tie) {
		throw InvalidInputException("tresor: several tresor secrets cover '%s' equally - name one with SECRET", path);
	}
	return best ? AsTresorSecret(*best, best->GetName().GetIdentifierName()) : nullptr;
}

string SecretString(const KeyValueSecret &secret, const char *key) {
	auto value = secret.TryGetValue(Identifier(key));
	return value.IsNull() ? "" : value.ToString();
}

//! Which flow a person's login takes: what LOGIN asks, among what the IdP offers (auto: the browser where one can
//! open, else the device flow).
LoginFlow ChoosePersonFlow(const AttachRequest &request, const ServiceInfo &info, const Discovered::Issuer &issuer) {
	auto browser_possible = !info.endpoints.authorization_endpoint.empty() && issuer.OffersHuman("authorization_code");
	auto device_possible = !info.endpoints.device_authorization_endpoint.empty() && issuer.OffersHuman("device_code");
	switch (request.mode) {
	case LoginMode::BROWSER:
		if (!browser_possible) {
			throw InvalidInputException("tresor: the identity provider of %s offers no browser login", request.host);
		}
		return LoginFlow::BROWSER;
	case LoginMode::DEVICE:
		if (!device_possible) {
			throw InvalidInputException("tresor: the identity provider of %s offers no device login", request.host);
		}
		return LoginFlow::DEVICE;
	case LoginMode::AUTO:
		break;
	}
	if (browser_possible && (CanOpenBrowser() || !device_possible)) {
		return LoginFlow::BROWSER;
	}
	if (device_possible) {
		return LoginFlow::DEVICE;
	}
	throw InvalidInputException("tresor: the identity provider of %s offers neither a browser nor a device login for "
	                            "people - a service logs in with a tresor secret",
	                            request.host);
}

//! The chosen issuer's side of `info`: the issuer, its audience, its endpoints (by its own discovery), each checked.
void ResolveIssuer(const AttachRequest &request, const Discovered::Issuer &issuer, ServiceInfo &info) {
	CheckTransport(request, "issuer", issuer.issuer);
	info.issuer = issuer.issuer;
	info.audience = issuer.audience;
	info.audience_parameter = issuer.audience_parameter;
	info.endpoints = oidc::Discover(issuer.issuer);
	if (!info.endpoints.Ok()) {
		throw IOException("tresor: the identity provider %s of %s: %s", issuer.issuer, request.host,
		                  info.endpoints.error);
	}
	for (auto *endpoint : {&info.endpoints.token_endpoint, &info.endpoints.authorization_endpoint,
	                       &info.endpoints.device_authorization_endpoint, &info.endpoints.revocation_endpoint}) {
		if (!endpoint->empty()) {
			CheckTransport(request, "identity provider endpoint", *endpoint);
		}
	}
}

oidc::TokenSet PersonLogin(ClientContext &context, const AttachRequest &request, const ServiceInfo &info,
                           const Discovered::Issuer &issuer, LoginFlow &flow) {
#ifdef __EMSCRIPTEN__
	// a worker opens no window and listens on no port: in a browser the page logs in (specs/020)
	throw InvalidInputException("tresor: a new login to %s is needed - in a browser the page logs in with the identity "
	                            "provider and hands over its access token with tresor_web_token (or its login with "
	                            "tresor_web_login)",
	                            request.host);
#endif
	flow = ChoosePersonFlow(request, info, issuer);
	auto deadline = NowSeconds() + request.timeout_seconds;
	auto cancelled = [&context] {
		return context.IsInterrupted();
	};
	oidc::TokenSet tokens;
	// an IdP that picks the token's audience from a request parameter (Auth0) is asked for the service's, when the
	// discovery says so (specs/013)
	std::map<std::string, std::string> extra;
	if (info.audience_parameter && !info.audience.empty()) {
		extra["audience"] = info.audience;
	}
	if (flow == LoginFlow::BROWSER) {
		tokens = oidc::AuthorizationCodeLogin(
		    info.endpoints, info.client_id, info.scope,
		    [&](const std::string &url) {
			    Printer::Print(OutputStream::STREAM_STDERR, "tresor: log in to " + request.host +
			                                                    " in your browser - if it did not open, visit:\n  " +
			                                                    url);
			    OpenBrowser(url);
		    },
		    deadline, cancelled, extra);
	} else {
		auto begun = oidc::DeviceBegin(info.endpoints, info.client_id, info.scope, extra);
		if (!begun.Ok()) {
			throw IOException("tresor: the device login to %s could not start: %s", request.host, begun.error);
		}
		auto where = begun.verification_uri_complete.empty() ? begun.verification_uri : begun.verification_uri_complete;
		Printer::Print(OutputStream::STREAM_STDERR,
		               "tresor: to log in to " + request.host + ", visit " + begun.verification_uri +
		                   " and enter the code " + begun.user_code +
		                   (where == begun.verification_uri ? "" : "\n  or open " + where));
		auto device_deadline = MinValue<int64_t>(deadline, NowSeconds() + begun.expires_in);
		tokens = oidc::DevicePoll(info.endpoints, info.client_id, begun.device_code, begun.code_verifier,
		                          begun.interval, device_deadline, cancelled);
	}
	if (!tokens.Ok()) {
		if (tokens.error_code == "cancelled") {
			throw InterruptException();
		}
		throw InvalidInputException("tresor: the %s login to %s failed: %s", LoginFlowName(flow), request.host,
		                            tokens.error);
	}
	return tokens;
}

//! A remembered login (specs/012): the refresh token kept for this service's (issuer, public client, host),
//! refreshed for this service's scope. True with `tokens` set; false when there is none, or it is dead (then
//! forgotten), or the IdP would not mint for this scope - a login runs then. A transport failure is an error: no
//! browser opens for a passing outage.
bool RememberedLogin(ClientContext &context, const AttachRequest &request, const ServiceInfo &info,
                     oidc::TokenSet &tokens, string &started_from) {
	auto store = RememberedLogins::Get(*context.db);
	string why;
	if (!store->Usable(why)) {
		return false;
	}
	LoginKey key {info.issuer, info.client_id, info.host};
	while (!key.issuer.empty() && key.issuer.back() == '/') {
		key.issuer.pop_back();
	}
	// one refresh of this chain at a time here: another attachment may be rotating it
	lock_guard<mutex> chain(store->KeyLock(key));
	auto mode = store->Mode();
	string subject;
	string refresh;
	if (!store->Load(key, mode, subject, refresh)) {
		return false;
	}
	auto renewed = oidc::RefreshGrant(info.endpoints, info.client_id, "", refresh, info.scope);
	if (renewed.Ok()) {
		if (renewed.refresh_token.empty()) {
			renewed.refresh_token = refresh; // RFC 6749 §6: the IdP may keep the old one
		} else if (renewed.refresh_token != refresh) {
			store->Store(key, subject, renewed.refresh_token, mode); // rotated: the old one is dead already
		}
		Wipe(refresh);
		tokens = std::move(renewed);
		started_from = tokens.refresh_token; // what the store holds now, for Remember to compare against
		return true;
	}
#ifdef __EMSCRIPTEN__
	// duckdb-wasm's client drops a POST's error body: a dead token's invalid_grant arrives without its code. In a
	// browser every failure is the same to the page anyway - forget the token, and ask for a new login (specs/020)
	if (renewed.error_code.empty() && !IsSandboxRefusal(renewed.error)) {
		renewed.error_code = "invalid_grant";
	}
#endif
	if (renewed.error_code == "invalid_grant") {
		store->Remove(key, mode,
		              refresh); // dead: forgotten (unless another attachment stored a newer one), a login runs
		Wipe(refresh);
		return false;
	}
	Wipe(refresh);
	if (renewed.error_code.empty()) {
		throw IOException("tresor: the remembered login to %s could not be renewed: %s", request.host, renewed.error);
	}
	return false; // e.g. invalid_scope: a login runs
}

} // namespace

JsonDoc::JsonDoc(const string &body, yyjson_read_flag flags) {
	doc = yyjson_read(body.data(), body.size(), flags);
}

JsonDoc::~JsonDoc() {
	if (doc) {
		yyjson_doc_free(doc);
	}
}

yyjson_val *JsonDoc::Root() const {
	return doc ? yyjson_doc_get_root(doc) : nullptr;
}

bool IsLoopbackHost(const string &host) {
	return IsLoopbackName(HostName(host));
}

AttachRequest ParseAttach(const string &path, const unordered_map<string, Value> &options) {
	AttachRequest request;
	auto host = path;
	if (StringUtil::StartsWith(StringUtil::Lower(host), "tresor:")) {
		host = host.substr(7);
	}
	host = StripSlashes(host);
	if (host.empty()) {
		throw InvalidInputException("tresor: ATTACH needs the service - 'tresor:<host>[:port][/base]'");
	}
	if (host.find("://") != string::npos) {
		throw InvalidInputException("tresor: name the service without a scheme - 'tresor:<host>[:port][/base]', "
		                            "https is implied");
	}
	// nothing that could make a URL mean another host than the one the checks below looked at
	for (char c : host) {
		if (c == '@' || c == '?' || c == '#' || c == '\\' || std::isspace(static_cast<unsigned char>(c)) ||
		    static_cast<unsigned char>(c) < 0x20) {
			throw InvalidInputException("tresor: '%s' is not a service name - 'tresor:<host>[:port][/base]'", host);
		}
	}
	request.host = host;
	bool actor_option_given = false;
	for (auto &option : options) {
		auto key = StringUtil::Lower(option.first);
		auto &value = option.second;
		if (key == "login") {
			request.mode_given = true;
			auto mode = StringUtil::Lower(value.ToString());
			if (mode == "auto") {
				request.mode = LoginMode::AUTO;
			} else if (mode == "browser") {
				request.mode = LoginMode::BROWSER;
			} else if (mode == "device") {
				request.mode = LoginMode::DEVICE;
			} else {
				throw InvalidInputException("tresor: LOGIN is 'auto', 'browser' or 'device', not '%s'",
				                            value.ToString());
			}
		} else if (key == "issuer") {
			request.issuer = value.ToString();
		} else if (key == "secret") {
			request.secret_name = value.ToString();
		} else if (key == "insecure_http") {
			request.insecure_http = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "login_timeout") {
			request.timeout_seconds = BigIntValue::Get(value.DefaultCastAs(LogicalType::BIGINT));
			if (request.timeout_seconds <= 0) {
				throw InvalidInputException("tresor: LOGIN_TIMEOUT is a positive number of seconds");
			}
		} else if (key == "remember") {
			request.remember_given = true;
			request.remember = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "act_for_sessions") {
			request.act_for_sessions = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "exchange") {
			actor_option_given = true;
			request.exchange = ParseExchange(value.ToString());
		} else if (key == "exchange_scope") {
			actor_option_given = true;
			request.exchange_scope = value.ToString();
		} else if (key == "exchange_audience") {
			actor_option_given = true;
			request.exchange_audience = value.ToString();
		} else if (key == "session_grant_wait") {
			actor_option_given = true;
			request.grant_wait_seconds = ParseGrantWait(BigIntValue::Get(value.DefaultCastAs(LogicalType::BIGINT)));
		} else {
			throw InvalidInputException(
			    "tresor: unknown ATTACH option '%s' (known: LOGIN, ISSUER, SECRET, "
			    "INSECURE_HTTP, LOGIN_TIMEOUT, REMEMBER, ACT_FOR_SESSIONS, EXCHANGE, EXCHANGE_SCOPE, "
			    "EXCHANGE_AUDIENCE, SESSION_GRANT_WAIT)",
			    option.first);
		}
	}
	if (!request.act_for_sessions && actor_option_given) {
		throw InvalidInputException("tresor: EXCHANGE, EXCHANGE_SCOPE, EXCHANGE_AUDIENCE and SESSION_GRANT_WAIT "
		                            "configure ACT_FOR_SESSIONS - set it too");
	}
	if (request.act_for_sessions && request.mode_given) {
		throw InvalidInputException("tresor: ACT_FOR_SESSIONS is for a node's service login (SECRET of flow "
		                            "client_credentials), not a person's LOGIN");
	}
	CheckExchange(request.exchange, request.exchange_scope, request.exchange_audience);
	if (request.mode_given && !request.secret_name.empty()) {
		throw InvalidInputException("tresor: LOGIN is how a person logs in and SECRET how a service does - not both");
	}
	if (request.insecure_http && !IsLoopbackHost(request.host)) {
		throw InvalidInputException("tresor: INSECURE_HTTP is for a service on this machine only (127.0.0.1, ::1, "
		                            "localhost), not '%s'",
		                            request.host);
	}
	return request;
}

string DescribeProblem(int status, const string &body) {
	JsonDoc json(body);
	auto root = json.Root();
	auto type = Str(root, "type");
	auto detail = Str(root, "detail");
	if (detail.empty()) {
		detail = Str(root, "title");
	}
	string out = "HTTP " + std::to_string(status);
	if (!type.empty()) {
		out += " " + type;
	}
	if (!detail.empty()) {
		// the service's words, bounded: a service is responsible for keeping values out of them (the
		// reference server does), the client for not letting a long echo run on
		out += ": " + (detail.size() > 200 ? detail.substr(0, 200) + "..." : detail);
	}
	return out;
}

JwtClaims ReadJwtClaims(const string &token) {
	JwtClaims out;
	auto first = token.find('.');
	auto second = first == string::npos ? string::npos : token.find('.', first + 1);
	if (second == string::npos) {
		return out;
	}
	// base64url, no padding
	string payload;
	uint32_t buffer = 0;
	int bits = 0;
	for (auto c : token.substr(first + 1, second - first - 1)) {
		int value;
		if (c >= 'A' && c <= 'Z') {
			value = c - 'A';
		} else if (c >= 'a' && c <= 'z') {
			value = c - 'a' + 26;
		} else if (c >= '0' && c <= '9') {
			value = c - '0' + 52;
		} else if (c == '-' || c == '+') {
			value = 62;
		} else if (c == '_' || c == '/') {
			value = 63;
		} else if (c == '=') {
			break;
		} else {
			return out;
		}
		buffer = (buffer << 6) | uint32_t(value);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			payload.push_back(char((buffer >> bits) & 0xff));
		}
	}
	JsonDoc doc(payload);
	std::fill(payload.begin(), payload.end(), '\0');
	auto root = doc.Root();
	if (!root || !yyjson_is_obj(root)) {
		return out;
	}
	out.is_jwt = true;
	auto aud = yyjson_obj_get(root, "aud");
	if (aud && yyjson_is_str(aud)) {
		out.audiences.emplace_back(yyjson_get_str(aud));
	} else if (aud && yyjson_is_arr(aud)) {
		out.audiences = StrList(root, "aud");
	}
	out.issuer = Str(root, "iss");
	out.subject = Str(root, "sub");
	auto exp = yyjson_obj_get(root, "exp");
	if (exp && yyjson_is_num(exp)) {
		// clamped: a double past int64's range is undefined to cast (and "never expires" on some platforms)
		auto seconds = yyjson_get_num(exp);
		out.expires_at = seconds >= 9.2e18 ? int64_t(9200000000000000000LL) : seconds <= 0 ? 0 : int64_t(seconds);
	}
	return out;
}

vector<string> JwtAudiences(const string &token, bool &is_jwt) {
	auto claims = ReadJwtClaims(token);
	is_jwt = claims.is_jwt;
	return claims.audiences;
}

ExchangeKind ParseExchange(const string &value) {
	auto name = StringUtil::Lower(value);
	for (auto kind : {ExchangeKind::TOKEN_EXCHANGE, ExchangeKind::ON_BEHALF_OF, ExchangeKind::NONE}) {
		if (name == ExchangeKindName(kind)) {
			return kind;
		}
	}
	throw InvalidInputException("tresor: EXCHANGE is 'token_exchange', 'on_behalf_of' or 'none', not '%s'", value);
}

void CheckExchange(ExchangeKind exchange, const string &scope, const string &audience) {
	if (exchange == ExchangeKind::ON_BEHALF_OF && scope.empty()) {
		throw InvalidInputException("tresor: EXCHANGE 'on_behalf_of' needs EXCHANGE_SCOPE (the service's "
		                            "api://.../.default)");
	}
	if (exchange == ExchangeKind::NONE && audience.empty()) {
		throw InvalidInputException("tresor: EXCHANGE 'none' sends sessions' tokens to the service as they are - it "
		                            "needs EXCHANGE_AUDIENCE, the audience whose tokens may leave this node");
	}
	if (exchange == ExchangeKind::NONE && !scope.empty()) {
		throw InvalidInputException("tresor: EXCHANGE 'none' exchanges nothing - it takes no EXCHANGE_SCOPE");
	}
}

int64_t ParseGrantWait(int64_t seconds) {
	if (seconds < 0 || seconds > 600) {
		throw InvalidInputException("tresor: SESSION_GRANT_WAIT is 0 to 600 seconds");
	}
	return seconds;
}

PersonLoginStatus StartPersonLogin(ClientContext &context, const AttachRequest &request, const string &prompt,
                                   bool remember) {
#ifdef __EMSCRIPTEN__
	throw InvalidInputException("tresor_login: in a browser the page logs in, and hands over its access token with "
	                            "tresor_web_token (or its login with tresor_web_login)");
#endif
	auto client = HttpClientFor(context);
	HttpScope http(client);
	ServiceInfo info;
	info.host = request.host;
	info.insecure_http = request.insecure_http;
	auto discovered = Discover(request, info.discovery);
	auto &issuer = ChooseIssuer(request, discovered, request.issuer);
	ResolveIssuer(request, issuer, info);
	info.client_id = issuer.client_id;
	if (info.client_id.empty()) {
		throw IOException("tresor: %s names no client_id for people to log in with", request.host);
	}
	info.scope = StringUtil::Join(issuer.scopes, " ");
	PersonLoginStatus out;
	out.key = LoginKey {StripSlashes(info.issuer), info.client_id, request.host};

	auto store = RememberedLogins::Get(*context.db);
	string why;
	auto mode = store->Mode();
	bool storable = remember && store->Usable(why);
	auto registry = PendingLogins::Get(*context.db);
	auto interrupted = [&context] {
		return context.IsInterrupted();
	};
	auto report = [&](PendingLogin &login) {
		lock_guard<mutex> guard(login.lock);
		out.flow = login.flow;
		out.url = login.url;
		out.user_code = login.user_code;
		out.expires_at = login.expires_at;
		switch (login.state) {
		case PendingLogin::State::STARTING:
		case PendingLogin::State::PENDING:
			out.status = "pending";
			break;
		case PendingLogin::State::DONE:
			out.status = "done";
			break;
		case PendingLogin::State::FAILED:
			out.status = "failed: " + login.error;
			break;
		}
	};
	// a login for the key already: its status (another call's options do not change it - tresor_logoff ends it)
	auto status_of = [&](const shared_ptr<PendingLogin> &existing) {
		existing->WaitBeyond(PendingLogin::State::STARTING, NowSeconds() + 30, interrupted);
		report(*existing);
		bool kept;
		{
			lock_guard<mutex> guard(existing->lock);
			kept = existing->keep_tokens && existing->state == PendingLogin::State::DONE && !existing->consumed;
		}
		// a failure is told once; a login that reached the store is the store's now - only kept tokens wait here
		if (out.status != "pending" && !kept) {
			registry->Remove(existing);
		}
		return out;
	};
	if (auto existing = registry->Find(out.key)) {
		return status_of(existing);
	}
	if (storable) {
		lock_guard<mutex> chain(store->KeyLock(out.key));
		string subject;
		string refresh;
		if (store->Load(out.key, mode, subject, refresh)) {
			std::fill(refresh.begin(), refresh.end(), '\0');
			out.status = "done"; // already logged in: tresor_logoff first, to log in as someone else
			return out;
		}
	}

	auto flow = ChoosePersonFlow(request, info, issuer);
	std::map<std::string, std::string> extra;
	if (info.audience_parameter && !info.audience.empty()) {
		extra["audience"] = info.audience;
	}
	if (!prompt.empty() && flow == LoginFlow::BROWSER) {
		extra["prompt"] = prompt;
	}
	auto login = make_shared_ptr<PendingLogin>();
	login->key = out.key;
	login->service = request.host;
	login->flow = LoginFlowName(flow);
	login->keep_tokens = !storable;
	login->remember = remember;
	// registered before anything starts: two calls at once start one login, the other reports it
	if (auto existing = registry->FindOrAdd(login)) {
		return status_of(existing);
	}
	auto deadline = NowSeconds() + request.timeout_seconds;
	auto host = request.host;
	weak_ptr<RememberedLogins> weak_store = store;
	std::function<oidc::TokenSet()> run;
	try {
		if (flow == LoginFlow::DEVICE) {
			// the device's half here: its code is what the person needs, and what this call answers
			auto begun = oidc::DeviceBegin(info.endpoints, info.client_id, info.scope, extra);
			if (!begun.Ok()) {
				throw IOException("tresor: the device login to %s could not start: %s", host, begun.error);
			}
			{
				lock_guard<mutex> guard(login->lock);
				login->url =
				    begun.verification_uri_complete.empty() ? begun.verification_uri : begun.verification_uri_complete;
				login->user_code = begun.user_code;
				login->expires_at = MinValue<int64_t>(deadline, NowSeconds() + begun.expires_in);
				if (login->state == PendingLogin::State::STARTING) {
					login->state = PendingLogin::State::PENDING;
				}
			}
			login->changed.notify_all();
			Printer::Print(OutputStream::STREAM_STDERR, "tresor: to log in to " + host + ", visit " +
			                                                begun.verification_uri + " and enter the code " +
			                                                begun.user_code);
			auto endpoints = info.endpoints;
			auto client_id = info.client_id;
			auto device_code = begun.device_code;
			auto interval = begun.interval;
			auto verifier = begun.code_verifier; // PKCE, where the issuer advertises it (duckdb-ext-common spec 017)
			auto until = MinValue<int64_t>(deadline, NowSeconds() + begun.expires_in);
			auto raw = login.get();
			run = [endpoints, client_id, device_code, interval, until, raw, verifier]() {
				return oidc::DevicePoll(endpoints, client_id, device_code, verifier, interval, until,
				                        [raw] { return raw->cancelled.load(); });
			};
		} else {
			auto endpoints = info.endpoints;
			auto client_id = info.client_id;
			auto scope = info.scope;
			auto raw = login.get();
			run = [endpoints, client_id, scope, extra, deadline, raw, host]() {
				return oidc::AuthorizationCodeLogin(
				    endpoints, client_id, scope,
				    [raw, host, deadline](const std::string &url) {
					    {
						    lock_guard<mutex> guard(raw->lock);
						    raw->url = url;
						    raw->expires_at = deadline;
						    if (raw->state == PendingLogin::State::STARTING) {
							    raw->state = PendingLogin::State::PENDING;
						    }
					    }
					    raw->changed.notify_all();
					    Printer::Print(OutputStream::STREAM_STDERR,
					                   "tresor: log in to " + host +
					                       " in your browser - if it did not open, visit:\n  " + url);
					    OpenBrowser(url);
				    },
				    deadline, [raw] { return raw->cancelled.load(); }, extra);
			};
		}
		{
			lock_guard<mutex> guard(login->lock);
			if (login->cancelled || login->state == PendingLogin::State::FAILED) {
				// a logoff cancelled it while it was set up: it never starts (no browser opens)
				run = nullptr;
			}
		}
		auto shared = login;
		std::thread thread;
		if (run) {
			thread = std::thread([shared, run, client, weak_store, mode]() {
				HttpScope thread_http(client);
				auto tokens = run();
				{
					lock_guard<mutex> guard(shared->lock);
					if (shared->state == PendingLogin::State::FAILED) {
						// a logoff ended it meanwhile: whatever arrived is not kept
					} else if (!tokens.Ok()) {
						shared->state = PendingLogin::State::FAILED;
						shared->error = tokens.error_code == "cancelled" ? "cancelled" : tokens.error;
					} else {
						auto store = weak_store.lock();
						if (!shared->keep_tokens && store && !tokens.refresh_token.empty()) {
							// remembered as an ATTACH's login is, under a placeholder subject until a whoami names the
							// person
							lock_guard<mutex> chain(store->KeyLock(shared->key));
							store->Store(shared->key, BACKGROUND_LOGIN_SUBJECT, tokens.refresh_token, mode);
						} else {
							shared->keep_tokens = true; // no store, or no refresh token: for the next ATTACH only
							shared->tokens = tokens;
						}
						shared->state = PendingLogin::State::DONE;
					}
					std::fill(tokens.refresh_token.begin(), tokens.refresh_token.end(), '\0');
					std::fill(tokens.access_token.begin(), tokens.access_token.end(), '\0');
				}
				shared->changed.notify_all();
			});
		}
		std::thread orphan;
		{
			lock_guard<mutex> guard(login->lock);
			if (login->cancelled) {
				orphan = std::move(thread); // stopped (or cancelled) while it was set up: nobody else would join it
			} else {
				login->thread = std::move(thread);
			}
		}
		if (orphan.joinable()) {
			orphan.join(); // the flow sees the flag within a second
		}
	} catch (std::exception &ex) {
		// it never started: told by this call's error, and forgotten
		{
			lock_guard<mutex> guard(login->lock);
			login->state = PendingLogin::State::FAILED;
			login->error = ex.what();
		}
		login->changed.notify_all();
		registry->Remove(login);
		throw;
	}
	// what the person needs is known once the browser's receiver listens (the device's code is known already). A
	// failure is reported here, and kept for the ATTACH (or the next call) waiting for this login to say it too
	login->WaitBeyond(PendingLogin::State::STARTING, NowSeconds() + 30, interrupted);
	report(*login);
	return out;
}

string WhoamiSubject(const string &body) {
	JsonDoc doc(body);
	auto root = doc.Root();
	// the principal as the protocol spells one (`subject:<issuer>|<sub>`), as the audit's `user` is: whoami answers
	// the bare `sub` and its issuer. A subject that already names its kind is kept: tests' fake service answers
	// `client:<id>` for its services, which a conforming service never does
	auto subject = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "subject") : nullptr;
	auto issuer = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "issuer") : nullptr;
	if (!subject || !yyjson_is_str(subject)) {
		return string();
	}
	string sub = yyjson_get_str(subject);
	bool named = StringUtil::StartsWith(sub, "subject:") || StringUtil::StartsWith(sub, "client:");
	if (!named && issuer && yyjson_is_str(issuer) && yyjson_get_len(issuer) > 0) {
		sub = "subject:" + string(yyjson_get_str(issuer)) + "|" + sub;
	}
	return sub;
}

LoginKey HandOverLogin(ClientContext &context, const AttachRequest &request, const string &refresh_token) {
	auto store = RememberedLogins::Get(*context.db);
	if (store->Mode() != KeychainMode::MEMORY) {
		// a page's login lives as long as its tab: never in the OS store, never past this instance
		throw InvalidInputException("tresor_web_login keeps a login in this instance's memory only: SET "
		                            "tresor_keychain = 'memory'");
	}
	if (refresh_token.empty()) {
		throw InvalidInputException("tresor_web_login: no refresh token - a login without one ends with its access "
		                            "token; ask the identity provider for offline_access");
	}
	HttpScope http(HttpClientFor(context));
	string discovery;
	auto discovered = Discover(request, discovery);
	auto &issuer = ChooseIssuer(request, discovered, request.issuer);
	CheckTransport(request, "issuer", issuer.issuer);
	if (issuer.client_id.empty()) {
		throw IOException("tresor: %s names no client_id for people to log in with", request.host);
	}
	LoginKey key {StripSlashes(issuer.issuer), issuer.client_id, request.host};
	lock_guard<mutex> chain(store->KeyLock(key));
	// whose it is is learnt at the ATTACH's whoami, which stores it again under that subject
	store->Store(key, HANDED_OVER_SUBJECT, refresh_token, KeychainMode::MEMORY);
	if (store->Mode() != KeychainMode::MEMORY) {
		// tresor_keychain changed while discovery ran: nothing was kept, and the call must not say otherwise
		throw InvalidInputException("tresor_web_login: tresor_keychain changed meanwhile - nothing was kept");
	}
	return key;
}

//! The page's token for this service and issuer (specs/043), into `tokens`.
static bool FindPageToken(ClientContext &context, const ServiceInfo &info, oidc::TokenSet &tokens) {
	PageToken held;
	if (!PageTokens::Get(*context.db)->Find(StripSlashes(info.issuer), info.host, held)) {
		return false;
	}
	if (held.expires_at != 0 && held.expires_at <= NowSeconds()) {
		// one the page let run out: not attached on (natively the person logs in; in wasm the page is asked for one)
		std::fill(held.token.begin(), held.token.end(), '\0');
		return false;
	}
	tokens.access_token = std::move(held.token);
	tokens.expires_at = held.expires_at;
	return true;
}

PageTokenHandOver HandOverPageToken(ClientContext &context, const AttachRequest &request, const string &access_token) {
	if (access_token.empty()) {
		throw InvalidInputException("tresor_web_token: no access token");
	}
	HttpScope http(HttpClientFor(context));
	string discovery;
	auto discovered = Discover(request, discovery);
	auto &issuer = ChooseIssuer(request, discovered, request.issuer);
	CheckTransport(request, "issuer", issuer.issuer);
	// an IdP token goes only to its audience: a JWT that says it is for another audience, or from another issuer,
	// is refused here - before it is kept, so no ATTACH ever sends it (an opaque token is the page's word alone)
	auto claims = ReadJwtClaims(access_token);
	if (claims.is_jwt) {
		if (!claims.issuer.empty() && StripSlashes(claims.issuer) != StripSlashes(issuer.issuer)) {
			throw InvalidInputException("tresor_web_token: the token is from another identity provider than %s's "
			                            "issuer %s - it is not sent there",
			                            request.host, issuer.issuer);
		}
		if (!issuer.audience.empty() && !Contains(claims.audiences, issuer.audience)) {
			throw InvalidInputException("tresor_web_token: the token is not for %s's audience '%s' - it is not sent "
			                            "there (the page asks its identity provider for a token with that audience)",
			                            request.host, issuer.audience);
		}
		if (claims.expires_at != 0 && claims.expires_at <= NowSeconds()) {
			throw InvalidInputException("tresor_web_token: the token has expired - the page hands over a fresh one");
		}
	}
	PageTokenHandOver out;
	out.issuer = StripSlashes(issuer.issuer);
	out.service = request.host;
	out.expires_at = claims.expires_at;
	PageTokens::Get(*context.db)->Set(out.issuer, out.service, PageToken {access_token, claims.expires_at});
	return out;
}

shared_ptr<TresorSession> Login(ClientContext &context, const AttachRequest &request) {
	// every request of the login - discovery, the IdP's flows, the first whoami - on the client the setting names
	auto client = HttpClientFor(context);
	HttpScope http(client);
	ServiceInfo info;
	info.host = request.host;
	info.insecure_http = request.insecure_http;
	auto discovered = Discover(request, info.discovery);
	info.api = discovered.api;
	info.capabilities = discovered.capabilities;

	// a LOGIN given is a person asking to log in as themselves: no secret is looked up for them
	auto service_secret = request.mode_given ? nullptr : FindServiceSecret(context, request);
	auto secret_flow = service_secret ? StringUtil::Lower(SecretString(*service_secret, "flow")) : string();
	if (request.act_for_sessions && secret_flow != "client_credentials" && secret_flow != "federated" &&
	    !(request.exchange == ExchangeKind::NONE && secret_flow == "managed_identity")) {
		// refused before any login: a headless node must not sit in a browser or device flow first; and a managed
		// identity is no client at the IdP, so it has nothing to exchange a session's token as (specs/013) -
		// only EXCHANGE 'none' asks for no exchange (specs/063)
		throw InvalidInputException(
		    secret_flow == "managed_identity"
		        ? "tresor: ACT_FOR_SESSIONS needs a client at the identity provider to exchange tokens as - a "
		          "managed identity is none (use FLOW 'federated' with ASSERTION_SOURCE 'azure_managed_identity', "
		          "or 'client_credentials' with a key; or EXCHANGE 'none', where the service takes the node's tokens)"
		        : "tresor: ACT_FOR_SESSIONS needs a service login - a SECRET of flow client_credentials or federated");
	}
	if (service_secret && request.remember_given && request.remember) {
		throw InvalidInputException("tresor: REMEMBER is for a person's login - a service logs in again from its "
		                            "secret, and nothing of it is kept");
	}
	// a person's login is remembered in the OS keychain (specs/012), unless asked not to
	bool remember = !service_secret && request.remember;
	std::function<oidc::TokenSet(LoginFlow &)> interactive; // a person's login, for a remembered one refused
	string started_from; // the stored token a remembered login began with (specs/012); empty for a fresh login
	LoginFlow flow;
	oidc::TokenSet tokens;
	ServiceCredential credential;
	if (service_secret && secret_flow == "token") {
		flow = LoginFlow::TOKEN;
		credential.token_file = SecretString(*service_secret, "token_file");
		credential.spiffe_id = SecretString(*service_secret, "spiffe_id");
		if (credential.token_file.empty()) {
			// a token already held: no identity provider is involved, the service alone judges it
			if (!credential.spiffe_id.empty()) {
				// CREATE SECRET refuses it; a persistent secret read back is not validated again
				throw InvalidInputException("tresor: the tresor secret names SPIFFE_ID without TOKEN_FILE");
			}
			tokens.access_token = SecretString(*service_secret, "token");
		} else {
			// the service's token in a file (specs/047): a JWT is for one of the issuers the service lists - the one
			// its iss names - and carries that issuer's audience; read again before it expires and after a 401
			if (!SecretString(*service_secret, "token").empty()) {
				throw InvalidInputException("tresor: the tresor secret names both TOKEN and TOKEN_FILE");
			}
			credential.kind = ServiceCredential::Kind::TOKEN_FILE;
			credential.CheckAccess(context);
			string token;
			string why;
			if (!ReadCredentialFile(credential.token_file, false, true, token, why)) {
				throw InvalidInputException("tresor: the token login to %s failed: %s", request.host, why);
			}
			// read once: the issuer is chosen from the token that is checked and sent
			auto claims = ReadJwtClaims(token);
			if (claims.is_jwt) {
				auto named = claims.issuer.empty() ? request.issuer : claims.issuer;
				if (!claims.issuer.empty() && !request.issuer.empty() &&
				    StripSlashes(claims.issuer) != StripSlashes(request.issuer)) {
					Wipe(token);
					throw InvalidInputException("tresor: ISSUER '%s' is not the issuer of the token in %s",
					                            request.issuer, credential.token_file);
				}
				const Discovered::Issuer *chosen;
				try {
					chosen = &ChooseIssuer(request, discovered, named);
				} catch (...) {
					Wipe(token);
					throw;
				}
				auto &issuer = *chosen;
				if (issuer.audience.empty()) {
					Wipe(token);
					throw InvalidInputException("tresor: %s names no audience for the issuer %s - the token in %s is "
					                            "not sent",
					                            request.host, issuer.issuer, credential.token_file);
				}
				credential.token_issuer = StripSlashes(issuer.issuer);
				credential.token_audience = issuer.audience;
				info.issuer = credential.token_issuer;
				info.audience = issuer.audience;
			}
			tokens = credential.CheckToken(std::move(token));
			if (!tokens.Ok()) {
				throw InvalidInputException("tresor: the token login to %s failed: %s", request.host, tokens.error);
			}
		}
	} else {
		auto asked_issuer = request.issuer;
		if (service_secret) {
			// the credential is bound to the IdP the secret names (required at CREATE SECRET): the
			// service's discovery never decides where a client secret is sent
			auto bound = SecretString(*service_secret, "issuer");
			if (!asked_issuer.empty() && StripSlashes(asked_issuer) != StripSlashes(bound)) {
				throw InvalidInputException("tresor: ISSUER '%s' is not the issuer the secret is bound to ('%s')",
				                            asked_issuer, bound);
			}
			asked_issuer = bound;
		}
		auto &issuer = ChooseIssuer(request, discovered, asked_issuer);
		ResolveIssuer(request, issuer, info);
		if (service_secret) {
			// how the service proves itself (specs/013): what the secret names - a secret, or paths
			credential.client_id = SecretString(*service_secret, "client_id");
			const char *listed;
			if (secret_flow == "managed_identity") {
				flow = LoginFlow::MANAGED_IDENTITY;
				credential.kind = ServiceCredential::Kind::MANAGED_IDENTITY;
				credential.audience = SecretString(*service_secret, "audience");
				listed = "managed_identity";
				// the platform mints for what the secret names; the service must be that audience, never pick one
				if (credential.audience != info.audience) {
					throw InvalidInputException("tresor: %s names the audience '%s', but the managed identity's secret "
					                            "is for '%s' - its token is not sent to another audience",
					                            request.host, info.audience, credential.audience);
				}
			} else if (secret_flow == "federated") {
				flow = LoginFlow::FEDERATED;
				credential.assertion_file = SecretString(*service_secret, "assertion_file");
				credential.assertion_audience = SecretString(*service_secret, "assertion_audience");
				auto source = StringUtil::Lower(SecretString(*service_secret, "assertion_source"));
				// a JWT-SVID to Keycloak's SPIFFE authentication (specs/046) - the default for a SPIFFE source (the
				// only one jwt-spiffe goes with); jwt-bearer (the core's default) for an IdP that federates SPIRE
				auto type = StringUtil::Lower(SecretString(*service_secret, "assertion_type"));
				if (source == "spiffe" && type != "jwt-bearer") {
					credential.assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
				}
				if (source == "spiffe") {
					// the SVID's aud: the issuer by default, as Keycloak requires it
					credential.kind = ServiceCredential::Kind::SPIFFE;
					credential.spiffe_id = SecretString(*service_secret, "spiffe_id");
					if (credential.assertion_audience.empty()) {
						credential.assertion_audience = info.issuer;
					}
				} else if (!credential.assertion_file.empty()) {
					credential.kind = ServiceCredential::Kind::ASSERTION_FILE;
				} else if (source == "azure_managed_identity") {
					// the platform's identity as the app registration's federated credential (specs/015)
					credential.kind = ServiceCredential::Kind::AZURE_MANAGED_IDENTITY_ASSERTION;
					credential.identity_client_id = SecretString(*service_secret, "identity_client_id");
					if (credential.assertion_audience.empty()) {
						credential.assertion_audience = "api://AzureADTokenExchange";
					}
				} else {
					credential.kind = ServiceCredential::Kind::GITHUB_ACTIONS;
				}
				listed = "federated";
			} else {
				flow = LoginFlow::CLIENT_CREDENTIALS;
				credential.private_key_file = SecretString(*service_secret, "private_key_file");
				if (credential.private_key_file.empty()) {
					credential.kind = ServiceCredential::Kind::SECRET;
					credential.client_secret = SecretString(*service_secret, "client_secret");
					listed = "client_credentials";
				} else {
					credential.kind = ServiceCredential::Kind::PRIVATE_KEY;
					credential.key_id = SecretString(*service_secret, "key_id");
					credential.certificate_file = SecretString(*service_secret, "certificate_file");
					listed = "private_key_jwt";
				}
			}
			credential.CheckAccess(context);
			if (!issuer.OffersService(listed)) {
				throw InvalidInputException("tresor: %s does not accept %s logins", request.host, listed);
			}
			info.client_id = credential.client_id;
			info.scope = SecretString(*service_secret, "oauth_scope");
			if (info.scope.empty()) {
				vector<string> scopes;
				for (auto &scope : issuer.scopes) {
					if (scope != "openid" && scope != "offline_access") { // no use to a client-credentials grant
						scopes.push_back(scope);
					}
				}
				info.scope = StringUtil::Join(scopes, " ");
			}
			std::map<std::string, std::string> extra;
			if (info.audience_parameter && !info.audience.empty()) {
				extra["audience"] = info.audience;
			}
			tokens = credential.Mint(info.endpoints, info.scope, extra);
			if (!tokens.Ok()) {
				throw InvalidInputException("tresor: the %s login to %s failed: %s", LoginFlowName(flow), request.host,
				                            tokens.error);
			}
		} else if (!request.mode_given && FindPageToken(context, info, tokens)) {
			// the page's login (specs/043): its access token, handed over - no login of tresor's own, nothing
			// remembered, and the page's refresh chain never touched
			flow = LoginFlow::PAGE;
			remember = false;
		} else {
			info.client_id = issuer.client_id;
			if (info.client_id.empty()) {
				throw IOException("tresor: %s names no client_id for people to log in with", request.host);
			}
			info.scope = StringUtil::Join(issuer.scopes, " ");
			auto chosen = &issuer;
			interactive = [&context, &request, &info, chosen](LoginFlow &person_flow) {
				return PersonLogin(context, request, info, *chosen, person_flow);
			};
			// a login tresor_login started for this service (specs/025): wait for it, then take what it left - the
			// tokens it kept for this ATTACH, or the remembered login below
			bool taken = false;
			LoginKey pending_key {StripSlashes(info.issuer), info.client_id, request.host};
			auto registry = PendingLogins::Get(*context.db);
			if (auto pending = registry->Find(pending_key)) {
				auto deadline = NowSeconds() + request.timeout_seconds;
				auto interrupted = [&context] {
					return context.IsInterrupted();
				};
				pending->WaitBeyond(PendingLogin::State::STARTING, deadline, interrupted);
				auto state = pending->WaitBeyond(PendingLogin::State::PENDING, deadline, interrupted);
				if (context.IsInterrupted()) {
					throw InterruptException();
				}
				string failed;
				{
					lock_guard<mutex> guard(pending->lock);
					if (state == PendingLogin::State::DONE && pending->keep_tokens && !pending->consumed &&
					    (!pending->tokens.access_token.empty() || !pending->tokens.refresh_token.empty())) {
						// kept for one ATTACH: this one (another ATTACH at once logs in by itself)
						tokens = std::move(pending->tokens);
						pending->tokens = oidc::TokenSet();
						pending->consumed = true;
						flow = pending->flow == "device" ? LoginFlow::DEVICE : LoginFlow::BROWSER;
						taken = true;
						// remember := false: not remembered by this ATTACH either
						remember = remember && pending->remember;
					} else if (state == PendingLogin::State::FAILED && !pending->ended_by_logoff) {
						// (one a logoff ended is no reason to fail this ATTACH: it logs in by itself)
						failed = pending->error;
					}
				}
				if (state == PendingLogin::State::PENDING || state == PendingLogin::State::STARTING) {
					throw InvalidInputException("tresor: the login to %s that tresor_login started did not complete "
					                            "within LOGIN_TIMEOUT",
					                            request.host);
				}
				registry->Remove(pending); // used: done, kept, or failed - this one, never a newer login
				if (!failed.empty()) {
					throw InvalidInputException("tresor: the login to %s that tresor_login started failed: %s",
					                            request.host, failed);
				}
			}
			if (taken) {
				// a fresh login: remembered below, when REMEMBER holds
			} else if (remember && RememberedLogin(context, request, info, tokens, started_from)) {
				flow = LoginFlow::REMEMBERED;
				// does it reach this service? One plain whoami, no renew-and-retry: a service that refuses it
				// (another audience, a scope the IdP would not widen) gets the person's login instead, and that
				// is the one remembered from now on. An outage is an error, as a login's would be.
				auto probe = oidc::HttpSend(
				    "GET", info.api + "/v1/whoami",
				    {{"Authorization", "Bearer " + tokens.access_token}, {"Accept", "application/json"}}, "", "", 30);
				if (!probe.error.empty()) {
					throw IOException("tresor: %s did not answer: %s", request.host, probe.error);
				}
				if (probe.status == 401) {
					Wipe(tokens.access_token);
					Wipe(tokens.refresh_token);
					Wipe(started_from); // a fresh login: it replaces the entry
					tokens = interactive(flow);
				}
			} else {
				tokens = interactive(flow);
			}
		}
	}

	auto session = make_shared_ptr<TresorSession>(std::move(info), flow, std::move(tokens), std::move(credential));
	session->SetHttpClient(client); // and every one after, renewals included
	if (flow == LoginFlow::PAGE) {
		session->UsePageTokens(PageTokens::Get(*context.db)); // the page's next token, read at every call
	}
	// the login is proven only when the service accepts it: fail closed at ATTACH, not at first use
	auto whoami = session->Call("GET", "/v1/whoami");
	if (whoami.status != 200) {
		session->Close();
		throw InvalidInputException("tresor: %s refused the login: %s", request.host,
		                            DescribeProblem(whoami.status, whoami.body));
	}
	auto subject = WhoamiSubject(whoami.body);
	if (!subject.empty()) {
		session->SetSubject(std::move(subject));
	}
	if (remember) {
		// the service accepted it: this login is remembered for the next ATTACH of this service (specs/012) - what
		// the session holds now, and its rotations from here on
		auto store = RememberedLogins::Get(*context.db);
		string why;
		if (store->Usable(why)) {
			session->Remember(store, started_from);
		}
	}
	Wipe(started_from);
	return session;
}

} // namespace tresor
} // namespace duckdb
