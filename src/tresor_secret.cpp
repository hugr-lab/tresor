#include "tresor_extension.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "tresor_storage.hpp"

// The `tresor` secret type (specs/002): how a SERVICE logs in to a secrets service. Found by the ATTACH
// path through its SCOPE ('tresor:<host>'), or named by ATTACH ... (SECRET name). People need no secret.

namespace duckdb {

namespace {

//! Which parameters each flow takes (specs/002, 013): a flow refuses the others' parameters, so a secret never
//! carries a credential it does not use. ISSUER binds the credential to its identity provider: the service's
//! discovery never decides where a service's credential is sent.
struct FlowRule {
	vector<string> required;
	vector<vector<string>> one_of; // exactly one of each group
	vector<string> optional;
};

const FlowRule &RuleOf(const string &flow) {
	static const FlowRule client_credentials {{"client_id", "issuer"},
	                                          {{"client_secret", "private_key_file"}},
	                                          {"oauth_scope", "key_id", "certificate_file"}};
	// ASSERTION_FILE or ASSERTION_SOURCE - both only for 'spiffe' (a JWT-SVID's file): checked below
	static const FlowRule federated {{"client_id", "issuer"},
	                                 {},
	                                 {"assertion_file", "assertion_source", "oauth_scope", "assertion_audience",
	                                  "identity_client_id", "assertion_type", "spiffe_id"}};
	static const FlowRule managed_identity {{"issuer", "audience"}, {}, {"client_id"}};
	// a token held, or its file (specs/047) - SPIFFE_ID when the file holds a JWT-SVID: checked below
	static const FlowRule token {{}, {{"token", "token_file"}}, {"spiffe_id"}};
	if (flow == "client_credentials") {
		return client_credentials;
	}
	if (flow == "federated") {
		return federated;
	}
	if (flow == "managed_identity") {
		return managed_identity;
	}
	if (flow == "token") {
		return token;
	}
	throw InvalidInputException("tresor secret: FLOW is 'client_credentials', 'federated', 'managed_identity' or "
	                            "'token', not '%s'",
	                            flow);
}

unique_ptr<BaseSecret> CreateTresorSecret(ClientContext &context, CreateSecretInput &input) {
	auto flow_entry = input.options.find("flow");
	if (flow_entry == input.options.end()) {
		throw InvalidInputException("tresor secret: FLOW is required ('client_credentials', 'federated', "
		                            "'managed_identity' or 'token')");
	}
	auto flow = StringUtil::Lower(flow_entry->second.ToString());
	auto &rule = RuleOf(flow);
	auto given = [&](const string &name) {
		auto entry = input.options.find(name);
		return entry != input.options.end() && !entry->second.IsNull() && !entry->second.ToString().empty();
	};
	auto value = [&](const string &name) {
		return given(name) ? input.options.find(name)->second.ToString() : string();
	};
	for (auto &name : rule.required) {
		if (!given(name)) {
			throw InvalidInputException("tresor secret: FLOW '%s' needs %s", flow, StringUtil::Upper(name));
		}
	}
	for (auto &group : rule.one_of) {
		idx_t count = 0;
		for (auto &name : group) {
			count += given(name) ? 1 : 0;
		}
		if (count != 1) {
			throw InvalidInputException("tresor secret: FLOW '%s' needs exactly one of %s", flow,
			                            StringUtil::Upper(StringUtil::Join(group, ", ")));
		}
	}
	for (auto &option : input.options) {
		auto key = StringUtil::Lower(option.first);
		auto listed = [&](const vector<string> &names) {
			return std::find(names.begin(), names.end(), key) != names.end();
		};
		bool known = key == "flow" || listed(rule.required) || listed(rule.optional);
		for (auto &group : rule.one_of) {
			known = known || listed(group);
		}
		if (!known) {
			throw InvalidInputException("tresor secret: FLOW '%s' does not take %s", flow,
			                            StringUtil::Upper(option.first));
		}
	}
	// a key's companions come with the key only; GitHub's token needs the audience the federation expects
	if ((given("key_id") || given("certificate_file")) && !given("private_key_file")) {
		throw InvalidInputException("tresor secret: KEY_ID and CERTIFICATE_FILE go with PRIVATE_KEY_FILE");
	}
	auto source = StringUtil::Lower(value("assertion_source"));
	if (flow == "federated") {
		if (!given("assertion_file") && !given("assertion_source")) {
			throw InvalidInputException("tresor secret: FLOW 'federated' needs ASSERTION_FILE or ASSERTION_SOURCE");
		}
		if (source == "spiffe" && !given("assertion_file")) {
			throw InvalidInputException("tresor secret: ASSERTION_SOURCE 'spiffe' needs ASSERTION_FILE (the JWT-SVID "
			                            "spiffe-helper writes)");
		}
		// the workload the SVID must be: without it any SVID in the file would be sent, whoever's it is
		if (source == "spiffe" && !given("spiffe_id")) {
			throw InvalidInputException("tresor secret: ASSERTION_SOURCE 'spiffe' needs SPIFFE_ID (the workload the "
			                            "JWT-SVID must be, spiffe://<trust domain>/...)");
		}
		if (source != "spiffe" && given("assertion_file") && given("assertion_source")) {
			throw InvalidInputException("tresor secret: FLOW 'federated' takes ASSERTION_FILE or ASSERTION_SOURCE, "
			                            "both only for ASSERTION_SOURCE 'spiffe'");
		}
	}
	if (given("spiffe_id")) {
		if (flow == "token" && !given("token_file")) {
			throw InvalidInputException("tresor secret: SPIFFE_ID goes with TOKEN_FILE (a JWT-SVID's file)");
		}
		if (flow != "token" && source != "spiffe") {
			throw InvalidInputException("tresor secret: SPIFFE_ID goes with ASSERTION_SOURCE 'spiffe'");
		}
		if (!StringUtil::StartsWith(value("spiffe_id"), "spiffe://") || value("spiffe_id").size() <= 9) {
			throw InvalidInputException(
			    "tresor secret: SPIFFE_ID '%s' is not a SPIFFE ID (spiffe://<trust domain>/...)", value("spiffe_id"));
		}
	}
	if (given("identity_client_id") && source != "azure_managed_identity") {
		throw InvalidInputException("tresor secret: IDENTITY_CLIENT_ID goes with ASSERTION_SOURCE "
		                            "'azure_managed_identity'");
	}
	if (given("assertion_source")) {
		if (source != "github_actions" && source != "azure_managed_identity" && source != "spiffe") {
			throw InvalidInputException(
			    "tresor secret: ASSERTION_SOURCE is 'github_actions', 'azure_managed_identity' or 'spiffe', not '%s'",
			    value("assertion_source"));
		}
		if (source == "github_actions" && !given("assertion_audience")) {
			throw InvalidInputException("tresor secret: ASSERTION_SOURCE 'github_actions' needs ASSERTION_AUDIENCE "
			                            "(what the identity provider's federation expects, e.g. "
			                            "api://AzureADTokenExchange)");
		}
	} else if (given("assertion_audience")) {
		throw InvalidInputException("tresor secret: ASSERTION_AUDIENCE goes with ASSERTION_SOURCE");
	}
	// how the assertion is presented (specs/046): Keycloak's SPIFFE authentication takes a JWT-SVID as jwt-spiffe
	if (given("assertion_type")) {
		auto type = StringUtil::Lower(value("assertion_type"));
		if (type != "jwt-bearer" && type != "jwt-spiffe") {
			throw InvalidInputException("tresor secret: ASSERTION_TYPE is 'jwt-bearer' or 'jwt-spiffe', not '%s'",
			                            value("assertion_type"));
		}
		// a JWT-SVID is sent only checked (its sub, aud, exp): so only with the source that checks it
		if (type == "jwt-spiffe" && source != "spiffe") {
			throw InvalidInputException(
			    "tresor secret: ASSERTION_TYPE 'jwt-spiffe' goes with ASSERTION_SOURCE 'spiffe' (a JWT-SVID, checked "
			    "before it is sent)");
		}
	}

	// a SCOPE is the service this credential is for: without one duckdb's lookup would offer it to every
	// ATTACH 'tresor:...', and a scope not in the ATTACH path's shape would match none
	auto scope = input.scope;
	if (scope.empty()) {
		throw InvalidInputException("tresor secret: SCOPE is required - the service it logs in to, "
		                            "'tresor:<host>[:port][/base]'");
	}
	for (auto &entry : scope) {
		if (!StringUtil::StartsWith(StringUtil::Lower(entry), "tresor:") || entry.size() <= 7) {
			throw InvalidInputException("tresor secret: SCOPE '%s' is not a service - 'tresor:<host>[:port][/base]'",
			                            entry);
		}
	}
	auto secret = make_uniq<KeyValueSecret>(scope, input.type, input.provider, input.name);
	for (auto &option : input.options) {
		// a NULL option is not given (as validated above): stored, it would read as the string 'NULL'
		if (option.second.IsNull()) {
			continue;
		}
		auto key = StringUtil::Lower(option.first);
		secret->secret_map[Identifier(key)] = key == "flow" ? Value(flow) : Value(option.second.ToString());
	}
	secret->redact_keys = {Identifier("client_secret"), Identifier("token")};
	return std::move(secret);
}

//! The tresor provider of s3 / r2 / gcs (specs/006): httpfs's REFRESH auto re-creates a dynamic service
//! secret through it, IN the service's storage, with the options of its refresh_info. It fetches fresh
//! material from the service; its StoreSecret is a refresh, not a write.
unique_ptr<BaseSecret> CreateTresorProvided(ClientContext &context, CreateSecretInput &input) {
	auto option = [&](const char *name) {
		auto entry = input.options.find(name);
		if (entry == input.options.end() || entry->second.IsNull()) {
			throw InvalidInputException("tresor provider: %s is required", StringUtil::Upper(name));
		}
		return entry->second.ToString();
	};
	auto service = option("tresor_service");
	auto name = option("tresor_secret");
	// the secret is created under its own name (httpfs's refresh passes it): TRESOR_SECRET names the same
	if (!StringUtil::CIEquals(input.name.GetIdentifierName(), name)) {
		throw InvalidInputException("tresor provider: the secret is %s, but TRESOR_SECRET names %s",
		                            input.name.GetIdentifierName(), name);
	}
	// service material stays in the service's own storage: never memory, never a file on disk
	if (!StringUtil::CIEquals(input.storage_type.GetIdentifierName(), service)) {
		throw InvalidInputException("tresor provider: a secret of the service %s is created only IN %s", service,
		                            service);
	}
	auto storage = tresor::FindStorage(context, service);
	if (!storage) {
		throw InvalidInputException("tresor provider: %s is not an attached tresor service", service);
	}
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto fresh = storage->RefreshMaterial(name, &transaction);
	if (!StringUtil::CIEquals(fresh->GetType().GetIdentifierName(), input.type.GetIdentifierName())) {
		throw InvalidInputException("tresor provider: the secret %s of %s is of type %s, not %s", name, service,
		                            fresh->GetType().GetIdentifierName(), input.type.GetIdentifierName());
	}
	auto key_value = dynamic_cast<const KeyValueSecret *>(fresh.get());
	if (!key_value) {
		throw InternalException("tresor provider: service material is not a key-value secret");
	}
	return make_uniq<KeyValueSecret>(*key_value);
}

//! A service's own key secret (specs/050): `CREATE PERSISTENT SECRET k IN corp (TYPE tresor_unwrap_key, KEYS
//! '<PEM...>')`. Only IN an attached tresor service - never DuckDB's memory or local file, which would keep the keys.
unique_ptr<BaseSecret> CreateUnwrapKey(ClientContext &context, CreateSecretInput &input) {
	auto storage = input.storage_type.GetIdentifierName();
	if (storage.empty() || !tresor::FindStorage(context, storage)) {
		throw InvalidInputException("tresor_unwrap_key: a key secret is created only IN an attached tresor service "
		                            "(CREATE PERSISTENT SECRET ... IN <service>)");
	}
	// KEYS is the keys' text: one PEM private key, or several one after another (a bundle). A VARCHAR, so that DuckDB's
	// cast never fails on it: a failed cast would quote the key in its error. A list arrives as its text, "[...]",
	// refused here without it.
	auto keys = input.options.find("keys");
	if (keys == input.options.end() || keys->second.IsNull() || StringValue::Get(keys->second).empty()) {
		throw InvalidInputException("tresor_unwrap_key: KEYS is required: the PEM private key, or several one after "
		                            "another");
	}
	auto text = StringValue::Get(keys->second);
	// leading whitespace or a byte order mark, as a heredoc or a file gives it
	auto start = text.find_first_not_of(" \t\r\n");
	if (StringUtil::StartsWith(text, "\xEF\xBB\xBF")) {
		start = text.find_first_not_of(" \t\r\n", 3);
	}
	text = start == string::npos ? string() : text.substr(start);
	if (text.empty()) {
		throw InvalidInputException("tresor_unwrap_key: KEYS is required: the PEM private key, or several one after "
		                            "another");
	}
	auto base64 = [](char c) {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
	};
	if (!StringUtil::StartsWith(text, "-----BEGIN") && !base64(text[0])) {
		throw InvalidInputException("tresor_unwrap_key: KEYS is the PEM text itself - several keys one after another "
		                            "in one string, not a list");
	}
	auto secret = make_uniq<KeyValueSecret>(input.scope, input.type, input.provider, input.name);
	secret->secret_map[Identifier("keys")] = Value(text);
	secret->redact_keys = {"keys"};
	return std::move(secret);
}

} // namespace

void RegisterTresorSecret(ExtensionLoader &loader) {
	SecretType type;
	type.name = Identifier("tresor");
	type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	type.default_provider = "config";
	type.extension = "tresor";
	loader.RegisterSecretType(type);

	CreateSecretFunction function;
	function.secret_type = "tresor";
	function.provider = Identifier("config");
	function.function = CreateTresorSecret;
	for (auto name : {"flow", "client_id", "client_secret", "token", "token_file", "oauth_scope", "issuer",
	                  "private_key_file", "key_id", "certificate_file", "assertion_file", "assertion_source",
	                  "assertion_audience", "identity_client_id", "assertion_type", "spiffe_id", "audience"}) {
		function.named_parameters[name] = LogicalType::VARCHAR;
	}
	loader.RegisterFunction(function);

	// specs/050: the service's own key secret, written through tresor and never served back
	SecretType unwrap_key;
	unwrap_key.name = Identifier("tresor_unwrap_key");
	unwrap_key.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	unwrap_key.default_provider = "config";
	unwrap_key.extension = "tresor";
	loader.RegisterSecretType(unwrap_key);
	CreateSecretFunction unwrap_key_function;
	unwrap_key_function.secret_type = "tresor_unwrap_key";
	unwrap_key_function.provider = Identifier("config");
	unwrap_key_function.function = CreateUnwrapKey;
	unwrap_key_function.named_parameters["keys"] = LogicalType::VARCHAR;
	loader.RegisterFunction(unwrap_key_function);

	// the S3-family types are httpfs's: duckdb checks a type at CREATE, not here, so httpfs may load later
	for (auto type : {"s3", "r2", "gcs", "aws"}) { // httpfs's S3SecretConfig::SecretTypes()
		CreateSecretFunction provided;
		provided.secret_type = type;
		provided.provider = Identifier("tresor");
		provided.function = CreateTresorProvided;
		provided.named_parameters["tresor_service"] = LogicalType::VARCHAR;
		provided.named_parameters["tresor_secret"] = LogicalType::VARCHAR;
		loader.RegisterFunction(provided);
	}
}

} // namespace duckdb
