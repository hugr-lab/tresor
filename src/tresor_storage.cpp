#include "tresor_storage.hpp"
#include "tresor_events.hpp"
#include "tresor_login.hpp"

#include "acl_connection.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/serializer/binary_serializer.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <chrono>

// The service's secrets in DuckDB's secret lookup (specs/004): descriptors listed without material and
// cached briefly, scopes matched locally by duckdb's own rule, material fetched only for the secret a
// lookup picks and kept in memory for a bounded time. Nothing here writes or logs material.

namespace duckdb {
namespace tresor {

using namespace duckdb_yyjson; // NOLINT

namespace {

constexpr int64_t LIST_TTL_SECONDS = 30;   // a descriptor list is refreshed after this
constexpr int64_t RETRY_AFTER_SECONDS = 5; // a failed refresh is not retried sooner
constexpr int64_t STATIC_MATERIAL_SECONDS = 300;
constexpr int64_t DYNAMIC_MARGIN_SECONDS = 30; // a dynamic secret is refetched this long before it expires
constexpr int64_t FRESH_MINT_SECONDS = 2;      // a mint this young satisfies a refresh (parallel 403s: one mint)

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//! Until when a fetched value (a secret's material, a variable's value) may be served from memory: `lifetime` from
//! now, and with an `expires_at` until shortly before it - a margin of at most half its life, so a short-lived
//! value is not fetched anew for every file of a scan. An `expires_at` that cannot be read (or none, where one is
//! required) leaves nothing to reuse.
int64_t ValidUntil(yyjson_val *root, int64_t now, int64_t lifetime, bool expiry_required) {
	auto valid_until = now + lifetime;
	auto field = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "expires_at") : nullptr;
	if (!field || yyjson_is_null(field)) {
		return expiry_required ? now : valid_until;
	}
	auto expires = yyjson_is_str(field) ? string(yyjson_get_str(field)) : string();
	timestamp_t parsed;
	if (expires.empty() ||
	    Timestamp::TryConvertTimestamp(expires.c_str(), expires.size(), parsed, true) != TimestampCastResult::SUCCESS) {
		return now;
	}
	auto expires_at = Timestamp::GetEpochSeconds(parsed);
	auto margin = MinValue<int64_t>(DYNAMIC_MARGIN_SECONDS, MaxValue<int64_t>(0, (expires_at - now) / 2));
	return MinValue<int64_t>(valid_until, expires_at - margin);
}

string Str(yyjson_val *obj, const char *key) {
	auto value = obj && yyjson_is_obj(obj) ? yyjson_obj_get(obj, key) : nullptr;
	return value && yyjson_is_str(value) ? yyjson_get_str(value) : "";
}

vector<string> StrList(yyjson_val *value) {
	vector<string> out;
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

//! JSON text of a string.
string JsonText(const string &text) {
	string out = "\"";
	for (unsigned char c : text) {
		switch (c) {
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (c < 0x20) {
				out += StringUtil::Format("\\u%04x", c);
			} else {
				out.push_back(char(c));
			}
		}
	}
	return out + "\"";
}

//! A Value as the JSON the reading accepts back (FromJson): numbers as their exact text, nested types as
//! arrays and objects, everything else as its text.
string ValueJson(const Value &value) {
	if (value.IsNull()) {
		return "null";
	}
	auto &type = value.type();
	switch (type.id()) {
	case LogicalTypeId::BOOLEAN:
		return BooleanValue::Get(value) ? "true" : "false";
	case LogicalTypeId::TINYINT:
	case LogicalTypeId::SMALLINT:
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
	case LogicalTypeId::HUGEINT:
	case LogicalTypeId::UTINYINT:
	case LogicalTypeId::USMALLINT:
	case LogicalTypeId::UINTEGER:
	case LogicalTypeId::UBIGINT:
	case LogicalTypeId::UHUGEINT:
	case LogicalTypeId::DECIMAL:
		return value.ToString();
	case LogicalTypeId::FLOAT:
	case LogicalTypeId::DOUBLE: {
		auto text = value.ToString();
		// inf / nan are not JSON numbers: their text casts back
		return (text.find_first_not_of("0123456789.-+eE") == string::npos) ? text : JsonText(text);
	}
	case LogicalTypeId::LIST:
	case LogicalTypeId::ARRAY: {
		auto &children =
		    type.id() == LogicalTypeId::LIST ? ListValue::GetChildren(value) : ArrayValue::GetChildren(value);
		string out = "[";
		for (idx_t i = 0; i < children.size(); i++) {
			out += (i ? "," : "") + ValueJson(children[i]);
		}
		return out + "]";
	}
	case LogicalTypeId::STRUCT: {
		auto &children = StructValue::GetChildren(value);
		string out = "{";
		for (idx_t i = 0; i < children.size(); i++) {
			out += (i ? "," : "") + JsonText(StructType::GetChildName(type, i).GetIdentifierName()) + ":" +
			       ValueJson(children[i]);
		}
		return out + "}";
	}
	case LogicalTypeId::MAP: {
		auto &entries = ListValue::GetChildren(value);
		string out = "{";
		for (idx_t i = 0; i < entries.size(); i++) {
			auto &pair = StructValue::GetChildren(entries[i]);
			out += (i ? "," : "") + JsonText(pair[0].ToString()) + ":" + ValueJson(pair[1]);
		}
		return out + "}";
	}
	default:
		return JsonText(value.ToString());
	}
}

//! A path segment: everything but the unreserved characters percent-encoded.
string Encode(const string &segment) {
	static const char *hex = "0123456789ABCDEF";
	string out;
	for (unsigned char c : segment) {
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			out.push_back(char(c));
		} else {
			out.push_back('%');
			out.push_back(hex[c >> 4]);
			out.push_back(hex[c & 15]);
		}
	}
	return out;
}

//! The operation a param's value names, `mint+<operation>://...` (specs/050), or empty: the reference to what
//! computes it, which a consumer checks with secret_compute::IsComputed(value, operation).
string OperationOf(const string &value) {
	static constexpr const char *PREFIX = "mint+";
	if (value.compare(0, 5, PREFIX) != 0) {
		return string();
	}
	auto end = value.find("://", 5);
	if (end == string::npos || end == 5) {
		return string();
	}
	auto operation = value.substr(5, end - 5);
	for (auto c : operation) {
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
			return string();
		}
	}
	return operation;
}

//! Keys redacted whatever the service says: a conservative net under a service that forgets to.
const vector<string> &AlwaysRedacted() {
	static const vector<string> keys {"secret",      "password",         "token",        "session_token",
	                                  "private_key", "client_secret",    "bearer_token", "access_token",
	                                  "account_key", "connection_string"};
	return keys;
}

//! httpfs's refresh recipe: never taken from a service secret (it would refresh through the reader's own
//! provider and environment, and write back), never written to one (specs/006)
bool IsRefreshKey(const string &key) {
	return key == "refresh" || key == "refresh_info";
}

//! The secret types whose refresh httpfs drives (REFRESH auto): a dynamic service secret of these types is
//! refreshed through the tresor provider
bool RefreshableType(const string &type) {
	return type == "s3" || type == "r2" || type == "gcs" || type == "aws"; // httpfs's S3SecretConfig::SecretTypes()
}

//! The provider a descriptor's secret carries in DuckDB: tresor for a refreshable dynamic one
string ProviderOf(const Descriptor &d) {
	return d.dynamic && RefreshableType(d.type) ? string("tresor") : d.provider;
}

//! A service's secret of type tresor is a login for DuckDB to use, never one a service may plant: it
//! takes no part in the lookup (tresor's own login search walks every storage).
bool Lookupable(const Descriptor &d) {
	return d.type != "tresor";
}

//! The instance's tresor storages, by catalog name: kept in the instance's object cache, so the raw
//! pointers (the SecretManager owns the storages, for the instance's lifetime) never outlive them.
struct StorageRegistry : public ObjectCacheEntry {
	static string ObjectType() {
		return "tresor_secret_storages";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // never evicted
	}
	mutex lock;
	unordered_map<string, optional_ptr<TresorSecretStorage>> storages;
	int64_t next_offset = 40;
	//! specs/048: tresor's provisions of secret_compute, by name - provided once, never withdrawn
	unordered_map<string, shared_ptr<TresorComputeProvider>> provisions;
};

LogicalType ParseType(const string &type, optional_ptr<ClientContext> context) {
	if (context) {
		return TransformStringToLogicalType(type, *context);
	}
	// no connection to parse with (a background lookup): the simple types only
	auto id = TransformStringToLogicalTypeId(type);
	if (id == LogicalTypeId::UNBOUND || id == LogicalTypeId::INVALID) {
		throw InvalidInputException("a composite type needs a connection to parse");
	}
	return LogicalType(id);
}

//! JSON (numbers as raw text) to a Value of `type`. Messages thrown here never carry the value.
Value FromJson(const LogicalType &type, yyjson_val *value) {
	if (!value || yyjson_is_null(value)) {
		return Value(type);
	}
	switch (type.id()) {
	case LogicalTypeId::LIST:
	case LogicalTypeId::ARRAY: {
		if (!yyjson_is_arr(value)) {
			throw InvalidInputException("needs a JSON array");
		}
		auto &child = type.id() == LogicalTypeId::LIST ? ListType::GetChildType(type) : ArrayType::GetChildType(type);
		vector<Value> items;
		size_t idx, max;
		yyjson_val *item;
		yyjson_arr_foreach(value, idx, max, item) {
			items.push_back(FromJson(child, item));
		}
		if (type.id() == LogicalTypeId::LIST) {
			return Value::LIST(child, std::move(items));
		}
		if (items.size() != ArrayType::GetSize(type)) {
			throw InvalidInputException("needs %d elements", ArrayType::GetSize(type));
		}
		return Value::ARRAY(child, std::move(items));
	}
	case LogicalTypeId::STRUCT: {
		if (!yyjson_is_obj(value)) {
			throw InvalidInputException("needs a JSON object");
		}
		auto &children = StructType::GetChildTypes(type);
		vector<Value> fields(children.size());
		vector<bool> seen(children.size(), false);
		size_t idx, max;
		yyjson_val *key, *item;
		yyjson_obj_foreach(value, idx, max, key, item) {
			// field names compare like DuckDB identifiers: case-insensitively; an unknown one is an error
			bool matched = false;
			for (idx_t i = 0; i < children.size(); i++) {
				if (StringUtil::CIEquals(children[i].first.GetIdentifierName(), yyjson_get_str(key))) {
					fields[i] = FromJson(children[i].second, item);
					seen[i] = matched = true;
					break;
				}
			}
			if (!matched) {
				throw InvalidInputException("has a field its STRUCT does not");
			}
		}
		for (idx_t i = 0; i < children.size(); i++) {
			if (!seen[i]) {
				fields[i] = Value(children[i].second); // a missing field is NULL
			}
		}
		return Value::STRUCT(type, std::move(fields));
	}
	case LogicalTypeId::MAP: {
		if (!yyjson_is_obj(value)) {
			throw InvalidInputException("needs a JSON object");
		}
		auto &key_type = MapType::KeyType(type);
		auto &value_type = MapType::ValueType(type);
		vector<Value> keys, values;
		size_t idx, max;
		yyjson_val *key, *item;
		yyjson_obj_foreach(value, idx, max, key, item) {
			keys.push_back(Value(yyjson_get_str(key)).DefaultCastAs(key_type));
			values.push_back(FromJson(value_type, item));
		}
		return Value::MAP(key_type, value_type, std::move(keys), std::move(values));
	}
	default:
		break;
	}
	// scalars are cast from their JSON text: a raw number keeps every digit (HUGEINT, DECIMAL)
	if (yyjson_is_str(value)) {
		return Value(yyjson_get_str(value)).DefaultCastAs(type);
	}
	if (yyjson_is_raw(value)) {
		return Value(string(yyjson_get_raw(value), yyjson_get_len(value))).DefaultCastAs(type);
	}
	if (yyjson_is_bool(value)) {
		return Value::BOOLEAN(yyjson_get_bool(value)).DefaultCastAs(type);
	}
	throw InvalidInputException("needs a JSON scalar");
}

//! The `type` of a problem+json body, or "".
string ProblemType(const string &body) {
	JsonDoc doc(body);
	return Str(doc.Root(), "type");
}

//! A buffer of material, from duckdb's allocator: zeroed whenever it is freed, a growth's old buffer too.
data_ptr_t Allocate(PrivateAllocatorData *, idx_t size) {
	return Allocator::DefaultAllocator().AllocateData(size);
}

void WipeAndFree(PrivateAllocatorData *, data_ptr_t pointer, idx_t size) {
	std::fill(pointer, pointer + size, data_t(0));
	Allocator::DefaultAllocator().FreeData(pointer, size);
}

data_ptr_t WipeAndReallocate(PrivateAllocatorData *, data_ptr_t pointer, idx_t old_size, idx_t size) {
	auto grown = Allocate(nullptr, size);
	if (grown) {
		memcpy(grown, pointer, MinValue(old_size, size));
		WipeAndFree(nullptr, pointer, old_size);
	}
	return grown;
}

//! The deserializer the extension registered for `type`; null when none is registered (the extension not loaded).
//! Never autoloads.
secret_deserializer_t DeserializerOf(DatabaseInstance &db, const Identifier &type) {
	for (auto &registered : SecretManager::Get(db).AllSecretTypes()) {
		if (registered.name == type) {
			return registered.deserializer;
		}
	}
	return nullptr;
}

idx_t WeightOf(const Descriptor &d) {
	return sizeof(Descriptor) + d.name.size() + d.type.size() + d.provider.size() + BytesOf(d.scope) +
	       d.comment.size() + d.owner.size() + BytesOf(d.permissions) + d.updated_at.size() + d.version.size();
}

idx_t WeightOf(const KeyValueSecret &secret) {
	idx_t bytes = sizeof(KeyValueSecret) + BytesOf(secret.GetScope());
	for (auto &entry : secret.secret_map) {
		bytes += BytesOf(entry.first.GetIdentifierName()) + BytesOf(entry.second);
	}
	return bytes;
}

//! The served secret as its type's own class (specs/032): an extension that registers a type with a deserializer
//! of its own (bigquery: BigquerySecret) casts what a lookup finds to that class. The key-value secret is read back
//! through that deserializer, as DuckDB reads a secret its type serialized itself - in memory only, every buffer
//! wiped. One whose deserializer cannot read a key-value secret (a layout of its own) is served as built.
unique_ptr<const BaseSecret> AsType(secret_deserializer_t deserialize, unique_ptr<const BaseSecret> secret) {
	auto key_value = dynamic_cast<const KeyValueSecret *>(secret.get());
	if (!deserialize || !key_value) {
		return secret;
	}
	Allocator wiping(Allocate, WipeAndFree, WipeAndReallocate, nullptr);
	MemoryStream stream(wiping);
	unique_ptr<const BaseSecret> typed;
	try {
		BinarySerializer serializer(stream);
		serializer.Begin();
		key_value->Serialize(serializer);
		serializer.End();
		// read exactly what was written, never the buffer's tail
		MemoryStream written(stream.GetData(), stream.GetPosition());
		BinaryDeserializer deserializer(written);
		deserializer.Begin();
		// what SecretManager::DeserializeSecret reads before it hands the rest to the type
		deserializer.ReadProperty<Identifier>(100, "type");
		deserializer.ReadProperty<Identifier>(101, "provider");
		deserializer.ReadProperty<Identifier>(102, "name");
		deserializer.ReadList(103, "scope", [&](Deserializer::List &list, idx_t i) { list.ReadElement<string>(); });
		typed = deserialize(
		    deserializer, BaseSecret(secret->GetScope(), secret->GetType(), secret->GetProvider(), secret->GetName()));
		deserializer.End();
	} catch (std::bad_alloc &) {
		throw;
	} catch (InternalException &) {
		throw;
	} catch (std::exception &) {
		typed = nullptr; // a layout of its own: the key-value secret, as before
	}
	return typed ? std::move(typed) : std::move(secret);
}
} // namespace

Value ProtocolValue(const string &secret, const string &key, const string &type, yyjson_val *value,
                    optional_ptr<ClientContext> context) {
	try {
		return FromJson(type.empty() ? LogicalType::VARCHAR : ParseType(type, context), value);
	} catch (std::exception &) {
		// the secret, the key and the type - never the value, nor a cast message that would quote it
		throw InvalidInputException("tresor: the parameter %s of the secret %s is not a valid %s", key, secret,
		                            type.empty() ? "VARCHAR" : type);
	}
}

string SecretBody(const KeyValueSecret &secret) {
	string params;
	for (auto &entry : secret.secret_map) {
		auto &value = entry.second;
		if (value.IsNull()) {
			continue; // not a value: the protocol has no NULL param (the reference server refuses one)
		}
		if (IsRefreshKey(StringUtil::Lower(entry.first.GetIdentifierName()))) {
			continue; // a refresh recipe of the writer's process means nothing in the service (specs/006)
		}
		auto key = JsonText(StringUtil::Lower(entry.first.GetIdentifierName()));
		string json;
		if (value.type().id() == LogicalTypeId::VARCHAR) {
			json = JsonText(StringValue::Get(value)); // shorthand for VARCHAR
		} else {
			json = "{\"type\":" + JsonText(value.type().ToString()) + ",\"value\":" + ValueJson(value) + "}";
		}
		params += (params.empty() ? "" : ",") + key + ":" + json;
	}
	string scope;
	for (auto &prefix : secret.GetScope()) {
		scope += (scope.empty() ? "" : ",") + JsonText(prefix);
	}
	// only keys the secret has: a DuckDB secret type may list redact keys a given secret does not carry
	// (a tresor token secret has no client_secret), and the protocol requires them to be params
	string redact;
	for (auto &key : secret.redact_keys) {
		auto param = secret.secret_map.find(key);
		if (param == secret.secret_map.end() || param->second.IsNull() ||
		    IsRefreshKey(StringUtil::Lower(key.GetIdentifierName()))) {
			continue; // only keys that are params of the body
		}
		redact += (redact.empty() ? "" : ",") + JsonText(StringUtil::Lower(key.GetIdentifierName()));
	}
	return "{\"type\":" + JsonText(StringUtil::Lower(secret.GetType().GetIdentifierName())) +
	       ",\"provider\":" + JsonText(secret.GetProvider().GetIdentifierName()) + ",\"scope\":[" + scope +
	       "],\"params\":{" + params + "},\"redact_keys\":[" + redact + "]}";
}

string JsonString(const string &text) {
	return JsonText(text);
}

string CanonicalName(const string &name) {
	return StringUtil::Lower(name);
}

bool ProtocolName(const string &name, string &why) {
	// the decoder is lenient (overlongs, surrogates): a name reaches here from SQL, which DuckDB's parser has
	// already checked for valid UTF-8 - the code points are what the rules look at
	if (name.empty()) {
		why = "is empty";
		return false;
	}
	idx_t characters = 0;
	uint32_t first = 0;
	uint32_t last = 0;
	for (idx_t i = 0; i < name.size();) {
		auto byte = static_cast<unsigned char>(name[i]);
		idx_t length = byte < 0x80 ? 1 : (byte >> 5) == 0x6 ? 2 : (byte >> 4) == 0xE ? 3 : (byte >> 3) == 0x1E ? 4 : 0;
		if (length == 0 || i + length > name.size()) {
			why = "is not UTF-8";
			return false;
		}
		uint32_t code = length == 1 ? byte : byte & (0xFF >> (length + 1));
		for (idx_t k = 1; k < length; k++) {
			auto next = static_cast<unsigned char>(name[i + k]);
			if ((next & 0xC0) != 0x80) {
				why = "is not UTF-8";
				return false;
			}
			code = (code << 6) | (next & 0x3F);
		}
		if (code < 0x20 || code == 0x7F || (code >= 0x80 && code < 0xA0)) {
			why = "holds a control character";
			return false;
		}
		if (characters == 0) {
			first = code;
		}
		last = code;
		characters++;
		i += length;
	}
	auto space = [](uint32_t code) {
		return code == ' ' || code == 0xA0 || code == 0x1680 || (code >= 0x2000 && code <= 0x200A) || code == 0x2028 ||
		       code == 0x2029 || code == 0x202F || code == 0x205F || code == 0x3000;
	};
	if (space(first) || space(last)) {
		why = "begins or ends with whitespace";
		return false;
	}
	if (characters > 200) {
		why = "is longer than 200 characters";
		return false;
	}
	return true;
}

string EncodePathSegment(const string &segment) {
	return Encode(segment);
}

vector<Descriptor> FetchDescriptors(const Caller &caller) {
	auto response = caller.Call("GET", "/v1/secrets"); // a refused grant throws (PermissionException)
	if (response.status != 200) {
		throw IOException("tresor: listing the secrets of %s: %s", caller.session->Info().host,
		                  DescribeProblem(response.status, response.body));
	}
	JsonDoc doc(response.body);
	auto root = doc.Root();
	if (!root || !yyjson_is_arr(root)) {
		throw IOException("tresor: %s answered the secrets list with no JSON array", caller.session->Info().host);
	}
	vector<Descriptor> out;
	size_t idx, max;
	yyjson_val *item;
	yyjson_arr_foreach(root, idx, max, item) {
		Descriptor d;
		d.name = Str(item, "name");
		d.type = StringUtil::Lower(Str(item, "type"));
		d.provider = Str(item, "provider");
		d.scope = StrList(yyjson_obj_get(item, "scope"));
		d.comment = Str(item, "comment");
		d.owner = Str(item, "owner");
		d.permissions = StrList(yyjson_obj_get(item, "permissions"));
		auto dynamic = yyjson_obj_get(item, "dynamic");
		d.dynamic = dynamic && yyjson_is_true(dynamic);
		d.updated_at = Str(item, "updated_at");
		d.version = Str(item, "version");
		if (d.provider.empty()) {
			d.provider = "config";
		}
		if (!d.name.empty() && !d.type.empty()) {
			out.push_back(std::move(d));
		}
	}
	return out;
}

TresorSecretStorage::TresorSecretStorage(DatabaseInstance &db_p, const string &name, int64_t offset,
                                         weak_ptr<TresorAudit> audit_p)
    : SecretStorage(name, offset), db(db_p), pool(PoolOf(db_p)), audit(std::move(audit_p)) {
	persistent = true; // the secrets live in the service
}

void TresorSecretStorage::View::List(shared_ptr<BufferPool> pool, vector<Descriptor> fresh) {
	idx_t bytes = 0;
	for (auto &d : fresh) {
		bytes += WeightOf(d);
	}
	descriptors = std::move(fresh);
	descriptors_held = PoolBytes(std::move(pool), bytes);
	listed_at = NowSeconds();
	listed = true;
}

void TresorSecretStorage::Activate(shared_ptr<TresorSession> session_p, vector<Descriptor> initial,
                                   shared_ptr<TresorActor> actor_p) {
	lock_guard<mutex> guard(lock);
	session = std::move(session_p);
	actor = std::move(actor_p);
	node = make_shared_ptr<View>();
	node->List(pool, std::move(initial));
	acl_views.clear();
	acting_views.clear();
}

void TresorSecretStorage::SetActor(const TresorSession &which, shared_ptr<TresorActor> actor_p) {
	lock_guard<mutex> guard(lock);
	if (session.get() != &which) {
		return;
	}
	actor = std::move(actor_p);
	acl_views.clear(); // a session's statements were refused until now; nothing of that is kept
	acting_views.clear();
}

void TresorSecretStorage::Deactivate(const TresorSession &which) {
	lock_guard<mutex> guard(lock);
	if (session.get() != &which) {
		return; // another ATTACH of this name serves now
	}
	session.reset();
	actor.reset();
	node.reset();
	acl_views.clear();
	acting_views.clear();
}

bool TresorSecretStorage::IncludeInLookups() {
	lock_guard<mutex> guard(lock);
	return session != nullptr;
}

Caller TresorSecretStorage::CallerFor(optional_ptr<ClientContext> context, CallerPurpose purpose) {
	Caller caller;
	shared_ptr<TresorActor> acting;
	{
		lock_guard<mutex> guard(lock);
		caller.session = session;
		acting = actor;
	}
	if (!caller.session || !context) {
		return caller; // detached; or no connection to ask - the node's own work
	}
	auto statement = context.get();
	caller.interrupted = [statement]() {
		return statement->IsInterrupted();
	};
	// whose statement is this: duckdb-acl publishes the session a statement runs under on its connection
	string why;
	auto state = acl::AclConnection::Reach(*context, why);
	if (!state) {
		// another acl_connection contract: it cannot be told whose statement this is - nobody's
		caller.acl_session = "?";
		caller.refused = "cannot tell whose statement this is: " + why;
		return caller;
	}
	acl::AclSessionView view;
	auto under_session = state->Current(view);
	// the statement's trace (specs/054): acl publishes it for every statement it decided, a session's or not, and on
	// its own connection for the work it does for one - the node's calls go in the statement's trace too
	acl::AclStatementTrace trace;
	if (state->CurrentTrace(trace)) {
		caller.correlation_id = trace.correlation_id;
		caller.traceparent = ValidTraceparent(trace.traceparent);
	} else if (under_session) {
		caller.correlation_id = view.correlation_id;
		caller.traceparent = ValidTraceparent(view.traceparent);
	}
	if (!under_session) {
		return caller; // not under an acl session: the node itself
	}
	caller.acl_session = view.session_id.empty() ? "?" : view.session_id;
	caller.user = PrincipalName(view.principal.issuer, view.principal.subject);
	// a session a service's pool acts in (specs/061; acl's word, from the pool session it verified): the pool is named
	// in the audit, and what the grant fetches is kept for this statement only
	auto &acting_for = view.principal.actor;
	if (!acting_for.Empty()) {
		caller.acting = true;
		caller.actor = PrincipalName(acting_for.issuer, acting_for.subject);
		caller.actor_session = acting_for.session;
		caller.statement = view.statement;
	}
	// the user's secrets only where both hold (specs/056): acl marks the connection the user's context (a call
	// acl made for the user's own secrets, acl spec 207) and this catalog acts for sessions. Every other use - a
	// door's connection, DuckLake's files, a catalog that does not act - is the node's, as for any client; the
	// session stays on the caller for the audit and the trace
	if (purpose == CallerPurpose::USE && (!view.user_context || !acting)) {
		caller.as_node = true;
		return caller;
	}
	// the user's context of an acting session: a lookup this storage cannot answer is an error, never "no match" -
	// duckdb would go on to another storage's secret (the node's memory, local_file) for the user's statement
	caller.fail_closed = caller.acting && purpose == CallerPurpose::USE;
	if (!acting) {
		caller.refused = storage_name +
		                 " does not act for duckdb-acl sessions (ATTACH it with ACT_FOR_SESSIONS, or CALL " +
		                 storage_name + ".act_for_sessions())";
		return caller;
	}
	if (caller.acting && caller.statement <= 0) {
		// an acting session's views are its statement's: without acl's statement id nothing could be kept apart
		caller.refused = "duckdb-acl published no statement id for this acting session's work (a pool's statement "
		                 "as its user) - nothing is served without one";
		return caller;
	}
	bool over = false;
	caller.grant = acting->GrantFor(view.session_id, context, why, over);
	if (caller.grant.empty()) {
		// the session had the user's secrets and its grant is over: said, for any session (specs/064) - "no match"
		// would send duckdb to another storage's secret, or to the path without one
		caller.fail_closed = caller.fail_closed || (over && purpose == CallerPurpose::USE);
		caller.refused = why.empty() ? "this acl session has no delegation grant" : why;
		return caller;
	}
	// a 401 on the grant, wherever it surfaces (a lookup, a write, a management call): the call goes on with the
	// grant that replaced it, or the session's view goes with it
	auto acl_session = view.session_id;
	caller.rejected = [this, acl_session, context](const string &grant, string &why) {
		return GrantRejected(acl_session, grant, context, why);
	};
	return caller;
}

Caller TresorSecretStorage::CallerOf(optional_ptr<CatalogTransaction> transaction, CallerPurpose purpose) {
	return CallerFor(transaction ? transaction->context : nullptr, purpose);
}

string TresorSecretStorage::GrantRejected(const string &acl_session, const string &grant,
                                          optional_ptr<ClientContext> context, string &why) {
	shared_ptr<TresorActor> acting;
	{
		lock_guard<mutex> guard(lock);
		acting = actor;
	}
	auto newer = acting ? acting->Rejected(acl_session, grant, context, why) : string();
	if (newer.empty()) {
		lock_guard<mutex> guard(lock);
		acl_views.erase(acl_session);
		acting_views.erase(acl_session);
	}
	return newer;
}

void TresorSecretStorage::ForgetSession(const string &acl_session) {
	lock_guard<mutex> guard(lock);
	acl_views.erase(acl_session);
	acting_views.erase(acl_session);
	refusals_told.erase(acl_session);
}

bool TresorSecretStorage::FirstRefusal(const string &acl_session) {
	lock_guard<mutex> guard(lock);
	if (refusals_told.size() >= 10000) {
		refusals_told.clear(); // bounded: sessions that never close here (no actor) are forgotten in bulk
	}
	return refusals_told.insert(acl_session).second;
}

shared_ptr<TresorSecretStorage::View> TresorSecretStorage::ViewOf(const Caller &caller) {
	lock_guard<mutex> guard(lock);
	if (!caller.Usable() || session != caller.session) {
		return nullptr;
	}
	if (caller.IsNode()) {
		return node;
	}
	if (caller.PerStatement()) {
		// a session a pool acts in (specs/061): the statement's view, never the session's
		auto views = acting_views.find(caller.acl_session);
		if (views != acting_views.end()) {
			auto existing = views->second.find(caller.statement);
			if (existing != views->second.end()) {
				return existing->second;
			}
		}
	} else {
		auto existing = acl_views.find(caller.acl_session);
		if (existing != acl_views.end()) {
			return existing->second;
		}
	}
	// a session the actor no longer serves (closed while this statement ran) gets no new view: its close
	// already dropped the old one, and a new one would keep its user's material until DETACH. Checked under
	// this lock, which the close's ForgetSession takes too - so a view made here is dropped by that close
	if (!actor || !actor->Serves(caller.acl_session)) {
		return nullptr;
	}
	auto view = make_shared_ptr<View>();
	if (caller.PerStatement()) {
		// the session's next statement: what its earlier statements fetched goes now - never served to this one
		auto &views = acting_views[caller.acl_session];
		auto older = views.lower_bound(caller.statement);
		for (auto it = views.begin(); it != older; ++it) {
			it->second->superseded = true; // a lookup of that statement still fetching answers once, uncached
		}
		views.erase(views.begin(), older);
		views[caller.statement] = view;
	} else {
		acl_views[caller.acl_session] = view;
	}
	return view;
}

void TresorSecretStorage::NoList(const Caller &caller, const string &cause) {
	if (!caller.session) {
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	if (!caller.refused.empty()) {
		throw PermissionException("tresor: %s: %s", storage_name, caller.refused);
	}
	if (cause.empty()) {
		throw PermissionException("tresor: %s cannot serve this statement of an acting acl session (the session is "
		                          "over, or the catalog's login changed) - nothing is looked up elsewhere for it",
		                          storage_name);
	}
	throw IOException("tresor: %s could not list the secrets for this statement of an acting acl session - nothing is "
	                  "looked up elsewhere for it: %s",
	                  storage_name, cause);
}

vector<Descriptor> TresorSecretStorage::Snapshot(const Caller &caller, shared_ptr<View> &view_out) {
	// twice at most: a fetch that took up a new login (a kept catalog, specs/025) emptied the caches meanwhile, and
	// the list is fetched again for the view that serves now
	for (int round = 0; round < 2; round++) {
		view_out = ViewOf(caller);
		if (!view_out) {
			if (caller.fail_closed) {
				NoList(caller);
			}
			return vector<Descriptor>();
		}
		// kept alive here, past `fetching` below: view_out may be cleared while its fetch_lock is held, and the
		// maps may drop the view meanwhile
		auto hold = view_out;
		auto &view = *hold;
		// logged off (specs/025): nothing held is served - the list is asked for, which takes up a new login (or
		// waits for one in progress); without one, nothing, and not asked again for a while unless a login is under
		// way (each ask reads the credential store)
		auto logged_off = caller.session->LoggedOff();
		auto in_progress = logged_off && caller.session->LoginInProgress();
		bool first;
		{
			lock_guard<mutex> guard(lock);
			if (!Serves(caller, view)) {
				continue; // emptied since ViewOf: the view that serves now
			}
			auto now = NowSeconds();
			first = !view.listed;
			if (logged_off && !in_progress && now - view.failed_at < RETRY_AFTER_SECONDS) {
				view_out = nullptr;
				if (caller.fail_closed) {
					NoList(caller, "the catalog's login is logged off");
				}
				return vector<Descriptor>();
			}
			if (!logged_off &&
			    (now - view.failed_at < RETRY_AFTER_SECONDS || (!first && now - view.listed_at < LIST_TTL_SECONDS))) {
				if (caller.fail_closed && !view.listed) {
					// backing off after a failed list, with nothing listed: no answer is "no match" here (specs/061)
					view_out = nullptr;
					NoList(caller, "the service failed to list them a moment ago");
				}
				return view.descriptors;
			}
		}
		// stale: one refresh at a time, outside the state lock; a lookup arriving meanwhile goes on with the
		// list it has rather than queueing behind the network - unless the view has none yet (a new acl session).
		// Logged off, it has nothing: a lookup meanwhile (another waits for a login) finds nothing
		unique_lock<mutex> fetching(view.fetch_lock, std::defer_lock);
		if (first && !logged_off) {
			fetching.lock();
		} else if (!fetching.try_lock()) {
			lock_guard<mutex> guard(lock);
			if (!logged_off && !Serves(caller, view)) {
				continue; // emptied or superseded since the check above: the view that serves now
			}
			if (logged_off) {
				view_out = nullptr;
				if (caller.fail_closed) {
					NoList(caller, "the catalog's login is logged off");
				}
				return vector<Descriptor>();
			}
			return view.descriptors;
		}
		uint64_t started;
		uint64_t started_epoch;
		{
			lock_guard<mutex> guard(lock);
			if (!Serves(caller, view)) {
				continue;
			}
			if (first && view.listed && !logged_off) {
				return view.descriptors; // listed while this one waited
			}
			started = generation;
			started_epoch = epoch;
		}
		try {
			auto fresh = FetchDescriptors(caller);
			lock_guard<mutex> guard(lock);
			if (epoch == started_epoch && session == caller.session && view.superseded &&
			    acting_views.find(caller.acl_session) != acting_views.end() && actor &&
			    actor->Serves(caller.acl_session)) {
				// the session's next statement dropped this view meanwhile (specs/061), and the session is still
				// served (a close or a refused grant drops its entry): the list was answered to this statement -
				// served to it once, never kept
				return fresh;
			}
			if (epoch != started_epoch || !Serves(caller, view)) {
				continue; // the caches were emptied meanwhile (another login): this answer is not the view's
			}
			if (generation == started) {
				view.List(pool, std::move(fresh));
			} else if (!view.listed) {
				// a write meanwhile, and nothing listed yet: this list is served to this lookup, not kept - the
				// view's empty one would answer "no match"
				return fresh;
			}
			return view.descriptors; // the list just stored, or after a write meanwhile the view's own
		} catch (PermissionException &) {
			if (caller.IsNode()) {
				lock_guard<mutex> guard(lock);
				if (epoch != started_epoch || !Serves(caller, view)) {
					view_out = nullptr;
					return vector<Descriptor>();
				}
				view.failed_at = NowSeconds();
				return view.descriptors;
			}
			throw; // the grant was refused (marked by the call): the user's context is refused, not "no match"
		} catch (std::exception &ex) {
			string cause = caller.fail_closed ? ErrorData(ex).RawMessage() : string();
			bool none = false;
			{
				lock_guard<mutex> guard(lock);
				if (epoch != started_epoch || !Serves(caller, view)) {
					view_out = nullptr; // emptied meanwhile: the list in hand is the previous login's
					none = true;
				} else {
					view.failed_at = NowSeconds();
					if (caller.session->LoggedOff()) {
						view_out = nullptr; // logged off, and no new login: nothing
						none = true;
					} else if (caller.fail_closed && !view.listed) {
						// the statement's view has nothing listed: "no match" would send duckdb elsewhere (specs/061)
						view_out = nullptr;
						none = true;
					} else {
						// the service is unreachable: the last list stays authoritative for matching (a secret it
						// covers fails at its material fetch - closed; a path it does not cover is not this
						// storage's business)
						return view.descriptors;
					}
				}
			}
			if (none && caller.fail_closed) {
				NoList(caller, cause);
			}
			return vector<Descriptor>();
		}
	}
	view_out = nullptr; // emptied twice while fetching: nothing this time
	if (caller.fail_closed) {
		NoList(caller);
	}
	return vector<Descriptor>();
}

vector<Descriptor> TresorSecretStorage::Refresh(const Caller &caller) {
	if (!caller.session) {
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	uint64_t started_epoch;
	{
		lock_guard<mutex> guard(lock);
		started_epoch = epoch;
	}
	// throws the refusal: an acl session without a grant, or one the service refused (marked by the call)
	auto fresh = FetchDescriptors(caller);
	auto view = ViewOf(caller);
	lock_guard<mutex> guard(lock);
	// emptied meanwhile (a logoff, another login): the list is the previous login's - answered to this call, which
	// asked as it, but never cached for the next one
	if (view && Serves(caller, *view) && epoch == started_epoch) {
		view->List(pool, fresh);
		view->failed_at = 0;
	}
	return fresh;
}

unique_ptr<const BaseSecret> TresorSecretStorage::MaterialOf(const Caller &caller, View &view, const Descriptor &d,
                                                             optional_ptr<CatalogTransaction> transaction,
                                                             const string &kind,
                                                             optional_ptr<vector<std::pair<string, string>>> operations,
                                                             optional_ptr<int> failed_status) {
	auto now = NowSeconds();
	optional_ptr<ClientContext> context = transaction ? transaction->context : nullptr;
	unique_ptr<const BaseSecret> hit;
	bool typed = false;
	// logged off, or a view emptied by another login since the lookup took it (specs/025): nothing from the cache
	auto logged_off = caller.session->LoggedOff();
	if (!logged_off) {
		lock_guard<mutex> guard(lock);
		auto cached = Serves(caller, view) ? view.materials.find(d.name) : view.materials.end();
		if (cached != view.materials.end() && cached->second.version == d.version && cached->second.valid_until > now) {
			hit = cached->second.secret->Clone();
			typed = cached->second.typed;
			if (operations) {
				*operations = cached->second.operations;
			}
		}
	}
	if (hit && !typed) {
		// cached before its type's extension was loaded: of that class from now on (specs/032)
		auto deserialize = DeserializerOf(db, hit->GetType()); // before the move: arguments are in no set order
		hit = AsType(deserialize, std::move(hit));
	}
	if (hit) {
		// served from memory: counted (outside the storage's lock), not emitted - a scan asks once per file
		if (auto live = audit.lock()) {
			live->Count(kind, "ok", true);
		}
		return hit;
	}
	auto audited = Audit(kind, caller, context);
	audited.Secret(d.name, d.type, d.dynamic).Called();
	ServiceResponse response;
	try {
		response = caller.Call("GET", "/v1/secrets/" + Encode(d.name));
	} catch (PermissionException &ex) {
		audited.Failed(ex);
		throw; // the node's own, or the session's grant refused (marked by the call): refused, not "no match"
	} catch (std::exception &ex) {
		audited.Failed(ex);
		if (failed_status && ErrorData(ex).Type() == ExceptionType::INVALID_INPUT) {
			*failed_status = NOT_LET_IN; // the login is over, or the catalog detached meanwhile
		}
		throw;
	}
	if (failed_status) {
		*failed_status = response.status; // what the service answered, for a caller that tells failures apart
	}
	if (response.status == 403 && ProblemType(response.body) == "mint_refused") {
		// a token for the caller the IdP would not mint (specs/010): the lookup fails with the reason, rather
		// than going on without the credential the path needs
		audited.Answer(response);
		throw IOException("tresor: the secret %s of %s: %s", d.name, caller.session->Info().host,
		                  DescribeProblem(response.status, response.body));
	}
	if (response.status == 403 && caller.fail_closed && ProblemType(response.body) != "no_verb") {
		// the user's context of an acting session (specs/061): a refusal of the delegation (actor_not_allowed) is
		// not "no match", which would send duckdb to the node's secrets
		audited.Answer(response);
		throw PermissionException("tresor: the secret %s of %s: %s", d.name, caller.session->Info().host,
		                          DescribeProblem(response.status, response.body));
	}
	if (response.status == 404 || response.status == 403) {
		// gone, or no longer ours to use, since the list was fetched: not a match - and the list is stale
		audited.Denied(ReasonCode(response), "the service answered HTTP " + std::to_string(response.status));
		lock_guard<mutex> guard(lock);
		view.listed_at = 0;
		return nullptr;
	}
	if (response.status != 200) {
		audited.Answer(response);
		throw IOException("tresor: the secret %s of %s: %s", d.name, caller.session->Info().host,
		                  DescribeProblem(response.status, response.body));
	}

	// numbers as raw text: a HUGEINT or DECIMAL keeps every digit
	JsonDoc doc(response.body, YYJSON_READ_NUMBER_AS_RAW);
	auto root = doc.Root();
	auto params = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "params") : nullptr;
	if (!params || !yyjson_is_obj(params)) {
		throw IOException("tresor: the secret %s of %s came without params", d.name, caller.session->Info().host);
	}
	// a dynamic S3-family secret is refreshed by tresor (httpfs's REFRESH auto calls the provider recorded
	// in the secret, with the options of its refresh_info); every other one keeps the service's provider
	auto refreshable = d.dynamic && RefreshableType(d.type);
	auto provider = ProviderOf(d);
	auto secret = make_uniq<KeyValueSecret>(d.scope, Identifier(d.type), Identifier(provider), Identifier(d.name));
	if (refreshable) {
		child_list_t<Value> recipe;
		recipe.emplace_back(Identifier("tresor_service"), Value(storage_name));
		recipe.emplace_back(Identifier("tresor_secret"), Value(d.name));
		secret->secret_map[Identifier("refresh_info")] = Value::STRUCT(std::move(recipe));
	}
	size_t idx, max;
	yyjson_val *key, *item;
	yyjson_obj_foreach(params, idx, max, key, item) {
		string name = yyjson_get_str(key);
		auto lowered = StringUtil::Lower(name);
		if (IsRefreshKey(lowered)) {
			continue; // a service secret is refreshed only by tresor
		}
		if (yyjson_is_str(item)) {
			secret->secret_map[Identifier(lowered)] = Value(yyjson_get_str(item)); // shorthand for VARCHAR
		} else if (yyjson_is_obj(item) && !Str(item, "type").empty()) {
			secret->secret_map[Identifier(lowered)] =
			    ProtocolValue(d.name, name, Str(item, "type"), yyjson_obj_get(item, "value"), context);
		} else {
			throw InvalidInputException("tresor: the parameter %s of the secret %s is neither a string nor "
			                            "{type, value}",
			                            name, d.name);
		}
	}
	// specs/050: a param only the service's mint serves holds, instead of its value, the service's reference to the
	// operation that computes it - `private_key = 'mint+unwrap://...'` (secret_compute::IsComputed) - kept as the
	// value, so a secret written back keeps it
	vector<std::pair<string, string>> declared;
	for (auto &entry : secret->secret_map) {
		auto &value = entry.second;
		if (value.type().id() == LogicalTypeId::VARCHAR && !value.IsNull()) {
			auto operation = OperationOf(StringValue::Get(value));
			if (!operation.empty()) {
				declared.emplace_back(StringUtil::Lower(entry.first.GetIdentifierName()), operation);
			}
		}
	}
	if (!declared.empty()) {
		auto capabilities = caller.session->Info().capabilities;
		auto mint = capabilities.find("mint");
		if (mint == capabilities.end() || !mint->second) {
			throw InvalidInputException(
			    "tresor: the secret %s of %s declares computed params, but the service does not "
			    "serve them (capabilities.mint)",
			    d.name, caller.session->Info().host);
		}
	}
	for (auto &redact : StrList(yyjson_obj_get(root, "redact_keys"))) {
		secret->redact_keys.insert(Identifier(StringUtil::Lower(redact))); // a computed one too: shown, never used
	}
	for (auto &redact : AlwaysRedacted()) {
		if (secret->secret_map.find(Identifier(redact)) != secret->secret_map.end()) {
			secret->redact_keys.insert(Identifier(redact));
		}
	}
	auto bytes = WeightOf(*secret); // before its type's own class takes it, which says nothing of its size
	auto deserialize = DeserializerOf(db, secret->GetType());
	auto served = AsType(deserialize, std::move(secret));
	// how long this material may be served: a static secret a few minutes (or until its version changes),
	// a dynamic one until shortly before it expires (a dynamic secret without a readable expiry is never reused)
	auto valid_until = ValidUntil(root, now, STATIC_MATERIAL_SECONDS, d.dynamic);
	audited.Ok();
	if (operations) {
		*operations = declared;
	}
	lock_guard<mutex> guard(lock);
	if (!Serves(caller, view)) {
		return served; // detached or emptied meanwhile: served once, never cached
	}
	// expired entries go now: material is kept for a bounded time, not until DETACH
	for (auto it = view.materials.begin(); it != view.materials.end();) {
		it = it->second.valid_until <= now ? view.materials.erase(it) : std::next(it);
	}
	if (valid_until > now) {
		Material material;
		material.version = d.version;
		material.valid_until = valid_until;
		material.secret = served->Clone();
		material.typed = deserialize != nullptr;
		material.operations = declared;
		material.held = PoolBytes(pool, sizeof(Material) + bytes);
		view.materials[d.name] = std::move(material);
	}
	return served;
}

SecretEntry TresorSecretStorage::EntryOf(unique_ptr<const BaseSecret> secret) {
	SecretEntry entry(std::move(secret));
	entry.persist_type = SecretPersistType::PERSISTENT;
	entry.storage_mode = storage_name;
	return entry;
}

SecretMatch TresorSecretStorage::LookupSecret(const string &path, const string &type,
                                              optional_ptr<CatalogTransaction> transaction) {
	// under an acl session: the user's secrets in acl's user context of a catalog acting for sessions, or none;
	// anywhere else the node's (specs/008, 056)
	auto caller = CallerOf(transaction, CallerPurpose::USE);
	auto refusal = [&]() {
		if (caller.session && !caller.refused.empty() && FirstRefusal(caller.acl_session)) {
			// a statement under an acl session this node cannot act for: the refusal is worth a line - once per
			// session, as duckdb asks every storage for every file whether or not the lookup concerns this one
			Audit("lookup", caller, transaction ? transaction->context : nullptr)
			    .Secret(string(), type)
			    .Denied("no_grant", OwnWords(caller.refused));
		}
	};
	shared_ptr<View> view;
	vector<Descriptor> list;
	try {
		list = Snapshot(caller, view); // throws in the user's context (specs/061, 064)
	} catch (std::exception &) {
		refusal();
		throw;
	}
	if (!view) {
		refusal();
		return SecretMatch();
	}
	// score the usable descriptors by duckdb's own rule, on placeholders without material
	SecretMatch best;
	optional_ptr<const Descriptor> best_descriptor;
	for (auto &d : list) {
		if (!Lookupable(d) || !StringUtil::CIEquals(d.type, type) || !d.May("use")) {
			continue; // a secret the caller may not use never matches: its material would be refused
		}
		auto entry =
		    EntryOf(make_uniq<KeyValueSecret>(d.scope, Identifier(d.type), Identifier(d.provider), Identifier(d.name)));
		best = SelectBestMatch(entry, path, tie_break_offset, best);
		if (best.HasMatch() && best.GetSecret().GetName().GetIdentifierName() == d.name) {
			best_descriptor = &d; // this descriptor is the best so far
		}
	}
	if (!best_descriptor) {
		return SecretMatch();
	}
	auto material = MaterialOf(caller, *view, *best_descriptor, transaction);
	if (!material) {
		return SecretMatch();
	}
	auto entry = EntryOf(std::move(material));
	return SecretMatch(entry, best.score);
}

unique_ptr<SecretEntry> TresorSecretStorage::GetSecretByName(const string &name,
                                                             optional_ptr<CatalogTransaction> transaction) {
	auto caller = CallerOf(transaction, CallerPurpose::USE);
	shared_ptr<View> view;
	auto list = Snapshot(caller, view);
	if (!view) {
		return nullptr;
	}
	for (auto &d : list) {
		// a secret the caller may see but not use is not one it can have by name: not found here, so a
		// local secret of that name is not shadowed by an error
		if (StringUtil::CIEquals(d.name, name) && Lookupable(d) && d.May("use")) {
			auto material = MaterialOf(caller, *view, d, transaction);
			return material ? make_uniq<SecretEntry>(EntryOf(std::move(material))) : nullptr;
		}
	}
	return nullptr;
}

vector<SecretEntry> TresorSecretStorage::AllSecrets(optional_ptr<CatalogTransaction> transaction) {
	auto caller = CallerOf(transaction, CallerPurpose::USE);
	shared_ptr<View> view;
	vector<Descriptor> list;
	vector<SecretEntry> out;
	try {
		// never throws: duckdb_secrets() must work while a service is down or a session's grant is over - a session's
		// statement that cannot list lists nothing here (a listing sends duckdb nowhere else)
		list = Snapshot(caller, view);
	} catch (std::exception &) {
		if (caller.IsNode()) {
			throw;
		}
		return out;
	}
	if (!view) {
		return out;
	}
	// descriptors only: listing never fetches material
	for (auto &d : list) {
		if (Lookupable(d)) {
			auto secret =
			    make_uniq<KeyValueSecret>(d.scope, Identifier(d.type), Identifier(ProviderOf(d)), Identifier(d.name));
			out.push_back(EntryOf(std::move(secret)));
		}
	}
	return out;
}

shared_ptr<TresorSession> TresorSecretStorage::Current() {
	lock_guard<mutex> guard(lock);
	return session;
}

bool TresorSecretStorage::VariableOf(const Caller &caller, const string &name, string &value,
                                     optional_ptr<ClientContext> context) {
	if (!caller.refused.empty()) {
		throw PermissionException("tresor: %s: %s", storage_name, caller.refused);
	}
	auto view = ViewOf(caller);
	if (!view) {
		if (caller.PerStatement() && Current() == caller.session) {
			NoList(caller); // an acting session that ended while its statement ran (specs/061)
		}
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	auto now = NowSeconds();
	// logged off, or emptied since ViewOf (specs/025): nothing from the cache
	if (!caller.session->LoggedOff()) {
		lock_guard<mutex> guard(lock);
		auto cached = Serves(caller, *view) ? view->variables.find(name) : view->variables.end();
		if (cached != view->variables.end() && cached->second.valid_until > now) {
			value = cached->second.value;
			if (auto live = audit.lock()) {
				live->Count("lookup", "ok", true);
			}
			return true;
		}
	}
	auto audited = Audit("lookup", caller, context);
	audited.Secret(name, "variable").Called();
	ServiceResponse response;
	try {
		response = caller.Call("GET", "/v1/variables/" + Encode(name));
	} catch (std::exception &ex) {
		audited.Failed(ex);
		throw;
	}
	auto &host = caller.session->Info().host;
	if (response.status == 404) {
		audited.Answer(response);
		return false;
	}
	if (response.status == 403) {
		audited.Answer(response);
		throw PermissionException("tresor: you may not use the variable %s in %s (%s)", name, host,
		                          DescribeProblem(response.status, response.body));
	}
	if (response.status != 200) {
		audited.Answer(response);
		throw IOException("tresor: the variable %s of %s: %s", name, host,
		                  DescribeProblem(response.status, response.body));
	}
	JsonDoc doc(response.body);
	auto root = doc.Root();
	auto found = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "value") : nullptr;
	if (!found || !yyjson_is_str(found)) {
		audited.Error("invalid", "the variable came without a string value");
		throw IOException("tresor: the variable %s of %s came without a string value", name, host);
	}
	auto sensitive = yyjson_obj_get(root, "sensitive");
	value = string(yyjson_get_str(found), yyjson_get_len(found));
	// a sensitive value (material the service keeps as a secret) no longer than a secret's material; another for
	// as long as a list is trusted - each caller's own, never shared. A value with an expiry (one the service
	// generated, specs/037) until shortly before it, as a dynamic secret; an expiry it cannot read, not at all
	auto lifetime = sensitive && yyjson_is_true(sensitive) ? STATIC_MATERIAL_SECONDS : LIST_TTL_SECONDS;
	auto valid_until = ValidUntil(root, now, lifetime, false);
	{
		lock_guard<mutex> guard(lock);
		if (Serves(caller, *view)) {
			// expired ones go now, as material does
			for (auto it = view->variables.begin(); it != view->variables.end();) {
				it = it->second.valid_until <= now ? view->variables.erase(it) : std::next(it);
			}
			if (valid_until > now) {
				auto &entry = view->variables[name];
				entry.value = value;
				entry.valid_until = valid_until;
				entry.held = PoolBytes(pool, sizeof(CachedVariable) + BytesOf(name) + value.size());
			} else {
				view->variables.erase(name);
			}
		}
	}
	audited.Ok();
	return true;
}

void TresorSecretStorage::ResetCaches(const TresorSession &which) {
	lock_guard<mutex> guard(lock);
	if (session.get() != &which) {
		return; // another ATTACH of this name serves now
	}
	node = make_shared_ptr<View>();
	acl_views.clear();
	acting_views.clear();
	refusals_told.clear();
	generation++;
	epoch++;
}

bool TresorSecretStorage::Serves(const Caller &caller, const View &view) const {
	if (session != caller.session) {
		return false;
	}
	if (caller.IsNode()) {
		return node.get() == &view;
	}
	if (caller.PerStatement()) {
		auto views = acting_views.find(caller.acl_session);
		if (views == acting_views.end()) {
			return false;
		}
		auto found = views->second.find(caller.statement);
		return found != views->second.end() && found->second.get() == &view;
	}
	auto found = acl_views.find(caller.acl_session);
	return found != acl_views.end() && found->second.get() == &view;
}

void TresorSecretStorage::InvalidateVariable(const string &name) {
	lock_guard<mutex> guard(lock);
	if (node) {
		node->variables.erase(name);
	}
	for (auto &view : acl_views) {
		view.second->variables.erase(name);
	}
	for (auto &views : acting_views) {
		for (auto &view : views.second) {
			view.second->variables.erase(name);
		}
	}
}

void TresorSecretStorage::Invalidate(const string &name) {
	lock_guard<mutex> guard(lock);
	generation++;
	auto stale = [&](View &view) {
		view.listed_at = 0;
		view.failed_at = 0;
		view.materials.erase(name);
		for (auto it = view.mints.begin(); it != view.mints.end();) {
			it = it->second.secret == name ? view.mints.erase(it) : std::next(it);
		}
	};
	if (node) {
		stale(*node);
	}
	for (auto &view : acl_views) {
		stale(*view.second);
	}
	for (auto &views : acting_views) {
		for (auto &view : views.second) {
			stale(*view.second);
		}
	}
}

unique_ptr<const BaseSecret> TresorSecretStorage::RefreshMaterial(const string &name,
                                                                  optional_ptr<CatalogTransaction> transaction) {
	auto caller = CallerOf(transaction, CallerPurpose::USE);
	shared_ptr<View> view;
	for (auto &d : Snapshot(caller, view)) {
		if (!StringUtil::CIEquals(d.name, name) || !Lookupable(d) || !d.May("use")) {
			continue;
		}
		// only a dynamic secret is refreshed: a static one's credential is fixed in the service, and
		// re-creating it would be a write (the rotation is the service's business)
		if (!d.dynamic || !RefreshableType(d.type)) {
			throw InvalidInputException("tresor: the secret %s of %s is not a dynamic %s secret - there is "
			                            "nothing to refresh",
			                            d.name, storage_name, d.type);
		}
		{
			// fresh, not cached: the credential in hand was just refused. A mint made by another refresh a
			// moment ago is the answer to this one too (requests of one scan may refresh in parallel); a
			// mint made by an ordinary lookup is not - it may be the very credential that was refused
			lock_guard<mutex> guard(lock);
			// emptied since the list was taken (specs/025): nothing of the previous login's
			auto cached = Serves(caller, *view) ? view->materials.find(d.name) : view->materials.end();
			auto now = NowSeconds();
			if (cached != view->materials.end() && cached->second.version == d.version &&
			    cached->second.refreshed_at != 0 && now - cached->second.refreshed_at < FRESH_MINT_SECONDS &&
			    cached->second.valid_until > now) {
				return cached->second.secret->Clone();
			}
			view->materials.erase(d.name);
		}
		auto material = MaterialOf(caller, *view, d, transaction, "refresh");
		if (!material) {
			break;
		}
		lock_guard<mutex> guard(lock);
		auto cached = view->materials.find(d.name);
		if (cached != view->materials.end()) {
			cached->second.refreshed_at = NowSeconds();
		}
		return material;
	}
	if (!caller.session) {
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	if (!caller.refused.empty()) {
		throw PermissionException("tresor: %s", caller.refused);
	}
	throw InvalidInputException("tresor: %s has no secret %s this caller may use", storage_name, name);
}

Audited TresorSecretStorage::Audit(const string &kind, const Caller &caller, optional_ptr<ClientContext> context) {
	Audited audited(audit, kind, context);
	audited.For(caller, storage_name);
	return audited;
}

string TresorSecretStorage::ServiceName(const Caller &caller, const string &name) {
	shared_ptr<View> view;
	try {
		for (auto &d : Snapshot(caller, view)) {
			if (StringUtil::CIEquals(d.name, name)) {
				return d.name;
			}
		}
	} catch (PermissionException &) {
		// the session's grant refused while listing: the caller's own request meets the refusal, and records it
	}
	return CanonicalName(name);
}

unique_ptr<SecretEntry> TresorSecretStorage::StoreSecret(unique_ptr<const BaseSecret> secret,
                                                         OnCreateConflict on_conflict,
                                                         optional_ptr<CatalogTransaction> transaction) {
	if (!Current()) {
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	auto key_value = dynamic_cast<const KeyValueSecret *>(secret.get());
	if (!key_value) {
		throw InvalidInputException("tresor: only key-value secrets can be stored in %s", storage_name);
	}
	if (secret->GetProvider() == Identifier("tresor")) {
		// httpfs's REFRESH auto re-created a service secret through the tresor provider, which fetched it
		// from the service (and cached it): a refresh, not a write - nothing goes back, and no caller is asked for
		// (a session's MANAGE caller would wait for its grant, specs/056)
		return make_uniq<SecretEntry>(EntryOf(secret->Clone()));
	}
	auto caller = CallerOf(transaction, CallerPurpose::MANAGE);
	if (!caller.session) {
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	// a name the protocol lets a service refuse is never written (specs/016): checked first, before any request -
	// even the listing that finds an existing spelling - and also where a permissive service holds one already
	string why;
	if (!ProtocolName(CanonicalName(secret->GetName().GetIdentifierName()), why)) {
		throw InvalidInputException("tresor: a secret's name in %s %s", storage_name, why);
	}
	auto name = ServiceName(caller, secret->GetName().GetIdentifierName());
	auto audited = Audit("write", caller, transaction ? transaction->context : nullptr);
	audited.Secret(name, secret->GetType().GetIdentifierName()).Called();
	std::map<std::string, std::string> headers;
	if (on_conflict == OnCreateConflict::ERROR_ON_CONFLICT || on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
		headers["If-None-Match"] = "*"; // CREATE / IF NOT EXISTS: never overwrite
	} else if (on_conflict != OnCreateConflict::REPLACE_ON_CONFLICT) {
		throw InternalException("tresor: unexpected conflict mode for a secret");
	}
	ServiceResponse response;
	try {
		response = caller.Call("PUT", "/v1/secrets/" + Encode(name), SecretBody(*key_value), headers);
	} catch (std::exception &ex) {
		audited.Failed(ex);
		throw;
	}
	Invalidate(name);
	if (response.status == 412 && on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
		audited.None(); // IF NOT EXISTS, and it exists: nothing to do
	} else if (response.status == 412) {
		audited.Error("invalid", "a secret of this name already exists");
	} else {
		audited.Answer(response);
	}
	if (response.status == 412) {
		if (on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
			return nullptr; // duckdb's IF NOT EXISTS contract: nothing created, no entry
		}
		throw InvalidInputException("Persistent secret with name %s already exists in secret storage '%s'!", name,
		                            storage_name);
	}
	if (response.status == 403) {
		throw PermissionException("tresor: you may not %s the secret %s in %s (%s)",
		                          on_conflict == OnCreateConflict::REPLACE_ON_CONFLICT ? "create or replace" : "create",
		                          name, storage_name, DescribeProblem(response.status, response.body));
	}
	if (response.status != 200 && response.status != 201) {
		throw InvalidInputException("tresor: storing the secret %s in %s: %s", name, storage_name,
		                            DescribeProblem(response.status, response.body));
	}
	auto entry = EntryOf(secret->Clone());
	return make_uniq<SecretEntry>(std::move(entry));
}

void TresorSecretStorage::DropSecretByName(const Identifier &name_p, OnEntryNotFound on_entry_not_found,
                                           optional_ptr<CatalogTransaction> transaction) {
	auto caller = CallerOf(transaction, CallerPurpose::MANAGE);
	if (!caller.session) {
		throw InvalidInputException("tresor: %s is detached", storage_name);
	}
	auto name = ServiceName(caller, name_p.GetIdentifierName());
	auto audited = Audit("drop", caller, transaction ? transaction->context : nullptr);
	audited.Secret(name).Called();
	ServiceResponse response;
	try {
		response = caller.Call("DELETE", "/v1/secrets/" + Encode(name));
	} catch (std::exception &ex) {
		audited.Failed(ex);
		throw;
	}
	Invalidate(name);
	if (response.status == 404 && on_entry_not_found != OnEntryNotFound::THROW_EXCEPTION) {
		audited.None(); // IF EXISTS, and it does not: nothing to do
	} else {
		audited.Answer(response);
	}
	if (response.status == 404) {
		if (on_entry_not_found == OnEntryNotFound::THROW_EXCEPTION) {
			throw InvalidInputException("Failed to remove non-existent persistent secret '%s' in secret storage '%s'",
			                            name, storage_name);
		}
		return;
	}
	if (response.status == 403) {
		throw PermissionException("tresor: you may not delete the secret %s in %s (%s)", name, storage_name,
		                          DescribeProblem(response.status, response.body));
	}
	if (response.status != 204 && response.status != 200) {
		throw InvalidInputException("tresor: deleting the secret %s in %s: %s", name, storage_name,
		                            DescribeProblem(response.status, response.body));
	}
}

optional_ptr<TresorSecretStorage> FindStorage(ClientContext &context, const string &name) {
	auto registry = ObjectCache::GetObjectCache(context).GetOrCreate<StorageRegistry>(StorageRegistry::ObjectType());
	if (!registry) {
		return nullptr;
	}
	lock_guard<mutex> guard(registry->lock);
	auto existing = registry->storages.find(StringUtil::Lower(name));
	return existing == registry->storages.end() ? nullptr : existing->second;
}

TresorSecretStorage &StorageFor(ClientContext &context, const string &name) {
	auto &manager = SecretManager::Get(context);
	// duckdb loads its own storages (memory, local_file) lazily, at the first secret operation: have it do
	// so now, or a tresor storage registered first under one of their names would break its initialization
	(void)manager.AllSecrets(CatalogTransaction::GetSystemCatalogTransaction(context));
	auto registry = ObjectCache::GetObjectCache(context).GetOrCreate<StorageRegistry>(StorageRegistry::ObjectType());
	if (!registry) {
		throw InternalException("tresor: the storage registry's cache key is taken by another object");
	}
	lock_guard<mutex> guard(registry->lock);
	auto key = StringUtil::Lower(name);
	auto existing = registry->storages.find(key);
	if (existing != registry->storages.end()) {
		return *existing->second;
	}
	// specs/048: a computed param of this storage's secrets is reached through secret_compute (duckdb-ext-common
	// spec 020) - provided for the name before the storage is registered, so a tresor storage exists under a name
	// only with tresor's provision. Another provider of the name: nothing is registered. Another version of the
	// contract: the storage serves lookups, and computes nothing through it
	auto provision = registry->provisions.find(key);
	if (provision == registry->provisions.end()) {
		string why;
		auto compute = secret_compute::SecretCompute::Reach(ObjectCache::GetObjectCache(context), why);
		if (compute) {
			auto provider = make_shared_ptr<TresorComputeProvider>();
			if (!compute->Provide(name, provider)) {
				throw InvalidInputException("tresor: cannot attach as \"%s\": another extension computes secret "
				                            "params for a storage of that name",
				                            name);
			}
			provision = registry->provisions.emplace(key, std::move(provider)).first;
		}
	}
	// the offset must be unique among the instance's storages (duckdb's tie-break rule) and stay below 100,
	// where it would start to outweigh one character of scope: skip the taken ones
	while (registry->next_offset < 100) {
		auto storage =
		    make_uniq<TresorSecretStorage>(*context.db, name, registry->next_offset++, TresorAudit::Get(*context.db));
		auto &ref = *storage;
		try {
			manager.LoadSecretStorage(std::move(storage));
		} catch (InvalidConfigurationException &ex) {
			if (StringUtil::Contains(ex.what(), "tie break score collides")) {
				continue;
			}
			throw InvalidInputException("tresor: cannot attach as \"%s\": %s", name, ErrorData(ex).RawMessage());
		}
		registry->storages[key] = &ref;
		if (provision != registry->provisions.end()) {
			provision->second->Bind(ref);
		}
		return ref;
	}
	throw InvalidInputException("tresor: too many distinct names attached in this process - reuse a name");
}

} // namespace tresor
} // namespace duckdb
