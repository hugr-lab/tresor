#include "tresor_catalog.hpp"
#include "tresor_events.hpp"
#include "tresor_login.hpp"
#include "tresor_storage.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/settings.hpp"

#include <chrono>
#include <map>
#include <stdexcept>

// A computed param (specs/048): a value the service computes from the caller's bytes - a backup key's unwrap of a
// wrapped content key - served by POST /v1/secrets/{name}/mint, never part of the material. A consumer reaches it
// through duckdb-ext-common's secret_compute (spec 020) by the storage a secret came from, never naming tresor;
// corp.mint() is the same call in SQL, a diagnostic. Nothing here logs, caches beyond the service's cache_ttl, or
// puts into a message the input or a computed byte.

namespace duckdb {
namespace tresor {

using namespace duckdb_yyjson; // NOLINT
using secret_compute::ComputedValue;
using secret_compute::ComputeError;
using secret_compute::ComputeErrorKind;
using secret_compute::ComputeRequest;

namespace {

constexpr idx_t MAX_INPUT_BYTES = 64 * 1024; // the protocol's bound; a service caps each operation lower
constexpr idx_t MAX_CACHED_PER_VIEW = 256;
constexpr int64_t MAX_CACHE_TTL_SECONDS = 86400; // a value reused no longer than a day, whatever the service says

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//! SHA-256 (FIPS 180-4) as lower-case hex: the input's name in the audit and the cache key, as the service's audit
//! names it. Not a secret's protection: nothing is derived from it.
string Sha256Hex(const string &message) {
	static const uint32_t k[64] = {
	    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
	uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	auto rotr = [](uint32_t x, int n) {
		return (x >> n) | (x << (32 - n));
	};
	string padded = message;
	padded.push_back(char(0x80));
	while (padded.size() % 64 != 56) {
		padded.push_back(char(0));
	}
	uint64_t bits = uint64_t(message.size()) * 8;
	for (int i = 7; i >= 0; i--) {
		padded.push_back(char((bits >> (i * 8)) & 0xFF));
	}
	for (idx_t chunk = 0; chunk < padded.size(); chunk += 64) {
		uint32_t w[64];
		for (int i = 0; i < 16; i++) {
			auto p = reinterpret_cast<const unsigned char *>(padded.data() + chunk + i * 4);
			w[i] = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
		}
		for (int i = 16; i < 64; i++) {
			auto s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
			auto s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16] + s0 + w[i - 7] + s1;
		}
		uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
		for (int i = 0; i < 64; i++) {
			auto t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
			auto t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
			hh = g;
			g = f;
			f = e;
			e = d + t1;
			d = c;
			c = b;
			b = a;
			a = t1 + t2;
		}
		h[0] += a;
		h[1] += b;
		h[2] += c;
		h[3] += d;
		h[4] += e;
		h[5] += f;
		h[6] += g;
		h[7] += hh;
	}
	static const char *hex = "0123456789abcdef";
	string out;
	for (auto word : h) {
		for (int i = 28; i >= 0; i -= 4) {
			out.push_back(hex[(word >> i) & 0xF]);
		}
	}
	return out;
}

//! A string of bytes, wiped when it goes (a decoded value before it is copied out).
struct WipedString {
	string bytes;
	~WipedString() {
		secret_compute::Wipe(&bytes[0], bytes.size());
	}
};

//! Is a statement running on this context (set at a query's start, reset at its end)? An active transaction alone
//! stays between the statements of a BEGIN.
bool StatementRunning(ClientContext &context) {
	return context.transaction.HasActiveTransaction() && context.transaction.GetActiveQuery() != MAXIMUM_QUERY_ID;
}

//! The kind of a failure an exception tells: the service or the IdP unreachable, a refused grant, anything else.
ComputeErrorKind KindOf(const std::exception &ex) {
	ErrorData error(ex);
	switch (error.Type()) {
	case ExceptionType::PERMISSION:
		return ComputeErrorKind::DENIED;
	case ExceptionType::IO:
	case ExceptionType::HTTP:
	case ExceptionType::CONNECTION:
	// the statement interrupted while tresor waited (for a login): neither a refusal nor an operator's to fix
	case ExceptionType::INTERRUPT:
		return ComputeErrorKind::UNAVAILABLE;
	default:
		return ComputeErrorKind::FAILED;
	}
}

bool Fail(ComputeError &error, ComputeErrorKind kind, const string &message) {
	error.Set(kind, message);
	return false;
}

} // namespace

void TresorComputeProvider::Bind(TresorSecretStorage &storage_p) {
	lock_guard<mutex> guard(lock);
	storage = &storage_p;
}

bool TresorComputeProvider::Compute(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
                                    ComputeError &error) noexcept {
	try {
		optional_ptr<TresorSecretStorage> bound;
		{
			lock_guard<mutex> guard(lock);
			bound = storage;
		}
		if (!bound) {
			// provided, but the storage never registered (a name the secret manager held already)
			error.Set(ComputeErrorKind::NOT_COMPUTED, "tresor provides no storage named '" + request.storage + "'");
			return false;
		}
		return bound->Compute(context, request, out, error);
	} catch (...) {
		out.Clear();
		error.Set(ComputeErrorKind::FAILED, "tresor: computing a secret param failed");
		return false;
	}
}

bool TresorSecretStorage::Compute(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
                                  ComputeError &error) noexcept {
	out.Clear();
	error = ComputeError();
	try {
		if (ComputeFor(context, request, out, error)) {
			return true;
		}
	} catch (std::exception &ex) {
		// in tresor's words: an exception's text may quote the service or the IdP, never the input (none carries it)
		auto kind = KindOf(ex);
		try {
			error.Set(kind, "tresor: computing " + request.param + " of the secret " + request.secret + " in " +
			                    storage_name + ": " + ErrorData(ex).RawMessage());
		} catch (...) {
			error.Set(kind, "tresor: computing a secret param failed");
		}
	} catch (...) {
		error.Set(ComputeErrorKind::FAILED, "tresor: computing a secret param failed");
	}
	out.Clear();
	if (error.kind == ComputeErrorKind::NONE) {
		error.Set(ComputeErrorKind::FAILED, "tresor: computing a secret param failed");
	}
	return false;
}

bool TresorSecretStorage::ComputeFor(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
                                     ComputeError &error) {
	auto what = request.param + " of the secret " + request.secret + " in " + storage_name;
	if (!StatementRunning(context)) {
		// whom it computes for is the statement's caller: between statements that would be the node
		return Fail(error, ComputeErrorKind::DENIED, "tresor: computing " + what + ": no statement is running");
	}
	auto caller = CallerFor(&context, CallerPurpose::USE);
	if (!caller.session) {
		return Fail(error, ComputeErrorKind::NOT_COMPUTED, "tresor: " + storage_name + " is detached");
	}
	if (!caller.refused.empty()) {
		// a wait for the acl session's grant that the statement's interrupt ended is no refusal
		return Fail(error, context.IsInterrupted() ? ComputeErrorKind::UNAVAILABLE : ComputeErrorKind::DENIED,
		            "tresor: " + storage_name + ": " + caller.refused);
	}
	auto &host = caller.session->Info().host;
	auto &capabilities = caller.session->Info().capabilities;
	auto mint = capabilities.find("mint");
	if (mint == capabilities.end() || !mint->second) {
		return Fail(error, ComputeErrorKind::NOT_COMPUTED,
		            "tresor: " + host + " (" + storage_name + ") does not serve computed params");
	}
	if (request.input.size() > MAX_INPUT_BYTES) {
		return Fail(error, ComputeErrorKind::INVALID_INPUT, "tresor: computing " + what + ": the input is over 64 KiB");
	}
	shared_ptr<View> view;
	optional_ptr<const Descriptor> found;
	auto list = Snapshot(caller, view);
	for (auto &d : list) {
		if (StringUtil::CIEquals(d.name, request.secret) && d.type != "tresor") {
			found = &d;
			break;
		}
	}
	if (!view || !found) {
		// a list the statement's interrupt ended (its wait for a login tresor_login started) is not an answer
		return Fail(error, context.IsInterrupted() ? ComputeErrorKind::UNAVAILABLE : ComputeErrorKind::NOT_COMPUTED,
		            "tresor: " + storage_name + " lists no secret " + request.secret + " for this caller");
	}
	auto &d = *found;
	if (!d.May("use")) {
		return Fail(error, ComputeErrorKind::DENIED, "tresor: you may not use the secret " + d.name + " in " + host);
	}
	auto param = StringUtil::Lower(request.param);
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	// the material's computed params (mint+<operation>://): from the cache, as a lookup reads it, else fetched
	string operation; // the one the param's value names (specs/050): sent, and checked by the service
	// a call not let in - the service refused the renewed login (a 401 after the retry), or it was logged off - is
	// DENIED wherever it comes, the material's fetch or the mint; a DETACH meanwhile computes nothing
	auto not_let_in = [&](const string &why) {
		if (Current() != caller.session) {
			return Fail(error, ComputeErrorKind::NOT_COMPUTED, "tresor: " + storage_name + " is detached");
		}
		return Fail(error, ComputeErrorKind::DENIED, "tresor: computing " + what + ": " + why);
	};
	string refused_login;
	auto declares = [&](bool fresh) -> int {
		if (fresh) {
			lock_guard<mutex> guard(lock);
			view->materials.erase(d.name);
		}
		vector<std::pair<string, string>> operations;
		int status = 0;
		unique_ptr<const BaseSecret> material;
		try {
			material = MaterialOf(caller, *view, d, &transaction, "lookup", &operations, &status);
		} catch (IOException &ex) {
			if (status == 0 || status == 429 || status == 502 || status == 503 || status == 504) {
				throw; // unreachable, or down for now: UNAVAILABLE
			}
			// a material the service answered but will not serve (403 mint_refused, 500, no params): FAILED
			throw std::runtime_error(ErrorData(ex).RawMessage());
		} catch (InvalidInputException &ex) {
			if (status != NOT_LET_IN) {
				throw; // the material's own (a param it cannot hold): FAILED
			}
			refused_login = ErrorData(ex).RawMessage();
			return -2;
		}
		if (!material) {
			return -1; // gone, or no longer the caller's to use
		}
		for (auto &computed : operations) {
			if (computed.first == param) {
				operation = computed.second;
				return 1;
			}
		}
		return 0;
	};
	auto declared = declares(false);
	if (declared == -2) {
		return not_let_in(refused_login);
	}
	if (declared < 0) {
		return Fail(error, ComputeErrorKind::DENIED,
		            "tresor: the secret " + d.name + " of " + host + " is no longer this caller's to use");
	}
	if (declared == 0) {
		return Fail(error, ComputeErrorKind::NOT_COMPUTED,
		            "tresor: the secret " + d.name + " of " + host + " has no computed param " + param);
	}
	// the consumer's expected operation (specs/050): a reference that names another computes nothing
	if (!request.operation.empty() && request.operation != operation) {
		return Fail(error, ComputeErrorKind::NOT_COMPUTED,
		            "tresor: the secret " + d.name + " of " + host + " computes " + param + " by " + operation +
		                ", not " + request.operation);
	}

	// the cache, only where the service allowed it (cache_ttl): this caller's view, never another's
	auto digest = Sha256Hex(request.input);
	std::map<string, string> context_sorted(request.context.begin(), request.context.end());
	// every part length-prefixed: no two (secret, version, param, operation, input, context) share a key
	auto part = [](const string &text) {
		return std::to_string(text.size()) + ":" + text;
	};
	string key = part(d.name) + part(d.version) + part(param) + part(operation) + part(digest);
	for (auto &entry : context_sorted) {
		key += part(entry.first) + part(entry.second);
	}
	auto now = NowSeconds();
	{
		lock_guard<mutex> guard(lock);
		if (Serves(caller, *view)) {
			// what can no longer be served goes now, wiped: expired, or of a version or secret the list no longer
			// names
			for (auto it = view->mints.begin(); it != view->mints.end();) {
				auto listed = std::find_if(list.begin(), list.end(), [&](const Descriptor &other) {
					return other.name == it->second.secret && other.version == it->second.version;
				});
				it = it->second.valid_until <= now || listed == list.end() ? view->mints.erase(it) : std::next(it);
			}
		}
		auto cached = Serves(caller, *view) ? view->mints.find(key) : view->mints.end();
		if (cached != view->mints.end() && cached->second.valid_until > now && cached->second.value) {
			out.Set(cached->second.value->Data(), cached->second.value->Size());
			if (auto live = audit.lock()) {
				live->Count("mint", "ok", true);
			}
			return true;
		}
	}

	auto audited = Audit("mint", caller, &context);
	audited.Secret(d.name, d.type, d.dynamic).Detail(param + " sha256:" + digest).Called();
	string body = "{\"param\":" + JsonString(param) + ",\"operation\":" + JsonString(operation) +
	              ",\"input\":" + JsonString(Blob::ToBase64(string_t(request.input.data(), request.input.size())));
	if (!context_sorted.empty()) {
		string fields;
		for (auto &entry : context_sorted) {
			fields += (fields.empty() ? "" : ",") + JsonString(entry.first) + ":" + JsonString(entry.second);
		}
		body += ",\"context\":{" + fields + "}";
	}
	body += "}";
	ServiceResponse response;
	try {
		response = caller.Call("POST", "/v1/secrets/" + EncodePathSegment(d.name) + "/mint", body);
	} catch (InvalidInputException &ex) {
		audited.Failed(ex);
		return not_let_in(ErrorData(ex).RawMessage());
	} catch (std::exception &ex) {
		audited.Failed(ex);
		throw; // mapped by Compute: a refused grant DENIED, an unreachable service UNAVAILABLE
	}
	auto problem = [&]() {
		return "tresor: computing " + param + " of the secret " + d.name + " of " + host + ": " +
		       DescribeProblem(response.status, response.body);
	};
	if (response.status != 200) {
		audited.Answer(response);
		string type;
		{
			JsonDoc problem_doc(response.body);
			auto problem_type = problem_doc.Root() && yyjson_is_obj(problem_doc.Root())
			                        ? yyjson_obj_get(problem_doc.Root(), "type")
			                        : nullptr;
			type = problem_type && yyjson_is_str(problem_type) ? yyjson_get_str(problem_type) : "";
		}
		if (response.status == 401 || (response.status == 403 && (type == "no_verb" || type == "actor_not_allowed"))) {
			return Fail(error, ComputeErrorKind::DENIED, problem());
		}
		if (response.status == 404) {
			// read the material again: the param no longer an operation, or the secret gone
			auto again = declares(true);
			if (again == -2) {
				return not_let_in(refused_login);
			}
			return Fail(error, again < 0 ? ComputeErrorKind::DENIED : ComputeErrorKind::NOT_COMPUTED, problem());
		}
		if (response.status == 422) {
			return Fail(error, ComputeErrorKind::INVALID_INPUT, problem());
		}
		if (response.status == 503 || response.status == 429 || response.status == 502 || response.status == 504) {
			return Fail(error, ComputeErrorKind::UNAVAILABLE, problem());
		}
		return Fail(error, ComputeErrorKind::FAILED, problem());
	}
	// the body holds the value: wiped once read, as the decoded bytes are
	WipedString answer;
	answer.bytes = std::move(response.body);
	JsonDoc doc(answer.bytes);
	auto root = doc.Root();
	auto value = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "value") : nullptr;
	WipedString decoded;
	try {
		if (!value || !yyjson_is_str(value)) {
			throw InvalidInputException("no value");
		}
		decoded.bytes = Blob::FromBase64(string_t(yyjson_get_str(value), yyjson_get_len(value)));
	} catch (std::exception &) {
		audited.Error("invalid", "the service answered a mint without a base64 value");
		return Fail(error, ComputeErrorKind::FAILED,
		            "tresor: computing " + param + " of the secret " + d.name + " of " + host +
		                ": the service answered without a base64 value");
	}
	if (decoded.bytes.empty() || !out.Set(const_data_ptr_cast(decoded.bytes.data()), decoded.bytes.size())) {
		audited.Error("invalid", "the service answered a mint with an empty or oversized value");
		return Fail(error, ComputeErrorKind::FAILED,
		            "tresor: computing " + param + " of the secret " + d.name + " of " + host +
		                ": the service answered an empty value, or one over " +
		                std::to_string(ComputedValue::CAPACITY) + " bytes");
	}
	audited.Ok();
	auto ttl = root ? yyjson_obj_get(root, "cache_ttl") : nullptr;
	int64_t cache_ttl = ttl && yyjson_is_int(ttl) ? yyjson_get_sint(ttl) : 0;
	cache_ttl = MinValue<int64_t>(cache_ttl, MAX_CACHE_TTL_SECONDS);
	if (cache_ttl > 0) {
		lock_guard<mutex> guard(lock);
		if (Serves(caller, *view)) {
			for (auto it = view->mints.begin(); it != view->mints.end();) {
				it = it->second.valid_until <= now ? view->mints.erase(it) : std::next(it);
			}
			while (view->mints.size() >= MAX_CACHED_PER_VIEW) {
				auto oldest = view->mints.begin();
				for (auto it = view->mints.begin(); it != view->mints.end(); ++it) {
					if (it->second.order < oldest->second.order) {
						oldest = it;
					}
				}
				view->mints.erase(oldest);
			}
			MintCached entry;
			entry.secret = d.name;
			entry.version = d.version;
			entry.valid_until = now + cache_ttl;
			entry.order = ++view->mint_order;
			entry.value = make_uniq<ComputedValue>();
			entry.value->Set(out.Data(), out.Size());
			entry.held = PoolBytes(pool, sizeof(MintCached) + sizeof(ComputedValue) + BytesOf(key));
			view->mints[key] = std::move(entry);
		}
	}
	return true;
}

namespace {

void MintFun(TresorSecretStorage &storage, DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	if (!Settings::Get<AllowUnredactedSecretsSetting>(context)) {
		throw InvalidInputException("%s.mint: computed secret params are not shown (allow_unredacted_secrets = false)",
		                            storage.GetName());
	}
	for (idx_t row = 0; row < args.size(); row++) {
		auto secret = args.data[0].GetValue(row);
		auto param = args.data[1].GetValue(row);
		auto input = args.data[2].GetValue(row);
		if (secret.IsNull() || param.IsNull() || input.IsNull()) {
			result.SetValue(row, Value(LogicalType::BLOB));
			continue;
		}
		ComputeRequest request;
		request.storage = storage.GetName();
		request.secret = secret.ToString();
		request.param = param.ToString();
		request.input = StringValue::Get(input);
		if (args.ColumnCount() > 3) {
			auto map = args.data[3].GetValue(row);
			if (!map.IsNull()) {
				for (auto &entry : ListValue::GetChildren(map)) {
					auto &pair = StructValue::GetChildren(entry);
					if (!pair[0].IsNull() && !pair[1].IsNull()) {
						request.context[pair[0].ToString()] = pair[1].ToString();
					}
				}
			}
		}
		ComputedValue value;
		ComputeError error;
		if (!storage.Compute(context, request, value, error)) {
			auto message = error.Message();
			switch (error.kind) {
			case ComputeErrorKind::DENIED:
				throw PermissionException(message);
			case ComputeErrorKind::UNAVAILABLE:
			case ComputeErrorKind::FAILED:
				throw IOException(message);
			default:
				throw InvalidInputException(message);
			}
		}
		result.SetValue(row, Value::BLOB(value.Data(), value.Size()));
	}
}

} // namespace

ScalarFunctionSet MintFunction(shared_ptr<TresorSession> session, TresorSecretStorage &storage) {
	ScalarFunctionSet set(Identifier("mint"));
	auto call = [&storage](DataChunk &args, ExpressionState &state, Vector &result) {
		MintFun(storage, args, state, result);
	};
	auto text = LogicalType::VARCHAR;
	ScalarFunction plain(Identifier("mint"),
	                     {FunctionParameter(Identifier("secret"), text), FunctionParameter(Identifier("param"), text),
	                      FunctionParameter(Identifier("input"), LogicalType::BLOB)},
	                     LogicalType::BLOB, call);
	ScalarFunction with_context(Identifier("mint"),
	                            {FunctionParameter(Identifier("secret"), text),
	                             FunctionParameter(Identifier("param"), text),
	                             FunctionParameter(Identifier("input"), LogicalType::BLOB),
	                             FunctionParameter(Identifier("context"), LogicalType::MAP(text, text))},
	                            LogicalType::BLOB, call);
	for (auto *function : {&plain, &with_context}) {
		function->SetVolatile(); // never folded into a plan: EXPLAIN would show the value
		function->SetFallible();
		set.AddFunction(*function);
	}
	return set;
}

} // namespace tresor
} // namespace duckdb
