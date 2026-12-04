#include "compute_consumer_extension.hpp"

#include "secret_compute.hpp"

#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <atomic>
#include <thread>

// A consumer of duckdb-ext-common's secret_compute (spec 020) that knows nothing of tresor (specs/048): it finds a
// secret through DuckDB's secret manager, reads its param through its own class (the type it registers, as mssql
// registers mssql_backup_key), and for a param marked computed asks the storage the secret came from.
//
//   SELECT compute_consumer('bk', 'abc'::BLOB, '9A1F00', NULL);   -- the unwrap of the input, by the secret's storage
//   SELECT compute_consumer('bk', 'abc'::BLOB, NULL, 'lab');      -- the secret of that storage
//   SELECT compute_consumer_parallel('bk', 'abc'::BLOB, 8);       -- 8 threads at once with the statement's context
//   SELECT compute_consumer_choose('az://b/x.bak', '3c0700');     -- storage.name of the longest scope's secrets that
//   hold it SELECT compute_consumer_after('bk', 'abc'::BLOB);              -- called again once the statement ended
//   SELECT compute_consumer_last();                                -- ... and what that call answered
//   SELECT compute_consumer_restamp();                             -- the registry stamped as another build's

namespace duckdb {

namespace {

using secret_compute::ComputedValue;
using secret_compute::ComputeError;
using secret_compute::ComputeErrorKind;
using secret_compute::ComputeRequest;
using secret_compute::SecretCompute;

const char *KindName(ComputeErrorKind kind) {
	switch (kind) {
	case ComputeErrorKind::NONE:
		return "NONE";
	case ComputeErrorKind::DENIED:
		return "DENIED";
	case ComputeErrorKind::INVALID_INPUT:
		return "INVALID_INPUT";
	case ComputeErrorKind::NOT_COMPUTED:
		return "NOT_COMPUTED";
	case ComputeErrorKind::UNAVAILABLE:
		return "UNAVAILABLE";
	case ComputeErrorKind::FAILED:
		return "FAILED";
	}
	return "?";
}

//! The secret, by name (and storage), as this extension's own class; its storage's name.
const KeyValueSecret &Find(ClientContext &context, const string &name, const string &storage,
                           unique_ptr<SecretEntry> &entry) {
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	entry = SecretManager::Get(context).GetSecretByName(transaction, name, storage);
	if (!entry) {
		throw InvalidInputException("compute_consumer: no secret named '%s'", name);
	}
	// this extension's own class: what its type's deserializer made (no cast across images)
	auto key_value = dynamic_cast<const KeyValueSecret *>(entry->secret.get());
	if (!key_value) {
		throw InvalidInputException("compute_consumer: the secret '%s' is not of this extension's class", name);
	}
	return *key_value;
}

shared_ptr<SecretCompute> Registry(ClientContext &context) {
	string why;
	auto registry = SecretCompute::Reach(ObjectCache::GetObjectCache(context), why);
	if (!registry) {
		throw InvalidInputException("compute_consumer: no secret_compute contract: %s", why);
	}
	return registry;
}

//! The request for the secret's computed unwrap; fails closed when the param is not marked computed.
ComputeRequest RequestOf(ClientContext &context, const string &name, const string &storage, const string &input,
                         const string &thumbprint) {
	unique_ptr<SecretEntry> entry;
	auto &secret = Find(context, name, storage, entry);
	// specs/050: the private key, or the service's reference to the unwrap that stands for it
	auto key = secret.secret_map.find(Identifier("private_key"));
	if (key == secret.secret_map.end() || !secret_compute::IsComputed(key->second.ToString(), "unwrap")) {
		throw InvalidInputException("compute_consumer: the secret '%s' has no computed unwrap", name);
	}
	ComputeRequest request;
	request.storage = entry->storage_mode;
	request.secret = secret.GetName().GetIdentifierName();
	request.param = "private_key";
	request.operation = "unwrap";
	request.input = input;
	if (!thumbprint.empty()) {
		request.context["thumbprint"] = thumbprint;
	}
	return request;
}

[[noreturn]] void Throw(const ComputeError &error) {
	throw InvalidInputException("compute_consumer: %s: %s", KindName(error.kind), error.Message());
}

string Text(const Value &value) {
	return value.IsNull() ? string() : value.ToString();
}

void ComputeFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	for (idx_t row = 0; row < args.size(); row++) {
		auto request = RequestOf(context, Text(args.data[0].GetValue(row)), Text(args.data[3].GetValue(row)),
		                         StringValue::Get(args.data[1].GetValue(row)), Text(args.data[2].GetValue(row)));
		ComputedValue value;
		ComputeError error;
		if (!Registry(context)->Compute(context, request, value, error)) {
			Throw(error);
		}
		result.SetValue(row, Value::BLOB(value.Data(), value.Size()));
	}
}

//! The same request, expecting another operation than the secret's reference names (specs/050): NOT_COMPUTED.
void ExpectFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto request = RequestOf(context, Text(args.data[0].GetValue(0)), string(),
	                         StringValue::Get(args.data[1].GetValue(0)), string());
	request.operation = Text(args.data[2].GetValue(0));
	ComputedValue value;
	ComputeError error;
	if (!Registry(context)->Compute(context, request, value, error)) {
		Throw(error);
	}
	result.Reference(Value::BLOB(value.Data(), value.Size()), count_t(args.size()));
}

//! The statement interrupted (as Ctrl-C does) before it asks, with no lookup first: what a wait inside the storage
//! (an acl session's grant) answers then. Arguments: the storage, the secret, the input.
void InterruptedFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	ComputeRequest request;
	request.storage = Text(args.data[0].GetValue(0));
	request.secret = Text(args.data[1].GetValue(0));
	request.param = "private_key";
	request.operation = "unwrap";
	request.input = StringValue::Get(args.data[2].GetValue(0));
	context.Interrupt();
	ComputedValue value;
	ComputeError error;
	if (!Registry(context)->Compute(context, request, value, error)) {
		Throw(error);
	}
	result.Reference(Value::BLOB(value.Data(), value.Size()), count_t(args.size()));
}

//! Several threads computing at once with the statement's context, as a striped backup's readers do: how many got
//! the same value as the first.
void ParallelFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto request = RequestOf(context, Text(args.data[0].GetValue(0)), string(),
	                         StringValue::Get(args.data[1].GetValue(0)), string());
	auto threads = args.data[2].GetValue(0).GetValue<int32_t>();
	auto registry = Registry(context);
	ComputedValue first;
	ComputeError error;
	if (!registry->Compute(context, request, first, error)) {
		Throw(error);
	}
	string expected(const_char_ptr_cast(first.Data()), first.Size());
	std::atomic<int64_t> same {0};
	vector<std::thread> workers;
	for (int32_t t = 0; t < threads; t++) {
		workers.emplace_back([&]() {
			ComputedValue value;
			ComputeError failed;
			if (registry->Compute(context, request, value, failed) &&
			    string(const_char_ptr_cast(value.Data()), value.Size()) == expected) {
				same++;
			}
		});
	}
	for (auto &worker : workers) {
		worker.join();
	}
	result.Reference(Value::BIGINT(same.load()), count_t(args.size()));
}

//! The secrets that hold the thumbprint, chosen as mssql chooses (specs/050): those of the longest scope that
//! matches the path, each fetched by name and checked in its material (a fetch that fails is skipped).
void ChooseFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto path = Text(args.data[0].GetValue(0));
	auto wanted = StringUtil::Lower(Text(args.data[1].GetValue(0)));
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto &manager = SecretManager::Get(context);
	int64_t longest = NumericLimits<int64_t>::Minimum();
	vector<std::pair<string, string>> candidates; // storage, name
	for (auto &entry : manager.AllSecrets(transaction)) {
		if (entry.secret->GetType().GetIdentifierName() != "mssql_backup_key") {
			continue;
		}
		auto score = entry.secret->MatchScore(path);
		if (score == NumericLimits<int64_t>::Minimum() || score < longest) {
			continue;
		}
		if (score > longest) {
			longest = score;
			candidates.clear();
		}
		candidates.emplace_back(entry.storage_mode, entry.secret->GetName().GetIdentifierName());
	}
	vector<string> found;
	for (auto &candidate : candidates) {
		unique_ptr<SecretEntry> fetched;
		try {
			fetched = manager.GetSecretByName(transaction, candidate.second, candidate.first);
		} catch (std::exception &) {
			continue; // not fetched: never another candidate's reason to fail
		}
		auto secret = fetched ? dynamic_cast<const KeyValueSecret *>(fetched->secret.get()) : nullptr;
		if (!secret) {
			continue;
		}
		auto thumbprints = secret->secret_map.find(Identifier("thumbprints"));
		if (thumbprints == secret->secret_map.end() || thumbprints->second.type().id() != LogicalTypeId::LIST) {
			continue;
		}
		for (auto &thumbprint : ListValue::GetChildren(thumbprints->second)) {
			if (StringUtil::Lower(thumbprint.ToString()) == wanted) {
				found.push_back(candidate.first + "." + candidate.second);
				break;
			}
		}
	}
	std::sort(found.begin(), found.end());
	result.Reference(found.empty() ? Value(LogicalType::VARCHAR) : Value(StringUtil::Join(found, ",")),
	                 count_t(args.size()));
}

//! What the call made once the statement ended answered.
struct AfterState : public ClientContextState {
	ComputeRequest request;
	bool armed = false;
	string last;
	void QueryEnd(ClientContext &context) override {
		if (!armed) {
			return;
		}
		armed = false;
		string why;
		auto registry = SecretCompute::Reach(ObjectCache::GetObjectCache(context), why);
		ComputedValue value;
		ComputeError error;
		if (!registry) {
			last = "no contract";
		} else if (registry->Compute(context, request, value, error)) {
			last = "computed";
		} else {
			last = KindName(error.kind);
		}
	}
};

void AfterFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto request = RequestOf(context, Text(args.data[0].GetValue(0)), string(),
	                         StringValue::Get(args.data[1].GetValue(0)), string());
	auto after = context.registered_state->GetOrCreate<AfterState>("compute_consumer_after");
	after->request = request;
	after->armed = true;
	result.Reference(Value(true), count_t(args.size()));
}

void LastFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto after = context.registered_state->GetOrCreate<AfterState>("compute_consumer_after");
	result.Reference(Value(after->last), count_t(args.size()));
}

//! The registry stamped as another build's would be: whoever reaches it from now on is refused.
void RestampFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto registry = Registry(context);
	registry->contract_version = secret_compute::SecretComputeContract::VERSION + 100;
	result.Reference(Value(true), count_t(args.size()));
}

void Register(ExtensionLoader &loader, const char *name, vector<LogicalType> arguments, LogicalType returns,
              scalar_function_t function) {
	ScalarFunction fun(Identifier(name), std::move(arguments), std::move(returns), function);
	fun.SetVolatile();
	fun.SetFallible();
	fun.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	loader.RegisterFunction(fun);
}

} // namespace

void ComputeConsumerExtension::Load(ExtensionLoader &loader) {
	// the type it reads its secrets as (mssql registers its own): a key-value secret of this image's class
	SecretType type;
	type.name = Identifier("mssql_backup_key");
	type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	type.default_provider = "config";
	type.extension = "compute_consumer";
	loader.RegisterSecretType(type);

	auto text = LogicalType::VARCHAR;
	auto blob = LogicalType::BLOB;
	Register(loader, "compute_consumer", {text, blob, text, text}, blob, ComputeFun);
	Register(loader, "compute_consumer_expect", {text, blob, text}, blob, ExpectFun);
	Register(loader, "compute_consumer_interrupted", {text, text, blob}, blob, InterruptedFun);
	Register(loader, "compute_consumer_parallel", {text, blob, LogicalType::INTEGER}, LogicalType::BIGINT, ParallelFun);
	Register(loader, "compute_consumer_choose", {text, text}, text, ChooseFun);
	Register(loader, "compute_consumer_after", {text, blob}, LogicalType::BOOLEAN, AfterFun);
	Register(loader, "compute_consumer_last", {}, text, LastFun);
	Register(loader, "compute_consumer_restamp", {}, LogicalType::BOOLEAN, RestampFun);
}

std::string ComputeConsumerExtension::Name() {
	return "compute_consumer";
}

std::string ComputeConsumerExtension::Version() const {
	return "test";
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(compute_consumer, loader) {
	duckdb::ComputeConsumerExtension extension;
	extension.Load(loader);
}
}
