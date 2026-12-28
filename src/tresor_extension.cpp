#ifndef TRESOR_EMBEDDED // specs/024: an extension that builds tresor in is the one main
#define DUCKDB_EXTENSION_MAIN
#endif

#include "tresor_extension.hpp"
#include "tresor_catalog.hpp"
#include "tresor_events.hpp"
#include "tresor_http.hpp"
#include "tresor_login.hpp"
#include "tresor_memory.hpp"
#include "tresor_remember.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/parser/parsed_data/attach_info.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/transaction/duck_transaction_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/storage/storage_extension.hpp"

// tresor: the client of an external secrets service (specs/001). A service is ATTACHed -
// `ATTACH 'tresor:secrets.corp' AS corp` - and the attached catalog is at once a secret
// storage (CREATE PERSISTENT SECRET ... IN corp), a view of what the caller's role may use
// (corp.secrets()), and the management surface (grants, delegation). The ATTACH prefix is the
// extension's name on purpose: duckdb loads an installed extension by the prefix of the path it is
// asked to attach, so the ATTACH is the only statement a user needs.

namespace duckdb {
namespace {

void TresorVersionFun(DataChunk &args, ExpressionState &state, Vector &result) {
	result.Reference(Value(TresorVersion()), count_t(args.size()));
}

// ATTACH (specs/002): discovery and the login run here, before any catalog exists - a failed login
// leaves nothing attached. The catalog is an in-memory DuckCatalog, so the path handed back to duckdb
// is `:memory:` (a DuckCatalog's storage opens `info.path`).
unique_ptr<Catalog> TresorAttach(optional_ptr<StorageExtensionInfo> storage_info, ClientContext &context,
                                 AttachedDatabase &db, const string &name, AttachInfo &info, AttachOptions &options) {
	auto request = tresor::ParseAttach(info.path, options.options);
	options.options.clear(); // all of them are tresor's, and consumed
	// duckdb refuses a taken name only after this callback: without this, a person would complete a whole
	// browser login only to read "already exists"
	if (DatabaseManager::Get(context).GetDatabase(context, Identifier(name))) {
		throw BinderException("Failed to attach database: database with name \"%s\" already exists", name);
	}
	// the secret storage of this name, registered (inactive) before any login: a name duckdb's secret
	// manager already uses (memory, local_file, ...) is refused up front (specs/004)
	auto &storage = tresor::StorageFor(context, name);
	if (request.act_for_sessions) {
		// acting for duckdb-acl's sessions (specs/008): refused before any login if nothing publishes acl sessions
		// here, or acl speaks another contract
		tresor::TresorActor::CheckHooks(db.GetDatabase());
	}
	tresor::Audited login(storage.AuditOf(), "login", &context);
	login.event.service = name;
	login.event.host = request.host;
	login.Called();
	shared_ptr<tresor::TresorSession> session;
	vector<tresor::Descriptor> initial;
	unique_ptr<tresor::ActorOptions> acting;
	tresor::Caller node;
	try {
		session = tresor::Login(context, request);
		node.session = session;
		if (request.act_for_sessions) {
			try {
				acting = make_uniq<tresor::ActorOptions>(
				    tresor::ActingOptions(*session, request.exchange, request.exchange_scope, request.exchange_audience,
				                          request.grant_wait_seconds, name));
			} catch (...) {
				session->Close();
				throw;
			}
		}
		// the list the storage starts from: a service that cannot list its secrets is not attached
		initial = tresor::FetchDescriptors(node);
	} catch (std::exception &ex) {
		login.Failed(ex);
		throw;
	}
	login.For(node, name);
	if (session->Flow() == tresor::LoginFlow::REMEMBERED) {
		login.Detail("remembered");
	}
	login.Ok();
	info.path = IN_MEMORY_PATH;
	return make_uniq<tresor::TresorCatalog>(db, std::move(session), storage, std::move(initial), std::move(acting));
}

unique_ptr<TransactionManager> TresorCreateTransactionManager(optional_ptr<StorageExtensionInfo> storage_info,
                                                              AttachedDatabase &db, Catalog &catalog) {
	return make_uniq<DuckTransactionManager>(db);
}

void LoadInternal(ExtensionLoader &loader) {
	tresor::UseHostAllocator(loader.GetDatabaseInstance()); // first: before anything here allocates
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	auto storage = make_shared_ptr<StorageExtension>();
	storage->attach = TresorAttach;
	storage->create_transaction_manager = TresorCreateTransactionManager;
	StorageExtension::Register(config, "tresor", std::move(storage));

	// what tresor did, for acl-otel's sinks and duckdb's log (specs/011)
	tresor::TresorAudit::Register(loader.GetDatabaseInstance());
	// a person's login remembered in the OS keychain (specs/012)
	tresor::RememberedLogins::Register(loader.GetDatabaseInstance());
	// which HTTP client carries tresor's requests (specs/020)
	tresor::RegisterHttpClient(loader.GetDatabaseInstance());
	RegisterTresorLogoff(loader);
	RegisterTresorWebLogin(loader);
	RegisterTresorWebToken(loader);
	RegisterTresorLogin(loader);

	RegisterTresorSecret(loader);
	RegisterTresorSecretParam(loader);

	loader.SetDescription("Client for an external secrets service: one OIDC login, role-based secrets");
	loader.RegisterFunction(ScalarFunction(Identifier("tresor_version"), {}, LogicalType::VARCHAR, TresorVersionFun));
}

} // namespace

void LoadTresorCore(ExtensionLoader &loader) {
	LoadInternal(loader);
}

std::string TresorVersion() {
#if defined(TRESOR_EMBEDDED) && defined(TRESOR_VERSION)
	return TRESOR_VERSION; // built into another extension: tresor's own (tresor_sources.cmake)
#elif defined(EXT_VERSION_TRESOR)
	return EXT_VERSION_TRESOR;
#else
	return "";
#endif
}

#ifndef TRESOR_EMBEDDED
void TresorExtension::Load(ExtensionLoader &loader) {
	LoadTresorCore(loader);
}
std::string TresorExtension::Name() {
	return "tresor";
}

std::string TresorExtension::Version() const {
	return TresorVersion();
}
#endif

} // namespace duckdb

#ifndef TRESOR_EMBEDDED
extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(tresor, loader) {
	duckdb::LoadTresorCore(loader);
}
}
#endif
