//===----------------------------------------------------------------------===//
// tresor_catalog.hpp - the attached service as a catalog (specs/002)
//
// An in-memory DuckCatalog switched to a read-only database once initialized: duckdb's own function
// lookup finds `corp.whoami()` in its `main` schema, and duckdb's own read-only check refuses tables,
// views and writes in it. The functions reach the session through their TableFunctionInfo.
//===----------------------------------------------------------------------===//

#pragma once

#include "tresor_session.hpp"
#include "tresor_storage.hpp"

#include "duckdb/catalog/duck_catalog.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/table_function.hpp"

namespace duckdb {
namespace tresor {

//! What a catalog function carries: the session of the catalog it lives in.
struct TresorFunctionInfo : public TableFunctionInfo {
	explicit TresorFunctionInfo(shared_ptr<TresorSession> session_p,
	                            optional_ptr<TresorSecretStorage> storage_p = nullptr)
	    : session(std::move(session_p)), storage(storage_p) {
	}
	shared_ptr<TresorSession> session;
	optional_ptr<TresorSecretStorage> storage;
};

class TresorCatalog : public DuckCatalog {
public:
	//! `acting`: ATTACH's ACT_FOR_SESSIONS, already checked (ActingOptions) - started with the catalog; null
	//! for none (act_for_sessions() may start it later).
	TresorCatalog(AttachedDatabase &db, shared_ptr<TresorSession> session, TresorSecretStorage &storage,
	              vector<Descriptor> initial, unique_ptr<ActorOptions> acting);
	//! A catalog that goes without a DETACH (a rolled-back ATTACH, a failure after the storage callback)
	//! takes its secrets out of the lookup too.
	~TresorCatalog() override;

	void Initialize(bool load_builtin) override;
	string GetCatalogType() override {
		return "tresor";
	}
	//! DETACH is the logout: the session's tokens are dropped and the secrets leave the lookup.
	void OnDetach(ClientContext &context) override;

	//! Act for duckdb-acl's sessions from now on (specs/015), with options ActingOptions checked. False when it
	//! already acts with the same options; throws when it acts with others (one way: DETACH to change), when
	//! nothing publishes acl sessions here, or after the logout.
	bool ActForSessions(const ActorOptions &options);

	TresorSession &Session() {
		return *session;
	}
	shared_ptr<TresorSession> SharedSession() {
		return session;
	}
	TresorSecretStorage &Storage() {
		return storage;
	}

private:
	shared_ptr<TresorSession> session;
	TresorSecretStorage &storage;    // owned by the SecretManager, for the instance's lifetime
	vector<Descriptor> initial;      // the list the ATTACH fetched: the storage starts from it
	unique_ptr<ActorOptions> acting; // ATTACH's ACT_FOR_SESSIONS, started by Initialize
	mutex actor_lock;                // actor and shut: act_for_sessions() may run beside a DETACH
	shared_ptr<TresorActor> actor;   // acting for acl's sessions (specs/008, 015), else null
	bool shut = false;               // Shutdown ran (DETACH, then the destructor)

	//! The end of the catalog, by DETACH or otherwise: out of the lookup, the grants revoked, the login gone.
	void Shutdown();
};

//! The catalog's table functions (tresor_whoami.cpp, tresor_secrets.cpp).
TableFunction WhoamiFunction(shared_ptr<TresorSession> session, TresorSecretStorage &storage);
TableFunction SecretsFunction(shared_ptr<TresorSession> session, TresorSecretStorage &storage);
//! annotate_secret, grants, grant_secret, revoke_secret (tresor_manage.cpp, specs/005).
vector<TableFunction> ManagementFunctions(shared_ptr<TresorSession> session, TresorSecretStorage &storage);
//! Variables (tresor_variables.cpp, specs/018): refused unless the service advertises capabilities.variables.
void RequireVariables(const TresorSession &session, const string &catalog);
//! variable(name[, fallback]) - a scalar.
ScalarFunctionSet VariableFunction(shared_ptr<TresorSession> session, TresorSecretStorage &storage);
//! corp.mint(secret, param, input [, context]) (specs/048): a computed param in SQL - a diagnostic.
ScalarFunctionSet MintFunction(shared_ptr<TresorSession> session, TresorSecretStorage &storage);
//! variables(), set_variable, drop_variable.
vector<TableFunction> VariableTableFunctions(shared_ptr<TresorSession> session, TresorSecretStorage &storage);
//! act_for_sessions (tresor_act.cpp, specs/015).
TableFunction ActForSessionsFunction(TresorCatalog &catalog);

} // namespace tresor
} // namespace duckdb
