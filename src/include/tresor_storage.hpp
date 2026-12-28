//===----------------------------------------------------------------------===//
// tresor_storage.hpp - the service's secrets in DuckDB's secret lookup (specs/004)
//===----------------------------------------------------------------------===//

#pragma once

#include "tresor_actor.hpp"
#include "tresor_events.hpp"
#include "tresor_memory.hpp"
#include "tresor_session.hpp"

#include "secret_compute.hpp"

#include "duckdb/common/map.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/unordered_set.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_storage.hpp"
#include "yyjson.hpp"

namespace duckdb {
class ClientContext;

namespace tresor {

//! One entry of GET /v1/secrets: what the caller may see, never material.
struct Descriptor {
	string name;
	string type;
	string provider;
	vector<string> scope;
	string comment;
	string owner;
	vector<string> permissions;
	bool dynamic = false;
	string updated_at;
	string version;

	bool May(const string &verb) const {
		return std::find(permissions.begin(), permissions.end(), verb) != permissions.end();
	}
};

//! GET /v1/secrets, parsed; throws when the service does not answer with a list.
vector<Descriptor> FetchDescriptors(const Caller &caller);

//! The secret storage of one attached service, named after its catalog. duckdb cannot remove a storage:
//! it is registered once per name and instance, activated by the catalog of each ATTACH that commits
//! (TresorCatalog::Initialize) and deactivated when that catalog goes (DETACH, or a rolled-back ATTACH).
class TresorSecretStorage : public SecretStorage {
public:
	TresorSecretStorage(DatabaseInstance &db, const string &name, int64_t offset, weak_ptr<TresorAudit> audit);

	//! Serve this session, starting from the list the ATTACH fetched; `actor` (may be null) acts for
	//! duckdb-acl's sessions (specs/008).
	void Activate(shared_ptr<TresorSession> session, vector<Descriptor> initial, shared_ptr<TresorActor> actor);
	//! Act for duckdb-acl's sessions through `actor` from now on (specs/015) - only if `session` is still the one
	//! served.
	void SetActor(const TresorSession &session, shared_ptr<TresorActor> actor);
	//! Stop serving - only if `session` is still the one served (a later ATTACH may have taken over).
	void Deactivate(const TresorSession &session);

	//! Whom a call made for the statement running on `context` goes as (specs/008, 056): the node, when no
	//! duckdb-acl session runs there (or there is no connection); the session's user through its grant;
	//! or nobody, with the reason. Under a session, a USE (a lookup, a variable, a computed parameter) goes
	//! through the grant only where acl marks the connection the user's context and this catalog acts for
	//! sessions - anywhere else it is the node's (Caller::as_node); a MANAGE always goes through the grant.
	//! A call through the grant waits here for a pending one, up to SESSION_GRANT_WAIT. A session a service's pool
	//! acts in (specs/061) is marked acting, with acl's statement id: what it fetches is that statement's alone.
	Caller CallerFor(optional_ptr<ClientContext> context, CallerPurpose purpose);
	//! The service refused an acl session's `grant` (401): the grant that replaced it, or empty with `why` - the
	//! session's views are dropped then.
	string GrantRejected(const string &acl_session, const string &grant, optional_ptr<ClientContext> context,
	                     string &why);

	//! A fresh descriptor list (corp.secrets()); refreshes the caller's cache. Service secrets of type
	//! tresor included - they are shown, never looked up.
	vector<Descriptor> Refresh(const Caller &caller);

	unique_ptr<SecretEntry> StoreSecret(unique_ptr<const BaseSecret> secret, OnCreateConflict on_conflict,
	                                    optional_ptr<CatalogTransaction> transaction = nullptr) override;
	vector<SecretEntry> AllSecrets(optional_ptr<CatalogTransaction> transaction = nullptr) override;
	void DropSecretByName(const Identifier &name, OnEntryNotFound on_entry_not_found,
	                      optional_ptr<CatalogTransaction> transaction = nullptr) override;
	SecretMatch LookupSecret(const string &path, const string &type,
	                         optional_ptr<CatalogTransaction> transaction = nullptr) override;
	unique_ptr<SecretEntry> GetSecretByName(const string &name,
	                                        optional_ptr<CatalogTransaction> transaction = nullptr) override;
	bool IncludeInLookups() override;

	//! The session served now (null: inactive).
	shared_ptr<TresorSession> Current();
	//! After a write: every view's list is stale, the name's material gone (and a refresh already under
	//! way cannot store the list it fetched before the write).
	void Invalidate(const string &name);
	//! An acl session is over: its list and material go (an acting session's statement views too).
	void ForgetSession(const string &acl_session);

	//! A variable's value for `caller` (specs/018): from the caller's cache, else GET /v1/variables/{name}.
	//! False when the service has no such variable (404); throws when it refuses (403) or fails. An error
	//! never carries the value.
	bool VariableOf(const Caller &caller, const string &name, string &value, optional_ptr<ClientContext> context);
	//! After a variable's write: its cached values go, for every caller.
	void InvalidateVariable(const string &name);
	//! `which`'s login was logged off, or a kept catalog took up a new one (specs/025): everything held for the
	//! previous login goes - the list, the material, the variables - and a list fetched before does not land, nor is
	//! it answered (only if `which` is still the session served).
	void ResetCaches(const TresorSession &which);
	//! Fresh material for a listed secret, bypassing the cache (the tresor provider: httpfs's REFRESH auto).
	unique_ptr<const BaseSecret> RefreshMaterial(const string &name, optional_ptr<CatalogTransaction> transaction);

	//! A computed param (specs/048): the service's mint of `request.param` of `request.secret` from the input, for the
	//! caller of the statement running on `context`. False with `error` set (the contract's kinds); never throws, and
	//! no message carries the input or a computed byte.
	bool Compute(ClientContext &context, const secret_compute::ComputeRequest &request,
	             secret_compute::ComputedValue &out, secret_compute::ComputeError &error) noexcept;

	//! An audited operation of this storage's service, as `caller` (specs/011).
	Audited Audit(const string &kind, const Caller &caller, optional_ptr<ClientContext> context);
	weak_ptr<TresorAudit> AuditOf() const {
		return audit;
	}

	//! The service's own spelling of a secret's name: DuckDB compares names case-insensitively, the
	//! service exactly - a listed secret is addressed as the service lists it, a new one in lower case.
	string ServiceName(const Caller &caller, const string &name);

private:
	struct CachedVariable {
		string value;
		int64_t valid_until = 0;
		PoolBytes held;
	};
	struct Material {
		string version;
		int64_t refreshed_at = 0; // minted by a refresh (RefreshMaterial): parallel refreshes share it
		int64_t valid_until = 0;
		unique_ptr<const BaseSecret> secret;
		bool typed = false; // its type was registered when fetched: already of the type's class (specs/032)
		//! specs/048, 050: the params only a mint serves, each with the operation its value names (mint+<operation>://)
		vector<std::pair<string, string>> operations;
		PoolBytes held;
	};
	//! A computed value the service let the caller reuse (specs/048: `cache_ttl`).
	struct MintCached {
		string secret;
		string version;
		int64_t valid_until = 0;
		uint64_t order = 0;
		unique_ptr<secret_compute::ComputedValue> value; // wiped when it goes
		PoolBytes held;
	};
	//! What one caller sees: the node, one acl session, or one statement of a session a pool acts in (specs/061) -
	//! never shared between them. What it keeps is counted in duckdb's pool, entry by entry (specs/067).
	struct View {
		//! The list just fetched, in place of the one before.
		void List(shared_ptr<BufferPool> pool, vector<Descriptor> fresh);

		mutex fetch_lock; // one list refresh at a time; others go on with the list they have
		vector<Descriptor> descriptors;
		PoolBytes descriptors_held;
		int64_t listed_at = 0;
		int64_t failed_at = 0;
		bool listed = false;     // a view never listed waits for its first list instead of matching nothing
		bool superseded = false; // an acting session's view dropped by its next statement (specs/061), not emptied
		unordered_map<string, Material> materials;
		unordered_map<string, CachedVariable> variables; // specs/018: this caller's values, by name
		unordered_map<string, MintCached> mints;         // specs/048: by (secret, version, param, input, context)
		uint64_t mint_order = 0;
	};

	//! The view of a caller (created for a new acl session, or a new statement of an acting one); null when the caller
	//! cannot be served.
	shared_ptr<View> ViewOf(const Caller &caller);
	//! The descriptors to decide with. The list is refreshed when stale; a failed refresh keeps the last
	//! list authoritative and backs off. For a caller that fails closed (specs/061, 064), no list - no view, the
	//! service unreachable before anything was listed - throws instead of answering nothing.
	//! A grant the service refuses while listing throws for any session.
	vector<Descriptor> Snapshot(const Caller &caller, shared_ptr<View> &view_out);
	//! Snapshot's answer when a caller that fails closed has no list: the reason, thrown (`cause`: the failure's own
	//! words, when there is one).
	[[noreturn]] void NoList(const Caller &caller, const string &cause = string());
	//! A material fetch's `failed_status` when the call was not let in: the login is over, or the catalog detached.
	static constexpr int NOT_LET_IN = -1;
	//! The material of a listed secret, from the view's cache or the service; null when the service no
	//! longer has it for this caller (404/403). No lock held across the network. Audited as `kind` (lookup,
	//! refresh) when it calls the service; a cache hit is counted, not emitted. `failed_status`: what the
	//! service answered, or NOT_LET_IN.
	unique_ptr<const BaseSecret> MaterialOf(const Caller &caller, View &view, const Descriptor &descriptor,
	                                        optional_ptr<CatalogTransaction> transaction, const string &kind = "lookup",
	                                        optional_ptr<vector<std::pair<string, string>>> operations = nullptr,
	                                        optional_ptr<int> failed_status = nullptr);
	//! Compute's body: throws what it does not map itself.
	bool ComputeFor(ClientContext &context, const secret_compute::ComputeRequest &request,
	                secret_compute::ComputedValue &out, secret_compute::ComputeError &error);
	SecretEntry EntryOf(unique_ptr<const BaseSecret> secret);
	//! Is this the first refused lookup of the acl session here (the audit tells it once)?
	bool FirstRefusal(const string &acl_session);
	Caller CallerOf(optional_ptr<CatalogTransaction> transaction, CallerPurpose purpose);

	DatabaseInstance &db;                // the instance whose secret manager owns this storage
	shared_ptr<BufferPool> pool;         // the instance's: what the views keep is counted there
	weak_ptr<TresorAudit> audit;         // the instance's: it goes with the ObjectCache, before this storage
	mutex lock;                          // the state below, and every view's list and materials
	unordered_set<string> refusals_told; // acl sessions whose lookup refusal was audited (once each)
	shared_ptr<TresorSession> session;
	shared_ptr<TresorActor> actor;
	shared_ptr<View> node;
	unordered_map<string, shared_ptr<View>> acl_views;
	//! specs/061: a session a service's pool acts in never has a view of its own - one per statement (acl's id),
	//! by session; a session's next statement drops the older ones, its close all of them
	unordered_map<string, map<int64_t, shared_ptr<View>>> acting_views;
	uint64_t generation = 0; // bumped by every write: a refresh started before it does not land
	uint64_t epoch = 0;      // bumped by ResetCaches: what was fetched before is not even answered (specs/025)

	//! Is `view` still the caller's here (not orphaned by ResetCaches, a grant's rejection, a DETACH, an acting
	//! session's next statement or close)? With the lock held.
	bool Serves(const Caller &caller, const View &view) const;
};

//! tresor's provider of the secret_compute contract for one storage name (specs/048, duckdb-ext-common spec 020):
//! provided before the storage is registered, bound to it once it is.
class TresorComputeProvider : public secret_compute::SecretComputeProvider {
public:
	void Bind(TresorSecretStorage &storage);
	bool Compute(ClientContext &context, const secret_compute::ComputeRequest &request,
	             secret_compute::ComputedValue &out, secret_compute::ComputeError &error) noexcept override;

private:
	mutex lock;
	optional_ptr<TresorSecretStorage> storage;
};

//! The tresor storage registered under `name` in this instance, if any (never registers one).
optional_ptr<TresorSecretStorage> FindStorage(ClientContext &context, const string &name);

//! The storage for `name` in this instance: registered (inactive) at the first ATTACH of the name,
//! before any login - a name duckdb's secret manager already uses is refused up front.
TresorSecretStorage &StorageFor(ClientContext &context, const string &name);

//! A secret as the protocol's PUT body: {type, provider, scope, params, redact_keys}; VARCHAR params are
//! bare strings, the rest {type, value} - the inverse of the reading, so a secret round-trips.
string SecretBody(const KeyValueSecret &secret);

//! The service's name for a secret: DuckDB compares secret names case-insensitively, the protocol asks for
//! one canonical form - lower case.
string CanonicalName(const string &name);
//! A name the protocol lets a service refuse (specs/016): empty, over 200 characters, not UTF-8, whitespace at
//! an edge, a control character. `why` says which; never sent.
bool ProtocolName(const string &name, string &why);

//! A string as JSON text.
string JsonString(const string &text);

//! A path segment, percent-encoded.
string EncodePathSegment(const string &segment);

//! A typed protocol value ({type, value} or a bare string) as a DuckDB Value; throws naming secret and
//! key, never the value. Numbers are expected as raw text (read with YYJSON_READ_NUMBER_AS_RAW).
Value ProtocolValue(const string &secret, const string &key, const string &type, duckdb_yyjson::yyjson_val *value,
                    optional_ptr<ClientContext> context);

} // namespace tresor
} // namespace duckdb
