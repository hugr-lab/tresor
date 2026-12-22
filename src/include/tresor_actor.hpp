//===----------------------------------------------------------------------===//
// tresor_actor.hpp - acting for duckdb-acl's sessions (specs/008)
//
// A node attaches the service as itself (ACT_FOR_SESSIONS); for every acl session that opens, the
// actor exchanges the session's token at the IdP for one meant for the service, trades it for a
// delegation grant (specs/007), and revokes the grant when the session ends. When the session's client
// comes with a newer token, a grant made with that one replaces it (specs/064). A statement under the
// session then calls the service as the node WITH the grant: the service answers as the session's
// user. Tokens live only until the grant arrives; grant ids never leave this object and the Caller.
//===----------------------------------------------------------------------===//

#pragma once

#include "tresor_events.hpp"
#include "tresor_session.hpp"

#include "duckdb/common/mutex.hpp"
#include "duckdb/common/optional_ptr.hpp"
#include "duckdb/common/unordered_map.hpp"

#include <chrono>
#include <condition_variable>
#include <deque>
#include <thread>

namespace duckdb {
class ClientContext;
class DatabaseInstance;
namespace acl {
class SessionObserver;
class AclSessionHooks;
} // namespace acl

namespace tresor {

//! Overwrite a string's bytes before it goes: tokens and grant ids do not linger in freed memory.
void Wipe(string &text);

//! How the actor exchanges and waits (the ATTACH options).
struct ActorOptions {
	ExchangeKind exchange = ExchangeKind::TOKEN_EXCHANGE;
	string scope;    // EXCHANGE_SCOPE
	string audience; // the audience a token sent to the service must carry (pinned at ATTACH; not On-Behalf-Of's)
	int64_t grant_wait_seconds = DEFAULT_GRANT_WAIT_SECONDS;
	string service;              // the attached catalog's name, for the audit
	weak_ptr<TresorAudit> audit; // the instance's (specs/011)
};

//! Acting for duckdb-acl's sessions as this login (specs/008, 015), checked the same at ATTACH's
//! ACT_FOR_SESSIONS and at act_for_sessions(): a client at the IdP (or a managed identity with EXCHANGE 'none',
//! specs/063), and an exchange audience the node pins (never the service's alone). Throws when this login cannot act.
//! `service` is the catalog's name.
ActorOptions ActingOptions(TresorSession &session, ExchangeKind exchange, const string &scope,
                           const string &exchange_audience, int64_t grant_wait_seconds, const string &service);

//! What a call for a statement does (specs/056): USE serves a secret's material to the statement (a lookup, a
//! variable, a computed parameter); MANAGE writes, grants, or answers about the caller (whoami, secrets()).
enum class CallerPurpose { USE, MANAGE };

//! Whom an acl session is, for the audit: its user (`subject:<issuer>|<sub>`), and on a session a service's pool acts
//! in (specs/061, duckdb-ext-common spec 023) the pool's principal in the same form and the pool session's ops id.
struct SessionWho {
	string user;
	string actor;         // empty off an acting session
	string actor_session; // the pool session's ops id - never its handle
};

//! A principal in the audit's form: `subject:<issuer>|<sub>`, the bare subject without an issuer.
string PrincipalName(const string &issuer, const string &subject);

//! Whom a service call made for a statement goes as: the node, or an acl session through its grant,
//! or nobody (refused, with the reason). Resolved per statement (TresorSecretStorage::CallerFor).
struct Caller {
	shared_ptr<TresorSession> session; // null: the catalog is detached
	string acl_session;                // the acl session's ops id; empty: the node itself
	mutable string grant;              // the Delegation header's value, for an acl session (Call keeps a newer one)
	string refused;                    // non-empty: this statement may not reach the service
	string user;                       // the acl session's user (`subject:<issuer>|<sub>`), for the audit
	//! specs/061: a session a service's pool acts in (acl's `principal.actor`) - the pool, for the audit
	string actor;
	string actor_session;
	//! acl's id of the decided statement (ACLC 5): an acting session's views are the statement's, never another's
	int64_t statement = 0;
	string correlation_id; // the statement's, as acl publishes it
	string traceparent;    // the statement's W3C trace context (well-formed, or empty)
	//! The service refused this grant (401). A newer one that replaced it meanwhile (specs/064), to call with; else
	//! empty, with `why` (the grant is over, or the newer one did not come in time)
	std::function<string(const string &refused_grant, string &why)> rejected;
	std::function<bool()> interrupted; // the statement was interrupted (ends a wait for a login, specs/025)
	//! An acl session's statement that uses the node's secrets (specs/056): outside acl's user context, or in a
	//! catalog that does not act for sessions. It goes as the node; acl_session and user stay, for the audit.
	bool as_node = false;
	//! specs/061: the statement runs in a session a service's pool acts in (acl's `principal.actor` is set)
	bool acting = false;
	//! The user's context of an acting session (specs/061), or of any session whose grant is over (specs/064): a
	//! lookup that cannot be answered throws, never "no match" (which would let duckdb fall through to another
	//! storage's secret, or read without one)
	bool fail_closed = false;

	bool IsNode() const {
		return acl_session.empty() || as_node;
	}
	//! Through the grant, in a session a pool acts in: what is fetched is kept for this statement only (specs/061)
	bool PerStatement() const {
		return acting && !IsNode();
	}
	bool Usable() const {
		return session && refused.empty();
	}
	//! The call, with the grant for an acl session. Throws the reason when refused or detached, and when
	//! the service refuses the grant (after marking it rejected). A grant replaced while the statement ran is
	//! refused too: the call is made once more with the one that replaced it, which the caller keeps.
	ServiceResponse Call(const string &method, const string &path, const string &body = "",
	                     std::map<std::string, std::string> headers = {}) const;
};

class TresorActor : public enable_shared_from_this<TresorActor> {
public:
	TresorActor(shared_ptr<TresorSession> session, ActorOptions options);
	~TresorActor();

	//! What it acts with (fixed for its life).
	const ActorOptions &Options() const {
		return options;
	}
	//! Check acl's hooks (a registry stamped with another acl_connection version is refused): refused unless
	//! duckdb-acl publishes its sessions here (ACLC 2).
	static void CheckHooks(DatabaseInstance &db);
	//! Register as an observer of acl's sessions, start the workers.
	void Start(DatabaseInstance &db);
	//! DETACH: stop observing, drop queued exchanges (their tokens wiped), revoke the grants still held,
	//! join the workers. Before the session's tokens are dropped.
	void Stop();

	//! The grant of an acl session; a pending one is waited for until SESSION_GRANT_WAIT after the session
	//! opened (so a statement's many lookups share one wait), in slices that notice an interrupted query.
	//! Empty, with `why`, when there is none to use; `over` when the session had one, and it ended.
	string GrantFor(const string &acl_session, optional_ptr<ClientContext> context, string &why, bool &over);
	//! Is this acl session one the actor serves now (not closed)?
	bool Serves(const string &acl_session);
	//! The service refused `grant` (401). The session's newer grant, waited for while it is on its way; else empty:
	//! with `why`, and the session gets nothing until its client brings a newer token (specs/064).
	string Rejected(const string &acl_session, const string &grant, optional_ptr<ClientContext> context, string &why);
	//! Called (outside the actor's lock) when a session is gone: the storage drops its caches.
	void OnSessionGone(std::function<void(const string &)> callback);

	// acl's observer calls, through a small adapter (tresor_actor.cpp)
	void Opened(const string &acl_session, const SessionWho &who, const string &token_issuer, int64_t expires_at,
	            const string &token);
	//! The session's client came with a newer token of the same principal (specs/064).
	void Renewed(const string &acl_session, const string &token_issuer, int64_t expires_at, const string &token);
	void Closed(const string &acl_session);

private:
	enum class State : uint8_t { PENDING, READY, FAILED };
	struct Entry {
		State state = State::PENDING;
		std::chrono::steady_clock::time_point wait_until; // a pending grant is waited for until then
		string grant;
		int64_t grant_expires_at = 0;
		idx_t token = 0;       // the newest token announced: 1 at the open, then one more per renewal
		idx_t grant_token = 0; // the token the grant was made with; stays when the grant is over. 0: never had one
		idx_t exchanges = 0;   // queued or running: while there is one, a grant may still come
		string why;
		SessionWho who; // the session's user, and the pool acting in it (specs/061), for the audit
	};
	struct Job {
		bool revoke = false;
		string acl_session;
		SessionWho who;
		string token;     // exchange: the session's token (wiped when done); revoke: the grant
		idx_t number = 0; // exchange: which of the session's tokens (Entry::token)
		string issuer;
		int64_t expires_at = 0;
	};

	void Work();
	void Exchange(Job &job);
	void Revoke(Job &job);
	//! Under the lock: drop the session's exchanges not begun yet, their tokens wiped. How many.
	idx_t DropQueued(const string &acl_session);
	//! Under the lock: queue the revocation of a grant, taken from the entry.
	void QueueRevoke(const string &acl_session, Entry &entry);
	//! No grant from this exchange, with the reason - audited. The session keeps a grant it still has.
	void Fail(const Job &job, const string &why, const string &code = "other");
	//! A session_grant event (specs/011): what happened to an acl session's grant. Never the grant itself.
	void Tell(const string &acl_session, const SessionWho &who, const string &detail, const string &outcome,
	          const string &code, const string &reason, optional_ptr<ClientContext> context = nullptr,
	          int64_t duration_us = -1);
	bool RevokeAllowed(); // while stopping: within Stop's deadline, and no revocation has failed yet

	shared_ptr<TresorSession> session;
	ActorOptions options;
	mutex lock;
	std::condition_variable changed; // an entry left PENDING
	std::condition_variable queued;  // a job, or stopping
	std::deque<Job> jobs;
	unordered_map<string, Entry> sessions;
	vector<std::thread> workers;
	bool stopping = false;
	std::chrono::steady_clock::time_point stop_deadline;
	bool revoke_failed = false;
	std::function<void(const string &)> gone;
	idx_t gone_running = 0; // callbacks in flight: Stop waits for them, the storage may go after it
	shared_ptr<acl::SessionObserver> observer;
	shared_ptr<acl::AclSessionHooks> hooks;
};

} // namespace tresor
} // namespace duckdb
