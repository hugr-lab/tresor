#include "tresor_actor.hpp"
#include "tresor_login.hpp"
#include "tresor_storage.hpp"

#include "acl_connection.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"

#include <algorithm>
#include <chrono>

// Acting for duckdb-acl's sessions (specs/008). acl calls the observer on its own threads and must not
// wait on the network: an open copies the token into a job and returns; tresor's workers do the
// exchange, the grant and the revocations. Nothing here logs, and no message carries a token or a grant.

namespace duckdb {
namespace tresor {

using namespace duckdb_yyjson; // NOLINT

namespace {

constexpr idx_t WORKERS = 2;
constexpr int64_t STOP_SECONDS = 10;      // DETACH revokes the grants still held within this
constexpr int REVOKE_TIMEOUT_SECONDS = 5; // one revocation

constexpr const char *GRANT_REJECTED =
    "the service no longer accepts this acl session's delegation grant - connect again";
constexpr const char *GRANT_EXPIRED = "this acl session's delegation grant has expired - connect again";

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

string StripSlash(string text) {
	while (!text.empty() && text.back() == '/') {
		text.pop_back();
	}
	return text;
}

//! acl's view of tresor: forwards to the actor while it lives. acl may hold the observer a moment longer
//! than tresor (a copy of the list, taken before RemoveObserver) - then it answers nothing.
class Observer : public acl::SessionObserver {
public:
	explicit Observer(weak_ptr<TresorActor> actor_p) : actor(std::move(actor_p)) {
	}
	void OnSessionOpen(const acl::SessionOpenInfo &info, const string &access_token) override {
		if (auto live = actor.lock()) {
			auto &principal = info.principal;
			SessionWho who;
			who.user = PrincipalName(principal.issuer, principal.subject);
			// a session a service's pool acts in (specs/061): delegated as any other, the pool named in its events
			if (!principal.actor.Empty()) {
				who.actor = PrincipalName(principal.actor.issuer, principal.actor.subject);
				who.actor_session = principal.actor.session;
			}
			live->Opened(info.session_id, who, info.token_issuer, info.expires_at, access_token);
		}
	}
	void OnSessionRenewed(const acl::SessionOpenInfo &info, const string &access_token) override {
		if (auto live = actor.lock()) {
			live->Renewed(info.session_id, info.token_issuer, info.expires_at, access_token);
		}
	}
	void OnSessionClose(const string &session_id, const string &reason) override {
		if (auto live = actor.lock()) {
			live->Closed(session_id);
		}
	}

private:
	weak_ptr<TresorActor> actor;
};

} // namespace

string PrincipalName(const string &issuer, const string &subject) {
	return issuer.empty() ? subject : "subject:" + issuer + "|" + subject;
}

void Wipe(string &text) {
	volatile char *bytes = &text[0];
	for (idx_t i = 0; i < text.size(); i++) {
		bytes[i] = 0;
	}
	text.clear();
}

ServiceResponse Caller::Call(const string &method, const string &path, const string &body,
                             std::map<std::string, std::string> headers) const {
	if (!session) {
		throw InvalidInputException("tresor: the catalog is detached");
	}
	if (!refused.empty()) {
		throw PermissionException("tresor: %s", refused);
	}
	if (!traceparent.empty()) {
		headers["traceparent"] = traceparent; // the statement's trace goes on at the service (protocol, Tracing)
	}
	auto correlation = ValidCorrelationId(correlation_id);
	if (!correlation.empty()) {
		headers["X-Correlation-Id"] = correlation; // and its correlation id, in the shape the protocol allows
	}
	if (IsNode()) {
		return session->Call(method, path, body, headers, 30, interrupted);
	}
	string why;
	for (int round = 0; round < 2; round++) {
		headers["Delegation"] = grant;
		auto response = session->Call(method, path, body, headers, 30, interrupted);
		if (response.status != 401) {
			return response;
		}
		// the node's login was renewed and retried by the session: a 401 now is the grant, refused - for good, or
		// because a newer one replaced it since this statement took it (specs/064)
		auto newer = rejected ? rejected(grant, why) : string();
		if (newer.empty()) {
			break;
		}
		grant = newer; // for the caller's further calls too
	}
	if (interrupted && interrupted()) {
		throw InterruptException(); // while waiting for the newer grant: nobody's refusal
	}
	throw PermissionException("tresor: %s", why.empty() ? GRANT_REJECTED : why);
}

TresorActor::TresorActor(shared_ptr<TresorSession> session_p, ActorOptions options_p)
    : session(std::move(session_p)), options(std::move(options_p)) {
}

TresorActor::~TresorActor() {
	Stop();
}

ActorOptions ActingOptions(TresorSession &session, ExchangeKind exchange, const string &scope,
                           const string &exchange_audience, int64_t grant_wait_seconds, const string &service) {
	auto &info = session.Info();
	// the exchange is made as the node's own client: a client_credentials or federated login has one. EXCHANGE 'none'
	// makes none, so a managed identity acts too (specs/063)
	if (session.Flow() != LoginFlow::CLIENT_CREDENTIALS && session.Flow() != LoginFlow::FEDERATED &&
	    !(exchange == ExchangeKind::NONE && session.Flow() == LoginFlow::MANAGED_IDENTITY)) {
		throw InvalidInputException("tresor: acting for duckdb-acl sessions needs a service login - a SECRET of flow "
		                            "client_credentials or federated (a managed identity is no client at the "
		                            "identity provider: use FLOW 'federated' with ASSERTION_SOURCE "
		                            "'azure_managed_identity', or EXCHANGE 'none')");
	}
	CheckExchange(exchange, scope, exchange_audience);
	if (info.audience_parameter && exchange_audience.empty()) {
		// the node's own token's audience was the discovery's choice (it was asked for): it proves nothing about
		// where users' tokens may go - the node pins that itself
		throw InvalidInputException("tresor: %s asks for the audience parameter - a node acting for sessions pins the "
		                            "audience users' tokens are exchanged for with EXCHANGE_AUDIENCE",
		                            info.host);
	}
	ActorOptions options;
	options.exchange = exchange;
	options.scope = scope;
	options.grant_wait_seconds = grant_wait_seconds;
	options.service = service;
	// the audience users' tokens are exchanged for is the node's to decide, not the service's: pinned by
	// EXCHANGE_AUDIENCE, or the discovery's - only when the node's own token, which the IdP issued for this
	// login, is meant for it too. A service (or whoever alters its discovery) never picks where tokens go
	if (!exchange_audience.empty()) {
		options.audience = exchange_audience;
	} else if (!info.audience.empty() && exchange != ExchangeKind::ON_BEHALF_OF) {
		bool is_jwt = false;
		auto own = session.OwnAudiences(is_jwt);
		if (std::find(own.begin(), own.end(), info.audience) == own.end()) {
			throw InvalidInputException("tresor: %s names the audience '%s', which the node's own token is not "
			                            "issued for - set EXCHANGE_AUDIENCE to the audience users' tokens are "
			                            "to be exchanged for",
			                            info.host, info.audience);
		}
		options.audience = info.audience;
	}
	if (exchange == ExchangeKind::ON_BEHALF_OF) {
		options.audience.clear(); // On-Behalf-Of targets its scope
	}
	if (options.audience.empty() && options.scope.empty()) {
		throw InvalidInputException("tresor: %s names no audience for its issuer, and no EXCHANGE_AUDIENCE or "
		                            "EXCHANGE_SCOPE was given - nothing to exchange a session's token for",
		                            info.host);
	}
	return options;
}

void TresorActor::CheckHooks(DatabaseInstance &db) {
	string why;
	auto hooks = acl::AclSessionHooks::Reach(db.GetObjectCache(), why);
	if (!hooks) {
		throw InvalidInputException("tresor: acting for sessions cannot observe duckdb-acl's sessions: %s", why);
	}
	// the registry exists on either side's first touch: only a publisher's mark says sessions are published
	// here (ACLC 2) - without it every statement would look like the node's own work
	string publisher;
	if (!hooks->Publisher(publisher)) {
		throw InvalidInputException("tresor: acting for sessions needs duckdb-acl, and nothing publishes acl sessions "
		                            "in this instance (duckdb-acl not loaded, or one older than ACLC 2) - LOAD a "
		                            "current duckdb-acl first");
	}
}

void TresorActor::Start(DatabaseInstance &db) {
	string why;
	hooks = acl::AclSessionHooks::Reach(db.GetObjectCache(), why);
	if (!hooks) {
		throw InvalidInputException("tresor: acting for sessions cannot observe duckdb-acl's sessions: %s", why);
	}
	for (idx_t i = 0; i < WORKERS; i++) {
		workers.emplace_back([this]() { Work(); });
	}
	observer = make_shared_ptr<Observer>(weak_ptr<TresorActor>(shared_from_this()));
	hooks->AddObserver(observer);
}

void TresorActor::Stop() {
	if (hooks && observer) {
		hooks->RemoveObserver(observer);
	}
	observer.reset();
	{
		unique_lock<mutex> guard(lock);
		if (stopping) {
			return;
		}
		stopping = true;
		// DETACH is bounded: the grants still held are revoked within a deadline, and after the first
		// failed revocation not at all - a grant ends with its ttl anyway, a hung service must not hang DETACH
		stop_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(STOP_SECONDS);
		gone = nullptr;
		// queued exchanges are dropped - their tokens with them; the grants still held are revoked
		for (auto it = jobs.begin(); it != jobs.end();) {
			if (!it->revoke) {
				Wipe(it->token);
				it = jobs.erase(it);
			} else {
				++it;
			}
		}
		for (auto &entry : sessions) {
			QueueRevoke(entry.first, entry.second);
		}
		sessions.clear();
		// a session's close already past the lock may still be telling the storage: let it finish
		changed.wait(guard, [&]() { return gone_running == 0; });
	}
	queued.notify_all();
	changed.notify_all();
	for (auto &worker : workers) {
		if (worker.joinable()) {
			worker.join();
		}
	}
	workers.clear();
}

void TresorActor::OnSessionGone(std::function<void(const string &)> callback) {
	lock_guard<mutex> guard(lock);
	gone = std::move(callback);
}

void TresorActor::QueueRevoke(const string &acl_session, Entry &entry) {
	if (entry.grant.empty()) {
		return;
	}
	Job job;
	job.revoke = true;
	job.acl_session = acl_session;
	job.who = entry.who;
	std::swap(job.token, entry.grant);
	jobs.push_back(std::move(job));
	queued.notify_one();
}

void TresorActor::Opened(const string &acl_session, const SessionWho &who, const string &token_issuer,
                         int64_t expires_at, const string &token) {
	lock_guard<mutex> guard(lock);
	if (stopping || acl_session.empty() || sessions.count(acl_session)) {
		return; // acl never reuses an id (its contract): a second open of one is ignored, not a second grant
	}
	auto &entry = sessions[acl_session];
	entry.wait_until = std::chrono::steady_clock::now() + std::chrono::seconds(options.grant_wait_seconds);
	entry.who = who;
	entry.token = 1;
	entry.exchanges = 1;
	Job job;
	job.number = entry.token;
	job.acl_session = acl_session;
	job.who = who;
	job.token = token; // the only copy, until the exchange is done
	job.issuer = token_issuer;
	job.expires_at = expires_at;
	jobs.push_back(std::move(job));
	queued.notify_one();
}

void TresorActor::Renewed(const string &acl_session, const string &token_issuer, int64_t expires_at,
                          const string &token) {
	{
		lock_guard<mutex> guard(lock);
		auto found = sessions.find(acl_session);
		if (stopping || found == sessions.end()) {
			return; // opened before this catalog acted for sessions: it has no grant here, renewed or not
		}
		auto &entry = found->second;
		// an older token still waiting for its exchange: this one is exchanged instead
		entry.exchanges -= DropQueued(acl_session);
		entry.exchanges++;
		entry.token++;
		entry.wait_until = std::chrono::steady_clock::now() + std::chrono::seconds(options.grant_wait_seconds);
		if (entry.state == State::FAILED) {
			entry.state = State::PENDING; // a session whose grant ended, or never came: it waits as at the open
		}
		Job job;
		job.number = entry.token;
		job.acl_session = acl_session;
		job.who = entry.who;
		job.token = token;
		job.issuer = token_issuer;
		job.expires_at = expires_at;
		jobs.push_back(std::move(job));
		queued.notify_one();
	}
	changed.notify_all();
}

idx_t TresorActor::DropQueued(const string &acl_session) {
	idx_t dropped = 0;
	for (auto job = jobs.begin(); job != jobs.end();) {
		if (!job->revoke && job->acl_session == acl_session) {
			Wipe(job->token);
			job = jobs.erase(job);
			dropped++;
		} else {
			++job;
		}
	}
	return dropped;
}

void TresorActor::Closed(const string &acl_session) {
	std::function<void(const string &)> callback;
	{
		lock_guard<mutex> guard(lock);
		auto entry = sessions.find(acl_session);
		if (entry == sessions.end()) {
			return; // opened before this ATTACH, or already gone
		}
		// an exchange still queued goes with its token; one running finds the session gone, and revokes its grant
		DropQueued(acl_session);
		QueueRevoke(acl_session, entry->second);
		sessions.erase(entry);
		callback = gone;
		if (callback) {
			gone_running++;
		}
	}
	changed.notify_all();
	if (callback) {
		try {
			callback(acl_session);
		} catch (...) {
		}
		lock_guard<mutex> guard(lock);
		gone_running--;
		changed.notify_all();
	}
}

bool TresorActor::Serves(const string &acl_session) {
	lock_guard<mutex> guard(lock);
	return sessions.count(acl_session) > 0;
}

string TresorActor::GrantFor(const string &acl_session, optional_ptr<ClientContext> context, string &why, bool &over) {
	unique_lock<mutex> guard(lock);
	over = false;
	while (true) {
		auto entry = sessions.find(acl_session);
		if (entry == sessions.end()) {
			why = "this acl session has no delegation grant here (it opened before this catalog acted for sessions, or "
			      "is over)";
			return string();
		}
		over = entry->second.grant_token > 0;
		if (entry->second.state == State::FAILED) {
			why = entry->second.why;
			return string();
		}
		if (entry->second.state == State::READY) {
			if (entry->second.grant_expires_at != 0 && entry->second.grant_expires_at <= NowSeconds()) {
				Wipe(entry->second.grant);
				if (entry->second.exchanges > 0) {
					entry->second.state = State::PENDING; // the newer token's grant is on its way
					continue;
				}
				entry->second.state = State::FAILED;
				entry->second.why = GRANT_EXPIRED;
				why = entry->second.why;
				auto who = entry->second.who;
				guard.unlock();
				Tell(acl_session, who, "expired", "denied", "no_grant", why, context);
				return string();
			}
			over = false;
			return entry->second.grant;
		}
		// pending: until SESSION_GRANT_WAIT after the open or the renewal, in short slices - an interrupted query stops
		// waiting
		auto now = std::chrono::steady_clock::now();
		if (now >= entry->second.wait_until) {
			why = "this acl session's delegation grant is still pending (SESSION_GRANT_WAIT)";
			return string();
		}
		if (context && context->IsInterrupted()) {
			why = "interrupted while waiting for this acl session's delegation grant";
			return string();
		}
		auto slice = MinValue(entry->second.wait_until, now + std::chrono::milliseconds(100));
		changed.wait_until(guard, slice);
	}
}

string TresorActor::Rejected(const string &acl_session, const string &grant, optional_ptr<ClientContext> context,
                             string &why) {
	SessionWho who;
	bool ended = false;
	{
		lock_guard<mutex> guard(lock);
		auto found = sessions.find(acl_session);
		if (found == sessions.end()) {
			return string();
		}
		auto &entry = found->second;
		if (entry.state == State::READY && entry.grant == grant) {
			Wipe(entry.grant);
			if (entry.exchanges > 0) {
				entry.state = State::PENDING; // the newer token's grant is on its way
			} else {
				entry.state = State::FAILED;
				entry.why = GRANT_REJECTED;
				who = entry.who;
				ended = true;
			}
		}
	}
	changed.notify_all();
	if (ended) {
		why = GRANT_REJECTED;
		Tell(acl_session, who, "rejected", "denied", "unauthenticated", GRANT_REJECTED, context);
		return string();
	}
	bool over;
	return GrantFor(acl_session, context, why, over);
}

void TresorActor::Tell(const string &acl_session, const SessionWho &who, const string &detail, const string &outcome,
                       const string &code, const string &reason, optional_ptr<ClientContext> context,
                       int64_t duration_us) {
	Audited audited(options.audit, "session_grant", context);
	Caller caller;
	caller.session = session;
	caller.acl_session = acl_session;
	caller.user = who.user;
	caller.actor = who.actor;
	caller.actor_session = who.actor_session;
	audited.For(caller, options.service).Detail(detail);
	audited.event.duration_us = duration_us;
	if (outcome == "ok") {
		audited.Ok();
	} else if (outcome == "denied") {
		audited.Denied(code, reason);
	} else {
		audited.Error(code, reason);
	}
}

void TresorActor::Fail(const Job &job, const string &why, const string &code) {
	{
		lock_guard<mutex> guard(lock);
		if (stopping) {
			return;
		}
		auto found = sessions.find(job.acl_session);
		if (found != sessions.end()) {
			auto &entry = found->second;
			entry.exchanges--;
			// while another of the session's exchanges is under way its grant is still waited for
			if (entry.state == State::PENDING && entry.exchanges == 0) {
				entry.state = State::FAILED;
				entry.why = why;
			}
		}
	}
	changed.notify_all();
	Tell(job.acl_session, job.who, "failed", "error", code, OwnWords(why));
}

bool TresorActor::RevokeAllowed() {
	lock_guard<mutex> guard(lock);
	return !stopping || (!revoke_failed && std::chrono::steady_clock::now() < stop_deadline);
}

void TresorActor::Work() {
	while (true) {
		Job job;
		{
			unique_lock<mutex> guard(lock);
			queued.wait(guard, [&]() { return stopping || !jobs.empty(); });
			if (jobs.empty()) {
				return; // stopping, and nothing left to revoke
			}
			job = std::move(jobs.front());
			jobs.pop_front();
		}
		try {
			if (job.revoke) {
				Revoke(job);
			} else {
				Exchange(job);
			}
		} catch (std::exception &) {
			// a failed exchange is recorded (its reason names the step, never a token)
			if (!job.revoke) {
				Fail(job, "the delegation grant could not be obtained (the service or the IdP failed)", "transport");
			}
		}
		Wipe(job.token);
	}
}

void TresorActor::Exchange(Job &job) {
	auto started = std::chrono::steady_clock::now();
	bool as_is = options.exchange == ExchangeKind::NONE; // the session's own token goes to the service (specs/063)
	// the session's token is exchanged only at the IdP that issued it, with this node's client there; as it is, it
	// goes only to a service this node logs in to through that same IdP
	if (StripSlash(job.issuer) != StripSlash(session->Info().issuer)) {
		Wipe(job.token);
		Fail(job, "this acl session's token is from another issuer than " + session->Info().host + "'s login - " +
		              (as_is ? "not sent" : "it cannot be exchanged here"));
		return;
	}
	string subject_token;
	if (as_is) {
		std::swap(subject_token, job.token);
	} else {
		auto exchanged = session->ExchangeForService(job.token, options.exchange, options.scope, options.audience);
		if (!exchanged.Ok()) {
			Wipe(job.token);
			Fail(job, "the identity provider refused to exchange this acl session's token: " + exchanged.error);
			return;
		}
		std::swap(subject_token, exchanged.access_token);
	}
	Wipe(job.token);
	// the token goes to the service only if it is meant for it: a JWT must name the pinned audience. An opaque one
	// says nothing: the IdP's answer to an exchange for that audience is taken, a session's own token is not
	if (!options.audience.empty()) {
		bool is_jwt = false;
		auto audiences = JwtAudiences(subject_token, is_jwt);
		bool named = std::find(audiences.begin(), audiences.end(), options.audience) != audiences.end();
		if (!named && (is_jwt || as_is)) {
			Wipe(subject_token);
			Fail(job, as_is ? "this acl session's token does not name the audience " + options.audience + " - not sent"
			                : "the identity provider exchanged this acl session's token for one not meant for " +
			                      options.audience + " - not sent");
			return;
		}
	}
	string body = "{\"subject_token\":" + JsonString(subject_token);
	if (job.expires_at > 0) {
		body += ",\"ttl\":" + std::to_string(MaxValue<int64_t>(1, job.expires_at - NowSeconds()));
	}
	body += "}";
	ServiceResponse response;
	try {
		response = session->Call("POST", DELEGATIONS_PATH, body);
	} catch (...) {
		Wipe(subject_token);
		Wipe(body);
		throw;
	}
	Wipe(body);
	if (response.status != 201 && response.status != 200) {
		// a service that quotes the token it refuses: its words are shown, never the token
		response.body = StringUtil::Replace(response.body, subject_token, "<redacted>");
	}
	Wipe(subject_token);
	if (response.status != 201 && response.status != 200) {
		Fail(job,
		     "the service refused a delegation grant for this acl session: " +
		         DescribeProblem(response.status, response.body),
		     ReasonCode(response));
		return;
	}
	string grant;
	int64_t grant_expires_at = 0;
	{
		JsonDoc doc(response.body);
		auto root = doc.Root();
		auto id = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "id") : nullptr;
		if (id && yyjson_is_str(id)) {
			grant = yyjson_get_str(id);
		}
		auto expires = root && yyjson_is_obj(root) ? yyjson_obj_get(root, "expires_at") : nullptr;
		if (expires && yyjson_is_str(expires)) {
			timestamp_t parsed;
			string text = yyjson_get_str(expires);
			if (Timestamp::TryConvertTimestamp(text.c_str(), text.size(), parsed, true) ==
			    TimestampCastResult::SUCCESS) {
				grant_expires_at = Timestamp::GetEpochSeconds(parsed);
			}
		}
	}
	Wipe(response.body);
	if (grant.empty()) {
		Fail(job, "the service answered the delegation grant without an id");
		return;
	}
	bool kept = false;
	{
		lock_guard<mutex> guard(lock);
		auto found = sessions.find(job.acl_session);
		if (found != sessions.end()) {
			found->second.exchanges--;
		}
		// the session ended while the grant was on its way, or it holds a newer token's: revoked, never used
		if (!stopping && found != sessions.end() &&
		    (found->second.state != State::READY || found->second.grant_token < job.number)) {
			auto &entry = found->second;
			QueueRevoke(job.acl_session, entry); // the one it replaces
			entry.state = State::READY;
			entry.grant = grant;
			entry.grant_expires_at = grant_expires_at;
			entry.grant_token = job.number;
			kept = true;
		}
	}
	changed.notify_all();
	if (kept) {
		auto took =
		    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started).count();
		Tell(job.acl_session, job.who, job.number > 1 ? "renewed" : "obtained", "ok", string(), string(), nullptr,
		     took);
	} else {
		Job revoke;
		revoke.revoke = true;
		revoke.acl_session = job.acl_session;
		revoke.who = job.who;
		revoke.token = grant;
		Revoke(revoke);
		Wipe(revoke.token);
	}
	Wipe(grant);
}

void TresorActor::Revoke(Job &job) {
	if (!RevokeAllowed()) {
		// DETACH's deadline passed, or the service already failed a revocation: the ttl ends it - said so
		Tell(job.acl_session, job.who, "revoked", "error", "service_unavailable",
		     "not revoked at DETACH (the service did not answer in time); the grant ends with its ttl");
		return;
	}
	auto started = std::chrono::steady_clock::now();
	auto took = [&]() {
		return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started)
		    .count();
	};
	try {
		auto response =
		    session->Call("DELETE", "/v1/delegations/" + EncodePathSegment(job.token), "", {}, REVOKE_TIMEOUT_SECONDS);
		if (response.status / 100 == 2 || response.status == 404) {
			Tell(job.acl_session, job.who, "revoked", "ok", string(), string(), nullptr, took());
		} else {
			Tell(job.acl_session, job.who, "revoked", "error", ReasonCode(response),
			     // the status alone: a service's problem text may quote the path, and the grant is in it
			     "the service refused to revoke the grant (HTTP " + std::to_string(response.status) + ")", nullptr,
			     took());
		}
	} catch (std::exception &) {
		// the error names the request's URL, with the grant in it - dropped; the grant ends with its ttl
		{
			lock_guard<mutex> guard(lock);
			revoke_failed = stopping; // at DETACH, the rest are not tried: the service is not answering
		}
		Tell(job.acl_session, job.who, "revoked", "error", "transport",
		     "the service did not answer the revocation; the grant ends with its ttl", nullptr, took());
	}
}

} // namespace tresor
} // namespace duckdb
