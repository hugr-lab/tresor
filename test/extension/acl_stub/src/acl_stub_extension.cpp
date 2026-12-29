#include "acl_stub_extension.hpp"

#include "acl_connection.hpp"
#include "tresor_audit.hpp"

#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <map>
#include <mutex>

// What duckdb-acl does for the acl_connection contract, reduced to what tresor's tests steer (specs/008):
//
//   SELECT acl_stub_open('s1', '<token>', '<issuer>', 300);   -- the observers' OnSessionOpen
//   SELECT acl_stub_renew('s1', '<newer token>', '<issuer>', 300);
//                                                              -- the observers' OnSessionRenewed (ACLC 6)
//   SET acl_stub_session = 's1';                               -- the next statements run under s1
//   SELECT acl_stub_close('s1', 'client');                     -- the observers' OnSessionClose
//   SELECT acl_stub_stamp(99);                                 -- the connection state of another contract
//   SET acl_stub_traceparent = '00-...'; SET acl_stub_correlation = 'c1'; SET acl_stub_user = 'alice';
//                                                              -- the statement's trace markers (published with
//                                                              -- or without a session, ACLC 3) and the user
//   SET acl_stub_publish_trace = false;                        -- the markers on the session's view alone
//   SET acl_stub_user_context = true;                          -- the session's statements are in the user's
//                                                              -- context (ACLC 4, acl spec 207: a call's connection)
//   SET acl_stub_actor = 'svc-pool'; SET acl_stub_actor_issuer = 'https://idp.example';
//   SET acl_stub_actor_session = 'p1';                         -- a service's pool acts for the user (ACLC 5,
//                                                              -- tresor specs/061): a session opened next is acl's
//                                                              -- record of a pool's user - its open notice and its
//                                                              -- statements' view name the pool until it closes
//                                                              -- (acting when acl_stub_actor_session is set)
//   SET acl_stub_statement = 7;                                -- acl's id of the decided statement (ACLC 5): the
//                                                              -- same on every query of one statement's work
//   SELECT acl_stub_audit_listen();                            -- a sink on tresor's audit contract (specs/011)
//   SELECT acl_stub_audit_last('lookup');                      -- the last such event, as acl-otel sees it
//   SELECT acl_stub_audit_last('lookup', true);                -- ...and its actor, actor_session (TRSA 2)
//   SELECT acl_stub_audit_last('lookup', true, 'r1');          -- ...of that acl session only
//
// A session and a trace are published at each statement's QueryBegin and withdrawn at its QueryEnd, as acl does.

namespace duckdb {

namespace {

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

string Setting(ClientContext &context, const char *name) {
	Value value;
	if (context.TryGetCurrentSetting(Identifier(name), value) && !value.IsNull()) {
		return value.ToString();
	}
	return string();
}

//! The pool acting for the principal, as acl_stub_actor* say now (empty: none).
acl::Actor ActorOf(ClientContext &context) {
	acl::Actor actor;
	actor.session = Setting(context, "acl_stub_actor_session");
	if (!actor.session.empty()) {
		actor.subject = Setting(context, "acl_stub_actor");
		actor.issuer = Setting(context, "acl_stub_actor_issuer");
		actor.client = "pool-client";
		actor.roles = {"role:pool"};
	}
	return actor;
}

//! What acl-otel would do with tresor's events, reduced to remembering them.
class RecordingSink : public tresor::TresorAuditSink {
public:
	void OnEvent(const tresor::TresorAuditEvent &event) override {
		std::lock_guard<std::mutex> guard(lock);
		events.push_back(event);
		arrived.notify_all();
	}
	//! The last event of `kind` not answered yet, waiting up to three seconds for one. Events arrive on a thread of
	//! their own: where an earlier one may be unanswered too, `session` names whose is meant.
	bool Last(const string &kind, optional_ptr<const string> session, tresor::TresorAuditEvent &out) {
		std::unique_lock<std::mutex> guard(lock);
		auto found = [&]() {
			for (auto it = events.rbegin(); it != events.rend(); ++it) {
				if (it->kind == kind && it->seq > seen[kind] && (!session || it->acl_session == *session)) {
					out = *it;
					return true;
				}
			}
			return false;
		};
		if (!arrived.wait_for(guard, std::chrono::seconds(3), found)) {
			return false;
		}
		seen[kind] = out.seq;
		return true;
	}

private:
	std::mutex lock;
	std::condition_variable arrived;
	vector<tresor::TresorAuditEvent> events;
	std::map<string, int64_t> seen; // an event is answered once: the next ask waits for a newer one
};

//! The recording sink of an instance, kept in its ObjectCache (a test may open more than one database).
class RecorderEntry : public ObjectCacheEntry {
public:
	static string ObjectType() {
		return "acl_stub_audit_recorder";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}
	shared_ptr<RecordingSink> sink;
};

//! The sessions opened as acl's records of a pool's users (ACLC 5): their actor, published on their statements - after
//! the close too (a statement in flight still names it; acl never reuses an id).
class RecordsEntry : public ObjectCacheEntry {
public:
	static string ObjectType() {
		return "acl_stub_acting_records";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}
	std::mutex lock;
	std::map<string, acl::Actor> actors;
};

shared_ptr<RecordsEntry> RecordsOf(DatabaseInstance &db) {
	return db.GetObjectCache().GetOrCreate<RecordsEntry>(RecordsEntry::ObjectType());
}

//! The actor of a session's statements: its record's, else what the settings say now.
acl::Actor ActorOfSession(ClientContext &context, const string &session_id) {
	auto records = RecordsOf(DatabaseInstance::GetDatabase(context));
	{
		std::lock_guard<std::mutex> guard(records->lock);
		auto found = records->actors.find(session_id);
		if (found != records->actors.end()) {
			return found->second;
		}
	}
	return ActorOf(context);
}

shared_ptr<RecorderEntry> RecorderOf(ExpressionState &state) {
	return DatabaseInstance::GetDatabase(state.GetContext())
	    .GetObjectCache()
	    .GetOrCreate<RecorderEntry>(RecorderEntry::ObjectType());
}

//! Per connection: publishes the session named by acl_stub_session for the statement's duration.
class StubConnection : public ClientContextState {
public:
	void QueryBegin(ClientContext &context) override {
		string why;
		auto state = acl::AclConnection::Reach(context, why);
		if (!state) {
			return;
		}
		state->Withdraw(); // the previous statement's session and trace
		auto traceparent = Setting(context, "acl_stub_traceparent");
		auto correlation = Setting(context, "acl_stub_correlation");
		Value session;
		if (context.TryGetCurrentSetting(Identifier("acl_stub_session"), session) && !session.IsNull() &&
		    !session.ToString().empty()) {
			acl::AclSessionView view;
			view.session_id = session.ToString();
			view.door = "stub";
			view.traceparent = traceparent;
			view.correlation_id = correlation;
			view.principal.subject = Setting(context, "acl_stub_user");
			view.principal.actor = ActorOfSession(context, view.session_id);
			Value statement;
			if (context.TryGetCurrentSetting(Identifier("acl_stub_statement"), statement) && !statement.IsNull()) {
				view.statement = statement.GetValue<int64_t>();
			}
			Value user_context;
			view.user_context = context.TryGetCurrentSetting(Identifier("acl_stub_user_context"), user_context) &&
			                    !user_context.IsNull() && BooleanValue::Get(user_context);
			state->Publish(std::move(view));
		}
		// the statement's trace, a session's or not (ACLC 3, acl spec 204) - unless acl_stub_publish_trace is false:
		// a publisher of the session alone, whose view's markers are all there is
		Value publish;
		auto unpublished = context.TryGetCurrentSetting(Identifier("acl_stub_publish_trace"), publish) &&
		                   !publish.IsNull() && !BooleanValue::Get(publish);
		if ((!traceparent.empty() || !correlation.empty()) && !unpublished) {
			acl::AclStatementTrace trace;
			trace.traceparent = traceparent;
			trace.correlation_id = correlation;
			state->PublishTrace(std::move(trace));
		}
	}
	void QueryEnd(ClientContext &context) override {
		string why;
		auto state = acl::AclConnection::Reach(context, why);
		if (state) {
			state->Withdraw();
		}
	}
};

void OnSessionSetting(ClientContext &context, SetScope scope, Value &parameter) {
	context.registered_state->GetOrCreate<StubConnection>("acl_stub_connection");
}

shared_ptr<acl::AclSessionHooks> Hooks(ExpressionState &state) {
	string why;
	auto hooks = acl::AclSessionHooks::Reach(DatabaseInstance::GetDatabase(state.GetContext()).GetObjectCache(), why);
	if (!hooks) {
		throw InvalidInputException("acl_stub: %s", why);
	}
	return hooks;
}

//! acl_stub_open(session_id, token, issuer, expires_in; 0 = none): every observer's OnSessionOpen; the count called.
//! acl_stub_renew, of the same arguments: every observer's OnSessionRenewed (ACLC 6).
template <bool RENEW>
void OpenFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto hooks = Hooks(state);
	for (idx_t row = 0; row < args.size(); row++) {
		acl::SessionOpenInfo info;
		info.session_id = args.data[0].GetValue(row).ToString();
		auto token = args.data[1].GetValue(row).ToString();
		info.token_issuer = args.data[2].GetValue(row).ToString();
		info.door = "stub";
		info.principal.subject = Setting(state.GetContext(), "acl_stub_user");
		info.principal.actor = ActorOf(state.GetContext());
		if (!info.principal.actor.Empty()) {
			auto records = RecordsOf(DatabaseInstance::GetDatabase(state.GetContext()));
			std::lock_guard<std::mutex> guard(records->lock);
			records->actors[info.session_id] = info.principal.actor;
		}
		info.opened_at = NowSeconds();
		auto expires_in = args.data[3].GetValue(row).GetValue<int64_t>(); // 0: no expiry
		info.expires_at = expires_in == 0 ? 0 : info.opened_at + expires_in;
		int64_t called = 0;
		for (auto &observer : hooks->Observers()) {
			if (RENEW) {
				observer->OnSessionRenewed(info, token);
			} else {
				observer->OnSessionOpen(info, token);
			}
			called++;
		}
		result.SetValue(row, Value::BIGINT(called));
	}
}

//! acl_stub_close(session_id, reason): every observer's OnSessionClose; the count called.
void CloseFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto hooks = Hooks(state);
	for (idx_t row = 0; row < args.size(); row++) {
		auto session_id = args.data[0].GetValue(row).ToString();
		auto reason = args.data[1].GetValue(row).ToString();
		int64_t called = 0;
		for (auto &observer : hooks->Observers()) {
			observer->OnSessionClose(session_id, reason);
			called++;
		}
		result.SetValue(row, Value::BIGINT(called));
	}
}

//! acl_stub_stamp(version): restamp this connection's AclConnection, as an acl built from another revision of
//! the contract would have it - the reader must refuse it. The version it had.
void StampFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &raw = *state.GetContext().registered_state->GetOrCreate<acl::AclConnection>(acl::AclConnection::StateKey());
	for (idx_t row = 0; row < args.size(); row++) {
		auto previous = raw.contract_version;
		raw.contract_version = int32_t(args.data[0].GetValue(row).GetValue<int64_t>());
		result.SetValue(row, Value::BIGINT(previous));
	}
}

//! acl_stub_publisher(who): mark the hooks as published by `who` ('' clears it: nothing publishes); the old mark.
void PublisherFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto hooks = Hooks(state);
	for (idx_t row = 0; row < args.size(); row++) {
		string previous;
		hooks->Publisher(previous);
		hooks->MarkPublisher(args.data[0].GetValue(row).ToString());
		result.SetValue(row, Value(previous));
	}
}

//! acl_stub_audit_listen(): a recording sink on tresor's audit registry (once); why it cannot, as an error.
void ListenFun(DataChunk &args, ExpressionState &state, Vector &result) {
	string why;
	auto hooks =
	    tresor::TresorAuditHooks::Reach(DatabaseInstance::GetDatabase(state.GetContext()).GetObjectCache(), why);
	if (!hooks) {
		throw InvalidInputException("acl_stub: %s", why);
	}
	auto entry = RecorderOf(state);
	if (!entry->sink) {
		entry->sink = make_shared_ptr<RecordingSink>();
		hooks->AddSink(entry->sink);
	}
	for (idx_t row = 0; row < args.size(); row++) {
		result.SetValue(row, Value::BOOLEAN(true));
	}
}

//! acl_stub_audit_last(kind[, with_actor[, session]]): the newest event of `kind` (and of that acl session) not
//! answered yet, as one line of its fields (with_actor: then its actor and actor_session); NULL when none arrives
//! within three seconds.
void LastFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto with_actor = args.ColumnCount() > 1;
	for (idx_t row = 0; row < args.size(); row++) {
		tresor::TresorAuditEvent event;
		auto recorder = RecorderOf(state)->sink;
		string session;
		if (args.ColumnCount() > 2) {
			session = args.data[2].GetValue(row).ToString();
		}
		optional_ptr<const string> of_session = args.ColumnCount() > 2 ? &session : nullptr;
		if (!recorder || !recorder->Last(args.data[0].GetValue(row).ToString(), of_session, event)) {
			result.SetValue(row, Value(LogicalType::VARCHAR));
			continue;
		}
		auto line = event.outcome + "|" + event.reason_code + "|" + event.service + "|" + event.acl_session + "|" +
		            event.user + "|" + event.correlation_id + "|" + event.traceparent + "|" + event.secret + "|" +
		            event.detail + "|" + (event.duration_us >= 0 ? "timed" : "untimed");
		if (with_actor && args.data[1].GetValue(row) == Value::BOOLEAN(true)) {
			line += "|" + event.actor + "|" + event.actor_session;
		}
		result.SetValue(row, Value(line));
	}
}

} // namespace

void AclStubExtension::Load(ExtensionLoader &loader) {
	// the publisher's mark (ACLC 2), as duckdb-acl sets it at load: sessions are published in this instance
	// ACL_STUB_NO_MARK=1 leaves the mark to a real duckdb-acl loaded beside the stub (test_keycloak.sh's run)
	string why;
	auto hooks = acl::AclSessionHooks::Reach(loader.GetDatabaseInstance().GetObjectCache(), why);
	auto no_mark = std::getenv("ACL_STUB_NO_MARK");
	if (hooks && !(no_mark && string(no_mark) == "1")) {
		hooks->MarkPublisher("acl_stub (ACLC 2)");
	}
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	config.AddExtensionOption(Identifier("acl_stub_session"), "acl_stub: the session the next statements run under",
	                          LogicalType::VARCHAR, Value(""), OnSessionSetting);
	// the trace markers are the statement's, under a session or not: setting one starts publishing on the connection
	for (auto *name : {"acl_stub_traceparent", "acl_stub_correlation"}) {
		config.AddExtensionOption(Identifier(name), "acl_stub: a trace marker of the next statements",
		                          LogicalType::VARCHAR, Value(""), OnSessionSetting);
	}
	config.AddExtensionOption(Identifier("acl_stub_user"), "acl_stub: the user of acl_stub_session",
	                          LogicalType::VARCHAR, Value(""));
	// a service's pool acting for the user (ACLC 5): acting when acl_stub_actor_session is set
	for (auto *name : {"acl_stub_actor", "acl_stub_actor_issuer", "acl_stub_actor_session"}) {
		config.AddExtensionOption(Identifier(name), "acl_stub: the pool acting for the user (ACLC 5)",
		                          LogicalType::VARCHAR, Value(""));
	}
	config.AddExtensionOption(Identifier("acl_stub_statement"),
	                          "acl_stub: acl's id of the decided statement the next queries are part of (ACLC 5)",
	                          LogicalType::BIGINT, Value::BIGINT(0));
	config.AddExtensionOption(Identifier("acl_stub_user_context"),
	                          "acl_stub: the session's statements run in the user's context (ACLC 4)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false));
	config.AddExtensionOption(Identifier("acl_stub_publish_trace"),
	                          "acl_stub: publish the statement's trace apart from the session (ACLC 3)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(true));
	auto text = LogicalType::VARCHAR;
	ScalarFunction listen(Identifier("acl_stub_audit_listen"), {}, LogicalType::BOOLEAN, ListenFun);
	listen.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(listen);
	ScalarFunctionSet last_set(Identifier("acl_stub_audit_last"));
	for (auto &arguments :
	     vector<vector<LogicalType>> {{text}, {text, LogicalType::BOOLEAN}, {text, LogicalType::BOOLEAN, text}}) {
		ScalarFunction last(arguments, text, LastFun);
		last.SetStability(FunctionStability::VOLATILE);
		last_set.AddFunction(last);
	}
	loader.RegisterFunction(last_set);
	ScalarFunction open(Identifier("acl_stub_open"), {text, text, text, LogicalType::BIGINT}, LogicalType::BIGINT,
	                    OpenFun<false>);
	open.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(open);
	ScalarFunction renew(Identifier("acl_stub_renew"), {text, text, text, LogicalType::BIGINT}, LogicalType::BIGINT,
	                     OpenFun<true>);
	renew.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(renew);
	ScalarFunction close(Identifier("acl_stub_close"), {text, text}, LogicalType::BIGINT, CloseFun);
	close.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(close);
	ScalarFunction publisher(Identifier("acl_stub_publisher"), {text}, text, PublisherFun);
	publisher.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(publisher);
	ScalarFunction stamp(Identifier("acl_stub_stamp"), {LogicalType::BIGINT}, LogicalType::BIGINT, StampFun);
	stamp.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(stamp);
}

std::string AclStubExtension::Name() {
	return "acl_stub";
}

std::string AclStubExtension::Version() const {
	return "test";
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(acl_stub, loader) {
	duckdb::AclStubExtension extension;
	extension.Load(loader);
}
}
