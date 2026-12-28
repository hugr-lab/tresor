//===----------------------------------------------------------------------===//
// tresor_memory.hpp - what tresor keeps in memory: duckdb's allocator, duckdb's accounting (specs/067)
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/shared_ptr.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"

namespace duckdb {
class BufferPool;
class DatabaseInstance;
class Value;

namespace tresor {

//! From here on what this extension's code allocates by default comes from the allocator of the duckdb that loaded it.
//! A loadable extension carries its own copy of duckdb's default allocator - on Linux a second jemalloc, whose freed
//! pages duckdb neither counts nor returns. Once per process: the allocator is the process's, not an instance's.
void UseHostAllocator(DatabaseInstance &db);

//! Bytes kept by whoever holds this, counted in duckdb's buffer pool (tag EXTENSION: `duckdb_memory()`, and what
//! `memory_limit` bounds) until it goes. Only counted: the bytes stay where they are, never in a block the pool may
//! write to a temporary file - they are secrets. It holds the pool, not the instance, so it may outlive the instance.
class PoolBytes {
public:
	PoolBytes() = default;
	PoolBytes(shared_ptr<BufferPool> pool, idx_t bytes);
	~PoolBytes();
	PoolBytes(PoolBytes &&other) noexcept;
	PoolBytes &operator=(PoolBytes &&other) noexcept;
	PoolBytes(const PoolBytes &) = delete;
	PoolBytes &operator=(const PoolBytes &) = delete;

private:
	void Release() noexcept;

	shared_ptr<BufferPool> pool;
	idx_t bytes = 0;
};

//! The instance's pool.
shared_ptr<BufferPool> PoolOf(DatabaseInstance &db);

//! Rough sizes, for PoolBytes: the object and its text.
inline idx_t BytesOf(const string &text) {
	return sizeof(string) + text.size();
}
idx_t BytesOf(const vector<string> &texts);
idx_t BytesOf(const Value &value);

} // namespace tresor
} // namespace duckdb
