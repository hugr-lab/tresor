#include "tresor_memory.hpp"

#include "duckdb/common/allocator.hpp"
#include "duckdb/common/numeric_utils.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/buffer/buffer_pool.hpp"

#include <mutex>

namespace duckdb {
namespace tresor {

void UseHostAllocator(DatabaseInstance &db) {
	static std::once_flag once;
	std::call_once(once, [&]() {
		auto &host = DBConfig::GetConfig(db).default_allocator;
		auto &own = Allocator::DefaultAllocatorReference();
		if (!host || host.get() == own.get()) {
			return; // linked into duckdb, or built into an extension that did this already
		}
		static shared_ptr<Allocator> before = own; // kept: what it allocated until now holds a reference to it
		own = host;
	});
}

PoolBytes::PoolBytes(shared_ptr<BufferPool> pool_p, idx_t bytes_p) : pool(std::move(pool_p)), bytes(bytes_p) {
	if (pool) {
		pool->UpdateUsedMemory(MemoryTag::EXTENSION, NumericCast<int64_t>(bytes));
	}
}

PoolBytes::~PoolBytes() {
	Release();
}

PoolBytes::PoolBytes(PoolBytes &&other) noexcept : pool(std::move(other.pool)), bytes(other.bytes) {
	other.pool.reset();
	other.bytes = 0;
}

PoolBytes &PoolBytes::operator=(PoolBytes &&other) noexcept {
	if (this != &other) {
		Release();
		pool = std::move(other.pool);
		bytes = other.bytes;
		other.pool.reset();
		other.bytes = 0;
	}
	return *this;
}

void PoolBytes::Release() noexcept {
	if (pool) {
		pool->UpdateUsedMemory(MemoryTag::EXTENSION, -int64_t(bytes));
		pool.reset();
	}
	bytes = 0;
}

shared_ptr<BufferPool> PoolOf(DatabaseInstance &db) {
	return DBConfig::GetConfig(db).buffer_pool;
}

idx_t BytesOf(const vector<string> &texts) {
	idx_t bytes = sizeof(vector<string>);
	for (auto &text : texts) {
		bytes += BytesOf(text);
	}
	return bytes;
}

idx_t BytesOf(const Value &value) {
	idx_t bytes = sizeof(Value);
	if (value.IsNull()) {
		return bytes;
	}
	switch (value.type().InternalType()) {
	case PhysicalType::VARCHAR:
		return bytes + StringValue::Get(value).size();
	case PhysicalType::STRUCT:
		for (auto &child : StructValue::GetChildren(value)) {
			bytes += BytesOf(child);
		}
		return bytes;
	case PhysicalType::LIST: // a MAP too
		for (auto &child : ListValue::GetChildren(value)) {
			bytes += BytesOf(child);
		}
		return bytes;
	default:
		return bytes;
	}
}

} // namespace tresor
} // namespace duckdb
