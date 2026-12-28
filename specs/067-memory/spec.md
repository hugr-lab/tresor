# Spec 067: tresor's memory - duckdb's allocator, counted in duckdb's pool

- **Status**: implemented
- **Date**: 2026-12-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-28): duckdb's allocator, neither a copy nor our own; every cache counted in
  duckdb's pool.

## Summary

tresor takes memory from the allocator of the duckdb that loaded it, and what it keeps - the lists of secrets, their
material, variables, computed values, the audit events waiting for a sink - is counted in duckdb's buffer pool. An
administrator sees it in `duckdb_memory()` under `EXTENSION`, and it is part of what `memory_limit` bounds.

## Problem

- **A second allocator.** A loadable extension carries its own copy of duckdb's default allocator. On Linux that is a
  second jemalloc: duckdb neither counts nor returns the pages freed in it (measured by duckdb-acl, its specs 244, 246).
- **Caches nobody counts.** Each acl session, and each statement of a session a pool acts in, has a view of its own.
  On a node with many sessions they add up, and `memory_limit` does not see them.
- **Variables that stay.** A variable's value past its time stayed in memory until it was read again.

## Design

**duckdb's allocator** (`UseHostAllocator`, first at load): the extension's `Allocator::DefaultAllocatorReference()`
becomes the host's `DBConfig::default_allocator`, once per process. duckdb-acl does the same (its spec 246). The buffer
that rebuilds a secret as its type's class (specs/032) still zeroes what it frees, over that allocator.

**Counted** (`PoolBytes`): each entry of a cache holds its bytes in the pool under `MemoryTag::EXTENSION`, and gives
them back when it is destroyed. So no place that erases an entry has to remember it.

| kept | counted | bound |
| --- | --- | --- |
| a caller's list of secrets | names, scopes, comments, permissions | one per caller; goes with its session or statement |
| material | parameter names and values | one per secret listed; expired ones go when another is kept |
| variables | names and values | the same, new here |
| computed values | the value and its key | 256 per caller |
| audit events waiting for a sink | their texts | 4096 events |

The sizes are estimates: the objects and their text, not the containers' overhead.

**Counted, never evicted.** The pool evicts its own blocks sooner, but not these: a list or a material comes back only
with a call to the service, and a dynamic secret would be minted again. duckdb-acl had its rights in the evictable
object cache and took them out: a query short of memory emptied it for everyone (its spec 249). Counting refuses nothing
either: a lookup does not fail because `memory_limit` is reached.

## Enforcement & security

- Secrets are counted, not kept in the pool's blocks: duckdb writes such blocks to its temporary directory, and secret
  material never goes to disk.
- What is kept, for whom and how long is unchanged, but for the variables that go sooner.
- `duckdb_memory()` shows one sum for all extensions, no name or value.

## What stays outside

- `std::string` and the standard containers take memory from the process's `new`, the same one duckdb's own use. Only
  their size is counted.
- Requests in flight, logins with their tokens, sessions' grants, and the ids of sessions whose refusal was audited (at
  most 10,000) are not caches; they are small and not counted.
- OpenSSL allocates by itself, for the time of a request.

## Testing

`test/sql/attach/memory.test`: the `EXTENSION` row grows with the list, a variable, a material and a computed value,
does not grow when they are read again, and is 0 after `DETACH`; a session's list goes with the session; with an audit
sink the delivered events are given back (that they are counted while they wait is not tested).

The allocator has no automated test. On macOS both copies are the system's `malloc`. On Linux it was measured with
jemalloc's own statistics (`DUCKDB_JE_MALLOC_CONF=stats_print:true`; linux_arm64, DuckDB v2.0.1), requests served over
3000 calls of `tresor_version()`:

| | the extension's jemalloc | duckdb's |
| --- | --- | --- |
| 0.3.2 | 3002 | 55,564 |
| with this change | 2 (its own start) | 58,564 |

## Alternatives considered

- **Entries of duckdb's `ObjectCache`**: evictable, see above.
- **Buffers from the pool (`BufferAllocator`)**: it throws when there is no room, so a lookup would fail; and a value
  would be copied out of it into a `Value` for every use anyway.
- **A size limit as a setting**: the caches are bounded already and small; nobody has asked for one.
