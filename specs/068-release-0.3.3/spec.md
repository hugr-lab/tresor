# Spec 068: tresor 0.3.3 - memory

- **Status**: accepted
- **Date**: 2026-12-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-28), who chose the number 0.3.3.

## Summary

What 0.3.3 carries since 0.3.2:
- duckdb's allocator instead of the extension's own copy, and tresor's caches counted in duckdb's pool (specs/067);
- an expired variable leaves memory when another one is fetched (specs/067);
- the docs of our own extension repository.

The pins, the contracts and the protocol are those of 0.3.2.

## The gate

- CI (macOS and the real duckdb-acl included) and the Distribution build green on the tagged commit.
- hugr-node, which builds tresor and duckdb-acl into one extension, is checked by the duckdb-acl session apart from this
  release: the owner did not make the release wait for it.

## Steps

As specs/066: the version PR, the gate, the tag `v0.3.3` with the GitHub release, `repo.ref`, and the community PR.
