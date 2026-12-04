# Spec 053: one kind for each failure of a computed parameter - an interrupt, a login that is over

- **Status**: implemented
- **Date**: 2026-12-04
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-04), after mssql #692's review asked what tresor's `Compute` answers on a timeout,
  a denial and an interrupt, and checking the code for the docs (#104) found two failures answered as `FAILED`
- **Amends**: specs/048 (the kinds `Compute` answers)

## Summary

A consumer of `secret_compute` decides by the kind: mssql passes over a secret only on `DENIED`, and fails the
statement on any other. Two failures came back as `FAILED` ("an operator has to act"), which neither is:

- **The statement's interrupt** (Ctrl-C) ending a wait inside tresor: for a login `tresor_login` started, the
  `InterruptException` fell to `KindOf`'s default, `FAILED`; for an acl session's delegation grant, the caller came
  back refused, `DENIED`. Both are now `UNAVAILABLE`: the call did not happen, and may work when asked again.
- **A login that is over** (the identity provider refuses the refresh, or the service the renewed login: a `401`
  after the retry) was `DENIED` when the mint request met it, and `FAILED` when the material's fetch did (that path
  caught `IOException` only). Both are now `DENIED`, and a DETACH meanwhile `NOT_COMPUTED`, as the mint request
  already answered.

## Design

- `ComputeFor`, by the statement's `IsInterrupted()`: a refused caller is `UNAVAILABLE` when it is (the grant's wait
  ended by it), `DENIED` otherwise; a list that names nothing for the caller `UNAVAILABLE` when it is (a logged-off
  session waits for a pending login while it fetches the list, and the interrupt ends that wait there), else
  `NOT_COMPUTED`.
- `KindOf` maps `ExceptionType::INTERRUPT` to `UNAVAILABLE`: the same wait met later, by the material's fetch or the
  mint (a logoff and a new `tresor_login` between the list and them).
- `MaterialOf` sets its `failed_status` to `NOT_LET_IN` when the call itself threw `InvalidInputException` (the
  login over, the catalog detached); `ComputeFor`'s material read answers that as the mint request does, through
  one `not_let_in` (a detached catalog `NOT_COMPUTED`, else `DENIED`). An `InvalidInputException` of the material's
  own (a param it cannot hold) stays `FAILED`. Lookups are unchanged.

No protocol change. The docs' kinds table (`reference.md`, For an extension) names both.

## Testing

- `test/sql/attach/mint.test`: `bk_unauth`, a secret of the fake's `mint` realm whose material answers `401` even
  after the renewed login: `corp.mint` is refused with a Permission Error (`DENIED`), no longer an IO Error.
- `test/sql/attach/mint_sessions.test`: an acl session whose grant is pending (the fake's slow exchange, 3 s);
  `compute_consumer_interrupted` interrupts the statement, then asks with no lookup first: `UNAVAILABLE`, at once.
- The login's wait is not reproduced by a test: it needs a `tresor_login` pending after a logoff while the statement
  is interrupted. It ends in the list's branch (`IsInterrupted()`, as the grant's) or, met later, in `KindOf`'s case.
- Left as it was: a logoff met between the list and the material or mint call (that same race) is `DENIED` through
  the not-let-in path, as the mint request answered before; a grant still pending at `SESSION_GRANT_WAIT`, or an
  exchange that failed for a transient reason, is a refused caller, `DENIED`.
