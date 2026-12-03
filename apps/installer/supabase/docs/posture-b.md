# Posture B: exposing `authz` to `authenticated`

Not implemented. The kit runs posture A (server-only; see `../CLAUDE.md`). Read this before granting anything in `authz` to `anon` or `authenticated`, or before exposing the schema to end users any other way.

## Remaining prerequisites

- **JWT-bound wrapper functions for the 13 explicit-actor write functions**, so no caller can pass an arbitrary actor. The explicit-actor forms must never be granted. The wrappers need distinct names, because overloading is forbidden (PostgREST passes arguments by name and cannot tell overloads apart).
- **`verify_api_key` must never be granted.** It takes a key, writes `last_used_at`, and would make the API a key-testing oracle.
- **The policies in `002` call six functions directly**: `has_scope`, `can_read_user`, `can_read_principal`, `role_tenant_id`, `current_principal_id`, `master_tenant_id`. `authenticated` would need `EXECUTE` on them. Three take a principal parameter, so granting them lets any user probe another principal's authority. The fix is JWT-bound predicate variants, which costs the InitPlan hoist that currently evaluates the principal once per query instead of once per row.
- **`provision_admin`, `reclaim_identity`, `claim_auth_user`, `bindings_in_force` and `prune_audit_logs` must stay out of reach.** The first two hand out authority with no check by design; `bindings_in_force` is an invoker function that would run under the caller's RLS and `search_path`; `prune_audit_logs` would let any caller erase their own trail.

**Preferred shape:** a separate exposed `authz_api` schema of `security_invoker` views and distinctly-named wrappers, rather than exposing `authz` itself. That keeps `key_hash` out structurally (the `api_keys` policy lets anyone with `api_keys.read` see it) and avoids PostgREST overload ambiguity.

## Known rough edge

`current_principal_id()` propagates a cast error rather than returning null if `request.jwt.claims` carries a non-UUID `sub`. That denies the query rather than opening it, but it is noisy, and under posture B it would be user-reachable.

## What the policies were verified to do

Checked by temporarily granting inside a rolled-back transaction: a tenant admin at `acme` sees only `acme` (1 of 3 tenants, 1 of 3 users, 1 of 2 API keys, 1 of 3 bindings), the platform operator sees everything (`admin` crosses boundaries), and a session with no JWT sees zero rows everywhere rather than erroring. With `GRANT ALL` and a platform-operator JWT, an insert gets `new row violates row-level security policy` and `UPDATE`/`DELETE` affect 0 rows — the SELECT-only policies deny writes by default, as intended.
