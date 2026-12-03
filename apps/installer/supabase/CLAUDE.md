# The `authz` model

Guidance for `apps/installer/supabase/` — the declarative schemas, the generated migrations, and the semantics they encode. `../CLAUDE.md` covers the pipeline that turns `schemas/` into `migrations/`; the repo root `CLAUDE.md` covers workspace conventions.

`schemas/000_auth_kit_tables.sql` has the tables; `001_auth_kit_functions.sql` has identity provisioning and claiming, the resolver, the write functions and the read functions; `002_auth_kit_policies.sql` has the SELECT-only RLS policies. **The functions are the enforcement path**, reached from `packages/core` through the adapters; the policies are dormant defence in depth. Changes to the model belong in those functions, not in a new traversal.

**Each function's reasoning lives in the comment block above it in `001`**: what each guard prevents, what it deliberately does not do, and what was measured. Read that block before changing a function, and update it with the function. Keep such comments *outside* the `$$` body. A comment inside the body is part of the function source, so editing it makes `db diff` generate a migration. This file holds the model and the rules that span functions, and does not repeat those comments.

## Hierarchical multi-tenancy

Tenants form a tree via `parent_id`. **Exactly one master tenant exists: the single row with `parent_id IS NULL`.** There is no `is_master` column, no other tenant may be parentless, and the master owns the base role/scope set. Roles and scopes defined at a parent propagate downward, and an authorization check considers a tenant's ancestor chain rather than the tenant alone. A tenant with `inherit = false` filters that chain (see [Inheritance](#inheritance)).

**Bindings propagate, not just definitions.** A `role_bindings` row granting a role at tenant T grants it at T *and every descendant of T*. A check at tenant X matches bindings at X or any ancestor reachable without crossing a cut, plus bindings of `crosses_boundary` roles from any ancestor. The resolver walks up from X and needs no binding at X itself. Consequences: `role_bindings_tenant_id_idx` is on the hot path of every check, and because `(principal_id, role_id, tenant_id)` is unique per tenant, not per subtree, a principal can hold redundant bindings at a parent and a descendant. The effective grant set is a union over the chain, deduped on `role_id`.

## Principals and identity

Both **users** (Supabase JWT) and **API keys** (hashed key lookup) are principals, and either can hold roles at any number of tenants.

**There is no membership table — membership *is* `role_bindings`.** "X belongs to T" means "X holds at least one live binding at T"; you cannot be a member while holding no role.

| Operation | Scope |
| --- | --- |
| Add an existing person to a tenant | `authz.bindings.grant` |
| Invite someone with no account yet | `authz.bindings.grant`, via `invite_user()` |
| Remove someone from a tenant | `authz.bindings.revoke` |

None of them involve `authz.users.write`, which controls the *global* person lifecycle (`disabled_at`, `deleted_at` across every tenant). It is a platform-operator power, the one scope `tenant_admin` lacks. `authz.users` has no `tenant_id`, so reading a person is derived through their bindings (`can_read_user`). An unscoped read would let one tenant enumerate every address, which is also why invite lookup by email happens inside `invite_user()`.

**`authz.users` is the identity record; `auth.users` is the authentication attachment.** `auth_user_id` is nullable, so an identity can be provisioned by email before any account exists. Such a row is inert: authorization matches a JWT's `sub` against `auth_user_id`, and NULL never matches.

- `claim_auth_user()` (trigger on `auth.users`) links the two on `email_id`, the SHA-256 of the lowercased, trimmed address. **Provisioning and claiming must both go through `authz.email_id()`.** It claims only after `email_confirmed_at` is set, or anyone knowing an invited address could take its grants.
- **`claimed_at` separates "never claimed" from "retired".** It is set on first link and never cleared, even when deleting the Supabase account nulls `auth_user_id`. Only `auth_user_id IS NULL AND claimed_at IS NULL` is claimable, so re-registering a departed admin's address inherits nothing.
- **Fail-closed edge:** that newcomer gets *no* `authz.users` row (`users_email_id_uq` blocks it). They authenticate but hold zero authorization, and downstream code must tolerate an authenticated user with no authz identity. `reclaim_identity(email)` is the deliberate way back, for the same person only.

## Roles, scopes and shadowing

Roles are named bundles of scopes, defined per tenant and inherited downward. The master defines the base set; children may add their own.

**Nearest definition wins.** A child defining a role or scope under an inherited name *shadows* it. Resolution keeps the first definition found walking up, per name, independently for roles and scopes.

**Shadowing governs name resolution only.** `role_bindings.role_id` and `role_scopes.scope_id` name specific rows, and shadowing never retargets them. A binding to master's `admin` keeps master's scopes everywhere it reaches, even where a child defines its own `admin`. Definition lookup keys on `(kind, name)` and takes the nearest; grant resolution keys on `role_id` and unions. A child cannot alter what an already-issued grant confers.

## Built-ins

The bootstrap migration seeds the master tenant, two roles and 14 scopes, all under the reserved UUID prefix `a0000000-0000-4000-8000-…`.

- **`admin`**: all 14 scopes, `crosses_boundary = true`. The platform operator. Crossing is load-bearing: without it, a tenant setting `inherit = false` would lock the operator out.
- **`tenant_admin`**: everything but `authz.users.write`, `crosses_boundary = false`. What a workspace owner holds. Not crossing is the deliberate weaker default: a sub-tenant cutting itself off removes its parent's tenant_admins, which is visible and repairable because `admin` still crosses. A separate row from `admin` also lets audits tell an operator from a customer.

Scopes are `authz.<resource>.<action>` over `tenants`, `users`, `roles`, `scopes`, `bindings`, `api_keys`, `audit`; the prefix keeps them apart from consumer scopes. `bindings.grant` is split from `bindings.revoke` so de-escalation can be delegated alone. **`authz.roles.write` is the most dangerous scope**: adding a scope to a role widens every existing binding to it, including ones propagated from master. Keep it out of delegated roles.

## Inheritance

`inherit` is read on the tenant carrying it and governs that tenant's edge to its parent. `inherit = false` gates **both** definitions and bindings. Resolution is compositional:

```
defs(T)  = own_defs(T)                                -- T is the master
defs(T)  = own_defs(T)  ⊲ defs(parent(T))             -- T.inherit = true
defs(T)  = own_defs(T)  ⊲ crossing(defs(parent(T)))   -- T.inherit = false

binds(T) = own_binds(T)                               -- T is the master
binds(T) = own_binds(T) ∪ binds(parent(T))            -- T.inherit = true
binds(T) = own_binds(T) ∪ crossing(binds(parent(T)))  -- T.inherit = false
```

`crossing(S)` keeps members whose role has `crosses_boundary = true`. `⊲` is a **left-biased merge keyed on `name`**, which is where shadowing happens. `∪` is a **plain union keyed on `role_id`**: bindings never shadow, so a principal can hold master's `admin` and a child's `admin` at once. Scopes held at T are the union, over that principal's bindings in `binds(T)`, of the scopes on *each binding's own* `role_id`. They are never the scopes of whatever `defs(T)` resolves the name to.

A cut **filters rather than truncates**. With Master → A → B → C, `B.inherit = false`, `C.inherit = true`: C sees C's and B's own content but none of A's or Master's ordinary content, yet C still gets Master's crossing roles, since they are part of B's effective set. `crosses_boundary` exists only on `roles`; a scope crosses only by hanging off a crossing role.

**The rule is implemented once, in `authz.tenant_chain(tenant)`**, a single upward pass with a latched `crossed` flag (its header explains why one pass equals the recursion). `effective_roles`, `effective_scope_defs`, `bindings_in_force`, `effective_bindings`, `effective_scopes` and `has_scope(principal, tenant, scope)` build on it. Never re-derive the traversal elsewhere.

## Data model (`authz` schema)

Physical shape only; semantics are above.

- **`principals`** is the unifying actor: exactly one of `user` / `api_key` (`principals_exactly_one_of` + partial unique indexes). Everything that grants or audits references `principal_id`; new actor kinds extend the enum.
- **`users.auth_user_id`** is nullable and unique (NULLs are distinct, so unclaimed rows coexist). The FK is `ON DELETE SET NULL`, so deleting the Supabase account unlinks the identity and keeps its bindings and audit trail. `email_id` is `char(64)`, unique.
- **`tenants.parent_id`** is a nullable self-FK; `inherit` defaults to `true`. `tenants_single_master_uq` (partial unique on `(parent_id IS NULL)`) enforces *at most* one master. The seed supplies it, so a missing master is a runtime condition, not a constraint violation.
- **`roles` / `scopes`** are unique on `(tenant_id, name)`, which is what permits shadowing, and are joined through `role_scopes`.
- **`role_bindings`**: `(principal_id, role_id, tenant_id)` unique, plus `granted_by_principal_id`, `granted_at`, `expires_at`, `revoked_at`. `tenant_id` is the grant's *root*, so the table is read through the ancestor chain.
- **Soft deletion everywhere** (`disabled_at` / `deleted_at` / `revoked_at`, indexed). Queries must filter these explicitly. The only hard deletes are `remove_role_scope` and `prune_audit_logs`.
- **`api_keys`** stores `key_hash` (SHA-256 hex, `char(64)`) and a unique `key_prefix` for lookup; plaintext is never stored.
- **`audit_logs`**: `before`/`after` jsonb, nullable request context (`request_id`, `method`, `route`, `ip`, `user_agent`; a cron job has none, and a NOT NULL failure would roll back the write being logged), `outcome` ∈ `success`/`denied`, `reason`. Append-only, and the one table with **no `updated_at`**.
- **No `updated_at` triggers exist.** Functions set it explicitly, so a direct `UPDATE` that forgets will leave it stale.
- **RLS is enabled on every table.** A new table needs `enable row level security` and a policy in `002`, or it is deny-all.

## Access posture (decided: A, server-only)

**Only the server reaches `authz`, never as `anon` or `authenticated`**, which have no grants and no schema `USAGE`. Two routes, which core treats identically:

- **Direct connection as `postgres`**, the owner (`fromQuery`). `service_role` is `NOLOGIN` in Supabase, so it cannot be used here.
- **supabase-js with the secret key** (`fromSupabase`), i.e. `service_role` through PostgREST. `20260913040000_auth_kit_rpc_privileges.sql` grants it schema `USAGE` and `EXECUTE` on **exactly** `AUTHZ_FUNCTIONS` in `packages/core/src/transport.ts` (held equal by `privileges.integration.test.ts`). The project must also add `authz` to its exposed schemas; `config.toml` does that locally.

Neither role is subject to RLS. That is why the functions are the enforcement path, and why explicit-actor functions are safe for `service_role`: a secret-key holder is already trusted to name any actor. Because the schema is exposed, every grant is reachable over HTTP. Three rules follow:

- **Grant `service_role` function by function, never by default.** A new function is callable by nobody until a migration grants it. `provision_admin`, `reclaim_identity`, `claim_auth_user`, `bindings_in_force` and internal helpers stay ungranted (`supabase_auth_admin` gets `claim_auth_user` only, so signup works). The migration mechanics are in `../CLAUDE.md`.
- **Never grant anything in `authz` to `anon` or `authenticated`.** Supabase's own custom-schema guide does exactly that and would hand the public key `provision_admin`. The installer and READMEs warn about it; the privileges test fails on it.
- **Never overload a function name.** PostgREST passes arguments by name and cannot disambiguate; a test asserts there are none.

Moving to posture B (exposing `authz` to `authenticated`) has unmet prerequisites. **Read `docs/posture-b.md` before changing any grant toward end users.**

## Rules the write functions enforce

Every mutating function **takes the actor explicitly** rather than reading the JWT: a direct connection has no `request.jwt.claims`, and API keys carry no JWT. `principal_for_auth_user` and `verify_api_key` are how adapters resolve the actor. These guards live in functions, not constraints, so they bind every caller under posture A. The full reasoning is in each function's header in `001`:

- **You cannot grant what you do not hold** (`grant_role`): every scope the role confers must be held by the actor at that tenant, or the actor must own its definition. Otherwise `bindings.grant` alone equals full administration.
- **You cannot attach what you do not hold** (`add_role_scope`), with the same ownership escape. Detaching needs no such check.
- **`crosses_boundary` is master-gated** to set (`create_role`) and to change in either direction (`update_role`). It is the one way to manufacture reach the grant rule does not close.
- **The `authz.` scope namespace is reserved to the master** (`create_scope`). Scopes resolve by name, so a forged `authz.users.write` would be real. The ownership escapes above are safe only because of this reservation.
- **`inherit` is anchored on the parent** (`update_tenant`), so nobody can cut a tenant off to escape oversight from above, and a cut is always repairable from the parent.
- **`create_tenant` grants nothing** (bindings already propagate) and takes no `inherit`. **`create_workspace` has no scope check**: it requires only `principal_is_active`, and gating it is the consumer's policy.
- **Revocation is by timestamp and idempotent**, anchored on the binding's own tenant. Re-granting upserts, so it really restores access.
- **An API key cannot mint another key**, and revoking a key withdraws all its authority without touching bindings.

## Reads

Reads are functions shaped like the writes: explicit actor, `security definer`, the rule inside. `reads.integration.test.ts` asserts they agree with the `002` policies on every row set they share.

- **Refusal is filtering, never an exception**: zero rows, so a read cannot probe existence.
- **`list_roles`, `list_scopes`, `list_role_scopes` resolve per tenant**, after shadowing, and gate on the read scope at that tenant. This deliberately diverges from the per-row `roles` policy (which would hide inherited roles), so they are excluded from the parity test.
- **Your own bindings are always visible, with names**; others' details are gated where the binding was made. Inherited bindings are opt-in (`include_inherited`), because they include the platform operators.
- **Lists page by keyset**, because PostgREST truncates RPC results at `max_rows` silently. `page_cursor` = 36-char id + sort key; `p_limit` is clamped to [1, 1000].
- Performance rules (a `MATERIALIZED` CTE in `list_tenant_bindings` / `list_audit_logs`, the inheriting-child shortcut in `list_child_tenants`) are measured and load-bearing. See their headers before touching them.

## Audit log

**`log_audit` is the only writer and `list_audit_logs` the only reader.**

- **Successful writes log themselves inside their own transaction**: all 13 mutating functions call `log_audit`, so the change and its record commit or roll back together.
- **Refusals cannot be logged that way**, because `raise exception` rolls the audit row back too. `packages/core` writes denied rows afterwards (the write API and the 403 branches of `enforceGuard`) through `log_audit` with `outcome => 'denied'`. Some denials (e.g. `revoke_binding`, `update_role`) land with no tenant, readable only at the master.
- **Nothing in `log_audit` may raise**, since a logging failure would fail the write it describes.
- **No `authz.audit.write` scope.** Request context travels as one `p_request_ctx` jsonb on every mutating function.
- **Visibility is the `audit_logs` policy exactly** (`audit.read` at the row's tenant, or at the master for tenantless rows), held equal by `audit.integration.test.ts`.
- **`prune_audit_logs` takes no actor and checks no scope**: retention is a maintenance job and authority is the connection. It is granted to `service_role` and must never reach `anon`/`authenticated`. The kit ships the primitive; retention policy is the consumer's.

Not solved:
- **Immutability.** RLS denies `UPDATE`/`DELETE`, but the owner bypasses RLS and can rewrite history. Only a raising `BEFORE UPDATE OR DELETE` trigger would bind the owner.
- **PII.** `invite_user` records the address and it outlives the account, so an erasure request reaches this table. Refused invites deliberately omit the address (it may be a retired-identity probe).

## Open questions

Design points that change what a correct resolver does and cannot be answered from the schema. **Ask rather than guessing.**

None open. Add new ones here; move a settled one out once its answer is reflected in the code and the sections above.
