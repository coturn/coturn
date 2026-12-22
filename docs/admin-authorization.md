# HTTPS administrator authorization

A realm administrator can manage users, shared secrets and active sessions
within the assigned realm. Superusers control how the server assigns realms,
distributes resources and restricts peer access.

## Permissions

| Operation | Superuser | Realm administrator |
| --- | --- | --- |
| View sessions | All realms | Own realm |
| Cancel sessions | All realms | Own active allocations |
| Manage TURN users and shared secrets | All realms | Own realm |
| View ORIGIN mappings | All realms | Own realm |
| Add, reassign or delete ORIGIN mappings | Allowed | Forbidden |
| Change quotas or bandwidth limits | Allowed | Forbidden |
| Add or delete peer allow or deny rules | Allowed | Forbidden |
| Change global configuration or manage OAuth keys | Allowed | Forbidden |

## Account realm and selected realm

After successful login, the HTTPS connection holds two distinct values.

| Field | Source | Purpose |
| --- | --- | --- |
| `as_realm` | Authenticated `admin_user` record | A nonempty value restricts the account to that realm. An empty value identifies a superuser. |
| `as_eff_realm` | Superuser's realm selection | Filters the view and selects the target for applicable configuration changes. |

`is_superuser()` requires a successful login. A missing session grants no
privileges. For a restricted account, `current_eff_realm()` returns the
account realm directly. `set_current_eff_realm_from_request()` returns
immediately for that account, preventing both reassignment and a copy
between overlapping buffers.

## Session cancellation

The session list on the admin thread is an asynchronous snapshot. The relay
that owns the session checks its live state immediately before shutdown.

```mermaid
flowchart TD
    A[Authenticated HTTPS request] --> B{Valid session ID?}
    B -->|No| C[HTTP 400]
    B -->|Yes| D[Copy ID, scope and account realm into relay message]
    D --> E{Queued?}
    E -->|No| F[HTTP 503]
    E -->|Yes| G[Relay looks up live session]
    G --> H{Session found?}
    H -->|No| I[No action]
    H -->|Yes| J{Scope?}
    J -->|Global| K[Start normal shutdown]
    J -->|Invalid or missing| I
    J -->|Realm| L{Active allocation and both realms match?}
    L -->|Yes| K
    L -->|No| I
```

The HTTPS handler accepts a nonzero decimal session ID that fits the ID
type and whose relay number fits the relay ID type. It copies the authenticated
scope and realm into `RMT_CANCEL_SESSION` by value. A subsequent change to the
admin connection cannot change a queued request. The Telnet CLI explicitly
uses global scope.

For realm scope, `can_cancel_session()` requires all of the following.

- The administrator's realm is nonempty.
- The allocation is valid, the session is not closing and the quota charge is active.
- The administrator's realm exactly matches both the realm recorded when
  quota was charged (`quota.realm`) and the current session realm
  (`realm_options.name`).

For example, if an administrator for `alpha` submits a session ID owned by
`beta`, the relay leaves the session and its quota charge intact. A mismatch
between the two recorded realms also blocks realm-scoped cancellation.

A successful HTTP response means the request was queued. The page continues
to show the latest session snapshot until the relay reports a change.
Authorized cancellation uses the existing shutdown path, including the
[two-stage close for mobile sessions](mobility-rfc8016.md).

## Configuration changes

The HTTPS dispatcher checks authorization before changing in-memory settings
or calling a database driver. The same restrictions apply to direct requests
and submissions from the web interface.

```mermaid
flowchart TD
    A[HTTPS request] --> B{Authenticated?}
    B -->|No| C[Show login page]
    B -->|Yes| D{Operation?}
    D -->|View ORIGIN mappings| E[Filter by effective realm]
    D -->|Add or delete ORIGIN| F{Superuser?}
    D -->|Update limits or peer rules| F
    D -->|Toggle configuration| F
    F -->|No| G[HTTP 403 without changes]
    F -->|Yes| H[Run the operation's validation and update logic]
```

- **ORIGIN mappings** select the realm for an origin across the server.
  Restricting both creation and deletion prevents reassignment regardless
  of how a database driver handles duplicate origins.
- **Resource limits** include `total-quota`, `user-quota` and `max-bps`.
  Even a limit applied to one realm controls its share of server resources.
- **Peer IP rules** can change which destinations clients may reach. An
  explicit allow can override a configured deny, and removing a deny can
  also broaden access. Only superusers can edit either list. The existing
  rule precedence and built-in address checks remain unchanged.

When upgrading, review stored mappings, limits and peer rules against the
intended configuration. The authorization checks govern future writes and
leave existing records intact.

## Regression tests

From the repository root with a test-enabled CMake build, run

```sh
ctest --test-dir build -R '^(test_admin_realm|test_turn_server_send)$' --output-on-failure
```

[HTTPS dispatcher tests](../tests/test_admin_realm.c) exercise both account
types with database callbacks and a simulated relay sender.
[TURN server tests](../tests/test_turn_server_send.c) check live ownership,
preservation of rejected targets and removal of authorized targets.

See also [Management interfaces](Management.md).
