# ADR-096 Amendment 1 — D7 scoped for build: Janissary-minted cross-instance JWT token

- Status: Accepted (retro-record; code landed in 1ef324d, 663cf62, 1d796af)
- Amends: ADR-096 (decision D7); answers Promotion Amendment 2
- Authorisation: granted for branch d7-attesting-token (Oracle Mode identity)

## Context

ADR-096 D7 deferred the minted-token slice because no authenticated-login flow
existed in product code. Promotion Amendment 2 made D7 the precondition for
default-on. This amendment lifts D7 from deferred to scoped and pins the six
Stage A sign-off points. No oracle detection change.

## A1 — Login scope (minimum viable)

New modules `src/janissary/auth_login.py` and `src/janissary/attesting.py`
(`auth.py` is a module in the same package, so a sibling `auth/` package
would shadow it).

`login(host, username, password, LoginConfig) -> LoginResult`:
- one POST to `<attesting-url><login-path>` (default `/login`);
- body as `application/x-www-form-urlencoded` (default) or
  `application/json`, field names `username` / `password` (overrideable);
- success signal: HTTP 2xx AND a bearer present at the declared source;
- token source declared, never guessed: `json:<dot.path>` (default
  `json:access_token`), `header:<name>` (leading `Bearer ` stripped), or
  `cookie:<name>`;
- standard library only (urllib, http.cookiejar): no new runtime dependency.
- failure classes: `LoginRejectedError`, `LoginTransportError`,
  `LoginTokenMissingError`, `LoginTokenNotJWTError` (all subclass
  `LoginError`).

Mechanism — the minted bearer rides on the Scanner, not the session:
`Scanner(..., jwt_attesting_token=..., jwt_attesting_refused=...)`. The
session keeps the operator's own credentials. Reason: `scan()` marks the run
incomplete when two consecutive payload responses arrive 401 while
`auth_configured` is true (`auth_state = "expired"`). A D7-negative target is
a target that rejects the minted foreign token; installing it on the session
would abort every D7-negative scan. The login's own cookies belong to the
peer's session and are not installed on the target session.

## A2 — Refresh position

Out of v1. The token is minted once, before the oracle runs against the
target. If it expires mid-scan the run inherits auth.py's documented 401-run
limitation. For this oracle expiry fails safe: an expired token is denied by
the target and a denial is not a finding. Accepted limitation, recorded in
the D7 register row.

## A3 — CLI surface and credential source

`add_attesting_flags(parser)` in `src/janissary/attesting.py`, called from
`build_parser` beside `add_auth_flags(scan)`:

| option | default | meaning |
|---|---|---|
| `--attesting-url URL` | None | peer to mint on; presence turns D7 on |
| `--attesting-username` | None | login username for the peer |
| `--attesting-password` | env `JANISSARY_ATTESTING_PASSWORD` | flag wins over env |
| `--attesting-login-path` | `/login` | login endpoint path |
| `--attesting-login-format` | `form` | form or json |
| `--attesting-token-source` | `json:access_token` | `json:<path>`, `header:<name>`, or `cookie:<name>` |

`resolve_attesting_config(args)` runs in `_resolve_scan_deps` and in
`cmd_scan` before `_build_scanner`; a partial configuration prints one
`[!] attesting:` line to stderr and exits 64 (the house code for a resolution
error), before any request:
- `--attesting-url` without `--jwt-cross-instance-oracle` -> error;
- any companion `--attesting-*` option without `--attesting-url` -> error;
- `--attesting-url` without username or password -> error.

A login failure during `_build_scanner` prints its message and exits 64; an
`AttestingSameHostError` refusal is not a failure (A4).

## A4 — Foreignness check

The minted token is replayed against `--url` only when
`origin_key(--attesting-url) != origin_key(--url)`.
`origin_key` = (scheme, host, effective port); default ports 80/443 filled
in; loopback aliases (`localhost`, `127.0.0.0/8`, `::1`) normalise to one host.

Equal origins -> `AttestingSameHostError` is raised before any login request;
the scanner is built with `jwt_attesting_refused=True`, one stderr warning
names both origins, and the D7 oracle returns before any request. There is
NEVER a fallback to the operator-supplied bearer. Other oracles in the same
scan are unaffected, and the scanner's other requests keep the operator's
session credentials.

## A5 — Consent

The attesting host now receives a login POST and operator credentials. Both
`--url` and `--attesting-url` must be operator-authorised targets; the D7
register row and CLI `--help` both state this.

## A6 — Stage F corpus

In scope. D7 acceptance includes the firing-precision corpus Amendment 2
could not write: minted foreign tokens replayed against non-vulnerable
bearer-accepting targets, measured before the promotion ADR is drafted.
F5 Track A is unchanged: fresh container per pass, 0 lost / 0 FP delta.

## Landing record

- `1ef324d` — Stage B: `auth_login.py`, `attesting.py`,
  `tests/unit/test_auth_login.py`
- `663cf62` — Stage C + D-part-1: `cli.py` wiring, scanner ctor/latch,
  `jwt_util.py` POST `/login`, `attesting_peer_server.py`,
  `own_token_server.py`, `tests/unit/test_attesting_cli.py`,
  `tests/unit/test_jwt_attesting_token.py`
- `1d796af` — Stage D-part-2: `scanner.py` oracle token source + refusal latch
- Red run (Stage C, oracle untouched): 4 failed, 5 passed —
  `test_d7_vulnerable_instance_fires_on_the_minted_token`,
  `test_d7_minted_token_appears_in_no_candidate_text_field`,
  `test_d7_own_token_arm_is_silent`,
  `test_d7_refused_sends_nothing_even_with_a_session_bearer`
- Green run (+ D-part-2): 9 passed
- Regression: 141 passed; `probe_jwt_cross_instance.py` RESULT: PASS
- Evidence files: `d7-red-run.txt`, `d7-green-run.txt` (`d7-scratch\recon\`)

## Risks

- Login flow schedule: Stage B is the real effort; the oracle change is small by design.
- Token refresh: inherited 401-run limitation (A2).
- Scope/consent: second host now receives a login (A5).
- Finding bounds: D6 still bounds the finding; D7 strengthens the premise, not the claim.
- Regression to v1: no `--attesting-url` -> behaviour identical to v1, pinned by
  `test_d7_v1_path_uses_the_session_bearer_when_no_token_was_minted`.
- Raw wire: as with the supplied bearer today, the finding's `raw_request`
  carries `Authorization: Bearer <minted>`; `--redact-auth` scrubs it via
  `redact_raw_http`. Recorded decision, not a leak; `payload_value` and
  `detail` carry no token.
