# Raw-separator path payload family (D-68) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in, path-only raw-separator traversal payload family that survives a `%2F`-decoding framework, without changing the default payload set.

**Architecture:** A new module-level payload list plus a name-set in `scanner.py`. The Scanner gains a `raw_separator_path` flag (default off); when on and `inject_in == "path"`, the family is appended to `self._payloads`. Path-mode value encoding moves into a small helper that quotes raw-separator payloads with `safe="/"` and everything else with `safe=""` (unchanged). A `--raw-separator-path` CLI flag threads the option through.

**Tech Stack:** Python 3.10+, `urllib.parse.quote`, argparse, pytest.

**Spec:** `docs/decisions/ADR-069-raw-separator-path-payload.md` (implements ADR-068).

## Global Constraints

- The family is **never** added to `DEFAULT_PAYLOADS`; it is opt-in and path-only (ADR-069 decisions 1, 4).
- The existing encoded path variant (`_quote(value, safe="")`) is unchanged for every non-raw payload (ADR-069 decision 2).
- `raw_separator_path` defaults to `False`; the CLI flag defaults off.
- No AI attribution in commits or PRs (repo CLAUDE.md hard rule).
- `ruff check` and `ruff format --check` clean; targets Python 3.10–3.14.
- Promotion to default-on, the slice measurement table, and the D-69 preflight are **out of this plan's scope** — they are ADR-069 decisions 4–5, gated on the Langflow Docker run.

## Review Focus

- Flag **off** (default): a path-mode payload containing `/` must still be fully `%2F`-encoded — regression guard for `%2F`-non-decoding frameworks. → Task 1, Step covered.
- Flag **on but `inject_in != "path"`**: the raw family must NOT be added to `self._payloads` (path-only). → Task 1.
- Flag **on**: a *normal* traversal payload (e.g. `traversal_passwd`) must still encode with `safe=""`; only names in the raw set get `safe="/"`. → Task 1.
- Flag **on**: the raw payload's `/` separators survive in the emitted path, but any other reserved char still encodes (we pass `safe="/"`, not `safe=":/?#..."`). → Task 1.
- Windows backslash traversal is a different separator and is **not** in the raw `/` family (non-goal; the Langflow/Starlette case is `/`). Noted, no test.

---

### Task 1: Scanner core — raw-separator family, path-encoding helper, opt-in flag

**Files:**
- Modify: `src/janissary/engine/scanner.py`
- Test: `tests/unit/test_raw_separator_path.py` (create)

**Interfaces:**
- Produces: module constants `RAW_SEPARATOR_PATH_PAYLOADS: list[tuple[str, str, str, str]]`, `RAW_SEPARATOR_PATH_NAMES: set[str]` (its names) and `RAW_SEPARATOR_PATH_VALUES: set[str]` (its values); `Scanner.__init__(..., raw_separator_path: bool = False)` storing `self.raw_separator_path`; helper `Scanner._encode_path_value(self, value: str) -> str`.
- Consumes: existing `DEFAULT_PAYLOADS`, `self._payloads` build at `scanner.py:1132`, the `inject_in == "path"` send branch at `scanner.py:1356` inside `_request(self, url, param, value, ...)`.
- **Encoding is keyed on `value`, not name.** `_request` (reached via `_paced_request` from ~25 call sites) carries only `param`/`value`, never a payload name; threading a name would ripple across every probe and control. Keying on value is safe **only** because the raw family's values are disjoint from the default payloads' values — pinned by `test_raw_values_disjoint_from_defaults`. The opt-in gate lives at payload-list membership (the raw values are never sent unless the family is added), so value-keyed encoding never fires with the flag off.

- [ ] **Step 1: Write the failing tests** in `tests/unit/test_raw_separator_path.py`

```python
from janissary.engine.scanner import (
    Scanner,
    DEFAULT_PAYLOADS,
    RAW_SEPARATOR_PATH_PAYLOADS,
    RAW_SEPARATOR_PATH_NAMES,
    RAW_SEPARATOR_PATH_VALUES,
)


def _scanner(**kw):
    return Scanner(
        "http://t/api/{folder_name}/x", ["folder_name"], inject_in="path", **kw
    )


def test_family_is_not_in_default_payloads():
    default_names = {p[0] for p in DEFAULT_PAYLOADS}
    assert RAW_SEPARATOR_PATH_NAMES.isdisjoint(default_names)
    assert RAW_SEPARATOR_PATH_NAMES == {p[0] for p in RAW_SEPARATOR_PATH_PAYLOADS}


def test_raw_values_disjoint_from_defaults():
    # safety of value-keyed encoding: no raw value may equal a default value
    assert RAW_SEPARATOR_PATH_VALUES == {p[1] for p in RAW_SEPARATOR_PATH_PAYLOADS}
    assert RAW_SEPARATOR_PATH_VALUES.isdisjoint({p[1] for p in DEFAULT_PAYLOADS})
    assert "1" not in RAW_SEPARATOR_PATH_VALUES  # the preflight probe literal


def test_flag_off_does_not_add_family():
    s = _scanner()  # raw_separator_path defaults False
    names = {p[0] for p in s._payloads}
    assert RAW_SEPARATOR_PATH_NAMES.isdisjoint(names)


def test_flag_on_path_mode_adds_family():
    s = _scanner(raw_separator_path=True)
    names = {p[0] for p in s._payloads}
    assert RAW_SEPARATOR_PATH_NAMES.issubset(names)


def test_flag_on_non_path_mode_does_not_add_family():
    s = Scanner("http://t/", ["q"], inject_in="query", raw_separator_path=True)
    names = {p[0] for p in s._payloads}
    assert RAW_SEPARATOR_PATH_NAMES.isdisjoint(names)


def test_raw_payload_separators_survive_encoding():
    s = _scanner(raw_separator_path=True)
    raw_value = next(iter(RAW_SEPARATOR_PATH_VALUES))
    out = s._encode_path_value(raw_value)
    assert "/" in out and "%2F" not in out.upper()


def test_normal_payload_still_fully_encoded():
    s = _scanner(raw_separator_path=True)
    out = s._encode_path_value("../../../etc/passwd")  # a DEFAULT value, not raw
    assert "/" not in out and "%2F" in out.upper()
```

- [ ] **Step 2: Run to verify they fail**

Run: `.venv/Scripts/python.exe -m pytest tests/unit/test_raw_separator_path.py -v`
Expected: FAIL (import error on `RAW_SEPARATOR_PATH_PAYLOADS`, then missing `raw_separator_path` / `_encode_path_value`).

- [ ] **Step 3: Implement in `scanner.py`**

- Add near `DEFAULT_PAYLOADS` (after line ~196): `RAW_SEPARATOR_PATH_PAYLOADS` with raw traversal targets (family `traversal`) whose **values are distinct from every `DEFAULT_PAYLOADS` value** — the Langflow two-segment `../secret_key` shape and raw deep variants that don't duplicate a default string (e.g. `"../../../../etc/passwd"` collides with `traversal_passwd_deep`, so pick non-colliding depths/targets). Then `RAW_SEPARATOR_PATH_NAMES = {p[0] for p in RAW_SEPARATOR_PATH_PAYLOADS}` and `RAW_SEPARATOR_PATH_VALUES = {p[1] for p in RAW_SEPARATOR_PATH_PAYLOADS}`.
- Add `raw_separator_path: bool = False` to `__init__` (`scanner.py:958` param list) and `self.raw_separator_path = raw_separator_path`.
- At the `self._payloads` build (~1132), after the `ssrf_redirector` block, append: `if self.raw_separator_path and self.inject_in == "path": self._payloads.extend(RAW_SEPARATOR_PATH_PAYLOADS)`.
- Add method `_encode_path_value(self, value)`: returns `quote(value, safe="/")` when `value in RAW_SEPARATOR_PATH_VALUES`, else `quote(value, safe="")`.
- In the path-send branch (`scanner.py:1356`), replace the inline `_quote(value, safe="")` with `self._encode_path_value(value)`. No signature change to `_request`/`_paced_request`.

- [ ] **Step 4: Run to verify they pass**

Run: `.venv/Scripts/python.exe -m pytest tests/unit/test_raw_separator_path.py -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Run the fast unit sweep to confirm no regression**

Run: `.venv/Scripts/python.exe -m pytest tests/unit/test_wire_assertion.py tests/unit/test_build_scanner.py -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/janissary/engine/scanner.py tests/unit/test_raw_separator_path.py
git commit -m "feat(pathtraver): opt-in raw-separator path payload family (ADR-069, D-68)"
```

---

### Task 2: CLI flag `--raw-separator-path` and passthrough

**Files:**
- Modify: `src/janissary/cli.py`
- Test: `tests/unit/test_raw_separator_path.py` (add CLI cases)

**Interfaces:**
- Consumes: `Scanner(raw_separator_path=...)` from Task 1; the `scan` argparse group (`cli.py:2309+`), the `--inject-in` flag at `cli.py:2333`, and the Scanner construction sites (`cli.py:1125` single-URL; the shared builder at `cli.py:438`).
- Produces: `args.raw_separator_path: bool`.

- [ ] **Step 1: Write the failing tests** (append to the test file)

```python
from janissary.cli import build_parser  # or the module's parser factory


def test_cli_flag_defaults_false():
    args = build_parser().parse_args(
        ["scan", "-u", "http://t/{p}", "-p", "p", "--inject-in", "path"]
    )
    assert args.raw_separator_path is False


def test_cli_flag_sets_true():
    args = build_parser().parse_args(
        [
            "scan",
            "-u",
            "http://t/{p}",
            "-p",
            "p",
            "--inject-in",
            "path",
            "--raw-separator-path",
        ]
    )
    assert args.raw_separator_path is True
```

(If the parser factory has a different name, mirror `tests/unit/test_build_scanner.py`'s import.)

- [ ] **Step 2: Run to verify they fail**

Run: `.venv/Scripts/python.exe -m pytest tests/unit/test_raw_separator_path.py -k cli -v`
Expected: FAIL (`unrecognized arguments: --raw-separator-path`).

- [ ] **Step 3: Implement in `cli.py`**

- Add near the `--inject-in` definition (`cli.py:2333`): `scan.add_argument("--raw-separator-path", action="store_true", help="opt-in: emit raw-separator path traversal payloads (ADR-069, D-68); path mode only")`.
- At the single-URL Scanner construction (`cli.py:1125`) pass `raw_separator_path=getattr(args, "raw_separator_path", False)`; do the same at the shared builder (`cli.py:438`).

- [ ] **Step 4: Run to verify they pass**

Run: `.venv/Scripts/python.exe -m pytest tests/unit/test_raw_separator_path.py -v`
Expected: PASS (all).

- [ ] **Step 5: Commit**

```bash
git add src/janissary/cli.py tests/unit/test_raw_separator_path.py
git commit -m "feat(cli): --raw-separator-path flag threads D-68 opt-in family (ADR-069)"
```

---

## After the plan (out of scope, ADR-069 decisions 4–5)

Not implemented here; recorded so the executor stops rather than guessing:
1. D-69 preflight (hardcoded `1`, aborts on 5xx) may abort the Langflow path scan — handle under its own ADR before the measurement.
2. Langflow slice Docker run (1.6.9 / 1.7.1 / 1.9.0) fills ADR-069's measurement table.
3. Default-on promotion is a separate, ADR-069-citing change only if the recall floor and ceiling both hold.
