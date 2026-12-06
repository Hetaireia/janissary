"""ADR-061 E4b.1 unit tests: artifact safety, linkage classifier, budget, record.

Pure/offline. The classifier is tested outcome by outcome; the budget is
tested as an enforced ceiling, not a reported one.
"""

from janissary.engine import upload_probe as up

# --- artifact ---------------------------------------------------------------


def test_nonce_is_16_hex():
    n = up.make_nonce()
    assert len(n) == 16
    int(n, 16)  # hex


def test_artifact_shape():
    name, body, ctype = up.build_artifact("a" * 16)
    assert name == "jan-e4b-" + "a" * 16 + ".txt"
    assert body == b"janissary-e4b " + b"a" * 16 + b"\n"
    assert len(body) < 64
    assert ctype == "text/plain"


def test_suffix_tag_name():
    assert up.artifact_name("deadbeefdeadbeef", "s") == "jan-e4b-deadbeefdeadbeef-s.txt"


def test_is_safe_artifact_name_accepts_benign():
    assert up.is_safe_artifact_name("jan-e4b-deadbeefdeadbeef.txt")


def test_is_safe_artifact_name_rejects_traversal_and_executables():
    bad = [
        "jan-e4b-x/../y.txt",
        "jan-e4b-x%2f.txt",
        "jan-e4b-x\x00.txt",
        "jan-e4b-x.php.txt",
        "jan-e4b-x.txt.php",
        "evil.txt",  # wrong prefix
        "jan-e4b-x.bin",  # wrong suffix
    ]
    for name in bad:
        assert not up.is_safe_artifact_name(name), name


# --- classifier -------------------------------------------------------------

NONCE = "0123456789abcdef"
NAME = up.artifact_name(NONCE)


def test_established_via_body_path_segment():
    r = up.classify_linkage(NONCE, 201, {}, f'{{"stored":"/uploads/{NAME}"}}')
    assert r.established
    assert NAME in r.matched_excerpt


def test_established_via_location_header():
    r = up.classify_linkage(NONCE, 201, {"Location": f"/files/{NAME}"}, "")
    assert r.outcome == up.LINKAGE_ESTABLISHED


def test_established_via_encoded_separator():
    r = up.classify_linkage(NONCE, 200, {}, f"path=%2F{NAME}")
    assert r.established


def test_bare_2xx_does_not_promote():
    assert up.classify_linkage(NONCE, 200, {}, "ok").outcome == up.LINKAGE_NONE


def test_201_with_location_without_nonce_does_not_promote():
    r = up.classify_linkage(NONCE, 201, {"Location": "/files/"}, "created")
    assert r.outcome == up.LINKAGE_NONE


def test_metadata_echo_only():
    # Our name present, but not as a path segment.
    r = up.classify_linkage(NONCE, 200, {}, f'{{"filename":"{NAME}"}}')
    assert r.outcome == up.LINKAGE_METADATA_ECHO


def test_redirect_abstains():
    r = up.classify_linkage(NONCE, 303, {"Location": f"/files/{NAME}"}, "")
    assert r.outcome == up.LINKAGE_REDIRECT


def test_non_2xx_rejected():
    assert up.classify_linkage(NONCE, 400, {}, "bad").outcome == up.LINKAGE_REJECTED


def test_server_renamed_is_not_caller_controlled():
    r = up.classify_linkage(NONCE, 201, {"Location": "/files/9f8e7d6c5b4a.bin"}, "")
    assert r.outcome == up.LINKAGE_NOT_CALLER_CONTROLLED


def test_request_reflection_guarded():
    body = (
        "------WebKitFormBoundaryABCDEFGH\r\n"
        'Content-Disposition: form-data; name="file"; filename="' + NAME + '"\r\n'
        "\r\njanissary-e4b " + NONCE + "\r\n"
        "------WebKitFormBoundaryABCDEFGH--\r\n"
    )
    r = up.classify_linkage(NONCE, 200, {}, body)
    assert r.outcome == up.LINKAGE_REFLECTION


# --- budget -----------------------------------------------------------------


def test_budget_per_endpoint_request_ceiling():
    b = up.UploadBudget(max_requests_per_endpoint=2, max_files_per_endpoint=9)
    assert b.reserve("e", files=0)
    assert b.reserve("e", files=0)
    assert not b.reserve("e", files=0)  # third refused
    # A different endpoint is independent.
    assert b.reserve("other", files=0)


def test_budget_per_endpoint_file_ceiling():
    b = up.UploadBudget(max_files_per_endpoint=1)
    assert b.reserve("e", files=1)
    assert not b.reserve("e", files=1)  # would exceed files
    assert b.reserve("e", files=0)  # a zero-file request still fits


def test_budget_scan_wide_file_ceiling_across_endpoints():
    b = up.UploadBudget(max_files_scan=1, max_files_per_endpoint=6)
    assert b.reserve("a", files=1)
    assert not b.reserve("b", files=1)  # scan-wide file budget spent


def test_budget_scan_wide_request_ceiling():
    b = up.UploadBudget(max_requests_scan=1)
    assert b.reserve("a", files=0)
    assert not b.reserve("b", files=0)


def test_budget_refused_reservation_charges_nothing():
    b = up.UploadBudget(max_files_per_endpoint=1)
    b.reserve("e", files=1)
    before = b.endpoint_usage("e")
    b.reserve("e", files=1)  # refused
    assert b.endpoint_usage("e") == before


# --- record -----------------------------------------------------------------


def test_capability_record_schema_version_and_dict():
    rec = up.UploadCapabilityRecord(
        record_id="e4b1-x",
        endpoint={"method": "POST", "url": "http://t/u", "field": "file"},
        stage="e4b.1",
        linkage={"result": up.LINKAGE_ESTABLISHED},
    )
    d = rec.to_dict()
    assert d["schema_version"] == up.SCHEMA_VERSION == 1
    assert d["stage"] == "e4b.1"
    assert d["oracle_outcome"] == "not-run"
    assert d["cleanup_status"] == "not-attempted"
    assert d["linkage"]["result"] == up.LINKAGE_ESTABLISHED


# --- E4c: observer guard + traversal payload safety (ADR-062) ---------------


def test_local_dir_observer_refuses_dangerous_roots():
    import pytest as _pytest

    for bad in ["/", "/etc", "/root", "/proc"]:
        with _pytest.raises(up.SentinelRootError):
            up.LocalDirObserver(bad)


def test_local_dir_observer_refuses_missing_dir(tmp_path):
    import pytest as _pytest

    with _pytest.raises(up.SentinelRootError):
        up.LocalDirObserver(str(tmp_path / "does-not-exist"))


def test_local_dir_observer_baseline_ignores_stale(tmp_path):
    (tmp_path / "stale.txt").write_text("old", encoding="utf-8")
    obs = up.LocalDirObserver(str(tmp_path))
    obs.baseline()
    # A nonce never written is not observed; a stale pre-existing file is ignored.
    assert obs.observed("deadbeefdeadbeef") is False
    name = up.fsproof_sentinel_name("deadbeefdeadbeef")
    (tmp_path / name).write_text("x", encoding="utf-8")
    assert obs.observed("deadbeefdeadbeef") is True


def test_traversal_filenames_never_name_a_real_system_path():
    names = [
        f for _fam, _d, f in up.traversal_filenames("abc123abc123abcd", "sentinel", 6)
    ]
    assert names, "expected some payloads"
    for f in names:
        low = f.lower()
        for forbidden in ("etc/passwd", "/root", "/proc", "windows", "crontab", "/var"):
            assert forbidden not in low, f
        # Every payload targets the operator's sentinel basename.
        assert "sentinel/" in f


def test_traversal_filenames_depth_cap():
    # Even asked for a huge depth, nothing exceeds the hard cap set.
    depths = {d for _f, d, _n in up.traversal_filenames("abc123abc123abcd", "s", 999)}
    assert max(depths) <= up.FSPROOF_MAX_DEPTH_CAP
