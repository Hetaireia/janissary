import hashlib
import pathlib
import shutil
import sys

P = pathlib.Path("benchmark/real_apps/slices.json")
EXPECT_SHA = "c2b7629a2d44438205242a8a626bf8e43a1f48182263e46e1ca4af2716673767"

raw = P.read_bytes()
got = hashlib.sha256(raw).hexdigest()
if got != EXPECT_SHA:
    sys.exit(f"FATAL file moved: sha {got} != expected {EXPECT_SHA}")

lines = raw.decode("utf-8").split("\n")


def assert_replace(idx0, must_contain, new_line):
    cur = lines[idx0]
    if must_contain not in cur:
        sys.exit(f"FATAL line {idx0 + 1} anchor miss: {must_contain!r} not in {cur!r}")
    lines[idx0] = new_line


VULN = '      "vulnerable": {"version": "1.6.9", "image": "langflowai/langflow:1.6.9", "image_verified": true, "digest": "sha256:33cb3bec8b99fd08428677397a5e4f3def5bd4119f58a08a83103e24845ed24d"},'
FIXED = '      "fixed": {"version": "1.7.1", "image": "langflowai/langflow:1.7.1", "image_verified": true, "digest": "sha256:5590d7ed0d7cd7d7dc9171e8e45c7ba023cc9c4e6e4574e273b36bb03b3714bd"},'

# line 35 (idx 34): still the unresolved 1.7.0 pin on HEAD
assert_replace(34, '"version": "1.7.0"', VULN)
# line 36 (idx 35): fixed, no digest yet
assert_replace(35, '"fixed": {"version": "1.7.1"', FIXED)

# line 37 (idx 36): hardened carries a long "why"; only flip the flag and insert a digest, preserve the rest verbatim
h = lines[36]
if '"image_verified": false' not in h or '"digest"' in h:
    sys.exit(f"FATAL line 37 not in expected hardened pre-state: {h[:80]!r}")
h = h.replace(
    '"image_verified": false',
    '"image_verified": true, "digest": "sha256:11eaa6afd10f6f7fad368fe525b4bc20c043b9deee7cd4ca251069e850992194"',
    1,
)
lines[36] = h

# append resolution note as a new element before the open_points close (line 48, idx 47 = "      ]")
if not lines[47].strip().startswith("]"):
    sys.exit(f"FATAL open_points close not at line 48: {lines[47]!r}")
if not lines[46].rstrip().endswith('"'):
    sys.exit(f"FATAL line 47 not a clean string end: {lines[46]!r}")
lines[46] = lines[46].rstrip() + ","
note = '        "RESOLVED 2026-12-04: 1.7.0 absent from Docker Hub; 1.6.9 taken as vulnerable pin per the before-1.7.1 advisory scope. Multi-arch INDEX digests recorded (not per-arch): 1.6.9=sha256:33cb3b.., 1.7.1=sha256:5590d7.., 1.9.0=sha256:11eaa6.., each the SHA-256 of the manifest-list document so docker pull reproduces on any architecture."'
lines.insert(47, note)

out = "\n".join(lines)
shutil.copy2(P, "benchmark/real_apps/slices.json.prepin.bak")
P.write_text(out, encoding="utf-8", newline="\n")
print("WROTE", P, "lines now", len(lines))
