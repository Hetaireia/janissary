"""Capabilities-table SVG generator (house style). See ../README-STYLE.md."""

import html
import pathlib

W = 1600
PAD = 72
CW = W - 2 * PAD

# palette
BLACK = "#0B0B0F"
PANEL = "#111116"
GOLD = "#D4AF37"
GOLD_HI = "#E8D9A8"
GOLD_MUT = "#9A8666"
TEXT = "#ECECEC"
SILVER = "#BFC3CB"
SILVER_MUT = "#80858F"
HAIR = "#262A31"

# verdict jewel tones (Option G)
VERDICT = {
    "verified": ("#7FE0AE", "#1E3A2C", "#2E7D52"),
    "candidate": ("#86C9F0", "#17303F", "#2F6E92"),
    "informational": ("#BBA4EC", "#262046", "#5E4F97"),
    "reported": ("#DCC9A0", "#2A2518", "#9A8666"),
}

# status chips (fill, stroke, text) — slate for shipped, gold for partial
STATUS_CHIP = {
    "shipped": ("#20242A", "#4A4C4F", "#BFBBB2"),
    "partial": ("#241F14", "#7A6A42", "#E4D2A6"),
}

MONT = "Montserrat, Arial, sans-serif"
SANS = "Inter, 'Segoe UI', Arial, sans-serif"

# data: groups -> rows; each row: (class, [mechanism lines], verdict, [status lines])
DATA = [
    (
        "Injection",
        [
            (
                "SQL injection",
                [
                    "Bare-quote differential · blind oracle · UNION extractor;",
                    "computed-pair and nonce-hash proofs confirm evaluated arithmetic",
                ],
                "verified",
                ["shipped"],
            ),
            ("Reflected XSS", ["Context-aware payloads"], "verified", ["shipped"]),
            (
                "Command injection",
                ["Shell and argument forms"],
                "verified",
                ["shipped"],
            ),
            ("XPath injection", ["Parser-error differential"], "verified", ["shipped"]),
            ("LDAP injection", ["Paired wildcard probe"], "verified", ["shipped"]),
            (
                "Local file inclusion",
                ["Content-injection oracle · php://filter source-disclosure proof"],
                "verified",
                ["shipped"],
            ),
            (
                "Template injection",
                [
                    "Per-scan product printed through five template delimiters,",
                    "confirmed with a second pair; bare-arithmetic pages left alone",
                ],
                "verified",
                ["shipped · P1 evidence", "silent on Track A, as predicted"],
            ),
        ],
    ),
    (
        "Path traversal",
        [
            (
                "Path traversal",
                [
                    "Read: existence divergence · collapse · convergence on a stable",
                    "baseline · normalisation · static-asset equality · two",
                    "reflection-guarded · private-file read · suffix-guard",
                    "canonicalisation (opt-in). Write: upload-destination linkage ·",
                    "filesystem write proof (opt-in)",
                ],
                "verified",
                [
                    "partial · 0.541 read recall (Track A)",
                    "upload linkage is a candidate; write proof is",
                    "flag-gated; write path not measured",
                ],
            ),
        ],
    ),
    (
        "SSRF",
        [
            (
                "SSRF",
                [
                    "Out-of-band collaborator; response-body oracle for metadata",
                    "and canary content (Amendment 42, ADR-065 / ADR-066)",
                ],
                "verified",
                [
                    "shipped · P1 on an HTTP callback",
                    "DNS-only is a candidate; Track A",
                    "does not score SSRF",
                ],
            ),
        ],
    ),
    (
        "Session & state",
        [
            (
                "Weak randomness",
                ["RNG class leaked into the response"],
                "verified",
                ["shipped"],
            ),
            (
                "Trust boundary",
                ["Marker echoed into a session sink"],
                "verified",
                ["shipped"],
            ),
            (
                "Insecure cookie",
                ["Marker in a cookie without Secure"],
                "verified",
                ["shipped"],
            ),
        ],
    ),
    (
        "Access & identity",
        [
            (
                "Host-header ACL bypass",
                ["Host-header variation"],
                "candidate",
                ["shipped"],
            ),
            ("IDOR", ["Tri-session comparison (A / B / C)"], "candidate", ["shipped"]),
        ],
    ),
    (
        "Edge & framework",
        [
            (
                "Cache poisoning",
                [
                    "A cache key inferred from a control pair, then a",
                    "poisoned entry read back (ADR-095)",
                ],
                "verified",
                ["shipped"],
            ),
            (
                ["Next.js", "middleware-subrequest"],
                [
                    "A framework request mutation that flips a security",
                    "verdict against a stable baseline; x-middleware-",
                    "subrequest authorization bypass (ADR-094)",
                ],
                "verified",
                ["shipped"],
            ),
        ],
    ),
    (
        "Protocol & recon",
        [
            (
                "GraphQL",
                ["Introspection · suggestions · depth · alias · batching"],
                "candidate",
                ["shipped"],
            ),
            (
                "WebSocket",
                ["Wire-format learning · field mutation"],
                "candidate",
                ["shipped"],
            ),
            (
                "XML-RPC",
                [
                    "Multicall and pingback probes; retained legacy compatibility,",
                    "not a forward-looking platform target",
                ],
                "reported",
                ["shipped · by the agent", "no expansion planned"],
            ),
            ("Heuristic discovery", ["Signature engine"], "candidate", ["shipped"]),
            (
                "Recon",
                ["WAF detection and pacing · fingerprint · admin probe"],
                "informational",
                ["shipped"],
            ),
        ],
    ),
]

# column geometry
X_CLASS = PAD
X_MECH = PAD + 300
X_RESULT = PAD + 980
X_STATUS = PAD + 1180
W_STATUS = CW - 1180


def esc(s):
    return html.escape(s, quote=True)


parts = []
y = 0


def line(txt):
    parts.append(txt)


# we build body first to know height, with a running y
# header area height (matches original upload-1 header: title 134, sub 172, caption 206, col hdr 264)
HEAD_H = 300
y = HEAD_H

body = []
MECH_FS = 19
MECH_LH = 27
STAT_FS = 15.5
STAT_LH = 22
CLASS_FS = 21
CLASS_LH = 26

# Guard against a CLASS label that would overflow its column and collide with
# the DETECTS WITH text (as "Next.js middleware-subrequest" did on one line).
# A label wider than the column must be wrapped by passing a list of lines.
CLASS_COL_W = X_MECH - X_CLASS


def _assert_class_fits(text):
    # Conservative average glyph advance for Inter 600 at CLASS_FS.
    approx_px = len(text) * CLASS_FS * 0.56
    if approx_px > CLASS_COL_W - 12:
        raise ValueError(
            f"CLASS label {text!r} (~{approx_px:.0f}px) exceeds the "
            f"{CLASS_COL_W}px column; wrap it by passing a list of lines in DATA."
        )


for group, rows in DATA:
    # group header
    y += 20
    body.append(
        f'<text x="{X_CLASS}" y="{y + 14}" font-family="{SANS}" font-size="18" '
        f'font-weight="700" letter-spacing="3" fill="{GOLD_HI}">{esc(group.upper())}</text>'
    )
    y += 26
    body.append(
        f'<line x1="{PAD}" y1="{y}" x2="{W - PAD}" y2="{y}" stroke="{GOLD_MUT}" '
        f'stroke-width="1" opacity="0.55"/>'
    )
    y += 8
    for cls, mech, verdict, status in rows:
        cls_lines = cls if isinstance(cls, list) else [cls]
        for cline in cls_lines:
            _assert_class_fits(cline)
        # status: chip the leading word (shipped/partial); notes render below it
        sword = status[0].split(" · ", 1)[0]
        snotes = []
        rest0 = status[0][len(sword) :].lstrip(" ·")
        if rest0:
            snotes.append(rest0)
        snotes.extend(status[1:])
        status_lines = 1 + len(snotes)
        nlines = max(len(cls_lines), len(mech), status_lines, 1)
        row_h = max(nlines * MECH_LH, nlines * STAT_LH, nlines * CLASS_LH) + 22
        ry = y + 26
        # class (wrapped)
        for i, cline in enumerate(cls_lines):
            body.append(
                f'<text x="{X_CLASS}" y="{ry + i * CLASS_LH}" font-family="{SANS}" '
                f'font-size="{CLASS_FS}" font-weight="600" fill="{TEXT}">{esc(cline)}</text>'
            )
        # mechanism (wrapped)
        for i, ln in enumerate(mech):
            body.append(
                f'<text x="{X_MECH}" y="{ry + i * MECH_LH}" font-family="{SANS}" '
                f'font-size="{MECH_FS}" fill="{SILVER}">{esc(ln)}</text>'
            )
        # verdict chip
        tc, bg, bd = VERDICT[verdict]
        chip_w = 18 + len(verdict) * 10.5
        body.append(
            f'<rect x="{X_RESULT}" y="{ry - 20}" width="{chip_w:.0f}" height="28" rx="14" '
            f'fill="{bg}" stroke="{bd}" stroke-width="1.2"/>'
        )
        body.append(
            f'<text x="{X_RESULT + chip_w / 2:.0f}" y="{ry - 1}" font-family="{SANS}" '
            f'font-size="15" font-weight="600" fill="{tc}" text-anchor="middle">{esc(verdict)}</text>'
        )
        # status chip (leading word) + muted notes below
        sbg, sbd, stc = STATUS_CHIP.get(sword, STATUS_CHIP["shipped"])
        schip_w = 18 + len(sword) * 9.5
        body.append(
            f'<rect x="{X_STATUS}" y="{ry - 20}" width="{schip_w:.0f}" height="28" rx="14" '
            f'fill="{sbg}" stroke="{sbd}" stroke-width="1.2"/>'
        )
        body.append(
            f'<text x="{X_STATUS + schip_w / 2:.0f}" y="{ry - 1}" font-family="{SANS}" '
            f'font-size="15" font-weight="600" fill="{stc}" text-anchor="middle">{esc(sword)}</text>'
        )
        for i, ln in enumerate(snotes):
            body.append(
                f'<text x="{X_STATUS}" y="{ry + (i + 1) * STAT_LH}" font-family="{SANS}" '
                f'font-size="{STAT_FS}" fill="{SILVER_MUT}">{esc(ln)}</text>'
            )
        y += row_h
    y += 6

FOOT_H = 150
total_h = y + FOOT_H

# assemble
svg = []
svg.append(
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{total_h:.0f}" '
    f'viewBox="0 0 {W} {total_h:.0f}">'
)
svg.append("""<defs>
  <radialGradient id="bg" cx="50%" cy="0%" r="75%"><stop offset="0" stop-color="#17191B"/><stop offset="1" stop-color="#07080A"/></radialGradient>
  <pattern id="dots" width="12" height="12" patternUnits="userSpaceOnUse"><circle cx="6" cy="6" r="0.85" fill="#2C302F"/></pattern>
  <linearGradient id="title" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#8C7A5A"/><stop offset=".5" stop-color="#D7C8A8"/><stop offset="1" stop-color="#8C7A5A"/></linearGradient>
  <linearGradient id="gold" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#F7D989"/><stop offset=".48" stop-color="#D4AF37"/><stop offset="1" stop-color="#A8791D"/></linearGradient>
</defs>""")
svg.append(f'<rect x="0" y="0" width="{W}" height="{total_h:.0f}" fill="url(#bg)"/>')
svg.append(f'<rect x="0" y="0" width="{W}" height="{total_h:.0f}" fill="url(#dots)"/>')
# outer hairline frame (fine detailing / prestige)
svg.append(
    f'<rect x="20" y="20" width="{W - 40}" height="{total_h - 40:.0f}" fill="none" '
    f'stroke="{HAIR}" stroke-width="1"/>'
)
svg.append(
    f'<rect x="26" y="26" width="{W - 52}" height="{total_h - 52:.0f}" fill="none" '
    f'stroke="{GOLD_MUT}" stroke-width="1" opacity="0.35"/>'
)
# header — original upload-1 treatment (Montserrat gold-gradient title + dashed sub-heading + caption)
cx = W / 2
svg.append(
    f'<text x="{cx}" y="134" text-anchor="middle" font-family="{MONT}" font-size="54" '
    f'font-weight="700" letter-spacing="0.5" fill="url(#title)">JANISSARY CAPABILITIES</text>'
)
svg.append(
    f'<text x="{cx}" y="172" text-anchor="middle" font-family="{MONT}" font-size="27" '
    f'font-weight="400" fill="#A19D94">Detection Classes &amp; Confirmer Verdicts</text>'
)
svg.append(
    '<path d="M500,164 H556 M1044,164 H1100" stroke="#8F8A80" stroke-width="1.4"/>'
)
svg.append(
    f'<text x="{cx}" y="206" text-anchor="middle" font-family="{SANS}" font-size="20" '
    f'fill="#EDEDED">Fifteen baseline-gated oracle functions plus protocol, identity and recon probes · '
    f"Result is what the confirmer chain does with a hit</text>"
)
# column headers
hdr_y = 264
for xx, lbl in [
    (X_CLASS, "CLASS"),
    (X_MECH, "DETECTS WITH"),
    (X_RESULT, "RESULT"),
    (X_STATUS, "STATUS"),
]:
    svg.append(
        f'<text x="{xx}" y="{hdr_y}" font-family="{SANS}" font-size="15" font-weight="700" '
        f'letter-spacing="2.5" fill="{GOLD}">{lbl}</text>'
    )
svg.append(
    f'<line x1="{PAD}" y1="280" x2="{W - PAD}" y2="280" stroke="{HAIR}" stroke-width="1.1"/>'
)
svg.extend(body)
# footer
fy = total_h - FOOT_H + 40
svg.append(
    f'<line x1="{PAD}" y1="{fy - 24}" x2="{W - PAD}" y2="{fy - 24}" stroke="{HAIR}" stroke-width="1"/>'
)
svg.append(
    f'<text x="{PAD}" y="{fy + 4}" font-family="{SANS}" font-size="16" fill="{SILVER_MUT}">'
    f"A row means the mechanism is implemented and tested. Detection rates are measured only by the "
    f"OWASP Benchmark, and only for the classes it scores.</text>"
)
svg.append(
    f'<text x="{cx}" y="{fy + 56}" font-family="{MONT}" font-size="22" font-weight="700" '
    f'letter-spacing="5" fill="url(#title)" text-anchor="middle">SIGNAL OVER NOISE.</text>'
)
svg.append("</svg>")

out = "\n".join(svg)
out_path = (
    pathlib.Path(__file__).resolve().parents[1] / "janissary-capabilities-table.svg"
)
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(out)
print("wrote", out_path.name, "height", int(total_h))
