"""OWASP-benchmark evidence-card SVG generator (house style). See ../README-STYLE.md."""

import pathlib

W = 1600
H = 772
PAD = 72
cx = W / 2

BLACK = "#0B0B0F"
GOLD = "#D4AF37"
GOLD_HI = "#E8D9A8"
GOLD_MUT = "#9A8666"
TEXT = "#ECECEC"
SILVER = "#BFC3CB"
SILVER_MUT = "#80858F"
HAIR = "#262A31"
EMERALD = "#7FE0AE"
SAPPH = "#86C9F0"
MONT = "Montserrat, Arial, sans-serif"
SANS = "Inter, 'Segoe UI', Arial, sans-serif"

s = []
s.append(
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">'
)
s.append("""<defs>
  <radialGradient id="bg" cx="50%" cy="0%" r="90%"><stop offset="0" stop-color="#17191B"/><stop offset="1" stop-color="#07080A"/></radialGradient>
  <pattern id="dots" width="12" height="12" patternUnits="userSpaceOnUse"><circle cx="6" cy="6" r="0.85" fill="#2C302F"/></pattern>
  <linearGradient id="title" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#8C7A5A"/><stop offset=".5" stop-color="#D7C8A8"/><stop offset="1" stop-color="#8C7A5A"/></linearGradient>
</defs>""")
s.append(f'<rect width="{W}" height="{H}" fill="url(#bg)"/>')
s.append(f'<rect width="{W}" height="{H}" fill="url(#dots)"/>')
s.append(
    f'<rect x="20" y="20" width="{W - 40}" height="{H - 40}" fill="none" stroke="{HAIR}" stroke-width="1"/>'
)
s.append(
    f'<rect x="26" y="26" width="{W - 52}" height="{H - 52}" fill="none" stroke="{GOLD_MUT}" stroke-width="1" opacity="0.35"/>'
)

# header (reused title treatment)
s.append(
    f'<text x="{cx}" y="118" text-anchor="middle" font-family="{MONT}" font-size="54" '
    f'font-weight="700" letter-spacing="0.5" fill="url(#title)">OWASP BENCHMARK</text>'
)
s.append(
    f'<text x="{cx}" y="156" text-anchor="middle" font-family="{MONT}" font-size="26" '
    f'font-weight="400" fill="#A19D94">Independent Evidence &#183; Amendment 43</text>'
)
s.append(
    '<path d="M470,148 H526 M1074,148 H1130" stroke="#8F8A80" stroke-width="1.4"/>'
)
s.append(
    f'<text x="{cx}" y="192" text-anchor="middle" font-family="{SANS}" font-size="19" fill="#EDEDED">'
    f"DAST-applicable scope, 2,258 cases &#183; precision-first, zero false positives on this corpus</text>"
)

# three stat tiles
tiles = [
    ("F1", "0.967", "DAST-applicable harmonic mean", GOLD_HI),
    ("PRECISION", "1.000", "[0.996, 1.000] &#183; Wilson 95%", EMERALD),
    ("RECALL", "0.937", "[0.921, 0.949] &#183; Wilson 95%", SAPPH),
]
tw = 440
gap = (W - 2 * PAD - 3 * tw) / 2
ty = 240
th = 150
for i, (lbl, val, sub, col) in enumerate(tiles):
    tx = PAD + i * (tw + gap)
    s.append(
        f'<rect x="{tx:.0f}" y="{ty}" width="{tw}" height="{th}" rx="10" fill="#111116" '
        f'stroke="{HAIR}" stroke-width="1"/>'
    )
    s.append(
        f'<rect x="{tx:.0f}" y="{ty}" width="{tw}" height="3" rx="1.5" fill="{col}" opacity="0.8"/>'
    )
    tcx = tx + tw / 2
    s.append(
        f'<text x="{tcx:.0f}" y="{ty + 40}" text-anchor="middle" font-family="{SANS}" font-size="16" '
        f'letter-spacing="3" fill="{GOLD_MUT}">{lbl}</text>'
    )
    s.append(
        f'<text x="{tcx:.0f}" y="{ty + 104}" text-anchor="middle" font-family="{MONT}" font-size="58" '
        f'font-weight="700" fill="{col}">{val}</text>'
    )
    s.append(
        f'<text x="{tcx:.0f}" y="{ty + 134}" text-anchor="middle" font-family="{SANS}" font-size="15" '
        f'fill="{SILVER_MUT}">{sub}</text>'
    )

# confusion matrix
my = 440
s.append(
    f'<text x="{PAD}" y="{my}" font-family="{SANS}" font-size="15" letter-spacing="2.5" '
    f'fill="{GOLD_MUT}">CONFUSION MATRIX &#183; DAST-APPLICABLE</text>'
)
cells = [
    ("True positives", "1083", EMERALD, PAD, my + 20),
    ("False positives", "0", EMERALD, PAD + 360, my + 20),
    ("False negatives", "73", SILVER, PAD, my + 140),
    ("True negatives", "1102", SILVER, PAD + 360, my + 140),
]
cw, ch = 330, 104
for lbl, val, col, x, yy in cells:
    s.append(
        f'<rect x="{x}" y="{yy}" width="{cw}" height="{ch}" rx="8" fill="#111116" stroke="{HAIR}" stroke-width="1"/>'
    )
    s.append(
        f'<text x="{x + 24}" y="{yy + 42}" font-family="{SANS}" font-size="16" fill="{SILVER_MUT}">{lbl}</text>'
    )
    s.append(
        f'<text x="{x + 24}" y="{yy + 86}" font-family="{MONT}" font-size="40" font-weight="700" fill="{col}">{val}</text>'
    )

# right column: provenance / scope notes
rx = PAD + 760
s.append(
    f'<text x="{rx}" y="{my}" font-family="{SANS}" font-size="15" letter-spacing="2.5" '
    f'fill="{GOLD_MUT}">PROVENANCE</text>'
)
notes = [
    ("Harness", "c74317a"),
    ("Janissary", "7.11.8"),
    ("Repeatability", "three runs, identical TP / FP / FN / TN"),
    ("Full corpus", "F1 0.867 (FN 332, TN 1325)"),
    ("Supported classes", "F1 0.994"),
]
ny = my + 44
for k, v in notes:
    s.append(
        f'<text x="{rx}" y="{ny}" font-family="{SANS}" font-size="18" fill="{SILVER_MUT}">{k}</text>'
    )
    s.append(
        f'<text x="{rx + 230}" y="{ny}" font-family="{SANS}" font-size="18" fill="{TEXT}">{v}</text>'
    )
    ny += 40

# footer
fy = H - 44
s.append(
    f'<line x1="{PAD}" y1="{fy - 26}" x2="{W - PAD}" y2="{fy - 26}" stroke="{HAIR}" stroke-width="1"/>'
)
s.append(
    f'<text x="{PAD}" y="{fy}" font-family="{SANS}" font-size="15" fill="{SILVER_MUT}">'
    f"Measured only on the classes the OWASP Benchmark scores. Not a real-world false-positive rate.</text>"
)
s.append(
    f'<text x="{W - PAD}" y="{fy}" text-anchor="end" font-family="{MONT}" font-size="18" '
    f'font-weight="700" letter-spacing="4" fill="url(#title)">SIGNAL OVER NOISE.</text>'
)
s.append("</svg>")

out_path = pathlib.Path(__file__).resolve().parents[1] / "janissary-benchmark-card.svg"
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(s))
print("wrote", out_path.name)
