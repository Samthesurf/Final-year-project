#!/usr/bin/env python3
"""Generate Figure 3.7: Live Monitoring Data Flow Diagram."""

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

# ── Layout constants ──────────────────────────────────────────────────
FIG_W, FIG_H = 14, 6
BOX_W, BOX_H = 2.4, 0.85
Y_MID = 3.0
Y_TOP = Y_MID + 0.85
Y_BOT = Y_MID - 0.85
X_START = 0.8
X_GAP = 2.0

# Colours – muted academic palette on white
COL_NETWORK  = "#E8F0FE"
COL_CAPTURE  = "#D2E3FC"
COL_FEATURE  = "#AECBFA"
COL_SCALE    = "#C4E6C3"
COL_RF       = "#FFF2CC"
COL_MLP      = "#FFF2CC"
COL_RISK     = "#F4CCCC"
COL_LOG      = "#D9D2E9"
COL_DASH     = "#EAD1DC"

BOXES = [
    # (x, y, label, subtitle, colour)
    (X_START + 0*X_GAP, Y_MID,  "Network\nTraffic",        "",                              COL_NETWORK),
    (X_START + 1*X_GAP, Y_MID,  "Packet Capture",         "tcpdump on each VM",            COL_CAPTURE),
    (X_START + 2*X_GAP, Y_MID,  "Feature Extraction",      "14 features / 5 s window",      COL_FEATURE),
    (X_START + 3*X_GAP, Y_MID,  "StandardScaler",          "Normalization",                 COL_SCALE),
    (X_START + 4*X_GAP, Y_TOP,  "RF Model",                "Random Forest .pkl",            COL_RF),
    (X_START + 4*X_GAP, Y_BOT,  "MLP Model",               "TFLite .tflite",                COL_MLP),
    (X_START + 5*X_GAP, Y_MID,  "Risk Scoring",            "R = P_MLP x I_attack",          COL_RISK),
    (X_START + 6*X_GAP, Y_MID,  "Event Logging",           "JSON events to collector",       COL_LOG),
    (X_START + 7*X_GAP, Y_MID,  "Dashboard",               "Real-time Web UI",               COL_DASH),
]

# ── Drawing ───────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(FIG_W, FIG_H))
ax.set_xlim(-0.1, FIG_W - 0.2)
ax.set_ylim(0.6, FIG_H - 0.2)
ax.set_aspect("equal")
ax.axis("off")
fig.patch.set_facecolor("white")

half_w = BOX_W / 2 + 0.02
half_h = BOX_H / 2 + 0.02

# Draw boxes
for cx, cy, label, subtitle, colour in BOXES:
    x0 = cx - BOX_W / 2
    y0 = cy - BOX_H / 2
    rect = FancyBboxPatch(
        (x0, y0), BOX_W, BOX_H,
        boxstyle="round,pad=0.12",
        facecolor=colour,
        edgecolor="#444444",
        linewidth=1.3,
        zorder=2,
    )
    ax.add_patch(rect)

    # Main label
    y_label = cy + (0.12 if subtitle else 0)
    ax.text(cx, y_label, label,
            ha="center", va="center", fontsize=9, fontweight="bold",
            fontfamily="DejaVu Sans", zorder=3)
    # Subtitle
    if subtitle:
        ax.text(cx, cy - 0.22, subtitle,
                ha="center", va="center", fontsize=6.5, fontstyle="italic",
                fontfamily="DejaVu Sans", color="#555555", zorder=3)


def box_center(i):
    return BOXES[i][0], BOXES[i][1]


def add_arrow(ax, x1, y1, x2, y2, rad=0.0):
    """Draw an arrow between two points."""
    arrow = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle="-|>",
        mutation_scale=14,
        linewidth=1.5,
        color="#333333",
        connectionstyle=f"arc3,rad={rad}",
        zorder=1,
    )
    ax.add_patch(arrow)


# Horizontal chain: Network Traffic -> Packet Capture -> Feature Extraction -> StandardScaler
for i in range(3):
    sx, sy = box_center(i)
    dx, dy = box_center(i + 1)
    add_arrow(ax, sx + half_w, sy, dx - half_w, dy)

# StandardScaler -> RF Model (up then right via L-shaped path)
sx, sy = box_center(3)   # StandardScaler
dx, dy = box_center(4)   # RF
# Arrow out the right of StandardScaler going up
add_arrow(ax, sx + half_w, sy, dx - half_w, dy, rad=0.2)

# StandardScaler -> MLP Model (down then right)
dx, dy = box_center(5)   # MLP
add_arrow(ax, sx + half_w, sy, dx - half_w, dy, rad=-0.2)

# RF Model -> Risk Scoring
sx, sy = box_center(4)
dx, dy = box_center(6)
add_arrow(ax, sx + half_w, sy, dx - half_w, dy, rad=-0.2)

# MLP Model -> Risk Scoring
sx, sy = box_center(5)
dx, dy = box_center(6)
add_arrow(ax, sx + half_w, sy, dx - half_w, dy, rad=0.2)

# Risk Scoring -> Event Logging -> Dashboard
for i in [6, 7]:
    sx, sy = box_center(i)
    dx, dy = box_center(i + 1)
    add_arrow(ax, sx + half_w, sy, dx - half_w, dy)

# Title
ax.text(
    (BOXES[0][0] + BOXES[-1][0]) / 2, FIG_H - 0.55,
    "Figure 3.7: Live Monitoring Data Flow",
    ha="center", va="center", fontsize=13, fontweight="bold",
    fontfamily="DejaVu Sans",
)

plt.tight_layout(pad=0.3)
out_path = "/home/samuelsurf/Downloads/Dataset/report_figures/03_07_data_flow_diagram.png"
fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
plt.close(fig)
print(f"Saved -> {out_path}")