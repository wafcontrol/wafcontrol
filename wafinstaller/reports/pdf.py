import io
from datetime import datetime, timezone
from typing import List, Sequence

import matplotlib

matplotlib.use("Agg")
import matplotlib.lines  # noqa: E402
from matplotlib.backends.backend_pdf import PdfPages  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402

from wafinstaller.reports.data import ReportData  # noqa: E402

A4 = (8.27, 11.69)
PRIMARY = "#1f4e79"
ACCENT = "#c0392b"
MUTED = "#6c757d"
BAR = "#2e86c1"
STATUS_COLORS = {"Blocked": "#c0392b", "Critical": "#e74c3c", "High": "#e67e22",
                 "Medium": "#f1c40f", "Low": "#95a5a6"}


def _cut(value, width: int) -> str:
    text = " ".join(str(value if value is not None else "-").split())
    return text if len(text) <= width else text[: width - 1] + "…"


class PdfReportRenderer:
    """Renders ReportData as an A4 PDF: summary page, top lists, latest serious attacks."""

    def __init__(self, data: ReportData, title: str, app_version: str = ""):
        self.data = data
        self.title = title
        self.app_version = app_version
        self.generated = datetime.now(timezone.utc)
        self._page = 0

    # ---------- public ----------

    def render(self) -> bytes:
        buf = io.BytesIO()
        # Attack data is attacker-controlled: never interpret "$...$" in it as math text.
        with matplotlib.rc_context({"text.parse_math": False}), PdfPages(buf) as pdf:
            info = pdf.infodict()
            info["Title"] = f"WafControl report - {self.title}"
            info["Author"] = "OWASP WafControl"
            info["Subject"] = self.data.period.label()
            self._summary_page(pdf)
            if self.data.total:
                self._top_page(pdf)
                self._details_page(pdf)
        return buf.getvalue()

    # ---------- pages ----------

    def _new_page(self, subtitle: str) -> Figure:
        self._page += 1
        fig = Figure(figsize=A4)
        fig.patch.set_facecolor("white")
        fig.text(0.06, 0.965, "OWASP WafControl", fontsize=9, color=MUTED)
        fig.text(0.06, 0.94, self.title, fontsize=17, weight="bold", color=PRIMARY)
        fig.text(0.06, 0.92, subtitle, fontsize=9.5, color=MUTED)
        fig.add_artist(matplotlib.lines.Line2D([0.06, 0.94], [0.91, 0.91], color=PRIMARY, linewidth=1.2))
        footer = f"Period: {self.data.period.label()}   |   Generated {self._local(self.generated)}"
        fig.text(0.06, 0.025, footer, fontsize=7, color=MUTED)
        fig.text(0.94, 0.025, f"Page {self._page}", fontsize=7, color=MUTED, ha="right")
        return fig

    def _summary_page(self, pdf: PdfPages) -> None:
        d = self.data
        fig = self._new_page(f"Attack report  ·  {d.period.label()}")
        kpis = [("Attacks", d.total, PRIMARY), ("Blocked", d.blocked, ACCENT),
                ("Unique IPs", d.unique_ips, PRIMARY), ("Countries", d.countries, PRIMARY)]
        for i, (label, value, color) in enumerate(kpis):
            x = 0.06 + i * 0.225
            box = fig.add_axes([x, 0.80, 0.2, 0.085])
            box.set_xticks([]); box.set_yticks([])
            for side in box.spines.values():
                side.set_color("#dee2e6")
            box.text(0.5, 0.62, f"{value:,}", ha="center", va="center", fontsize=20, weight="bold", color=color)
            box.text(0.5, 0.22, label, ha="center", va="center", fontsize=9, color=MUTED)

        if not d.total:
            fig.text(0.5, 0.6, "No attacks were detected in this period.", ha="center", fontsize=13, color=MUTED)
            pdf.savefig(fig)
            return

        ax = fig.add_axes([0.09, 0.47, 0.85, 0.26])
        labels = [t.strftime("%m-%d %H:00" if d.timeline_hourly else "%Y-%m-%d") for t, _ in d.timeline]
        counts = [n for _, n in d.timeline]
        ax.bar(range(len(counts)), counts, color=BAR)
        step = max(1, len(labels) // 12)
        ax.set_xticks(range(0, len(labels), step))
        ax.set_xticklabels(labels[::step], rotation=45, ha="right", fontsize=7)
        ax.tick_params(axis="y", labelsize=7)
        ax.set_title("Attacks per " + ("hour" if d.timeline_hourly else "day"), fontsize=10, loc="left")
        ax.spines[["top", "right"]].set_visible(False)

        self._hbar(fig.add_axes([0.14, 0.09, 0.32, 0.26]), d.by_status, "By status",
                   colors=[STATUS_COLORS.get(s, BAR) for s, _ in d.by_status])
        self._hbar(fig.add_axes([0.62, 0.09, 0.32, 0.26]), d.by_severity, "By severity")
        pdf.savefig(fig)

    def _top_page(self, pdf: PdfPages) -> None:
        d = self.data
        fig = self._new_page("Top sources and rules")
        self._table(fig, 0.875, "Top attacking IPs", ["IP address", "Country", "Attacks"],
                    [[_cut(ip, 40), _cut(c, 28), f"{n:,}"] for ip, c, n in d.top_ips], [0.45, 0.35, 0.2])
        self._hbar(fig.add_axes([0.2, 0.40, 0.72, 0.17]), d.top_countries, "Top countries")
        self._table(fig, 0.34, "Top triggered rules", ["Rule", "Message", "Hits"],
                    [[_cut(r, 12), _cut(m, 70), f"{n:,}"] for r, m, n in d.top_rules], [0.12, 0.76, 0.12])
        pdf.savefig(fig)

    def _details_page(self, pdf: PdfPages) -> None:
        d = self.data
        fig = self._new_page("Targets and latest serious attacks")
        self._table(fig, 0.875, "Most attacked hosts", ["Host", "Attacks"],
                    [[_cut(h, 70), f"{n:,}"] for h, n in d.top_hosts], [0.85, 0.15], max_rows=5)
        self._table(fig, 0.72, "Most attacked URIs", ["URI", "Attacks"],
                    [[_cut(u, 80), f"{n:,}"] for u, n in d.top_uris], [0.85, 0.15], max_rows=8)
        rows = [[self._local(a.timestamp, "%m-%d %H:%M"), _cut(a.ip, 39), _cut(a.status, 9),
                 _cut(a.rule_id, 9), _cut(a.uri, 46)] for a in d.latest_serious]
        self._table(fig, 0.47, "Latest serious attacks (critical, blocked or high severity)", ["Time", "IP", "Status", "Rule", "URI"],
                    rows, [0.13, 0.25, 0.1, 0.09, 0.43], max_rows=20)
        pdf.savefig(fig)

    # ---------- helpers ----------

    def _local(self, dt: datetime, fmt: str = "%Y-%m-%d %H:%M %Z") -> str:
        return self.data.period.local(dt).strftime(fmt)

    @staticmethod
    def _hbar(ax, rows: Sequence, title: str, colors: List[str] = None) -> None:
        rows = list(rows)[::-1]
        ax.barh([_cut(k, 22) for k, _ in rows], [n for _, n in rows], color=colors[::-1] if colors else BAR)
        ax.set_title(title, fontsize=10, loc="left")
        ax.tick_params(labelsize=7)
        ax.spines[["top", "right"]].set_visible(False)
        for i, (_, n) in enumerate(rows):
            ax.text(n, i, f" {n:,}", va="center", fontsize=7)
        if not rows:
            ax.text(0.5, 0.5, "No data", ha="center", va="center", transform=ax.transAxes, color=MUTED)

    @staticmethod
    def _table(fig: Figure, top: float, title: str, header: List[str], rows: List[List[str]],
               widths: List[float], max_rows: int = 10) -> None:
        fig.text(0.06, top, title, fontsize=10.5, weight="bold", color=PRIMARY)
        rows = rows[:max_rows] or [["No data"] + [""] * (len(header) - 1)]
        height = 0.022 * (len(rows) + 1)
        ax = fig.add_axes([0.06, top - 0.012 - height, 0.88, height])
        ax.axis("off")
        table = ax.table(cellText=rows, colLabels=header, colWidths=widths, loc="upper left", cellLoc="left")
        table.auto_set_font_size(False)
        table.set_fontsize(7.5)
        table.scale(1, 1.25)
        for (r, _), cell in table.get_celld().items():
            cell.set_edgecolor("#dee2e6")
            if r == 0:
                cell.set_facecolor(PRIMARY)
                cell.get_text().set_color("white")
                cell.get_text().set_weight("bold")
            elif r % 2 == 0:
                cell.set_facecolor("#f4f6f8")
