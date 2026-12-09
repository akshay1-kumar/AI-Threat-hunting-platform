"""The shared alert system (dashboard/alerts.py) and its stylesheet contract."""

import re
import unittest
from pathlib import Path

from dashboard.alerts import (
    alert_card_html, alert_header_html, metadata_grid_html, notification_item_html, severity_badge,
)

ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "dashboard" / "design_system.css").read_text(encoding="utf-8")


class AlertMarkupTests(unittest.TestCase):
    def test_metadata_grid_keeps_rows_of_two_equal_cells(self):
        odd = metadata_grid_html([("A", "1"), ("B", "2"), ("C", "3")])
        self.assertEqual(odd.count('class="ax-cell'), 4)  # filler keeps the last row whole
        self.assertIn("ax-filler", odd)
        even = metadata_grid_html([("A", "1"), ("B", "2")])
        self.assertNotIn("ax-filler", even)
        single = metadata_grid_html([("A", "1"), ("B", "2"), ("C", "3")], columns=1)
        self.assertNotIn("ax-filler", single)
        self.assertIn("cols-1", single)

    def test_missing_values_render_as_not_provided(self):
        for value in (None, "", "nan", float("nan")):
            grid = metadata_grid_html([("Source", value, "mono")])
            self.assertIn('class="ax-v missing">Not provided', grid, value)
            item = notification_item_html("High", "t", meta=[("src", value)])
            self.assertIn('<span class="missing"><i>src</i> Not provided</span>', item)

    def test_values_and_titles_are_escaped(self):
        card = alert_card_html("Critical", "<script>x</script>", description="a & b",
                               metadata=[("Host", "<b>h</b>")])
        self.assertNotIn("<script>", card)
        self.assertIn("&lt;script&gt;", card)
        self.assertIn("a &amp; b", card)
        self.assertIn("&lt;b&gt;h&lt;/b&gt;", card)

    def test_header_badge_and_tone_follow_severity(self):
        header = alert_header_html("High", "Title", kicker="Kicker")
        self.assertIn('class="ax-icon high"', header)
        self.assertIn('class="ax-badge high"', header)
        self.assertIn(">Kicker<", header)
        self.assertIn('class="ax-badge info"', severity_badge("Unknown"))


class AlertStylesheetTests(unittest.TestCase):
    def test_every_alert_class_has_rules(self):
        for name in ("ax-card", "ax-header", "ax-grid", "ax-cell", "ax-v", "ax-item", "ax-badge", "ax-icon",
                     "ax-list", "ax-filler", "ax-foot-note"):
            self.assertIn(f".{name}", CSS, name)

    def test_long_values_wrap_and_grid_cells_can_shrink(self):
        self.assertRegex(CSS, r"\.ax-grid \{[^}]*repeat\(2, minmax\(0, 1fr\)\)")
        self.assertRegex(CSS, r"\.ax-v \{[^}]*overflow-wrap: anywhere")
        self.assertRegex(CSS, r"@media \(max-width: 640px\)[\s\S]*\.ax-grid\.cols-2 \{ grid-template-columns: minmax\(0, 1fr\)")

    def test_dialog_has_one_width_and_scrolls_internally(self):
        self.assertIn("--modal-w: 640px", CSS)
        self.assertRegex(CSS, r'\[data-testid="stDialog"\] \[role="dialog"\] \{[^}]*overflow-y: auto')

    def test_comments_contain_no_markup(self):
        # The stylesheet is injected with st.html, which parses "<tag>" text even inside
        # a CSS comment and silently drops every rule after it.
        body = CSS.removeprefix("<style>").rstrip().removesuffix("</style>")
        for comment in re.findall(r"/\*[\s\S]*?\*/", body):
            self.assertNotRegex(comment, r"<[a-zA-Z/]", comment[:60])


if __name__ == "__main__":
    unittest.main()
