"""Visual effects layer contract (dashboard/effects/)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EFFECTS = ROOT / "dashboard" / "effects"
CSS = (EFFECTS / "effects.css").read_text(encoding="utf-8")
JS = (EFFECTS / "ambient.js").read_text(encoding="utf-8")
BODY = CSS.strip().removeprefix("<style>").removesuffix("</style>")

# Properties that change an element's box: an effect animating them would shift layout.
LAYOUT_PROPERTIES = ("width", "height", "padding", "margin", "top", "left", "right", "bottom", "inset",
                     "grid-template", "font-size", "border-width", "gap")


def keyframes(css):
    """name -> body of every @keyframes block."""
    blocks, position = {}, 0
    for match in re.finditer(r"@keyframes\s+([\w-]+)\s*\{", css):
        depth, index = 1, match.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(css[index], 0)
            index += 1
        blocks[match.group(1)] = css[match.end():index - 1]
        position = index
    del position
    return blocks


class EffectsStylesheetTests(unittest.TestCase):
    def test_no_markup_characters_inside_the_style_block(self):
        # st.html parses "<" even inside CSS and silently drops the rest of the sheet.
        self.assertNotIn("<", BODY)

    def test_central_tokens_exist(self):
        for token in ("--t-fast", "--t-button", "--t-nav", "--t-base", "--t-chart", "--t-ambient",
                      "--glow-cyan-1", "--glow-cyan-2", "--glow-cyan-3", "--glow-cyan-4",
                      "--glow-blue-1", "--glow-violet-1", "--glow-critical", "--glow-high",
                      "--fx-particle-density", "--fx-link-distance"):
            self.assertRegex(CSS, rf"{token}:\s*[^;]+;", token)
        # Durations stay inside the motion brief.
        self.assertRegex(CSS, r"--t-fast: 1[2-8]0ms")
        self.assertRegex(CSS, r"--t-chart: [4-7]00ms")

    def test_no_keyframe_animates_layout(self):
        frames = keyframes(BODY)
        self.assertIn("fx-alert-in", frames)
        for name, body in frames.items():
            for declaration in re.findall(r"([\w-]+)\s*:", body):
                self.assertFalse(declaration.startswith(LAYOUT_PROPERTIES), f"{name} animates {declaration}")

    def test_looping_animations_are_ambient_or_loading_only(self):
        looping = set(re.findall(r"animation:\s*([\w-]+)[^;]*\binfinite\b", BODY))
        self.assertEqual(looping, {"fx-drift", "fx-float", "fx-shimmer", "fx-skeleton"})

    def test_canvas_never_takes_pointer_events_or_covers_content(self):
        rule = re.search(r"#ath-fx-canvas \{([^}]*)\}", BODY).group(1)
        self.assertIn("pointer-events: none", rule)
        self.assertIn("z-index: -1", rule)

    def test_design_system_also_has_no_markup(self):
        design = (ROOT / "dashboard" / "design_system.css").read_text(encoding="utf-8")
        self.assertNotIn("<", design.strip().removeprefix("<style>").removesuffix("</style>"))


class AmbientEngineSourceTests(unittest.TestCase):
    def test_engine_guards_against_duplicates_and_cleans_up(self):
        self.assertIn('const GLOBAL_KEY = "__athAmbientFx"', JS)
        self.assertIn("visibilitychange", JS)
        self.assertIn("prefers-reduced-motion: reduce", JS)
        self.assertIn("cancelAnimationFrame", JS)
        self.assertIn("removeEventListener", JS)
        self.assertNotRegex(JS, r"\.shadowBlur\s*=")  # glow comes from pre-rendered sprites

    def test_engine_reads_tokens_from_css(self):
        for token in re.findall(r'token\("(--fx-[\w-]+)"', JS):
            self.assertIn(f"{token}:", CSS, token)


if __name__ == "__main__":
    unittest.main()
