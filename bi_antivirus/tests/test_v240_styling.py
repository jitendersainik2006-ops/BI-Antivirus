"""
BI Antivirus v2.4.0 — Premium Styling, Theme Presets, Accent Colors & Animation Toggle Tests.
"""

import json
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from bi_antivirus.config import (
    ACCENT_PRESETS,
    APP_VERSION,
    DEFAULT_SETTINGS,
    THEME,
    THEME_PRESETS,
    apply_theme_config,
)
from bi_antivirus.ui.views.settings_view import SettingsView


class TestV240Styling(unittest.TestCase):
    def setUp(self):
        self._orig_theme = dict(THEME)
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="bi_v240_style_"))
        self.settings_file = self.tmp_dir / "settings.json"

    def tearDown(self):
        THEME.clear()
        THEME.update(self._orig_theme)
        import shutil
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_version_and_preset_definitions(self):
        self.assertEqual(APP_VERSION, "2.5.0")
        self.assertEqual(
            set(THEME_PRESETS.keys()),
            {"classic_black_gold", "midnight_dark", "clean_light"},
        )
        self.assertEqual(
            set(ACCENT_PRESETS.keys()),
            {"gold", "blue", "purple", "green"},
        )
        self.assertEqual(DEFAULT_SETTINGS["ui_theme"], "classic_black_gold")
        self.assertEqual(DEFAULT_SETTINGS["ui_accent"], "gold")
        self.assertTrue(DEFAULT_SETTINGS["ui_animations_enabled"])

    def test_apply_theme_config_updates_theme_dict(self):
        apply_theme_config("midnight_dark", "blue")
        self.assertEqual(THEME["bg_darkest"], "#070b14")
        self.assertEqual(THEME["bg_panel"], "#111a2e")
        self.assertEqual(THEME["accent_primary"], "#3b82f6")

        apply_theme_config("clean_light", "green")
        self.assertEqual(THEME["bg_darkest"], "#f3f4f6")
        self.assertEqual(THEME["text_primary"], "#111827")
        self.assertEqual(THEME["accent_primary"], "#10b981")

        # Fallback for unknown keys defaults safely
        apply_theme_config("unknown_theme", "unknown_accent")
        self.assertEqual(THEME["bg_darkest"], "#0a0a0c")
        self.assertEqual(THEME["accent_primary"], "#d4af37")

    def test_settings_view_appearance_tab_persistence_and_reset(self):
        saved_store = dict(DEFAULT_SETTINGS)

        def fake_load():
            return dict(saved_store)

        def fake_save(data):
            saved_store.clear()
            saved_store.update(data)
            self.settings_file.write_text(json.dumps(data), encoding="utf-8")

        root = tk.Tk()
        root.withdraw()
        try:
            callback_calls = []

            def fake_refresh_theme():
                apply_theme_config(saved_store["ui_theme"], saved_store["ui_accent"])
                callback_calls.append("refreshed")

            root.refresh_theme = fake_refresh_theme
            with patch("bi_antivirus.ui.views.settings_view.load_settings", side_effect=fake_load), \
                 patch("bi_antivirus.ui.views.settings_view.save_settings", side_effect=fake_save):
                view = SettingsView(root, MagicMock())
                self.assertTrue(hasattr(view, "_build_appearance_tab"))
                self.assertTrue(hasattr(view, "var_ui_theme"))
                self.assertTrue(hasattr(view, "var_ui_accent"))
                self.assertTrue(hasattr(view, "var_ui_anim"))

                # Switch theme, accent, and turn off animations
                view.var_ui_theme.set("midnight_dark")
                view.var_ui_accent.set("purple")
                view.var_ui_anim.set(False)
                view._on_apply_appearance()

                self.assertEqual(saved_store["ui_theme"], "midnight_dark")
                self.assertEqual(saved_store["ui_accent"], "purple")
                self.assertFalse(saved_store["ui_animations_enabled"])
                self.assertEqual(THEME["bg_darkest"], "#070b14")
                self.assertEqual(THEME["accent_primary"], "#8b5cf6")
                self.assertGreaterEqual(len(callback_calls), 1)

                # Reset to default
                view._on_reset_appearance()
                self.assertEqual(saved_store["ui_theme"], "classic_black_gold")
                self.assertEqual(saved_store["ui_accent"], "gold")
                self.assertTrue(saved_store["ui_animations_enabled"])
                self.assertEqual(THEME["bg_darkest"], "#0a0a0c")
                self.assertEqual(THEME["accent_primary"], "#d4af37")
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
