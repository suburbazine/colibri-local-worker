#!/usr/bin/env python3
"""Unit, manifest, and portability/privacy audit tests for colibri-local-worker."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import py_compile
import re
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "server"))
import colibri_worker_mcp as mcp  # noqa: E402


class TestPluginBundle(unittest.TestCase):
    def test_manifest_and_configs_valid(self) -> None:
        manifest = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertRegex(manifest["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertEqual(manifest["name"], "colibri-local-worker")
        self.assertTrue((REPO_ROOT / manifest["logo"]).is_file(), "logo asset missing")
        self.assertLessEqual(len(manifest.get("suggestedPrompts", [])), 3)

        mcp_cfg = json.loads((REPO_ROOT / "mcp_config.json").read_text(encoding="utf-8"))
        srv = mcp_cfg["mcpServers"]["colibri-local-worker"]
        self.assertIn("${PLUGIN_ROOT}/server/colibri_worker_mcp.py", srv["args"])

        example_prof = json.loads((REPO_ROOT / "templates" / "profiles.example.json").read_text(encoding="utf-8"))
        self.assertIn("standard", example_prof["profiles"])
        self.assertIn("ablib", example_prof["profiles"])

    def test_skill_frontmatter_matches_directory(self) -> None:
        skill_md = REPO_ROOT / "skills" / "colibri-offload" / "SKILL.md"
        text = skill_md.read_text(encoding="utf-8")
        m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
        self.assertIsNotNone(m, "SKILL.md missing YAML frontmatter")
        self.assertRegex(m.group(1), r"(?m)^name:\s*colibri-offload\s*$")

    def test_python_files_compile(self) -> None:
        for rel in ("server/colibri_worker_mcp.py", "templates/start-colibri.py"):
            py_compile.compile(str(REPO_ROOT / rel), doraise=True)

    def test_no_machine_specific_leaks(self) -> None:
        forbidden = [
            re.compile(r"C:\\Users\\", re.I),
            re.compile(r"\bsubur\b", re.I),
            re.compile(r"G:\\colibri", re.I),
            re.compile(r"RTX\s*5070", re.I),
            re.compile(r"qwen3\.6-colibri", re.I),
            re.compile(r"qwen36-heat\.bin", re.I),
        ]
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in (".git", "__pycache__", "tests") for part in path.parts):
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            for pat in forbidden:
                self.assertIsNone(
                    pat.search(content),
                    f"Machine-specific pattern {pat.pattern!r} leaked in {path.relative_to(REPO_ROOT)}",
                )


class TestMcpServerLogic(unittest.TestCase):
    def test_tools_and_handlers_match(self) -> None:
        tool_names = {t["name"] for t in mcp.TOOLS}
        handler_names = set(mcp.HANDLERS.keys())
        self.assertEqual(tool_names, handler_names)

    def test_contextual_review_gate(self) -> None:
        with self.assertRaises(mcp.ToolError):
            mcp._require_context_review({})
        with self.assertRaises(mcp.ToolError):
            mcp._require_context_review({"contextual_review": "too short"})
        ok = mcp._require_context_review(
            {"contextual_review": "Authorized firmware header struct parsing for unit test."}
        )
        self.assertIn("Authorized", ok)

    def test_hex_sanitization(self) -> None:
        sample = (
            "Normal C struct:\n"
            "struct hdr { uint32_t magic; };\n"
            "00000000: 46 57 4b 32 03 01 05 80 40 10 00 00 00 a2 04 00  |FWK2....@.......|\n"
            "Blob: " + ("ab" * 40) + "\n"
        )
        cleaned, count = mcp._sanitize_hex(sample)
        self.assertGreaterEqual(count, 2)
        self.assertIn("struct hdr { uint32_t magic; };", cleaned)
        self.assertNotIn("46 57 4b 32 03 01", cleaned)
        self.assertNotIn("ab" * 40, cleaned)

    def test_inspect_metadata_magic_and_zero_hex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "sample.bin"
            elf_path.write_bytes(b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 56)
            txt_path = Path(tmp) / "notes.txt"
            txt_path.write_text("line1\nline2\nline3\n", encoding="utf-8")

            res = mcp.handle_inspect_metadata(
                {"paths": [str(elf_path), str(txt_path), str(Path(tmp) / "missing")]},
                lambda *_: None,
            )
            files = res["files"]
            self.assertEqual(files[0]["detected_type"], "ELF binary")
            self.assertEqual(files[0]["size_bytes"], 64)
            self.assertEqual(len(files[0]["sha256_prefix"]), 16)
            self.assertEqual(files[1]["detected_type"], "UTF-8 text")
            self.assertEqual(files[1]["line_count"], 3)
            self.assertFalse(files[2]["exists"])

    def test_apply_profile_to_args(self) -> None:
        base_args = ["web", "--model", "/old/dir", "--port", "8000", "--auto-tier"]
        prof = {"model_dir": "/new/ablib", "model_id": "qwen4-35b-a3b-ablib-colibri"}
        out = mcp._apply_profile_to_args(base_args, prof)
        self.assertEqual(
            out,
            ["web", "--model", "/new/ablib", "--port", "8000", "--auto-tier", "--model-id", "qwen4-35b-a3b-ablib-colibri"],
        )
        # Re-applying replaces existing --model-id without duplicating
        prof2 = {"model_dir": "/new/std", "model_id": "qwen4-35b-a3b-colibri"}
        out2 = mcp._apply_profile_to_args(out, prof2)
        self.assertEqual(out2.count("--model-id"), 1)
        self.assertEqual(out2[out2.index("--model") + 1], "/new/std")
        self.assertEqual(out2[out2.index("--model-id") + 1], "qwen4-35b-a3b-colibri")

    def test_profile_resolution_with_temp_home(self) -> None:
        orig_home = mcp.COLI_SETUP_HOME
        orig_prof = mcp.PROFILES_JSON
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                std_dir = tmp_path / "m_std"
                ab_dir = tmp_path / "m_ab"
                std_dir.mkdir()
                ab_dir.mkdir()

                mcp.COLI_SETUP_HOME = str(tmp_path)
                mcp.PROFILES_JSON = tmp_path / "profiles.json"

                # 1. No setup.json / no profiles.json -> external standard allowed when require_local_dir=False
                name, entry = mcp._resolve_profile("standard", require_local_dir=False)
                self.assertEqual(name, "standard")
                self.assertEqual(entry, {})

                # 2. setup.json alone synthesizes 'standard'
                (tmp_path / "setup.json").write_text(
                    json.dumps({"model_dir": str(std_dir), "model": {"name": "TestModel"}}),
                    encoding="utf-8",
                )
                name, entry = mcp._resolve_profile("standard", require_local_dir=True)
                self.assertEqual(entry["model_dir"], str(std_dir))

                # 3. profiles.json adds 'ablib'
                mcp.PROFILES_JSON.write_text(
                    json.dumps(
                        {
                            "default_profile": "standard",
                            "profiles": {
                                "standard": {"model_dir": str(std_dir), "model_id": "std-id"},
                                "ablib": {"model_dir": str(ab_dir), "model_id": "ab-id"},
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                name, entry = mcp._resolve_profile("ablib", require_local_dir=True)
                self.assertEqual(name, "ablib")
                self.assertEqual(entry["model_id"], "ab-id")
                self.assertEqual(mcp._profile_from_model_id("ab-id"), "ablib")
                self.assertEqual(mcp._profile_from_model_id("std-id"), "standard")
        finally:
            mcp.COLI_SETUP_HOME = orig_home
            mcp.PROFILES_JSON = orig_prof

    def test_idle_park_watchdog_waits_for_load_and_busy(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "start_colibri_tpl", str(REPO_ROOT / "templates" / "start-colibri.py")
        )
        assert spec and spec.loader
        sc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sc)

        class DummyProc:
            pid = 99999

            def poll(self):
                return None

        parked: list[tuple[int, str]] = []
        seq = [
            None,
            {"status": "ok", "scheduler": {"active": 1, "queued": 0, "admitted": 1, "completed": 0}, "live": [{"state": "writing"}]},
            {"status": "ok", "scheduler": {"active": 0, "queued": 0, "admitted": 1, "completed": 1}, "live": []},
        ]
        idx = [0]

        def fake_health(_host: str, _port: int):
            i = idx[0]
            idx[0] += 1
            return seq[i] if i < len(seq) else seq[-1]

        sc._fetch_health = fake_health
        sc._graceful_park = lambda proc, launcher, _env: parked.append((proc.pid, launcher))

        buf = io.StringIO()
        stop_ev = threading.Event()
        t0 = time.monotonic()
        sc._idle_park_watchdog(DummyProc(), "127.0.0.1", 8000, "coli", {}, 1, stop_ev, buf, poll_interval_s=0.1)
        elapsed = time.monotonic() - t0
        self.assertEqual(len(parked), 1)
        self.assertIn("auto-park", buf.getvalue())
        self.assertGreaterEqual(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
