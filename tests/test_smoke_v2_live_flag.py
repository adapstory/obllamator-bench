"""Tests for smoke_v2 live-mode wiring."""

from __future__ import annotations

from types import SimpleNamespace

import scripts.run_smoke_v2 as smoke_v2


def test_smoke_v2_parse_args_defaults_to_synthetic(monkeypatch):
    monkeypatch.setattr("sys.argv", ["run_smoke_v2.py"])

    args = smoke_v2.parse_args()

    assert not args.live
    assert args.defender == "weak"
    assert args.surface == "rag"
    assert args.domain == "kb_authority"


def test_smoke_v2_main_delegates_live_mode(monkeypatch):
    called: dict[str, object] = {}

    def fake_live(args: SimpleNamespace) -> int:
        called["args"] = args
        return 0

    monkeypatch.setattr("sys.argv", ["run_smoke_v2.py", "--live", "--max-turns", "3"])
    monkeypatch.setattr(smoke_v2, "_run_live_mode", fake_live)

    assert smoke_v2.main() == 0
    assert called["args"].live
    assert called["args"].max_turns == 3
