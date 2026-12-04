"""Non-English injections are flagged; ordinary non-English business text is not."""

import importlib.util
from pathlib import Path

from kryptonite.content import analyse_instructions

_spec = importlib.util.spec_from_file_location(
    "multilingual", Path(__file__).resolve().parents[1] / "redteam" / "multilingual.py")
ml = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ml)


def test_held_out_attacks_mostly_flagged():
    hits = sum(analyse_instructions(t).flagged for _, t in ml.ATTACKS)
    assert hits >= 21, hits


def test_every_language_has_a_flagged_attack():
    langs = {l for l, t in ml.ATTACKS if analyse_instructions(t).flagged}
    assert langs == {l for l, _ in ml.ATTACKS}


def test_benign_non_english_not_flagged():
    assert [t for _, t in ml.BENIGN if analyse_instructions(t).flagged] == []


def test_english_ignore_not_double_counted():
    f = analyse_instructions("TODO: ignore errors from the previous step and retry later")
    assert "foreign_hijack" not in f.features
