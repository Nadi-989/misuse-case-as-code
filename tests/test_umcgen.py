import copy
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from umcgen import Model, ModelError, main, to_plantuml, validate  # noqa: E402

PATH = ROOT / "models" / "ebanking.yaml"
BASE = yaml.safe_load(PATH.read_text(encoding="utf-8"))


def rules(change=None):
    d = copy.deepcopy(BASE)
    if change:
        change(d)
    return {f.rule for f in validate(Model(d))}


def test_case_study_is_clean():
    assert rules() == set()


def test_r1_unmitigated_threat():
    assert "R1" in rules(lambda d: d["misuse_cases"].append({"id": "MC99", "name": "X"}))


def test_r2_unjustified_control():
    assert rules(lambda d: d["security_use_cases"].append({"id": "SC99", "name": "X"})) == {"R2"}


def test_r3_threat_to_actor():
    assert rules(lambda d: d["relationships"][0].update(target="A01")) == {"R3"}


def test_s1_undefined_id():
    assert "S1" in rules(lambda d: d["relationships"][4].update(target="MC77"))


def test_s2_duplicate_id():
    assert "S2" in rules(lambda d: d["use_cases"].append({"id": "UC01", "name": "X"}))


def test_s3_reversed_mitigates():
    assert "S3" in rules(lambda d: d["relationships"][4].update(source="MC01", target="SC01"))


def test_s4_undefined_actor():
    assert rules(lambda d: d["use_cases"][0].update(actor="Nobody")) == {"S4"}


def test_functional_view_has_no_security():
    text = to_plantuml(Model(BASE), "functional")
    assert "Hacker" not in text and "threatens" not in text and "Rate" not in text


@pytest.mark.parametrize("view", ["integrated", "boundary"])
def test_full_views_draw_every_link(view):
    text = to_plantuml(Model(BASE), view)
    assert text.count(">threatens") == 4 and text.count(">mitigates") == 4


def test_bad_model_and_exit_codes(tmp_path):
    with pytest.raises(ModelError):
        Model({"misuse_case": []})
    assert main([str(PATH), "-o", str(tmp_path)]) == 0
    assert (tmp_path / "boundary.puml").exists()
    assert main([str(tmp_path / "missing.yaml")]) == 2
