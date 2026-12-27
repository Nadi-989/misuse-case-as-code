#!/usr/bin/env python3
"""Seeded-defect experiment.

Models: the e-banking case study plus SYNTHETIC random models with many-to-many
links (no claim of realism). Each defect is injected into a defect-free model;
it counts as detected if the validator reports anything. The rules were written
to catch D1-D3, so detecting those is a correctness check, not evidence of
usefulness. D7-D8 are defects the rules are not expected to catch.

  python experiments/seeded_defects.py [--plantuml plantuml.jar]
"""
import argparse
import copy
import csv
import random
import subprocess
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from umcgen import Model, to_plantuml, validate  # noqa: E402


def synthetic(rng, n):
    """n use cases, n misuse cases, n controls; 1-3 links each way."""
    d = {"system": "Synthetic", "actors": [{"id": "A1", "name": "User"}],
         "mis_actors": [{"id": "MA1", "name": "Attacker"}],
         "use_cases": [{"id": f"UC{i}", "name": f"Use {i}", "actor": "User"} for i in range(n)],
         "misuse_cases": [{"id": f"MC{i}", "name": f"Misuse {i}", "actor": "Attacker"} for i in range(n)],
         "security_use_cases": [{"id": f"SC{i}", "name": f"Control {i}"} for i in range(n)]}
    targets = [f"UC{i}" for i in range(n)] + [f"SC{i}" for i in range(n)]
    thr, mit = set(), set()
    for i in range(n):
        thr |= {(f"MC{i}", t) for t in rng.sample(targets, rng.randint(1, 3))}
        mit |= {(f"SC{s}", f"MC{i}") for s in rng.sample(range(n), rng.randint(1, 3))}
        mit.add((f"SC{i}", f"MC{rng.randrange(n)}"))
    d["relationships"] = ([{"type": "threatens", "source": s, "target": t} for s, t in sorted(thr)]
                          + [{"type": "mitigates", "source": s, "target": t} for s, t in sorted(mit)])
    return d


def pick(d, rng, rtype):
    return rng.choice([r for r in d["relationships"] if r["type"] == rtype])


def d1(d, g):
    mc = g.choice(d["misuse_cases"])["id"]
    d["relationships"] = [r for r in d["relationships"] if not (r["type"] == "mitigates" and r["target"] == mc)]


def d2(d, g):
    d["security_use_cases"].append({"id": "SC_NEW", "name": "Unused control"})


def d3(d, g):
    pick(d, g, "threatens")["target"] = d["actors"][0]["id"]


def d4(d, g):
    pick(d, g, g.choice(["threatens", "mitigates"]))["target"] += "x"


def d5(d, g):
    r = pick(d, g, "mitigates")
    r["source"], r["target"] = r["target"], r["source"]


def d6(d, g):
    d["use_cases"].append({"id": g.choice(d["use_cases"])["id"], "name": "Second element, same id"})


def d7(d, g):
    a = pick(d, g, "mitigates")
    pairs = {(r["source"], r["target"]) for r in d["relationships"]}
    others = [r for r in d["relationships"] if r["type"] == "mitigates" and r["source"] != a["source"]
              and r["target"] != a["target"] and (a["source"], r["target"]) not in pairs
              and (r["source"], a["target"]) not in pairs]
    if not others:
        return False
    b = g.choice(others)
    a["target"], b["target"] = b["target"], a["target"]


def d8(d, g):
    mc = g.choice(d["misuse_cases"])["id"]
    d["relationships"] = [r for r in d["relationships"] if not (r["type"] == "threatens" and r["source"] == mc)]


DEFECTS = [("D1", "Misuse case with no control", d1), ("D2", "Control that mitigates nothing", d2),
           ("D3", "threatens points to an actor", d3), ("D4", "Mistyped id in a link", d4),
           ("D5", "Reversed mitigates link", d5), ("D6", "Duplicate id", d6),
           ("D7", "Two controls swapped (valid types, wrong meaning)", d7),
           ("D8", "Misuse case that threatens nothing", d8)]


def plain_puml(d):
    """The same content as an analyst would type it directly in PlantUML."""
    out = ["@startuml"]
    for g in ("actors", "mis_actors"):
        out += [f'actor "{e["name"]}" as {e["id"]}' for e in d[g]]
    for g in ("use_cases", "misuse_cases", "security_use_cases"):
        out += [f'usecase "{e["name"]}" as {e["id"]}' for e in d[g]]
    out += [f'{r["source"]} ..> {r["target"]} : {r["type"]}' for r in d["relationships"]]
    return "\n".join(out + ["@enduml"]) + "\n"


def plantuml_accepts(jar, text):
    p = subprocess.run(["java", "-Djava.awt.headless=true", "-jar", jar, "-syntax"],
                       input=text, capture_output=True, text=True)
    return not p.stdout.startswith("ERROR")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plantuml")
    ap.add_argument("--trials", type=int, default=100, help="trials per defect and set")
    a = ap.parse_args()
    rng = random.Random(1271)
    case = yaml.safe_load((ROOT / "models/ebanking.yaml").read_text(encoding="utf-8"))
    sets = {"case_study": lambda: copy.deepcopy(case),
            "synthetic": lambda: synthetic(rng, rng.randint(10, 50))}
    rows = []
    for name, make in sets.items():
        alarms = sum(bool(validate(Model(make()))) for _ in range(a.trials))
        print(f"{name}: {alarms}/{a.trials} defect-free models flagged")
        rows.append([name, "none", "Defect-free model", a.trials, alarms, alarms, ""])
        for code, label, inject in DEFECTS:
            done = paper = full = 0
            while done < a.trials:
                d = make()
                if inject(d, rng) is False:
                    continue
                done += 1
                found = {f.rule for f in validate(Model(d))}
                paper += bool(found & {"R1", "R2", "R3"})
                full += bool(found)
            base = ""
            if a.plantuml and name == "case_study":
                d = make()
                inject(d, rng)
                base = "accepted" if plantuml_accepts(a.plantuml, plain_puml(d)) else "rejected"
            rows.append([name, code, label, done, paper, full, base])
            print(f"  {code} {label:<50} R1-R3 {paper:>3}/{done}  all checks {full:>3}/{done}  PlantUML: {base or '-'}")
    if a.plantuml:
        print("control: broken syntax ->", "accepted" if plantuml_accepts(a.plantuml, "@startuml\nusecase (((\n???\n@enduml\n") else "rejected")
    res = ROOT / "experiments/results"
    res.mkdir(exist_ok=True)
    with open(res / "seeded_defects.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["model_set", "defect", "description", "trials", "detected_R1_R3", "detected_all_checks", "plain_plantuml"])
        w.writerows(rows)
    with open(res / "runtime.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["elements", "relationships", "median_ms_load_validate_3_views"])
        for n in (10, 100, 1000):
            text = yaml.safe_dump(synthetic(rng, n))
            ts = []
            for _ in range(5):
                t = time.perf_counter()
                m = Model(yaml.safe_load(text))
                validate(m)
                for v in ("functional", "integrated", "boundary"):
                    to_plantuml(m, v)
                ts.append((time.perf_counter() - t) * 1000)
            row = [len(m.items), len(m.rels), round(sorted(ts)[2], 1)]
            w.writerow(row)
            print("runtime", row)


if __name__ == "__main__":
    main()
