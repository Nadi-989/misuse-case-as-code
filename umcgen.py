#!/usr/bin/env python3
"""umcgen: use/misuse-case modeling as code.

One YAML model -> validation report + three PlantUML views + traceability matrix.
  python umcgen.py models/ebanking.yaml -o out          # validate and generate
  python umcgen.py models/ebanking.yaml --check         # validate only (for CI)
Exit status: 0 = clean, 1 = warnings only, 2 = errors or unreadable model.
"""
import argparse
import csv
import sys
import textwrap
from collections import Counter, namedtuple
from pathlib import Path

import yaml

GROUPS = {"actors": "A", "mis_actors": "MA", "use_cases": "UC",
          "misuse_cases": "MC", "security_use_cases": "SUC"}
REL_TYPES = ("association", "include", "extend", "threatens", "mitigates")
Finding = namedtuple("Finding", "rule level element message")


class ModelError(Exception):
    """The file cannot be read as a use/misuse-case model."""


class Model:
    def __init__(self, data):
        if not isinstance(data, dict):
            raise ModelError("the model must be a YAML mapping")
        unknown = set(data) - set(GROUPS) - {"system", "relationships"}
        if unknown:
            raise ModelError(f"unknown section(s): {', '.join(sorted(map(str, unknown)))}")
        self.system = str(data.get("system", "System"))
        self.items = []                      # (kind, element dict), in file order
        for group, kind in GROUPS.items():
            for e in data.get(group) or []:
                if not isinstance(e, dict) or not e.get("id") or not e.get("name"):
                    raise ModelError(f"{group}: every element needs an id and a name")
                self.items.append((kind, e))
        self.rels = data.get("relationships") or []
        for r in self.rels:
            if not isinstance(r, dict) or not {"type", "source", "target"} <= set(r):
                raise ModelError("every relationship needs type, source and target")
            if r["type"] not in REL_TYPES:
                raise ModelError(f"unknown relationship type: {r['type']}")
        self.kind = {}
        self.name = {}
        for kind, e in self.items:
            self.kind.setdefault(e["id"], kind)
            self.name.setdefault(e["id"], str(e["name"]))

    @classmethod
    def load(cls, path):
        try:
            return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
        except (OSError, yaml.YAMLError) as exc:
            raise ModelError(str(exc)) from exc

    def ids(self, kind):
        return [i for i, k in self.kind.items() if k == kind]

    def links(self, rtype):
        return [(r["source"], r["target"]) for r in self.rels if r["type"] == rtype]


def validate(m):
    """R1-R3 are the paper's rules; S1-S4 are structural checks on the file."""
    out = []
    k = m.kind
    # Only well-typed mitigates links count as mitigation.
    good = [(s, t) for s, t in m.links("mitigates") if k.get(s) == "SUC" and k.get(t) == "MC"]
    mitigated, used = {t for _, t in good}, {s for s, _ in good}
    for i in m.ids("MC"):
        if i not in mitigated:
            out.append(Finding("R1", "WARNING", i, f"misuse case '{m.name[i]}' has no mitigating control"))
    for i in m.ids("SUC"):
        if i not in used:
            out.append(Finding("R2", "WARNING", i, f"security use case '{m.name[i]}' mitigates nothing"))
    for s, t in m.links("threatens"):
        if k.get(s) != "MC" or k.get(t) not in ("UC", "SUC"):
            out.append(Finding("R3", "ERROR", f"{s}->{t}", "threatens must link a misuse case to a use case or security use case"))
    for r in m.rels:
        for end in (r["source"], r["target"]):
            if end not in k:
                out.append(Finding("S1", "ERROR", str(end), f"undefined id in a {r['type']} link"))
    for i, n in Counter(e["id"] for _, e in m.items).items():
        if n > 1:
            out.append(Finding("S2", "ERROR", i, f"id defined {n} times"))
    for s, t in m.links("mitigates"):
        if s in k and t in k and (k[s] != "SUC" or k[t] != "MC"):
            out.append(Finding("S3", "ERROR", f"{s}->{t}", "mitigates must link a security use case to a misuse case"))
    for kind, e in m.items:
        want = {"UC": "A", "MC": "MA"}.get(kind)
        if want and e.get("actor") and e["actor"] not in [m.name[i] for i in m.ids(want)]:
            out.append(Finding("S4", "ERROR", e["id"], f"undefined actor '{e['actor']}'"))
    return out


def report(findings):
    lines = []
    for rule in ("R1", "R2", "R3", "S1", "S2", "S3", "S4"):
        hits = [f for f in findings if f.rule == rule]
        lines += [f"{rule}  {f.level:<8}{f.element}: {f.message}" for f in hits] or [f"{rule}  PASS"]
    return "\n".join(lines)


STYLE = """skinparam shadowing false
skinparam defaultFontName SansSerif
skinparam defaultFontSize 20
skinparam ArrowFontSize 18
skinparam nodesep 12
skinparam ranksep 22
skinparam usecase {
  BackgroundColor White
  BorderColor Black
  BackgroundColor<<misuse>> Black
  FontColor<<misuse>> White
  BackgroundColor<<security>> #D9D9D9
}
skinparam actor {
  BackgroundColor White
  BorderColor Black
  BackgroundColor<<mis-actor>> Black
}
hide stereotype
"""


def q(text):
    """Quote a label for PlantUML, wrapping long names."""
    text = " ".join(str(text).replace('"', "'").split())
    return '"' + "\\n".join(textwrap.wrap(text, 15, break_on_hyphens=False) or [""]) + '"'


def to_plantuml(m, view):
    """view: 'functional', 'integrated' or 'boundary'."""
    if view not in ("functional", "integrated", "boundary"):
        raise ValueError(view)
    full = view != "functional"
    alias = {i: f"N{n}" for n, i in enumerate(m.kind)}
    node = lambda i, st="": f"usecase {q(m.name[i])} as {alias[i]}{st}"
    out = ["@startuml", "left to right direction", STYLE]
    out += [f"actor {q(m.name[i])} as {alias[i]}" for i in m.ids("A")]
    if full:
        out += [f"actor {q(m.name[i])} as {alias[i]} <<mis-actor>>" for i in m.ids("MA")]
        misuse = ["  " + node(i, " <<misuse>>") for i in m.ids("MC")]
        if view == "boundary":
            out += ['rectangle "Threat Zone" #line.dashed {', *misuse, "}"]
        else:
            out += misuse
    title = m.system + ("\\n(Security Boundary)" if view == "boundary" else "")
    out.append(f'rectangle "{title}" {{')
    out += ["  " + node(i) for i in m.ids("UC")]
    if full:
        out += ["  " + node(i, " <<security>>") for i in m.ids("SUC")]
    out.append("}")
    shown = {i for i, k in m.kind.items() if full or k in ("A", "UC")}
    by_name = {(m.kind[i], m.name[i]): i for i in reversed(list(m.kind))}
    # Actor links come from each element's 'actor' field.
    for kind, e in m.items:
        a = by_name.get(({"UC": "A", "MC": "MA"}.get(kind), e.get("actor")))
        if a and e["id"] in shown:
            # Customer is drawn on the right of the system in the full views.
            out.append(f"{alias[e['id']]} -- {alias[a]}" if full and kind == "UC"
                       else f"{alias[a]} -- {alias[e['id']]}")
    for r in m.rels:
        s, t = r["source"], r["target"]
        if s not in shown or t not in shown:
            continue
        a, b = alias[s], alias[t]
        if r["type"] == "association":
            out.append(f"{a} -- {b}")
        elif r["type"] == "threatens":
            out.append(f"{a} -[#C00000,dashed]-> {b} : <color:#C00000>threatens")
        elif r["type"] == "mitigates":       # reversed so controls stay to the right
            out.append(f"{b} <-[#00703C]- {a} : <color:#00703C>mitigates")
        else:
            out.append(f"{a} ..> {b} : <<{r['type']}>>")
    out.append("@enduml")
    return "\n".join(out) + "\n"


def trace_rows(m):
    """One row per misuse case: what it threatens and what mitigates it."""
    label = lambda i: f"{i} {m.name.get(i, '(undefined)')}"
    for i in m.ids("MC"):
        yield [label(i),
               "; ".join(label(t) for s, t in m.links("threatens") if s == i),
               "; ".join(label(s) for s, t in m.links("mitigates") if t == i) or "NONE"]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("model")
    p.add_argument("-o", "--out", default="out")
    p.add_argument("--check", action="store_true", help="validate only")
    a = p.parse_args(argv)
    try:
        m = Model.load(a.model)
    except ModelError as exc:
        print(f"ERROR   {exc}", file=sys.stderr)
        return 2
    findings = validate(m)
    print(report(findings))
    if not a.check:
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        for view in ("functional", "integrated", "boundary"):
            (out / f"{view}.puml").write_text(to_plantuml(m, view), encoding="utf-8")
        (out / "validation.txt").write_text(report(findings) + "\n", encoding="utf-8")
        with open(out / "traceability.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["misuse_case", "threatens", "mitigated_by"])
            w.writerows(trace_rows(m))
    levels = {f.level for f in findings}
    return 2 if "ERROR" in levels else 1 if levels else 0


if __name__ == "__main__":
    sys.exit(main())
