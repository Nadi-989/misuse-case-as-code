# umcgen: use/misuse-case modeling as code

One YAML model produces a validation report, three PlantUML views (functional,
integrated, security boundary) and a threat-to-control traceability table.

    pip install -r requirements.txt
    python umcgen.py models/ebanking.yaml -o out      # validate and generate
    python umcgen.py models/ebanking.yaml --check     # validate only, e.g. in CI
    java -jar plantuml.jar -Sdpi=200 -tpng out/*.puml # render (needs Java and Graphviz)
    python -m pytest                                  # tests

Exit status: 0 clean, 1 warnings only, 2 errors.

`models/attack_tree.dot` is the hand-written source of the attack tree; it is not
generated from the YAML model.

## Checks
| Rule | Level | Meaning |
|---|---|---|
| R1 | warning | A misuse case has no mitigating control |
| R2 | warning | A security use case mitigates nothing |
| R3 | error | `threatens` does not link a misuse case to a use case or security use case |
| S1 | error | A link uses an undefined id |
| S2 | error | An id is defined more than once |
| S3 | error | `mitigates` does not link a security use case to a misuse case |
| S4 | error | An element names an undefined actor |

## Seeded-defect experiment
    python experiments/seeded_defects.py --plantuml plantuml.jar

Results are in `experiments/results/`. Limits:
- The larger models are synthetic, not real requirements.
- Case-study trials repeat a small number of possible defects.
- R1-R3 were written to catch D1-D3, so those rows check correctness only.
- The PlantUML comparison is one syntax check per defect on the case study.
- No comparison with human inspection or pytm has been made.

## Known gaps
The checks cannot tell whether a control really suits a threat (D7), and they do
not flag a misuse case that threatens nothing (D8).

## Provenance
This is a new implementation written in December 2026 from the paper's
description, with AI assistance. The case-study links were read from the figures.
