# Security policy

## Status

PQ-WOMBAT is research code accompanying a paper. It has **not been audited** and is **not constant time**. Its
security claims are those of the paper, under the assumptions and limitations listed in README.md ("Security
status and limitations"): sender privacy against **semi-honest receivers only**, no receiver privacy, two stated
heuristics, core-SVP hardness estimates, public parameters expanded from a seed. Do not use it to protect real data
without an independent review.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, by e-mail to **tomer@moonmath.ai** (the corresponding author of
the paper), with "PQ-WOMBAT security" in the subject. Do not open a public issue for a vulnerability. Include the
commit, the build configuration (`impl/Makefile` set and compiler), a description of the problem and, if possible,
a reproducer. We aim to acknowledge reports within 7 days and to agree on a disclosure date with the reporter; fixes
are released with a CHANGELOG entry and credit to the reporter unless they ask otherwise.

In scope: the C implementation (`impl/pathwe.c`, `impl/lotlib.c`), the Python binding, and the parameter scripts
(a set that does not meet its stated security level is a vulnerability). Findings that only restate a documented
limitation (malicious receivers, timing side channels named in README.md, the absence of an integrity tag) are
welcome as issues but are not treated as vulnerabilities.

## Supported versions

Only the latest release receives fixes.
