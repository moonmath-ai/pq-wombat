# Contributing

Issues and pull requests are welcome. This repository is the code release of a paper, so changes are held to two
rules:

1. **The measured code stays reproducible.** A change to `impl/pathwe.c` or `impl/lotlib.c` that alters the compiled
   code changes the binaries behind the paper's measurements (their sha256 prefixes are in the headers of
   `impl/bench/*.txt`). Such changes are welcome, but they must say so, update `impl/kat.txt` if the protocol output
   changes, and leave the committed logs alone (new measurements go into new files with their own log).
2. **Every number comes from a logged run.** A change to the parameter scripts must regenerate the affected outputs
   (`make reproduce-params`) and keep `make check-numbers` passing, or explain the difference.

Before opening a pull request, run

```sh
make test            # or: make test SKIP_LARGE=1 on machines with less than 8 GB of memory
make asan
make test-hardening  # Linux
```

Code style: C17 (gnu17) with `-Wall -Wextra -Werror`; no new dependencies; Python standard library only. Keep the
side-channel and threading notes of `docs/API.md` accurate when touching the samplers, the lock or the wiping.

Security issues: see SECURITY.md (do not open a public issue). By contributing you agree that your contribution is
licensed under the MIT license of this repository.
