"""Allow ``python -m evals`` to run the pre-deployment scorecard."""

from __future__ import annotations

from evals.run_eval import main

if __name__ == "__main__":
    raise SystemExit(main())
