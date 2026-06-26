import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKER = ROOT / "worker"

# The worker ships as a top-level module, not part of the `yaris` package, so
# that the child interpreter can import it without pulling in the client.
sys.path.insert(0, str(WORKER))

# run_isolated spawns `python3 -c "import yaris_worker"`; the child needs the
# worker directory and the tests directory on its path.
os.environ["PYTHONPATH"] = os.pathsep.join(
    p for p in (str(WORKER), str(ROOT), os.environ.get("PYTHONPATH", "")) if p
)
