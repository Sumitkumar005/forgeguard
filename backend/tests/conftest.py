import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("FG_OFFLINE", "1")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from forgeguard.engine import FIXTURES, Engine, PackageResolver, default_policy  # noqa: E402


@pytest.fixture
def engine():
    return Engine(default_policy(), PackageResolver(live=False, snapshot=FIXTURES))


@pytest.fixture
def make_engine():
    def _make(**updates):
        pol = default_policy()
        for path, value in updates.items():
            obj = pol
            parts = path.split("__")
            for p in parts[:-1]:
                obj = getattr(obj, p)
            setattr(obj, parts[-1], value)
        return Engine(pol, PackageResolver(live=False, snapshot=FIXTURES))
    return _make
