import copy
import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def ssh_event():
    return json.loads((FIXTURES / "ssh_bruteforce.json").read_text())


@pytest.fixture
def make_event(ssh_event):
    """Copy of the SSH brute-force event with detail fields overridden."""

    def _make(**detail):
        event = copy.deepcopy(ssh_event)
        event["detail"].update(detail)
        return event

    return _make
