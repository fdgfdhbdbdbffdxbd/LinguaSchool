"""Point all test imports at a fresh cluster, never at a user's database."""
import os
import tempfile
from pathlib import Path
import pytest

TEST_STATE = tempfile.TemporaryDirectory(prefix='lg_pg_tests_')
os.environ['LG_STATE_DIR'] = TEST_STATE.name


@pytest.fixture(scope='session')
def source():
    from database import STATE
    from manage import local_server
    assert STATE == Path(TEST_STATE.name).resolve()
    with local_server():
        yield
