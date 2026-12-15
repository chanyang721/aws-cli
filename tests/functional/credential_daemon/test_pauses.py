# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
import threading
import time

import pytest

from tests import mock
from tests.utils.credential_daemon.pauses import PauseWatch


def held_watch():
    # Holding the lock keeps the watch thread from running, as a runner
    # that stops the process does.
    watch = PauseWatch(tick=0.01, reported=0.2)
    watch.reset()
    with watch._lock:
        time.sleep(0.3)
    time.sleep(0.05)
    return watch


def test_a_stopped_watch_thread_is_a_pause():
    watch = held_watch()
    assert watch.longest() >= 0.2
    assert 'kept from running for' in watch.describe()


def test_reset_forgets_earlier_pauses():
    watch = held_watch()
    watch.reset()
    assert watch.longest() < 0.2
    assert 'never kept from running' in watch.describe()


@pytest.mark.parametrize('name', ['time.sleep', 'time.monotonic'])
def test_a_later_patch_of_time_is_left_alone(name):
    # The watch thread keeps running after its test, so a later test that
    # patches time gets every call it expects (logs tail --follow does).
    watch = PauseWatch(tick=0.01)
    watch.reset()
    with mock.patch(name) as patched:
        threading.Event().wait(0.1)
    patched.assert_not_called()
