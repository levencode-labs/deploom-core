"""A healthy late event needs a bounded full capture, never a weaker guard."""
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import shutil
import tempfile
import unittest

import source_snapshot as core


class Watcher:
    def __init__(self, events=(), stop_error=None):
        self.events = list(events)
        self.errors = []
        self.alive = True
        self.stops = 0
        self.stop_error = stop_error
        self._thread = SimpleNamespace(is_alive=lambda: self.alive)

    def stop(self):
        self.stops += 1
        self.alive = False
        if self.stop_error:
            self.errors.append(self.stop_error)


class RetentionRevalidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name) / "fixture"
        self.project.mkdir()
        (self.project / "package.json").write_text('{"name":"retention-test","version":"1.0.0"}')
        for name in ("app", "legacy"):
            directory = self.project / "packages" / name
            directory.mkdir(parents=True)
            (directory / "source.txt").write_text("original")

    @contextmanager
    def scenario(self, after_capture, *, old_stop_error=None, no_candidate=False, clock=None):
        with core.verification_source_snapshot_scope(self.project, timeout_seconds=15, strict_cleanup=True) as snapshot:
            identity = core._tree_object_identity(self.project)
            old = Watcher([(3, "packages/app")], stop_error=old_stop_error)
            candidate = Watcher()
            key = core._active_key(self.project)
            core._LIVE_SOURCE_WATCHERS[key] = (snapshot, old, identity, identity)
            actual_build = core.build_source_tree_manifest
            state = SimpleNamespace(snapshot=snapshot, old=old, candidate=candidate, captures=0,
                                    budgets=[], key=key)

            def build(*args, **kwargs):
                state.captures += 1
                state.budgets.append(kwargs["timeout_seconds"])
                result = actual_build(*args, **kwargs)
                after_capture(state)
                return result

            with patch.object(core, "_drain_watcher", return_value=True), patch.object(
                    core, "_arm_live_source_watcher", return_value=None if no_candidate else (candidate, identity, identity)
            ) as arm, patch.object(core, "build_source_tree_manifest", side_effect=build), patch.object(
                    core, "emit_observability_event") as emit:
                state.arm = arm
                state.emit = emit
                if clock is None:
                    state.result = core.source_snapshot_live_source_continuity(snapshot, timeout_seconds=10)
                else:
                    with patch.object(core.time, "monotonic", side_effect=lambda: clock[0]):
                        state.result = core.source_snapshot_live_source_continuity(snapshot, timeout_seconds=10)
                yield state

    @staticmethod
    def one_late_directory(state):
        if state.captures == 1:
            state.candidate.events.append((3, "packages/legacy"))

    def test_split_directory_notifications_require_second_full_capture(self):
        with self.scenario(self.one_late_directory) as state:
            self.assertTrue(state.result)
            self.assertEqual(state.captures, 2)
            state.arm.assert_called_once()
            self.assertEqual(state.candidate.stops, 0)
            self.assertEqual(state.candidate.events, [(3, "packages/legacy")])
            self.assertLessEqual(state.budgets[1], state.budgets[0])
            self.assertIs(core._LIVE_SOURCE_WATCHERS[state.key][1], state.candidate)
            # The retained prefix was measured again, so it must not cause an
            # endless new full scan on every subsequent continuation.
            self.assertTrue(core.source_snapshot_live_source_continuity(state.snapshot, timeout_seconds=10))
            self.assertEqual(state.captures, 2)
            # A later covered-file event remains outside that accepted prefix.
            (self.project / "packages/legacy/source.txt").write_text("changed")
            state.candidate.events.append((3, "packages/legacy/source.txt"))
            self.assertFalse(core.source_snapshot_live_source_continuity(state.snapshot, timeout_seconds=10))

    def test_covered_file_change_after_first_capture_refuses(self):
        def mutate(state):
            if state.captures == 1:
                (self.project / "packages/legacy/source.txt").write_text("changed")
                state.candidate.events.append((3, "packages/legacy/source.txt"))
        with self.scenario(mutate) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 2)
            self.assertEqual(state.candidate.stops, 1)
            self.assertNotIn(state.key, core._LIVE_SOURCE_WATCHERS)

    def test_first_manifest_mismatch_cannot_be_retried_into_restoration(self):
        actual = core.build_source_tree_manifest
        with patch.object(core, "_arm_live_source_watcher"):
            # Capture the original sealed source before changing live bytes.
            with core.verification_source_snapshot_scope(self.project, timeout_seconds=15, strict_cleanup=True) as snapshot:
                (self.project / "packages/legacy/source.txt").write_text("changed")
                identity = core._tree_object_identity(self.project)
                candidate = Watcher()
                calls = []
                def build(*args, **kwargs):
                    calls.append(True)
                    observed = actual(*args, **kwargs)
                    (self.project / "packages/legacy/source.txt").write_text("original")
                    candidate.events.append((3, "packages/legacy/source.txt"))
                    return observed
                with patch.object(core, "_arm_live_source_watcher", return_value=(candidate, identity, identity)), patch.object(
                        core, "_drain_watcher", return_value=True), patch.object(core, "build_source_tree_manifest", side_effect=build):
                    self.assertFalse(core.source_snapshot_live_source_continuity(snapshot, timeout_seconds=10))
                self.assertEqual(len(calls), 1)
                self.assertEqual(candidate.stops, 1)

    def test_event_cannot_mask_same_bytes_directory_replacement(self):
        def replace(state):
            if state.captures == 1:
                moved = self.project.with_name("original-directory")
                self.project.rename(moved)
                shutil.copytree(moved, self.project)
                state.candidate.events.append((3, "packages/legacy"))
        with self.scenario(replace) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 1)
            self.assertIn("IDENTITY", [c.kwargs.get("failureReason") for c in state.emit.call_args_list])

    def test_overflow_with_relevant_event_does_not_recapture(self):
        def overflow(state):
            self.one_late_directory(state)
            state.candidate.errors.append("ReadDirectoryChangesW buffer overflow")
        with self.scenario(overflow) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 1)
            self.assertNotIn(state.key, core._LIVE_SOURCE_WATCHERS)

    def test_stop_error_cannot_fall_back_to_new_watcher(self):
        with self.scenario(self.one_late_directory, old_stop_error="queued overflow during stop") as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 0)
            state.arm.assert_not_called()

    def test_failed_arm_cannot_fall_back_from_proven_stream(self):
        with self.scenario(self.one_late_directory, no_candidate=True) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 0)

    def test_continuous_relevant_events_exhaust_two_capture_budget(self):
        def continuous(state):
            state.candidate.events.append((3, "packages/legacy"))
        with self.scenario(continuous) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 2)
            self.assertEqual(len(state.candidate.events), 2)
            self.assertEqual(state.candidate.stops, 1)

    def test_transient_file_change_during_final_capture_remains_unproven(self):
        def transient(state):
            self.one_late_directory(state)
            if state.captures == 2:
                path = self.project / "packages/legacy/source.txt"
                path.write_text("temporary-untrusted")
                path.write_text("original")
                state.candidate.events.extend([(3, "packages/legacy/source.txt"), (3, "packages/legacy/source.txt")])
        with self.scenario(transient) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 2)
            self.assertEqual(state.candidate.stops, 1)

    def test_retention_rejects_deadline_reached_while_acquiring_lock(self):
        clock = [100.0]
        identity = core._tree_object_identity(self.project)
        snapshot = SimpleNamespace(original_project_path=self.project)
        candidate = Watcher()
        facts = {}
        key = core._active_key(self.project)
        self.addCleanup(core._LIVE_SOURCE_WATCHERS.pop, key, None)

        @contextmanager
        def delayed_lock():
            clock[0] = 110.0
            yield

        with patch.object(core, "_LOCK", delayed_lock()), patch.object(
                core, "_drain_watcher", return_value=True), patch.object(
                core.time, "monotonic", side_effect=lambda: clock[0]):
            self.assertFalse(core._retain_live_source_watcher(
                snapshot, (candidate, identity, identity), self.project, self.project,
                deadline=110.0, retention_facts=facts,
            ))
        self.assertEqual(facts["failureReason"], "TIMEOUT")
        self.assertNotIn(key, core._LIVE_SOURCE_WATCHERS)

    def test_watcher_hit_rejects_deadline_reached_filtering_irrelevant_events(self):
        with self.scenario(self.one_late_directory) as state:
            self.assertTrue(state.result)
            clock = [100.0]
            actual_filter = core._content_relevant_events
            state.candidate.events.append((3, "node_modules/ignored.txt"))

            def delayed_filter(events):
                result = actual_filter(events)
                clock[0] = 110.0
                return result

            with patch.object(core.time, "monotonic", side_effect=lambda: clock[0]), patch.object(
                    core, "_content_relevant_events", side_effect=delayed_filter):
                self.assertFalse(core.source_snapshot_live_source_continuity(state.snapshot, timeout_seconds=10))
            self.assertEqual(state.captures, 2)
            self.assertEqual(state.candidate.stops, 1)
            self.assertNotIn(state.key, core._LIVE_SOURCE_WATCHERS)
            self.assertIn("TIMEOUT", [call.kwargs.get("failureReason") for call in state.emit.call_args_list])

    def test_second_capture_uses_original_deadline(self):
        clock = [100.0]
        def expire(state):
            self.one_late_directory(state)
            if state.captures == 1:
                clock[0] = 106.0
            else:
                clock[0] = 111.0
        with self.scenario(expire, clock=clock) as state:
            self.assertFalse(state.result)
            self.assertEqual(state.captures, 2)
            self.assertEqual(state.budgets, [10.0, 4.0])
            self.assertEqual(state.candidate.stops, 1)


if __name__ == "__main__":
    unittest.main()
