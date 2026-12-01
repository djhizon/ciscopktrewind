"""IOS restore through Ops (package G): one guarded call per chunk, never re-sent."""

from dataclasses import replace

import pytest

from ciscopktrewind.apply import LAB_CHANGED, RestoreRefused, plan_hash, restore, restore_ios
from ciscopktrewind.model import DeviceIdentity
from ciscopktrewind.store import SnapshotStore, device_key, new_snapshot
from ciscopktrewind.verify import config_guard

from test_g_support import BROKEN, BROKEN2, ID, R1, ios_lab


@pytest.fixture
def store(tmp_path):
    return SnapshotStore(tmp_path / "state")


def good(origin="captured", text=R1):
    return new_snapshot(text, (), ID, source="test", origin=origin, taken_at="2026-12-01T00:00:00Z")


def test_one_guarded_call_and_verified(store):
    lab = ios_lab()
    r = restore_ios(lab, good(), store)
    assert r.outcome == "verified" and r.verification.exact
    assert len(lab.ran) == 1
    op = lab.ran[0]
    assert op.kind == "ios_commands" and op.device_name == "R1" and op.device_key == device_key(ID)
    assert op.guard.serial == "S1"
    assert op.guard.expect == (("config", config_guard(BROKEN)),)
    assert op.args["commands"] == [["global", "interface GigabitEthernet0/1"], ["", "no shutdown"]]
    assert not any(c in ("end", "write memory") for _, c in op.args["commands"])
    assert r.op_ids == (op.op_id,)
    assert lab.reads == ["fast", "fast"]                    # plan read + read-back; no separate stale read


def test_safety_snapshot_is_stored_before_the_op(store):
    lab = ios_lab()
    seen = []
    lab.before_run = lambda lab_, op: seen.append([h.source for h in store.history(ID)])
    r = restore_ios(lab, good(), store, source="undo")
    assert seen == [["undo: before restore"]]
    assert store.load(ID, r.safety_snapshot_id).config_text == BROKEN


def test_refused_stale_types_nothing_and_says_so(store):
    lab = ios_lab()

    def student_types(lab_, op):                            # between our read and the op arriving
        st = lab_.devices["R1"]
        lab_.devices["R1"] = replace(st, config_text=st.config_text.replace("hostname R1", "hostname R7"))
    lab.before_run = student_types
    r = restore_ios(lab, good(), store)
    assert r.outcome == "refused-stale" and "nothing was changed" in r.detail
    assert len(lab.ran) == 1 and "hostname R7" in lab.devices["R1"].config_text
    assert " shutdown\n" in lab.devices["R1"].config_text   # our change did not happen


@pytest.mark.parametrize("what", ["expired", "refused-missing", "failed"])
def test_nothing_done_outcomes(store, what):
    lab = ios_lab(script=[what])
    r = restore_ios(lab, good(), store)
    assert r.outcome == "not-applied" and "nothing was changed" in r.detail
    assert len(lab.ran) == 1


def test_duplicate_delivery_counts_as_applied(store):
    r = restore_ios(ios_lab(script=["duplicate"]), good(), store)
    assert r.outcome == "verified"


def test_unknown_that_ran_is_reconciled_as_verified_without_resending(store):
    lab = ios_lab(script=["unknown-done"])
    r = restore_ios(lab, good(), store)
    assert r.outcome == "verified" and len(lab.ran) == 1


def test_unknown_that_did_not_run_is_reported_untouched_never_resent(store):
    lab = ios_lab(script=["unknown-not-done"])
    r = restore_ios(lab, good(), store)
    assert r.outcome == "not-applied" and "didn't happen" in r.detail
    assert len(lab.ran) == 1 and lab.devices["R1"].config_text == BROKEN


def test_unknown_after_partial_progress_reports_residual(store):
    lab = ios_lab(config=BROKEN2, script=["applied", "unknown-not-done"])
    r = restore_ios(lab, good(), store, chunk=1)            # two steps -> two chunks
    assert len(lab.ran) == 2
    assert r.outcome == "partial" and r.verification.residual
    assert r.safety_snapshot_id and r.safety_snapshot_id[:12] in r.detail
    assert len(r.op_ids) == 2


def test_partial_outcome_from_pt(store):
    lab = ios_lab(config=BROKEN2, script=["partial"])
    r = restore_ios(lab, good(), store)
    assert r.outcome == "partial" and r.verification.residual and len(lab.ran) == 1


def test_later_chunks_are_guarded_by_the_previous_readback(store):
    lab = ios_lab(config=BROKEN2)
    r = restore_ios(lab, good(), store, chunk=1)
    assert r.outcome == "verified" and len(lab.ran) == 2
    first, second = lab.ran
    assert first.guard.expect == (("config", config_guard(BROKEN2)),)
    assert second.guard.expect == (("config", config_guard(BROKEN2.replace(" shutdown\n", "", 1))),)
    assert first.op_id != second.op_id


def test_without_readback_hash_the_device_is_reread_for_the_next_guard(store):
    lab = ios_lab(config=BROKEN2, readback_config=False)
    r = restore_ios(lab, good(), store, chunk=1)
    assert r.outcome == "verified" and len(lab.ran) == 2 and lab.reads.count("fast") == 3


def test_stale_between_chunks_stops_and_reports_partial(store):
    lab = ios_lab(config=BROKEN2)

    def second_chunk_meddle(lab_, op):
        if len(lab_.ran) == 2:
            st = lab_.devices["R1"]
            lab_.devices["R1"] = replace(st, config_text=st.config_text.replace("hostname R9", "hostname R5"))
    lab.before_run = second_chunk_meddle
    r = restore_ios(lab, good(), store, chunk=1)
    assert r.outcome == "partial" and len(lab.ran) == 2
    assert "hostname R5" in lab.devices["R1"].config_text           # the student's work is kept


def test_unreadable_after_unknown_is_failed_with_safety_snapshot(store):
    lab = ios_lab(script=["unknown-done"])
    lab.fail_reads_after = 1
    r = restore_ios(lab, good(), store)
    assert r.outcome == "failed" and r.verification.status == "unverified"
    assert "may or may not" in r.detail and len(lab.ran) == 1


def test_plan_hash_binds_the_confirmation(store):
    lab = ios_lab()
    preview = restore_ios(lab, good(), store, dry_run=True)
    assert preview.outcome == "planned" and preview.plan_hash and lab.ran == []
    r = restore_ios(lab, good(), store, expected_plan_hash=preview.plan_hash)
    assert r.outcome == "verified"


def test_lab_changed_between_confirm_and_apply_is_refused(store):
    lab = ios_lab()
    preview = restore_ios(lab, good(), store, dry_run=True)
    st = lab.devices["R1"]
    lab.devices["R1"] = replace(st, config_text=st.config_text.replace("hostname R1", "hostname R7"))
    r = restore_ios(lab, good(), store, expected_plan_hash=preview.plan_hash)
    assert r.outcome == "refused-stale" and r.detail == LAB_CHANGED
    assert lab.ran == [] and store.history(ID) == []


def test_imported_needs_confirmation(store):
    lab = ios_lab()
    r = restore_ios(lab, good(origin="imported"), store)
    assert r.outcome == "refused" and "imported" in r.detail and lab.ran == []
    assert restore_ios(lab, good(origin="imported"), store, confirm_imported=True).outcome == "verified"


def test_device_not_in_lab_is_refused_with_rewind_wording(store):
    other = new_snapshot(R1, (), DeviceIdentity("2911", "OTHER", "R1"), source="t")
    lab = ios_lab()
    r = restore_ios(lab, other, store)
    assert r.outcome == "refused" and "rewind" in r.detail and lab.ran == []


def test_dry_run_and_nothing_to_do(store):
    lab = ios_lab(config=R1)
    assert restore_ios(lab, good(), store).outcome == "nothing-to-do"
    assert lab.ran == []


def test_also_lines_are_returned_for_the_caller(store):
    chain = [(7, {"device": "R1", "summary": "hostname changed"}), {"summary": "R1: interface shut"}]
    r = restore_ios(ios_lab(), good(), store, dry_run=True, also_reverts=chain)
    assert r.also == ("This also takes back #7: R1: hostname changed", "This also takes back: R1: interface shut")


def test_secret_commands_never_appear_in_the_plan_hash_input():
    a = plan_hash(commands=[("global", "enable secret 5 $1$abc")])
    b = plan_hash(commands=[("global", "enable secret 5 $1$xyz")])
    assert a != b and len(a) == 16 and a == plan_hash(commands=[("global", "enable secret 5 $1$abc")])


# --- the 0.2 path keeps working, and gains the plan hash ---------------------------------

class Scripted:
    def __init__(self, states):
        self.states, self.reads, self.typed = list(states), 0, []

    def read_state(self):
        from ciscopktrewind.transports import DeviceState
        self.reads += 1
        return DeviceState(ID, self.states[min(self.reads - 1, len(self.states) - 1)], None)

    def apply(self, commands):
        from ciscopktrewind.transports import CommandResult
        self.typed.extend(commands)
        return [CommandResult(c, 0) for _, c in commands]


def test_old_restore_reports_plan_hash_and_honours_it(store):
    preview = restore(Scripted([BROKEN]), good(), store, dry_run=True)
    assert preview.plan_hash
    r = restore(Scripted([BROKEN, BROKEN, R1]), good(), store, expected_plan_hash=preview.plan_hash)
    assert r.outcome == "verified" and r.plan_hash == preview.plan_hash
    dev = Scripted([BROKEN2, BROKEN2, R1])
    with pytest.raises(RestoreRefused, match="changed since you confirmed"):
        restore(dev, good(), store, expected_plan_hash=preview.plan_hash)
    assert dev.typed == []
