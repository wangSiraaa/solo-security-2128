"""Tests for the corridor echo-box trial and permission/inventory layer."""

import pytest

from privacy_desk.corridor import (
    DEFAULT_BOX_CODES,
    GROUP_ALL,
    GROUP_S,
    INDEPENDENT_DOORS,
    SHARED_BOARD,
    STICKER_CARRIER,
    SHELL_CARRIER,
    CorridorDesk,
    EquipmentRoom,
    InventoryError,
    PlacementRequest,
    ScheduleError,
    TrialMap,
    TrialPermissionError,
    default_doorplates,
    make_count_mark,
    run_acceptance_replay,
    run_independent_doors_replay,
    run_shared_board_replay,
)
from privacy_desk.model import Constraint
from privacy_desk.privacy import forced_answers, is_safe, tightest_safe_range


def _assert_checks_true(checks: dict) -> None:
    for key, value in checks.items():
        if isinstance(value, bool):
            assert value is True, f"check {key!r} was {value}"
        elif isinstance(value, dict):
            for nested_key, nested_value in value.items():
                if isinstance(nested_value, bool):
                    assert nested_value is True, f"check {key}.{nested_key!r} was {nested_value}"


def _plates(desk: CorridorDesk) -> dict[str, str]:
    return {binding.household: binding.plate for binding in default_doorplates()}


def _exact_s_mark(desk: CorridorDesk, mark_id: str, *, carrier=STICKER_CARRIER,
                  segment="S", location="S-DOOR-101", box_code=""):
    constraint = Constraint.exact(
        desk.config.group_covers(GROUP_S), desk.true_count(GROUP_S), label="test"
    )
    return make_count_mark(
        mark_id=mark_id,
        carrier=carrier,
        segment=segment,
        location=location,
        group=GROUP_S,
        constraint=constraint,
        config=desk.config,
        plates=_plates(desk),
        box_code=box_code,
    )


# ---------------------------------------------------------------------------
# The two scheduled installation arrangements.
# ---------------------------------------------------------------------------


def test_shared_board_route_meets_s_and_t_grid_rules():
    run = run_shared_board_replay()
    checks = run.data["checks"]
    _assert_checks_true(checks)

    placements = run.data["snapshot"]["placements"]
    assert [(p["box_code"], p["install_cell"], p["remove_cell"]) for p in placements] == [
        ("ECHO-01", 1, 5),
        ("ECHO-02", 1, 5),
    ]
    drills = {d["drill_id"]: d for d in run.data["snapshot"]["drills"]}
    assert drills["DRILL-S-OPEN"]["status"] == "done"
    assert drills["DRILL-S-OPEN"]["project"] == "two_box_comparison"
    assert drills["DRILL-T-CONFIRMED"]["status"] == "rescheduled"
    assert drills["DRILL-T-CONFIRMED"]["rescheduled_to"] == 6
    assert run.data["snapshot"]["board"]["removed_cell"] == 5


def test_independent_door_route_runs_both_classes_with_s_single_box():
    run = run_independent_doors_replay()
    checks = run.data["checks"]
    _assert_checks_true(checks)

    placements = {p["box_code"]: p for p in run.data["snapshot"]["placements"]}
    assert placements["ECHO-01"]["segment"] == "S"
    assert placements["ECHO-01"]["install_cell"] == 1
    assert placements["ECHO-01"]["remove_cell"] == 5
    assert placements["ECHO-02"]["segment"] == "T"
    assert placements["ECHO-02"]["install_cell"] == 4
    assert placements["ECHO-02"]["remove_cell"] == 4

    drills = {d["drill_id"]: d for d in run.data["snapshot"]["drills"]}
    assert drills["DRILL-S-OPEN"]["project"] == "one_box_intro"
    assert drills["DRILL-S-OPEN"]["actual_cell"] == 2
    assert drills["DRILL-T-CONFIRMED"]["project"] == "single_teaching"
    assert drills["DRILL-T-CONFIRMED"]["actual_cell"] == 4
    assert len(run.data["snapshot"]["admissions"]) == 2


def test_acceptance_conflict_revocation_and_redo_sequence():
    run = run_acceptance_replay()
    checks = run.data["checks"]
    _assert_checks_true(checks)

    conflict = run.data["conflict"]
    assert conflict["forced"] == {"丙": 0}
    assert conflict["safe_range"] == {
        "covers": ["甲", "乙"],
        "kind": "range",
        "value": None,
        "lo": 0,
        "hi": 1,
        "label": "group:S段同组外贴",
    }
    revocation = run.data["restored_revocation"]
    assert revocation["placement_blocked"] is True
    assert len(revocation["deficits"]) == 1
    assert revocation["deficits"][0]["box_code"] == "ECHO-01"

    redo = {item["name"]: item for item in run.data["redo_results"]}
    assert redo["SWITCH-T-BOX02"]["segment"] == "T"
    assert redo["SWITCH-T-BOX02"]["box_code"] == "ECHO-02"
    assert redo["CROSS-HISTORY-RANGE-BOX01"]["label"]["kind"] == "range"
    assert redo["T-CROSS-RANGE-BOX02"]["segment"] == "T"
    assert all(item["safe"] and item["forced"] == {} for item in run.data["redo_results"])


# ---------------------------------------------------------------------------
# Privacy semantics and readable shell content.
# ---------------------------------------------------------------------------


def test_cross_group_report_plus_s_exact_forces_bing_but_range_is_safe():
    desk = CorridorDesk()
    desk.add_mailed_exact(GROUP_ALL, 1, receipt_id="MAIL-CROSS-TEST")
    s_exact = Constraint.exact(desk.config.group_covers(GROUP_S), 1)
    all_constraints = desk.session.ledger.constraints_for_week(desk.config.week_id) + [s_exact]
    assert forced_answers(desk.config, all_constraints) == {"丙": 0}

    safe_range = tightest_safe_range(
        desk.config,
        desk.session.ledger.constraints_for_week(desk.config.week_id),
        GROUP_S,
        1,
        min_width=1,
    )
    assert (safe_range.lo, safe_range.hi) == (0, 1)
    assert is_safe(
        desk.config,
        desk.session.ledger.constraints_for_week(desk.config.week_id) + [safe_range],
    )


def test_device_shell_text_is_included_in_trial_map_safety():
    desk = CorridorDesk()
    desk.add_mailed_exact(GROUP_ALL, 1, receipt_id="MAIL-SHELL-CONFLICT")
    safe_sticker = make_count_mark(
        mark_id="MAP-SHELL-SAFE-STICKER",
        carrier=STICKER_CARRIER,
        segment="S",
        location="S-DOOR-101",
        group=GROUP_S,
        constraint=Constraint.range(desk.config.group_covers(GROUP_S), 0, 1),
        config=desk.config,
        plates=_plates(desk),
    )
    unsafe_shell = _exact_s_mark(
        desk, "MAP-SHELL-EXACT-SHELL", carrier=SHELL_CARRIER,
        location="S-DOOR-101/ECHO-01外壳", box_code="ECHO-01",
    )
    trial_map = TrialMap(
        "MAP-SHELL-CONTENT",
        desk.config.week_id,
        (safe_sticker, unsafe_shell),
        (),
        default_doorplates(),
        (),
        ("MAIL-SHELL-CONFLICT",),
    )
    assessment = desk.assess_map(trial_map)
    assert assessment.safe is False
    assert assessment.forced == {"丙": 0}
    with pytest.raises(TrialPermissionError):
        desk.issue_permit(trial_map)


# ---------------------------------------------------------------------------
# Permission, board invariant and inventory trace.
# ---------------------------------------------------------------------------


def test_booking_ticket_id_is_not_a_site_admission():
    desk = CorridorDesk()
    mark = _exact_s_mark(desk, "TICKET-ONLY-STICKER")
    request = PlacementRequest(
        "REQ-TICKET", "ECHO-01", "S", "S-DOOR-101",
        "BK-001", INDEPENDENT_DOORS, 1, 3,
    )
    trial_map = TrialMap(
        "MAP-TICKET", desk.config.week_id, (mark,), (),
        default_doorplates(), (request,), (),
    )
    permit = desk.issue_permit(trial_map, permit_id="PERMIT-TICKET")
    with pytest.raises(TrialPermissionError, match="no signed on-site admission"):
        desk.place_box(
            map_id=trial_map.map_id,
            permit_id=permit.permit_id,
            request_id=request.request_id,
            cell=1,
        )


def test_shared_board_cannot_be_lifted_before_boxes_are_retrieved():
    desk = CorridorDesk()
    request = PlacementRequest(
        "REQ-BOARD-INVARIANT", "ECHO-01", "S", "S-BOARD-MOUNT",
        "ADM-BOARD-INVARIANT", SHARED_BOARD, 1, 5,
    )
    trial_map = TrialMap(
        "MAP-BOARD-INVARIANT", desk.config.week_id, (), (),
        default_doorplates(), (request,), (),
    )
    permit = desk.issue_permit(trial_map, permit_id="PERMIT-BOARD-INVARIANT")
    desk.sign_admission(
        admission_id="ADM-BOARD-INVARIANT", segment="S",
        surface_id="S-BOARD-MOUNT", cell=1, valid_until_cell=5,
    )
    desk.install_board(segment="S", cell=1, admission_id="ADM-BOARD-INVARIANT")
    placement = desk.place_box(
        map_id=trial_map.map_id, permit_id=permit.permit_id,
        request_id=request.request_id, cell=1,
    )

    desk.sign_admission(
        admission_id="ADM-T-BOARD-TRY", segment="T",
        surface_id="T-BOARD-MOUNT", cell=4, valid_until_cell=6,
    )
    with pytest.raises(ScheduleError, match="still at S"):
        desk.install_board(segment="T", cell=4, admission_id="ADM-T-BOARD-TRY")

    with pytest.raises(ScheduleError, match="not been truly retrieved"):
        desk.remove_board(cell=5)

    desk.retrieve_box(placement.placement_id, cell=5)
    board = desk.remove_board(cell=5)
    assert board.removed_cell == 5
    assert [event["kind"] for event in desk.room.trace("ECHO-01")] == [
        "出库", "摆放", "拆回", "入库"
    ]


def test_revoked_admission_yields_one_under_installed_deficit():
    desk = CorridorDesk()
    request = PlacementRequest(
        "REQ-REVOKE-UNIT", "ECHO-02", "T", "T-DOOR-201",
        "ADM-REVOKE-UNIT", INDEPENDENT_DOORS, 4, 4,
    )
    trial_map = TrialMap(
        "MAP-REVOKE-UNIT", desk.config.week_id, (), (),
        default_doorplates(), (request,), (),
    )
    permit = desk.issue_permit(trial_map, permit_id="PERMIT-REVOKE-UNIT")
    desk.sign_admission(
        admission_id="ADM-REVOKE-UNIT", segment="T",
        surface_id="T-DOOR-201", cell=4, valid_until_cell=4,
    )
    desk.revoke_admission("ADM-REVOKE-UNIT", reason="单撤T门面准入", cell=4)
    deficits = desk.deficits_for_map(trial_map, cell=4)
    assert len(deficits) == 1
    assert deficits[0]["under_installed"] is True
    with pytest.raises(TrialPermissionError, match="revoked"):
        desk.place_box(
            map_id=trial_map.map_id, permit_id=permit.permit_id,
            request_id=request.request_id, cell=4,
        )


def test_equipment_room_traces_codes_and_reuses_boxes_for_redo():
    room = EquipmentRoom(box_codes=("BX-9",))
    room.checkout("BX-9", permit_id="P1", cell=1)
    with pytest.raises(InventoryError):
        room.checkout("BX-9", permit_id="P2", cell=2)
    room.mark_installed("BX-9", "PL-1", 1)
    room.mark_removed("BX-9", "PL-1", 5)
    room.check_in("BX-9", 5)
    assert [event["kind"] for event in room.trace("BX-9")] == ["出库", "摆放", "拆回", "入库"]

    # The same code may be checked out again for a supported redo.
    room.checkout("BX-9", permit_id="P3", cell=6)
    assert room.boxes["BX-9"].status == "checked_out"
    with pytest.raises(InventoryError, match="unknown box code"):
        room.trace("NO-SUCH-BOX")


def test_default_inventory_has_two_codes_compatible_with_both_segments():
    desk = CorridorDesk()
    assert tuple(desk.room.boxes) == DEFAULT_BOX_CODES
    for box in desk.room.boxes.values():
        assert box.compatible_segments == ("S", "T")


def test_corridor_cli_demo_runs():
    from privacy_desk.cli import main

    assert main(["corridor-demo"]) == 0
