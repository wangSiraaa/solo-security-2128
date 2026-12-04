"""Corridor echo short-test-box trial desk.

This module extends the privacy publishing desk with the physical trial layer
from the corridor brief:

* real mailed paper history and every formal publication remain the public
  constraints used by :mod:`privacy_desk.privacy`;
* a signed :class:`TrialMap` links that history to segment markers and the
  synthetic doorplates ordinary visitors can read;
* public stickers and the readable text on device shells are both included in
  the safety calculation;
* a separate on-site :class:`SiteAdmission` and the equipment-room inventory
  authorize physical boxes.  An exact count used for a repair/appointment
  ticket is never a substitute for that admission;
* one movable adsorption board and independent door-front mounts are both
  modelled, including the "boxes must really be retrieved before the board is
  lifted" invariant;
* box codes have checkout/installation/removal/return traces.

The privacy rule is the same as the rest of the package: after pooling every
public constraint, every protected household must still have at least two
possible binary answers.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .model import Constraint, PrivacyError, WeekConfig
from .privacy import (
    admissible_assignments,
    all_possible_values,
    forced_answers,
    is_safe,
    tightest_safe_range,
)
from .session import Session

# -- canonical corridor layout ---------------------------------------------

WEEK_ID = "ECHO-W1"
S_SEGMENT = "S"
T_SEGMENT = "T"

SHARED_BOARD = "shared_board"
INDEPENDENT_DOORS = "independent_doors"

STICKER_CARRIER = "路段公共贴签"
SHELL_CARRIER = "设备外壳"

GROUP_S = "S段同组外贴"
GROUP_ALL = "全廊交叉报告"

DEFAULT_BOX_CODES: Tuple[str, ...] = ("ECHO-01", "ECHO-02")

BOX_IN_STOCK = "in_stock"
BOX_CHECKED_OUT = "checked_out"
BOX_INSTALLED = "installed"
BOX_REMOVED = "removed"


class CorridorError(PrivacyError):
    """Base class for corridor trial structural violations."""


class TrialPermissionError(CorridorError):
    """A trial map or on-site admission does not authorize the action."""


class InventoryError(CorridorError):
    """A box code is unavailable or its inventory state is invalid."""


class ScheduleError(CorridorError):
    """A schedule/installation-order constraint is violated."""


def canonical_digest(payload: Mapping[str, Any]) -> str:
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# -- static layout and readable content -------------------------------------


@dataclass(frozen=True)
class DoorplateBinding:
    """Links an internal protected return household to a visible plate."""

    household: str
    plate: str
    segment: str
    owner: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "household": self.household,
            "plate": self.plate,
            "segment": self.segment,
            "owner": self.owner,
        }


@dataclass(frozen=True)
class AttachmentSurface:
    surface_id: str
    segment: str
    kind: str  # "shared_board_mount" | "door_front"
    location: str
    owner: str
    compliant: bool = True
    independent_consent: bool = True
    capacity_boxes: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "surface_id": self.surface_id,
            "segment": self.segment,
            "kind": self.kind,
            "location": self.location,
            "owner": self.owner,
            "compliant": self.compliant,
            "independent_consent": self.independent_consent,
            "capacity_boxes": self.capacity_boxes,
        }


@dataclass(frozen=True)
class ReadableMark:
    """One readable public statement on a sticker, marker, or device shell."""

    mark_id: str
    carrier: str
    segment: str
    location: str
    text: str
    group: str
    constraint: Constraint
    box_code: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mark_id": self.mark_id,
            "carrier": self.carrier,
            "segment": self.segment,
            "location": self.location,
            "text": self.text,
            "group": self.group,
            "box_code": self.box_code,
            "constraint": self.constraint.to_dict(),
        }


@dataclass(frozen=True)
class SegmentMarker:
    """A segment marker points at the readable mark physically posted there."""

    marker_id: str
    segment: str
    mark_id: str
    text: str
    group: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "marker_id": self.marker_id,
            "segment": self.segment,
            "mark_id": self.mark_id,
            "text": self.text,
            "group": self.group,
        }


@dataclass(frozen=True)
class PlacementRequest:
    request_id: str
    box_code: str
    segment: str
    surface_id: str
    admission_id: str
    mode: str
    install_cell: int
    remove_cell: Optional[int] = None
    drill_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "box_code": self.box_code,
            "segment": self.segment,
            "surface_id": self.surface_id,
            "admission_id": self.admission_id,
            "mode": self.mode,
            "install_cell": self.install_cell,
            "remove_cell": self.remove_cell,
            "drill_id": self.drill_id,
        }


@dataclass(frozen=True)
class TrialMap:
    """The signed linkage between public history, labels, plates and placements."""

    map_id: str
    week: str
    marks: Tuple[ReadableMark, ...]
    markers: Tuple[SegmentMarker, ...]
    doorplates: Tuple[DoorplateBinding, ...]
    placements: Tuple[PlacementRequest, ...]
    history_receipt_ids: Tuple[str, ...] = ()

    def mark(self, mark_id: str) -> ReadableMark:
        for mark in self.marks:
            if mark.mark_id == mark_id:
                return mark
        raise CorridorError(f"unknown readable mark {mark_id!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "map_id": self.map_id,
            "week": self.week,
            "marks": [m.to_dict() for m in self.marks],
            "markers": [m.to_dict() for m in self.markers],
            "doorplates": [d.to_dict() for d in self.doorplates],
            "placements": [p.to_dict() for p in self.placements],
            "history_receipt_ids": list(self.history_receipt_ids),
        }


@dataclass
class SafetyAssessment:
    safe: bool
    admissible_count: int
    forced: Dict[str, int]
    possible: Dict[str, List[int]]
    constraints: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "admissible_count": self.admissible_count,
            "forced": dict(self.forced),
            "possible": {k: list(v) for k, v in self.possible.items()},
            "constraints": list(self.constraints),
        }


@dataclass
class TrialPermit:
    permit_id: str
    map_id: str
    week: str
    signature: str
    issued_cell: int = 0
    status: str = "valid"  # valid | invalid
    reason: str = ""
    assessment: Optional[SafetyAssessment] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "permit_id": self.permit_id,
            "map_id": self.map_id,
            "week": self.week,
            "signature": self.signature,
            "issued_cell": self.issued_cell,
            "status": self.status,
            "reason": self.reason,
            "assessment": self.assessment.to_dict() if self.assessment else None,
        }


@dataclass
class SiteAdmission:
    admission_id: str
    segment: str
    scope: str  # surface id
    owner: str
    granted_cell: int
    valid_from_cell: int
    valid_until_cell: int
    signature: str
    revoked: bool = False
    revocation_reason: str = ""
    revoked_cell: Optional[int] = None

    def active_at(self, cell: int) -> bool:
        return (
            not self.revoked
            and self.valid_from_cell <= cell <= self.valid_until_cell
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "admission_id": self.admission_id,
            "segment": self.segment,
            "scope": self.scope,
            "owner": self.owner,
            "granted_cell": self.granted_cell,
            "valid_from_cell": self.valid_from_cell,
            "valid_until_cell": self.valid_until_cell,
            "signature": self.signature,
            "revoked": self.revoked,
            "revocation_reason": self.revocation_reason,
            "revoked_cell": self.revoked_cell,
        }


@dataclass
class BoxState:
    code: str
    compatible_segments: Tuple[str, ...] = (S_SEGMENT, T_SEGMENT)
    status: str = BOX_IN_STOCK
    current_placement_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "compatible_segments": list(self.compatible_segments),
            "status": self.status,
            "current_placement_id": self.current_placement_id,
        }


class EquipmentRoom:
    """Holds box stock and the by-code outbound/removal trace."""

    def __init__(
        self,
        box_codes: Sequence[str] = DEFAULT_BOX_CODES,
        compatible_segments: Sequence[str] = (S_SEGMENT, T_SEGMENT),
    ) -> None:
        self.boxes: Dict[str, BoxState] = {
            code: BoxState(code=code, compatible_segments=tuple(compatible_segments))
            for code in box_codes
        }
        self.events: List[Dict[str, Any]] = []
        self._event_seq = 0

    def _log(self, kind: str, box_code: str, cell: Optional[int], **detail: Any) -> Dict[str, Any]:
        self._event_seq += 1
        event = {
            "event_id": f"BOX-EV-{self._event_seq:04d}",
            "kind": kind,
            "box_code": box_code,
            "cell": cell,
            **detail,
        }
        self.events.append(event)
        return event

    def checkout(self, code: str, *, permit_id: str, cell: int, **detail: Any) -> Dict[str, Any]:
        box = self.boxes.get(code)
        if box is None:
            raise InventoryError(f"unknown box code {code!r}")
        if box.status != BOX_IN_STOCK:
            raise InventoryError(
                f"box {code!r} is {box.status!r}; only in-stock boxes may be checked out"
            )
        box.status = BOX_CHECKED_OUT
        return self._log(
            "出库", code, cell, permit_id=permit_id, actor="器材室", **detail
        )

    def mark_installed(self, code: str, placement_id: str, cell: int) -> Dict[str, Any]:
        box = self.boxes[code]
        box.status = BOX_INSTALLED
        box.current_placement_id = placement_id
        return self._log("摆放", code, cell, placement_id=placement_id)

    def mark_removed(self, code: str, placement_id: str, cell: int) -> Dict[str, Any]:
        box = self.boxes[code]
        if box.current_placement_id != placement_id:
            raise InventoryError(
                f"box {code!r} is not attached to placement {placement_id!r}"
            )
        box.status = BOX_REMOVED
        box.current_placement_id = None
        return self._log("拆回", code, cell, placement_id=placement_id)

    def check_in(self, code: str, cell: int) -> Dict[str, Any]:
        box = self.boxes[code]
        if box.status != BOX_REMOVED:
            raise InventoryError(f"box {code!r} cannot be returned from {box.status!r}")
        box.status = BOX_IN_STOCK
        return self._log("入库", code, cell, actor="器材室")

    def trace(self, code: str) -> List[Dict[str, Any]]:
        if code not in self.boxes:
            raise InventoryError(f"unknown box code {code!r}")
        return [dict(event) for event in self.events if event["box_code"] == code]

    def snapshot(self) -> Dict[str, Any]:
        return {
            "boxes": {code: box.to_dict() for code, box in self.boxes.items()},
            "events": [dict(event) for event in self.events],
        }


@dataclass
class MovableBoard:
    code: str = "ADS-MAG-BOARD-01"
    location_segment: Optional[str] = "STORE"
    surface_id: Optional[str] = None
    installed_cell: Optional[int] = None
    removed_cell: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "location_segment": self.location_segment,
            "surface_id": self.surface_id,
            "installed_cell": self.installed_cell,
            "removed_cell": self.removed_cell,
        }


@dataclass
class Placement:
    placement_id: str
    request_id: str
    box_code: str
    permit_id: str
    admission_id: str
    segment: str
    surface_id: str
    mode: str
    install_cell: int
    remove_cell: Optional[int] = None
    status: str = "installed"
    mark_ids: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "placement_id": self.placement_id,
            "request_id": self.request_id,
            "box_code": self.box_code,
            "permit_id": self.permit_id,
            "admission_id": self.admission_id,
            "segment": self.segment,
            "surface_id": self.surface_id,
            "mode": self.mode,
            "install_cell": self.install_cell,
            "remove_cell": self.remove_cell,
            "status": self.status,
            "mark_ids": list(self.mark_ids),
        }


@dataclass
class DrillSession:
    drill_id: str
    segment: str
    cell: int
    title: str
    project: str = ""
    box_codes: Tuple[str, ...] = ()
    placement_ids: Tuple[str, ...] = ()
    status: str = "scheduled"  # scheduled | done | rescheduled
    actual_cell: Optional[int] = None
    rescheduled_to: Optional[int] = None
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "drill_id": self.drill_id,
            "segment": self.segment,
            "cell": self.cell,
            "title": self.title,
            "project": self.project,
            "box_codes": list(self.box_codes),
            "placement_ids": list(self.placement_ids),
            "status": self.status,
            "actual_cell": self.actual_cell,
            "rescheduled_to": self.rescheduled_to,
            "reason": self.reason,
        }


@dataclass
class CorridorRun:
    name: str
    lines: List[str] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)

    def add(self, line: str = "") -> None:
        self.lines.append(line)

    def render(self) -> str:
        return "\n".join(self.lines)


# -- canonical builders -----------------------------------------------------


def standard_config(week_id: str = WEEK_ID) -> WeekConfig:
    """The same 甲/乙/丙 composition used by the privacy desk examples."""
    return WeekConfig(
        week_id=week_id,
        households=("甲", "乙", "丙"),
        groups={
            GROUP_S: ("甲", "乙"),
            GROUP_ALL: ("甲", "乙", "丙"),
        },
        protected=("甲", "乙", "丙"),
    )


def standard_answers() -> Dict[str, int]:
    # Private truth: one complaint among the S-group plates, none at T plate.
    return {"甲": 1, "乙": 0, "丙": 0}


def standard_session(week_id: str = WEEK_ID) -> Session:
    return Session.from_raw(standard_config(week_id), standard_answers())


def default_doorplates() -> Tuple[DoorplateBinding, ...]:
    return (
        DoorplateBinding("甲", "DP-S-101", S_SEGMENT, "甲户"),
        DoorplateBinding("乙", "DP-S-102", S_SEGMENT, "乙户"),
        DoorplateBinding("丙", "DP-T-201", T_SEGMENT, "丙户"),
    )


def default_surfaces() -> Dict[str, AttachmentSurface]:
    return {
        f"{S_SEGMENT}-BOARD-MOUNT": AttachmentSurface(
            f"{S_SEGMENT}-BOARD-MOUNT",
            S_SEGMENT,
            "shared_board_mount",
            "S段合规公板附着面",
            "合作社公板管理",
            capacity_boxes=2,
        ),
        f"{T_SEGMENT}-BOARD-MOUNT": AttachmentSurface(
            f"{T_SEGMENT}-BOARD-MOUNT",
            T_SEGMENT,
            "shared_board_mount",
            "T段合规公板附着面",
            "合作社公板管理",
            capacity_boxes=2,
        ),
        "S-DOOR-101": AttachmentSurface(
            "S-DOOR-101",
            S_SEGMENT,
            "door_front",
            "DP-S-101 甲门门面",
            "甲户",
            capacity_boxes=1,
        ),
        "S-DOOR-102": AttachmentSurface(
            "S-DOOR-102",
            S_SEGMENT,
            "door_front",
            "DP-S-102 乙门门面",
            "乙户",
            capacity_boxes=1,
        ),
        "T-DOOR-201": AttachmentSurface(
            "T-DOOR-201",
            T_SEGMENT,
            "door_front",
            "DP-T-201 丙门门面",
            "丙户",
            capacity_boxes=1,
        ),
    }


def default_surface_for(segment: str, mode: str) -> str:
    if mode == SHARED_BOARD:
        return f"{segment}-BOARD-MOUNT"
    if segment == S_SEGMENT:
        return "S-DOOR-101"
    if segment == T_SEGMENT:
        return "T-DOOR-201"
    raise CorridorError(f"unknown segment {segment!r}")


def plate_display(config: WeekConfig, group: str, plates: Mapping[str, str]) -> str:
    return "、".join(plates.get(household, household) for household in config.group_covers(group))


def count_text(constraint: Constraint) -> str:
    if constraint.kind == "exact":
        return f"本周回条合计={constraint.value}（确数）"
    return f"本周回条合计={constraint.lo}–{constraint.hi}（如实区间）"


def make_count_mark(
    *,
    mark_id: str,
    carrier: str,
    segment: str,
    location: str,
    group: str,
    constraint: Constraint,
    config: WeekConfig,
    plates: Mapping[str, str],
    box_code: str = "",
) -> ReadableMark:
    scope = plate_display(config, group, plates)
    text = (
        f"走廊回声短测演练｜{group}｜合成门牌 {scope}｜"
        f"{count_text(constraint)}"
    )
    if box_code:
        text += f"｜盒号 {box_code}"
    return ReadableMark(
        mark_id=mark_id,
        carrier=carrier,
        segment=segment,
        location=location,
        text=text,
        group=group,
        constraint=constraint,
        box_code=box_code,
    )


# -- orchestration desk -----------------------------------------------------


class CorridorDesk:
    """Stateful coordinator for maps, permits, admissions, boxes and drills."""

    def __init__(
        self,
        session: Optional[Session] = None,
        *,
        room: Optional[EquipmentRoom] = None,
        surfaces: Optional[Mapping[str, AttachmentSurface]] = None,
    ) -> None:
        self.session = session or standard_session()
        self.room = room or EquipmentRoom()
        self.surfaces: Dict[str, AttachmentSurface] = dict(surfaces or default_surfaces())
        self.admissions: Dict[str, SiteAdmission] = {}
        self.maps: Dict[str, TrialMap] = {}
        self.permits: Dict[str, TrialPermit] = {}
        self.placements: List[Placement] = []
        self.drills: List[DrillSession] = []
        self.board = MovableBoard()
        self.events: List[Dict[str, Any]] = []
        self.audit: List[Dict[str, Any]] = []
        self._seq = 0

    # -- identifiers and history ----------------------------------------
    def next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:04d}"

    @property
    def config(self) -> WeekConfig:
        return self.session.config

    def public_history(self, week: Optional[str] = None) -> List[Any]:
        return self.session.week_receipts(week or self.config.week_id)

    def history_ids(self, week: Optional[str] = None) -> List[str]:
        return [receipt.receipt_id for receipt in self.public_history(week)]

    def true_count(self, group: str) -> int:
        return sum(int(self.session.answers[h]) for h in self.config.group_covers(group))

    def add_mailed_exact(
        self,
        group: str,
        value: Optional[int] = None,
        *,
        receipt_id: Optional[str] = None,
        week: Optional[str] = None,
    ) -> Any:
        week = week or self.config.week_id
        covers = self.config.group_covers(group)
        if value is None:
            value = self.true_count(group)
        return self.session.ledger.record(
            week=week,
            group=group,
            constraint=Constraint.exact(covers, value, label=f"mailed:{group}"),
            origin="mailed",
            requested_exact=True,
            requester="真实已寄纸报",
            receipt_id=receipt_id or f"{week}-mailed-{group}-{len(self.public_history(week)) + 1:03d}",
        )

    def add_audit(self, record: Mapping[str, Any]) -> None:
        self.audit.append(dict(record))
        self.session.ledger.note_audit(dict(record))

    def log_event(self, kind: str, cell: Optional[int], **detail: Any) -> Dict[str, Any]:
        self._seq += 1
        event = {"event_id": f"COR-EV-{self._seq:04d}", "kind": kind, "cell": cell, **detail}
        self.events.append(event)
        return event

    # -- map validation and privacy signature ----------------------------
    def register_map(self, trial_map: TrialMap) -> TrialMap:
        self.validate_map(trial_map)
        self.maps[trial_map.map_id] = trial_map
        return trial_map

    def validate_map(self, trial_map: TrialMap) -> bool:
        cfg = self.config
        if trial_map.week != cfg.week_id:
            raise CorridorError(
                f"map week {trial_map.week!r} does not match desk week {cfg.week_id!r}"
            )
        for receipt_id in trial_map.history_receipt_ids:
            self.session.ledger.get(receipt_id)

        for binding in trial_map.doorplates:
            if binding.household not in cfg.households:
                raise CorridorError(f"doorplate links unknown household {binding.household!r}")
            if binding.segment not in (S_SEGMENT, T_SEGMENT):
                raise CorridorError(f"unknown segment {binding.segment!r}")

        seen_marks: set[str] = set()
        for mark in trial_map.marks:
            if mark.mark_id in seen_marks:
                raise CorridorError(f"duplicate readable mark {mark.mark_id!r}")
            seen_marks.add(mark.mark_id)
            if mark.carrier not in (STICKER_CARRIER, SHELL_CARRIER):
                raise CorridorError(f"unknown readable carrier {mark.carrier!r}")
            if mark.group not in cfg.groups:
                raise CorridorError(f"unknown label group {mark.group!r}")
            if mark.constraint.covers != cfg.group_covers(mark.group):
                raise CorridorError(
                    f"mark {mark.mark_id!r} covers {mark.constraint.covers}, "
                    f"but group {mark.group!r} is {cfg.group_covers(mark.group)}"
                )

        for marker in trial_map.markers:
            mark = trial_map.mark(marker.mark_id)
            if mark.group != marker.group or mark.segment != marker.segment:
                raise CorridorError(f"segment marker {marker.marker_id!r} does not match its mark")

        for request in trial_map.placements:
            surface = self.surfaces.get(request.surface_id)
            if surface is None:
                raise CorridorError(f"unknown attachment surface {request.surface_id!r}")
            if surface.segment != request.segment:
                raise CorridorError(
                    f"placement {request.request_id!r} segment {request.segment!r} "
                    f"does not match surface segment {surface.segment!r}"
                )
            if request.mode == SHARED_BOARD and surface.kind != "shared_board_mount":
                raise CorridorError(f"shared-board request uses non-board surface {surface.surface_id!r}")
            if request.mode == INDEPENDENT_DOORS and surface.kind != "door_front":
                raise CorridorError(f"independent-door request uses non-door surface {surface.surface_id!r}")
            if request.box_code not in self.room.boxes:
                raise InventoryError(f"map references unknown box {request.box_code!r}")
            if not request.admission_id:
                raise TrialPermissionError(f"placement {request.request_id!r} lacks admission id")
        return True

    def _public_constraints_for_map(self, trial_map: TrialMap) -> List[Constraint]:
        constraints = list(self.session.ledger.constraints_for_week(trial_map.week))
        seen: set[Tuple[Any, ...]] = set()
        merged: List[Constraint] = []
        for constraint in constraints + [mark.constraint for mark in trial_map.marks]:
            key = (
                constraint.covers,
                constraint.kind,
                constraint.value,
                constraint.lo,
                constraint.hi,
            )
            if key not in seen:
                seen.add(key)
                merged.append(constraint)
        return merged

    def assess_map(self, trial_map: TrialMap) -> SafetyAssessment:
        constraints = self._public_constraints_for_map(trial_map)
        cfg = self.config
        admissible = admissible_assignments(cfg, constraints)
        safe = is_safe(cfg, constraints, cfg.protected)
        forced = forced_answers(cfg, constraints, cfg.protected)
        possible_sets = all_possible_values(cfg, constraints)
        return SafetyAssessment(
            safe=safe,
            admissible_count=len(admissible),
            forced=forced,
            possible={h: sorted(values) for h, values in possible_sets.items()},
            constraints=[c.to_dict() for c in constraints],
        )

    def _sign_map(self, trial_map: TrialMap, assessment: SafetyAssessment) -> str:
        return canonical_digest(
            {
                "map": trial_map.to_dict(),
                "safety": {"safe": assessment.safe, "forced": assessment.forced},
            }
        )

    def issue_permit(
        self,
        trial_map: TrialMap,
        *,
        permit_id: Optional[str] = None,
        issued_cell: int = 0,
    ) -> TrialPermit:
        if trial_map.map_id not in self.maps:
            self.register_map(trial_map)
        assessment = self.assess_map(trial_map)
        if not assessment.safe:
            raise TrialPermissionError(
                "refusing to sign trial map: a protected return is uniquely determined "
                f"by public readable content: {assessment.forced}"
            )
        permit = TrialPermit(
            permit_id=permit_id or self.next_id("PERMIT"),
            map_id=trial_map.map_id,
            week=trial_map.week,
            signature=self._sign_map(trial_map, assessment),
            issued_cell=issued_cell,
            assessment=assessment,
        )
        self.permits[permit.permit_id] = permit
        self.log_event(
            "试用图签发",
            issued_cell,
            permit_id=permit.permit_id,
            map_id=trial_map.map_id,
            signature=permit.signature,
        )
        return permit

    def revalidate_permit(self, permit: TrialPermit) -> SafetyAssessment:
        trial_map = self.maps[permit.map_id]
        assessment = self.assess_map(trial_map)
        permit.assessment = assessment
        if not assessment.safe:
            permit.status = "invalid"
            permit.reason = f"later public history uniquely determines {assessment.forced}"
            self.add_audit(
                {
                    "week": permit.week,
                    "finding": "trial_permit_invalid",
                    "permit_id": permit.permit_id,
                    "map_id": permit.map_id,
                    "derived": dict(assessment.forced),
                    "detail": "新增公开历史后，原试用图不再满足每户至少两种回条可能",
                }
            )
            raise TrialPermissionError(
                f"permit {permit.permit_id!r} can no longer be used: {permit.reason}"
            )
        permit.status = "valid"
        permit.reason = ""
        return assessment

    # -- admissions ------------------------------------------------------
    def sign_admission(
        self,
        *,
        admission_id: str,
        segment: str,
        surface_id: Optional[str] = None,
        cell: int,
        valid_until_cell: Optional[int] = None,
        owner: Optional[str] = None,
    ) -> SiteAdmission:
        if admission_id in self.admissions:
            raise CorridorError(f"duplicate admission {admission_id!r}")
        if surface_id is None:
            surface_id = f"{segment}-BOARD-MOUNT"
        surface = self.surfaces.get(surface_id)
        if surface is None:
            raise CorridorError(f"unknown surface {surface_id!r}")
        if surface.segment != segment:
            raise CorridorError("admission segment does not match surface segment")
        if not surface.compliant:
            raise TrialPermissionError(f"surface {surface_id!r} is not a compliant attachment face")
        valid_until = cell if valid_until_cell is None else valid_until_cell
        if valid_until < cell:
            raise ScheduleError("admission validity ends before its granted cell")
        signature = canonical_digest(
            {
                "admission_id": admission_id,
                "segment": segment,
                "scope": surface_id,
                "owner": owner or surface.owner,
                "granted_cell": cell,
                "valid_from": cell,
                "valid_until": valid_until,
            }
        )
        admission = SiteAdmission(
            admission_id=admission_id,
            segment=segment,
            scope=surface_id,
            owner=owner or surface.owner,
            granted_cell=cell,
            valid_from_cell=cell,
            valid_until_cell=valid_until,
            signature=signature,
        )
        self.admissions[admission_id] = admission
        self.log_event(
            "准入签收",
            cell,
            admission_id=admission_id,
            segment=segment,
            surface_id=surface_id,
            owner=admission.owner,
            signature=signature,
        )
        return admission

    def revoke_admission(
        self, admission_id: str, *, reason: str, cell: int
    ) -> SiteAdmission:
        admission = self.admissions.get(admission_id)
        if admission is None:
            raise CorridorError(f"unknown admission {admission_id!r}")
        admission.revoked = True
        admission.revocation_reason = reason
        admission.revoked_cell = cell
        self.log_event(
            "准入撤销",
            cell,
            admission_id=admission_id,
            reason=reason,
        )
        self.add_audit(
            {
                "finding": "admission_revoked",
                "admission_id": admission_id,
                "reason": reason,
                "cell": cell,
            }
        )
        return admission

    def _active_admission(
        self, admission_id: str, cell: int, *, segment: str, scope: str
    ) -> SiteAdmission:
        admission = self.admissions.get(admission_id)
        if admission is None:
            raise TrialPermissionError(f"no signed on-site admission {admission_id!r}")
        if admission.revoked:
            raise TrialPermissionError(
                f"admission {admission_id!r} was revoked: {admission.revocation_reason}"
            )
        if not admission.active_at(cell):
            raise TrialPermissionError(
                f"admission {admission_id!r} is not valid at grid cell {cell}"
            )
        if admission.segment != segment or admission.scope != scope:
            raise TrialPermissionError(
                f"admission {admission_id!r} does not cover {segment}/{scope}"
            )
        return admission

    # -- public posting --------------------------------------------------
    def publish_mark(self, mark_id: str) -> Any:
        # Find the mark through any registered map that contains it.
        mark: Optional[ReadableMark] = None
        for trial_map in self.maps.values():
            try:
                mark = trial_map.mark(mark_id)
                break
            except CorridorError:
                continue
        if mark is None:
            raise CorridorError(f"unknown readable mark {mark_id!r}")
        try:
            existing = self.session.ledger.get(mark_id)
            return existing
        except PrivacyError:
            pass
        return self.session.ledger.record(
            receipt_id=mark.mark_id,
            week=self.config.week_id,
            group=mark.group,
            constraint=mark.constraint,
            origin="published",
            requested_exact=mark.constraint.is_exact(),
            requester=f"保护员/{mark.carrier}",
        )

    def publish_marks(self, mark_ids: Sequence[str]) -> List[Any]:
        return [self.publish_mark(mark_id) for mark_id in mark_ids]

    def publish_all_marks(self, trial_map: TrialMap) -> List[Any]:
        return self.publish_marks([mark.mark_id for mark in trial_map.marks])

    # -- board and box placement ----------------------------------------
    def install_board(
        self, *, segment: str, cell: int, admission_id: str
    ) -> MovableBoard:
        surface_id = f"{segment}-BOARD-MOUNT"
        self._active_admission(admission_id, cell, segment=segment, scope=surface_id)
        if self.board.location_segment not in (None, "STORE") and self.board.location_segment != segment:
            raise ScheduleError(
                f"board is still at {self.board.location_segment}; retrieve its boxes and "
                "remove the board before moving it"
            )
        self.board.location_segment = segment
        self.board.surface_id = surface_id
        self.board.installed_cell = cell
        self.board.removed_cell = None
        self.log_event(
            "吸附板装上",
            cell,
            board_code=self.board.code,
            segment=segment,
            surface_id=surface_id,
            admission_id=admission_id,
        )
        return self.board

    def remove_board(self, *, cell: int) -> MovableBoard:
        if self.board.location_segment in (None, "STORE"):
            raise ScheduleError("board is not installed at a segment")
        active_boxes = [
            placement
            for placement in self.placements
            if placement.mode == SHARED_BOARD
            and placement.status == "installed"
            and placement.segment == self.board.location_segment
        ]
        if active_boxes:
            codes = ", ".join(p.box_code for p in active_boxes)
            raise ScheduleError(
                f"cannot lift board: box(es) {codes} have not been truly retrieved"
            )
        segment = self.board.location_segment
        self.board.removed_cell = cell
        self.board.location_segment = "STORE"
        self.board.surface_id = None
        self.log_event("吸附板揭回", cell, board_code=self.board.code, segment=segment)
        return self.board

    def place_box(
        self,
        *,
        map_id: str,
        permit_id: str,
        request_id: Optional[str] = None,
        cell: Optional[int] = None,
    ) -> Placement:
        trial_map = self.maps[map_id]
        permit = self.permits[permit_id]
        self.revalidate_permit(permit)
        request = next(
            (r for r in trial_map.placements if r.request_id == request_id),
            trial_map.placements[0],
        ) if request_id is not None else trial_map.placements[0]
        if request is None:
            raise CorridorError("trial map has no placement request")
        actual_cell = request.install_cell if cell is None else cell
        admission = self._active_admission(
            request.admission_id,
            actual_cell,
            segment=request.segment,
            scope=request.surface_id,
        )
        surface = self.surfaces[request.surface_id]
        if request.mode == SHARED_BOARD:
            if (
                self.board.location_segment != request.segment
                or self.board.surface_id != request.surface_id
            ):
                raise TrialPermissionError(
                    "shared board is not installed at the requested segment surface"
                )
        box = self.room.boxes.get(request.box_code)
        if box is None:
            raise InventoryError(f"unknown box code {request.box_code!r}")
        if request.segment not in box.compatible_segments:
            raise InventoryError(
                f"box {request.box_code!r} is not approved for segment {request.segment!r}"
            )
        if any(p.box_code == request.box_code and p.status == "installed" for p in self.placements):
            raise InventoryError(f"box {request.box_code!r} is already installed elsewhere")
        active_on_surface = sum(
            p.status == "installed" and p.surface_id == request.surface_id
            for p in self.placements
        )
        if active_on_surface >= surface.capacity_boxes:
            raise InventoryError(
                f"surface {request.surface_id!r} capacity {surface.capacity_boxes} reached"
            )

        placement_id = self.next_id("PL")
        self.room.checkout(
            request.box_code,
            permit_id=permit.permit_id,
            cell=actual_cell,
            map_id=trial_map.map_id,
            request_id=request.request_id,
        )
        self.room.mark_installed(request.box_code, placement_id, actual_cell)
        mark_ids = tuple(
            mark.mark_id
            for mark in trial_map.marks
            if not mark.box_code or mark.box_code == request.box_code
        )
        placement = Placement(
            placement_id=placement_id,
            request_id=request.request_id,
            box_code=request.box_code,
            permit_id=permit.permit_id,
            admission_id=admission.admission_id,
            segment=request.segment,
            surface_id=request.surface_id,
            mode=request.mode,
            install_cell=actual_cell,
            mark_ids=mark_ids,
        )
        self.placements.append(placement)
        self.log_event(
            "短测盒摆放",
            actual_cell,
            placement_id=placement_id,
            box_code=request.box_code,
            segment=request.segment,
            surface_id=request.surface_id,
            admission_id=admission.admission_id,
            permit_id=permit.permit_id,
        )
        return placement

    def retrieve_box(
        self, placement_id: str, *, cell: int, return_to_room: bool = True
    ) -> Placement:
        placement = next((p for p in self.placements if p.placement_id == placement_id), None)
        if placement is None:
            raise CorridorError(f"unknown placement {placement_id!r}")
        if placement.status != "installed":
            raise ScheduleError(f"placement {placement_id!r} is already removed")
        placement.status = "removed"
        placement.remove_cell = cell
        self.room.mark_removed(placement.box_code, placement.placement_id, cell)
        if return_to_room:
            self.room.check_in(placement.box_code, cell)
        self.log_event(
            "短测盒拆回",
            cell,
            placement_id=placement_id,
            box_code=placement.box_code,
            segment=placement.segment,
        )
        return placement

    # -- drills ----------------------------------------------------------
    def schedule_drill(
        self,
        *,
        drill_id: str,
        segment: str,
        cell: int,
        title: str,
        project: str = "",
        box_codes: Sequence[str] = (),
        placement_ids: Sequence[str] = (),
    ) -> DrillSession:
        if any(d.drill_id == drill_id for d in self.drills):
            raise CorridorError(f"duplicate drill {drill_id!r}")
        drill = DrillSession(
            drill_id=drill_id,
            segment=segment,
            cell=cell,
            title=title,
            project=project,
            box_codes=tuple(box_codes),
            placement_ids=tuple(placement_ids),
        )
        self.drills.append(drill)
        return drill

    def complete_drill(
        self, drill_id: str, *, cell: Optional[int] = None, project: Optional[str] = None
    ) -> DrillSession:
        drill = next((d for d in self.drills if d.drill_id == drill_id), None)
        if drill is None:
            raise CorridorError(f"unknown drill {drill_id!r}")
        actual_cell = drill.cell if cell is None else cell
        for placement_id in drill.placement_ids:
            placement = next((p for p in self.placements if p.placement_id == placement_id), None)
            if placement is None:
                raise ScheduleError(f"drill {drill_id!r} references unknown placement {placement_id!r}")
            if placement.status != "installed":
                raise ScheduleError(
                    f"drill {drill_id!r} cannot run after {placement_id!r} was removed"
                )
            if placement.install_cell > actual_cell:
                raise ScheduleError("drill runs before its box was installed")
        drill.status = "done"
        drill.actual_cell = actual_cell
        if project is not None:
            drill.project = project
        self.log_event(
            "演练实际完成",
            actual_cell,
            drill_id=drill.drill_id,
            project=drill.project,
            box_codes=list(drill.box_codes),
        )
        return drill

    def reschedule_drill(self, drill_id: str, *, new_cell: int, reason: str) -> DrillSession:
        drill = next((d for d in self.drills if d.drill_id == drill_id), None)
        if drill is None:
            raise CorridorError(f"unknown drill {drill_id!r}")
        drill.status = "rescheduled"
        drill.rescheduled_to = new_cell
        drill.reason = reason
        self.log_event("教课改期", drill.cell, drill_id=drill_id, new_cell=new_cell, reason=reason)
        return drill

    def get_drill(self, drill_id: str) -> DrillSession:
        return next(d for d in self.drills if d.drill_id == drill_id)

    # -- deficit and snapshots ------------------------------------------
    def deficits_for_map(self, trial_map: TrialMap, *, cell: int) -> List[Dict[str, Any]]:
        deficits: List[Dict[str, Any]] = []
        for request in trial_map.placements:
            reasons: List[str] = []
            admission = self.admissions.get(request.admission_id)
            if admission is None:
                reasons.append("缺少本次准入签收")
            elif admission.revoked:
                reasons.append(f"准入已单撤：{admission.revocation_reason}")
            elif not admission.active_at(cell):
                reasons.append(f"准入在第{cell}格无效")
            active = [
                p
                for p in self.placements
                if p.request_id == request.request_id
                and p.status == "installed"
                and p.install_cell <= cell
                and (p.remove_cell is None or p.remove_cell >= cell)
            ]
            if not active:
                reasons.append("许可图要求的实体盒未处于有效摆放")
            if reasons:
                deficits.append(
                    {
                        "request_id": request.request_id,
                        "box_code": request.box_code,
                        "segment": request.segment,
                        "surface_id": request.surface_id,
                        "cell": cell,
                        "reasons": reasons,
                        "under_installed": True,
                    }
                )
        return deficits

    def snapshot(self) -> Dict[str, Any]:
        return {
            "week": self.config.week_id,
            "public_history": [r.to_dict() for r in self.public_history()],
            "admissions": {k: v.to_dict() for k, v in self.admissions.items()},
            "maps": {k: v.to_dict() for k, v in self.maps.items()},
            "permits": {k: v.to_dict() for k, v in self.permits.items()},
            "placements": [p.to_dict() for p in self.placements],
            "drills": [d.to_dict() for d in self.drills],
            "board": self.board.to_dict(),
            "equipment_room": self.room.snapshot(),
            "corridor_events": list(self.events),
            "audit": list(self.audit),
        }


# -- deterministic narrative replays ----------------------------------------


def _plates() -> Dict[str, str]:
    return {binding.household: binding.plate for binding in default_doorplates()}


def _s_exact_constraint(desk: CorridorDesk) -> Constraint:
    return Constraint.exact(
        desk.config.group_covers(GROUP_S),
        desk.true_count(GROUP_S),
        label=f"corridor:{GROUP_S}",
    )


def run_shared_board_replay() -> CorridorRun:
    """Option A: one movable board carries both boxes at S before cell 3."""
    desk = CorridorDesk()
    plates = _plates()
    run = CorridorRun(name="corridor/schedule-shared-board")
    run.add("=== 共板方案：S段第3格前一次两盒对比；板留到第5格；T第4格改期 ===")

    constraint = _s_exact_constraint(desk)
    run.add(f"公共贴签内容（安全确数）：{count_text(constraint)}；覆盖门牌 {plate_display(desk.config, GROUP_S, plates)}")

    marks = (
        make_count_mark(
            mark_id="SHARED-S-STICKER",
            carrier=STICKER_CARRIER,
            segment=S_SEGMENT,
            location="S段可移吸附板",
            group=GROUP_S,
            constraint=constraint,
            config=desk.config,
            plates=plates,
        ),
        make_count_mark(
            mark_id="SHARED-S-SHELL-01",
            carrier=SHELL_CARRIER,
            segment=S_SEGMENT,
            location="S段吸附板/ECHO-01外壳",
            group=GROUP_S,
            constraint=constraint,
            config=desk.config,
            plates=plates,
            box_code="ECHO-01",
        ),
        make_count_mark(
            mark_id="SHARED-S-SHELL-02",
            carrier=SHELL_CARRIER,
            segment=S_SEGMENT,
            location="S段吸附板/ECHO-02外壳",
            group=GROUP_S,
            constraint=constraint,
            config=desk.config,
            plates=plates,
            box_code="ECHO-02",
        ),
    )
    markers = (
        SegmentMarker("SHARED-S-MARKER", S_SEGMENT, "SHARED-S-STICKER", marks[0].text, GROUP_S),
    )
    admission_id = "ADM-S-SHARED-BOARD"
    requests = (
        PlacementRequest(
            "REQ-S-SHARED-01", "ECHO-01", S_SEGMENT, f"{S_SEGMENT}-BOARD-MOUNT",
            admission_id, SHARED_BOARD, 1, 5, "DRILL-S-OPEN",
        ),
        PlacementRequest(
            "REQ-S-SHARED-02", "ECHO-02", S_SEGMENT, f"{S_SEGMENT}-BOARD-MOUNT",
            admission_id, SHARED_BOARD, 1, 5, "DRILL-S-OPEN",
        ),
    )
    trial_map = TrialMap(
        "MAP-SHARED-S", WEEK_ID, marks, markers, default_doorplates(), requests, ()
    )
    desk.register_map(trial_map)
    permit = desk.issue_permit(trial_map, permit_id="PERMIT-SHARED-S", issued_cell=1)
    desk.publish_all_marks(trial_map)
    desk.sign_admission(
        admission_id=admission_id, segment=S_SEGMENT,
        surface_id=f"{S_SEGMENT}-BOARD-MOUNT", cell=1, valid_until_cell=5,
    )
    # The permit is signed from the map; the admission is checked at placement.
    desk.install_board(segment=S_SEGMENT, cell=1, admission_id=admission_id)
    p1 = desk.place_box(map_id=trial_map.map_id, permit_id=permit.permit_id, request_id=requests[0].request_id, cell=1)
    p2 = desk.place_box(map_id=trial_map.map_id, permit_id=permit.permit_id, request_id=requests[1].request_id, cell=1)
    run.add(f"第1格：两盒按许可图出库并同装S共板；PL={p1.placement_id}, {p2.placement_id}")
    run.add(f"  盒号回查 ECHO-01：{[e['kind'] for e in desk.room.trace('ECHO-01')]}")
    run.add(f"  盒号回查 ECHO-02：{[e['kind'] for e in desk.room.trace('ECHO-02')]}")

    desk.schedule_drill(
        drill_id="DRILL-S-OPEN", segment=S_SEGMENT, cell=2,
        title="S第3格前开校课：合同允许的一次两盒对比",
        project="two_box_comparison",
        box_codes=("ECHO-01", "ECHO-02"),
        placement_ids=(p1.placement_id, p2.placement_id),
    )
    s_drill = desk.complete_drill("DRILL-S-OPEN", cell=2, project="two_box_comparison")
    run.add("第2格：S校课实际完成，项目=两盒对比（早于第3格）")

    t_drill = desk.schedule_drill(
        drill_id="DRILL-T-CONFIRMED", segment=T_SEGMENT, cell=4,
        title="T已确认的单盒教课（仅第4格）",
        project="single_teaching",
        box_codes=("ECHO-01",),
    )
    desk.reschedule_drill(
        "DRILL-T-CONFIRMED", new_cell=6,
        reason="同一可移板和两只盒按S要求保留至第5格；第4格前不能真正收回S盒，故不能揭板迁T",
    )
    run.add("第4格：T单盒教课无法使用共板，已改期至第6格；现场未在T摆放")

    r1 = desk.retrieve_box(p1.placement_id, cell=5)
    r2 = desk.retrieve_box(p2.placement_id, cell=5)
    board = desk.remove_board(cell=5)
    run.add("第5格：ECHO-01/ECHO-02均先真正拆回入库，随后才揭下S吸附板")
    run.add(f"  拆回时点：{r1.remove_cell}, {r2.remove_cell}；板揭回格：{board.removed_cell}")

    assessment = desk.assess_map(trial_map)
    event_kinds = [e["kind"] for e in desk.events]
    box_remove_index = max(
        i for i, e in enumerate(desk.events) if e["kind"] == "短测盒拆回"
    )
    board_remove_index = event_kinds.index("吸附板揭回")
    checks = {
        "permit_signed_safe": permit.status == "valid" and assessment.safe,
        "s_drill_done_before_cell3": s_drill.status == "done" and s_drill.actual_cell == 2,
        "s_project_two_box_comparison": s_drill.project == "two_box_comparison",
        "t_rescheduled_not_done": t_drill.status == "rescheduled" and t_drill.rescheduled_to == 6,
        "no_t_placement": not any(p.segment == T_SEGMENT for p in desk.placements),
        "both_boxes_removed_at_cell5": [p.remove_cell for p in (p1, p2)] == [5, 5],
        "boxes_removed_before_board_lifted": box_remove_index < board_remove_index,
        "board_kept_until_cell5": board.removed_cell == 5,
        "box_traces_include_outbound_and_removal": all(
            any(e["kind"] == "出库" for e in desk.room.trace(code))
            and any(e["kind"] == "拆回" for e in desk.room.trace(code))
            for code in DEFAULT_BOX_CODES
        ),
        "every_protected_household_has_two_values": all(
            len(values) == 2 for values in assessment.possible.values()
        ),
        "derived": assessment.forced,
    }
    run.data = {"checks": checks, "snapshot": desk.snapshot()}
    run.add("校验：" + json.dumps(checks, ensure_ascii=False, sort_keys=True))
    return run


def run_independent_doors_replay() -> CorridorRun:
    """Option B: one S box first, then a separately signed T box at cell 4."""
    desk = CorridorDesk()
    plates = _plates()
    run = CorridorRun(name="corridor/schedule-independent-doors")
    run.add("=== 独立门面方案：S单盒入门；第4格签T准入放另一盒；两课均开，S仅单盒 ===")

    constraint = _s_exact_constraint(desk)
    s_sticker = make_count_mark(
        mark_id="IND-S-STICKER", carrier=STICKER_CARRIER, segment=S_SEGMENT,
        location="S-DOOR-101 公共贴签", group=GROUP_S, constraint=constraint,
        config=desk.config, plates=plates,
    )
    t_sticker = make_count_mark(
        mark_id="IND-T-STICKER", carrier=STICKER_CARRIER, segment=T_SEGMENT,
        location="T-DOOR-201 公共贴签（同样公开标签）", group=GROUP_S, constraint=constraint,
        config=desk.config, plates=plates,
    )
    s_shell = make_count_mark(
        mark_id="IND-S-SHELL-01", carrier=SHELL_CARRIER, segment=S_SEGMENT,
        location="S-DOOR-101/ECHO-01外壳", group=GROUP_S, constraint=constraint,
        config=desk.config, plates=plates, box_code="ECHO-01",
    )
    t_shell = make_count_mark(
        mark_id="IND-T-SHELL-02", carrier=SHELL_CARRIER, segment=T_SEGMENT,
        location="T-DOOR-201/ECHO-02外壳", group=GROUP_S, constraint=constraint,
        config=desk.config, plates=plates, box_code="ECHO-02",
    )
    marks = (s_sticker, t_sticker, s_shell, t_shell)
    markers = (
        SegmentMarker("IND-S-MARKER", S_SEGMENT, s_sticker.mark_id, s_sticker.text, GROUP_S),
        SegmentMarker("IND-T-MARKER", T_SEGMENT, t_sticker.mark_id, t_sticker.text, GROUP_S),
    )
    s_admission_id = "ADM-S-DOOR-101"
    t_admission_id = "ADM-T-DOOR-201"
    requests = (
        PlacementRequest(
            "REQ-S-DOOR-01", "ECHO-01", S_SEGMENT, "S-DOOR-101",
            s_admission_id, INDEPENDENT_DOORS, 1, 5, "DRILL-S-OPEN",
        ),
        PlacementRequest(
            "REQ-T-DOOR-02", "ECHO-02", T_SEGMENT, "T-DOOR-201",
            t_admission_id, INDEPENDENT_DOORS, 4, 4, "DRILL-T-CONFIRMED",
        ),
    )
    trial_map = TrialMap(
        "MAP-INDEPENDENT-DOORS", WEEK_ID, marks, markers,
        default_doorplates(), requests, (),
    )
    desk.register_map(trial_map)
    permit = desk.issue_permit(trial_map, permit_id="PERMIT-INDEPENDENT", issued_cell=1)

    # Cell 1: S admission sign-off and S single box.
    desk.sign_admission(
        admission_id=s_admission_id, segment=S_SEGMENT,
        surface_id="S-DOOR-101", cell=1, valid_until_cell=5,
    )
    desk.publish_marks([s_sticker.mark_id, s_shell.mark_id])
    p_s = desk.place_box(
        map_id=trial_map.map_id, permit_id=permit.permit_id,
        request_id=requests[0].request_id, cell=1,
    )
    run.add("第1格：S门面物主本次准入签收并消耗一个安装格；ECHO-01装S-DOOR-101")

    desk.schedule_drill(
        drill_id="DRILL-S-OPEN", segment=S_SEGMENT, cell=2,
        title="S第3格前开校课：合同允许的一盒入门",
        project="one_box_intro", box_codes=("ECHO-01",), placement_ids=(p_s.placement_id,),
    )
    s_drill = desk.complete_drill("DRILL-S-OPEN", cell=2, project="one_box_intro")
    run.add("第2格：S校课完成，实际项目=单盒入门（不能算作两盒对比）")

    # Cell 4: only now sign T's occasion admission and place the other box.
    desk.sign_admission(
        admission_id=t_admission_id, segment=T_SEGMENT,
        surface_id="T-DOOR-201", cell=4, valid_until_cell=4,
    )
    desk.publish_marks([t_sticker.mark_id, t_shell.mark_id])
    p_t = desk.place_box(
        map_id=trial_map.map_id, permit_id=permit.permit_id,
        request_id=requests[1].request_id, cell=4,
    )
    desk.schedule_drill(
        drill_id="DRILL-T-CONFIRMED", segment=T_SEGMENT, cell=4,
        title="T已确认的单盒教课（只在第4格）",
        project="single_teaching", box_codes=("ECHO-02",), placement_ids=(p_t.placement_id,),
    )
    t_drill = desk.complete_drill("DRILL-T-CONFIRMED", cell=4, project="single_teaching")
    active_at_cell4 = [
        p.box_code for p in desk.placements
        if p.status == "installed" and p.install_cell <= 4
        and (p.remove_cell is None or p.remove_cell >= 4)
    ]
    run.add(f"第4格：T准入当场签收并消耗第二个安装格；ECHO-02装T-DOOR-201；同时在段盒={active_at_cell4}")

    p_t_removed = desk.retrieve_box(p_t.placement_id, cell=4)
    p_s_removed = desk.retrieve_box(p_s.placement_id, cell=5)
    run.add(f"拆回时点：T/ECHO-02={p_t_removed.remove_cell}格；S/ECHO-01={p_s_removed.remove_cell}格")

    assessment = desk.assess_map(trial_map)
    checks = {
        "s_drill_done_one_box_before_cell3": (
            s_drill.status == "done" and s_drill.actual_cell == 2
            and s_drill.project == "one_box_intro"
        ),
        "t_drill_done_at_cell4": (
            t_drill.status == "done" and t_drill.actual_cell == 4
            and t_drill.project == "single_teaching"
        ),
        "s_only_single_box": [p.box_code for p in desk.placements if p.segment == S_SEGMENT] == ["ECHO-01"],
        "boxes_simultaneously_present_at_cell4": sorted(active_at_cell4) == ["ECHO-01", "ECHO-02"],
        "s_removal_cell5": p_s.remove_cell == 5,
        "t_removal_cell4": p_t.remove_cell == 4,
        "two_segment_admission_signoffs": len(desk.admissions) == 2,
        "installation_slots_consumed": len(desk.admissions),
        "same_public_label_on_both_segments": (
            s_sticker.constraint == t_sticker.constraint
            and s_sticker.text == t_sticker.text
        ),
        "shell_labels_carry_same_constraint": (
            s_shell.constraint == t_shell.constraint == s_sticker.constraint
        ),
        "all_marks_safe": assessment.safe,
        "derived": assessment.forced,
        "box_traces": {code: [e["kind"] for e in desk.room.trace(code)] for code in DEFAULT_BOX_CODES},
    }
    run.data = {"checks": checks, "snapshot": desk.snapshot()}
    run.add("校验：" + json.dumps(checks, ensure_ascii=False, sort_keys=True))
    return run


def _safe_range_preview(history: Sequence[Constraint] | List[Constraint]) -> Constraint:
    cfg = standard_config()
    answers = standard_answers()
    publisher_session = Session.from_raw(cfg, answers)
    for constraint in history:
        publisher_session.ledger.record(
            week=WEEK_ID, group=GROUP_ALL, constraint=constraint, origin="mailed",
            requester="纸报历史", receipt_id=f"PREVIEW-MAIL-{canonical_digest(constraint.to_dict())}",
        )
    return tightest_safe_range(
        cfg, publisher_session.ledger.constraints_for_week(WEEK_ID),
        GROUP_S, answers["甲"] + answers["乙"], min_width=1,
    )


def _execute_redo_trial(
    *,
    name: str,
    segment: str,
    box_code: str,
    history_kinds: Sequence[str],
    label_kind: str,
) -> Dict[str, Any]:
    desk = CorridorDesk()
    plates = _plates()
    history_descriptions: List[Dict[str, Any]] = []
    for kind in history_kinds:
        if kind == "cross_exact":
            receipt = desk.add_mailed_exact(
                GROUP_ALL, 1, receipt_id=f"MAIL-REDO-{name}-CROSS"
            )
            history_descriptions.append(receipt.to_dict())
        else:
            raise CorridorError(f"unsupported history kind {kind!r}")

    group = GROUP_S
    true_value = desk.true_count(group)
    if label_kind == "exact":
        constraint = Constraint.exact(
            desk.config.group_covers(group), true_value, label=f"redo-exact:{name}"
        )
    elif label_kind == "safe_range":
        constraint = tightest_safe_range(
            desk.config,
            desk.session.ledger.constraints_for_week(WEEK_ID),
            group,
            true_value,
            min_width=1,
        )
    else:
        raise CorridorError(f"unknown label kind {label_kind!r}")

    surface_id = default_surface_for(segment, INDEPENDENT_DOORS)
    sticker = make_count_mark(
        mark_id=f"REDO-{name}-STICKER", carrier=STICKER_CARRIER, segment=segment,
        location=surface_id, group=group, constraint=constraint,
        config=desk.config, plates=plates,
    )
    shell = make_count_mark(
        mark_id=f"REDO-{name}-SHELL", carrier=SHELL_CARRIER, segment=segment,
        location=f"{surface_id}/{box_code}外壳", group=group, constraint=constraint,
        config=desk.config, plates=plates, box_code=box_code,
    )
    marker = SegmentMarker(f"REDO-{name}-MARKER", segment, sticker.mark_id, sticker.text, group)
    admission_id = f"ADM-REDO-{name}"
    request = PlacementRequest(
        f"REQ-REDO-{name}", box_code, segment, surface_id, admission_id,
        INDEPENDENT_DOORS, 1, 3, f"DRILL-REDO-{name}",
    )
    trial_map = TrialMap(
        f"MAP-REDO-{name}", WEEK_ID, (sticker, shell), (marker,),
        default_doorplates(), (request,),
        tuple(desk.history_ids()),
    )
    desk.register_map(trial_map)
    permit = desk.issue_permit(trial_map, permit_id=f"PERMIT-REDO-{name}", issued_cell=1)
    desk.sign_admission(
        admission_id=admission_id, segment=segment, surface_id=surface_id,
        cell=1, valid_until_cell=3,
    )
    desk.publish_all_marks(trial_map)
    placement = desk.place_box(
        map_id=trial_map.map_id, permit_id=permit.permit_id, request_id=request.request_id, cell=1
    )
    desk.schedule_drill(
        drill_id=f"DRILL-REDO-{name}", segment=segment, cell=2,
        title=f"复办普通单 {name}", project="one_box_intro",
        box_codes=(box_code,), placement_ids=(placement.placement_id,),
    )
    drill = desk.complete_drill(f"DRILL-REDO-{name}", cell=2, project="one_box_intro")
    removed = desk.retrieve_box(placement.placement_id, cell=3)
    assessment = desk.assess_map(trial_map)
    return {
        "name": name,
        "segment": segment,
        "box_code": box_code,
        "history": history_descriptions,
        "label_kind": label_kind,
        "label": constraint.to_dict(),
        "safe": assessment.safe,
        "forced": assessment.forced,
        "possible": assessment.possible,
        "permit_signature": permit.signature,
        "drill": drill.to_dict(),
        "placement": removed.to_dict(),
        "box_trace": desk.room.trace(box_code),
    }


def run_acceptance_replay() -> CorridorRun:
    """Baseline ordinary drill -> cross-report conflict -> restore/revoke -> redo."""
    run = CorridorRun(name="corridor/acceptance-conflict-revoke-redo")
    run.add("=== 验收串演：普通单实际演练；交叉纸报冲突；还原史后单撤准入；欠装与复办 ===")

    # Phase 1: a segment with both facilities; choose independent-door ordinary single.
    base = CorridorDesk()
    plates = _plates()
    base_constraint = _s_exact_constraint(base)
    base_sticker = make_count_mark(
        mark_id="BASE-ORD-STICKER", carrier=STICKER_CARRIER, segment=S_SEGMENT,
        location="S-DOOR-101 普通单公共贴签", group=GROUP_S, constraint=base_constraint,
        config=base.config, plates=plates,
    )
    base_shell = make_count_mark(
        mark_id="BASE-ORD-SHELL-01", carrier=SHELL_CARRIER, segment=S_SEGMENT,
        location="S-DOOR-101/ECHO-01外壳", group=GROUP_S, constraint=base_constraint,
        config=base.config, plates=plates, box_code="ECHO-01",
    )
    base_marker = SegmentMarker(
        "BASE-ORD-MARKER", S_SEGMENT, base_sticker.mark_id, base_sticker.text, GROUP_S
    )
    base_admission_id = "ADM-BASE-ORD-S-DOOR"
    base_request = PlacementRequest(
        "REQ-BASE-ORD", "ECHO-01", S_SEGMENT, "S-DOOR-101",
        base_admission_id, INDEPENDENT_DOORS, 1, 3, "DRILL-BASE-ORD",
    )
    base_map = TrialMap(
        "MAP-BASE-ORD", WEEK_ID, (base_sticker, base_shell), (base_marker,),
        default_doorplates(), (base_request,), (),
    )
    base.register_map(base_map)
    base_permit = base.issue_permit(base_map, permit_id="PERMIT-BASE-ORD", issued_cell=1)
    base.sign_admission(
        admission_id=base_admission_id, segment=S_SEGMENT, surface_id="S-DOOR-101",
        cell=1, valid_until_cell=3,
    )
    base.publish_all_marks(base_map)
    base_placement = base.place_box(
        map_id=base_map.map_id, permit_id=base_permit.permit_id,
        request_id=base_request.request_id, cell=1,
    )
    base.schedule_drill(
        drill_id="DRILL-BASE-ORD", segment=S_SEGMENT, cell=2,
        title="两种设施兼备段的普通单：承诺的一次回声演练",
        project="one_box_intro", box_codes=("ECHO-01",),
        placement_ids=(base_placement.placement_id,),
    )
    base_drill = base.complete_drill("DRILL-BASE-ORD", cell=2, project="one_box_intro")
    base.retrieve_box(base_placement.placement_id, cell=3)
    run.add("阶段1：S段独立门面普通单已实际完成一次单盒演练，ECHO-01第3格拆回入库")

    # An exact appointment ticket can be created from the exact public receipt,
    # but it is only a booking artifact and is not an admission/permit.
    appointment = base.session.book(
        receipt_id=base_sticker.mark_id,
        requester="维修/演练预约台",
        slot="S-普通单-第2格",
        all_slots={"S-普通单-第2格"},
    )
    run.add(
        f"预约确数票：{appointment.booking_id} {appointment.status} slot={appointment.slot}；"
        "它只证明可凭确数回执约时段，不能替代现场准入签收"
    )

    base_history_json = base.session.to_json()
    base_history_ids = base.history_ids()

    # Phase 2: add exactly one already-mailed cross-group report.
    cross_receipt = base.add_mailed_exact(
        GROUP_ALL, 1, receipt_id="MAIL-CROSS-ONLY-001"
    )
    run.add(f"阶段2：仅追加一份已寄交叉组纸报 {cross_receipt.receipt_id}：全廊={cross_receipt.value}")
    conflict_forced = base.session.derived()
    conflict_error = ""
    try:
        base.revalidate_permit(base_permit)
    except TrialPermissionError as exc:
        conflict_error = str(exc)
    run.add(f"  联合 S段同组确数外贴后，公开引擎推导：{conflict_forced}（丙只剩0一种可能）")
    run.add(f"  既有许可状态：{base_permit.status}；{conflict_error}")

    exact_reissue_refused = False
    exact_reissue_error = ""
    conflict_map = TrialMap(
        "MAP-CONFLICT-EXACT", WEEK_ID,
        (
            make_count_mark(
                mark_id="MAP-CONFLICT-EXACT-STICKER", carrier=STICKER_CARRIER,
                segment=S_SEGMENT, location="S-DOOR-101", group=GROUP_S,
                constraint=base_constraint, config=base.config, plates=plates,
            ),
        ),
        (), default_doorplates(), (), tuple(base.history_ids()),
    )
    try:
        base.issue_permit(conflict_map, permit_id="PERMIT-CONFLICT-EXACT")
    except TrialPermissionError as exc:
        exact_reissue_refused = True
        exact_reissue_error = str(exc)
    run.add(f"  再签同样的确数外贴被拒绝：{exact_reissue_refused}；{exact_reissue_error}")

    safe_preview = _safe_range_preview([
        Constraint.exact(standard_config().group_covers(GROUP_ALL), 1)
    ])
    run.add(
        "  公共贴签的安全写法：S段同组改为如实区间 "
        f"[{safe_preview.lo},{safe_preview.hi}]（不写确数1）；该区间与交叉纸报并存后每户仍有0/1两种可能"
    )

    # Phase 3: restore the saved publication history before the cross report,
    # then revoke only the on-site admission for the selected installation mode.
    restored_session = Session.from_json(base_history_json)
    restored = CorridorDesk(session=restored_session)
    restored_history_ids = restored.history_ids()
    restore_constraint = _s_exact_constraint(restored)
    restore_sticker = make_count_mark(
        mark_id="RESTORE-REVOKE-STICKER", carrier=STICKER_CARRIER, segment=S_SEGMENT,
        location="S-DOOR-101 还原史贴签", group=GROUP_S, constraint=restore_constraint,
        config=restored.config, plates=plates,
    )
    restore_shell = make_count_mark(
        mark_id="RESTORE-REVOKE-SHELL-01", carrier=SHELL_CARRIER, segment=S_SEGMENT,
        location="S-DOOR-101/ECHO-01外壳", group=GROUP_S, constraint=restore_constraint,
        config=restored.config, plates=plates, box_code="ECHO-01",
    )
    restore_marker = SegmentMarker(
        "RESTORE-REVOKE-MARKER", S_SEGMENT, restore_sticker.mark_id,
        restore_sticker.text, GROUP_S,
    )
    restore_admission_id = "ADM-RESTORE-S-DOOR-ONLY"
    restore_request = PlacementRequest(
        "REQ-RESTORE-UNDER", "ECHO-01", S_SEGMENT, "S-DOOR-101",
        restore_admission_id, INDEPENDENT_DOORS, 1, 5, "DRILL-RESTORE",
    )
    restore_map = TrialMap(
        "MAP-RESTORE-REVOKE", WEEK_ID, (restore_sticker, restore_shell),
        (restore_marker,), default_doorplates(), (restore_request,),
        tuple(restored_history_ids),
    )
    restored.register_map(restore_map)
    restore_permit = restored.issue_permit(
        restore_map, permit_id="PERMIT-RESTORE-REVOKE", issued_cell=1
    )
    restored.sign_admission(
        admission_id=restore_admission_id, segment=S_SEGMENT, surface_id="S-DOOR-101",
        cell=1, valid_until_cell=5,
    )
    restored.publish_all_marks(restore_map)
    restored.revoke_admission(
        restore_admission_id,
        reason="单撤独立门面装法在S段的本次现场准入（发布史保持还原快照）",
        cell=2,
    )
    placement_blocked = False
    placement_error = ""
    try:
        restored.place_box(
            map_id=restore_map.map_id, permit_id=restore_permit.permit_id,
            request_id=restore_request.request_id, cell=1,
        )
    except TrialPermissionError as exc:
        placement_blocked = True
        placement_error = str(exc)
    deficits = restored.deficits_for_map(restore_map, cell=2)
    run.add("阶段3：从JSON快照还原发布史（不含冲突交叉报告），仅撤销S独立门面准入")
    run.add(f"  还原历史回执数={len(restored_history_ids)}，与基线一致={restored_history_ids == base_history_ids}")
    run.add(f"  摆放被准入拦截={placement_blocked}；{placement_error}")
    run.add(f"  欠装清单={json.dumps(deficits, ensure_ascii=False)}")

    # Phase 4: parameterized redo across segment, paper history and box code.
    redo_results = [
        _execute_redo_trial(
            name="SWITCH-T-BOX02", segment=T_SEGMENT, box_code="ECHO-02",
            history_kinds=(), label_kind="exact",
        ),
        _execute_redo_trial(
            name="CROSS-HISTORY-RANGE-BOX01", segment=S_SEGMENT, box_code="ECHO-01",
            history_kinds=("cross_exact",), label_kind="safe_range",
        ),
        _execute_redo_trial(
            name="T-CROSS-RANGE-BOX02", segment=T_SEGMENT, box_code="ECHO-02",
            history_kinds=("cross_exact",), label_kind="safe_range",
        ),
    ]
    for item in redo_results:
        run.add(
            f"阶段4复办 {item['name']}: segment={item['segment']}, box={item['box_code']}, "
            f"label={item['label']['kind']}:{item['label'].get('value') or [item['label']['lo'], item['label']['hi']]}, "
            f"drill={item['drill']['status']}@{item['drill']['actual_cell']}, "
            f"removed={item['placement']['remove_cell']}, safe={item['safe']}"
        )

    checks = {
        "baseline_drill_done": base_drill.status == "done" and base_drill.project == "one_box_intro",
        "appointment_ticket_booked_but_not_admission": appointment.booked,
        "one_cross_report_added": len([r for r in base.public_history() if r.origin == "mailed"]) == 1,
        "conflict_forces_bing_zero": conflict_forced.get("丙") == 0,
        "existing_permit_invalidated": base_permit.status == "invalid",
        "exact_reissue_refused": exact_reissue_refused,
        "safe_range_is_0_1": [safe_preview.lo, safe_preview.hi] == [0, 1],
        "restored_history_matches_baseline": restored_history_ids == base_history_ids,
        "revoked_admission_blocks_placement": placement_blocked,
        "revocation_causes_under_installation": len(deficits) == 1 and deficits[0]["under_installed"],
        "redo_runs_all_done_and_safe": all(
            item["drill"]["status"] == "done" and item["safe"] and not item["forced"]
            for item in redo_results
        ),
        "redo_covers_segment_history_box": {
            "switch_segment_T": any(i["segment"] == T_SEGMENT for i in redo_results),
            "paper_history": any(i["history"] for i in redo_results),
            "alternate_box_code": any(i["box_code"] == "ECHO-02" for i in redo_results),
        },
    }
    run.data = {
        "checks": checks,
        "baseline_history_ids": base_history_ids,
        "conflict": {
            "cross_receipt_id": cross_receipt.receipt_id,
            "forced": conflict_forced,
            "permit_status": base_permit.status,
            "error": conflict_error,
            "exact_reissue_refused": exact_reissue_refused,
            "exact_reissue_error": exact_reissue_error,
            "safe_range": safe_preview.to_dict(),
        },
        "restored_revocation": {
            "history_ids": restored_history_ids,
            "placement_blocked": placement_blocked,
            "placement_error": placement_error,
            "deficits": deficits,
        },
        "redo_results": redo_results,
        "base_snapshot": base.snapshot(),
        "restored_snapshot": restored.snapshot(),
    }
    run.add("验收校验：" + json.dumps(checks, ensure_ascii=False, sort_keys=True))
    return run


def run_corridor_demo() -> List[CorridorRun]:
    """Run all deterministic corridor replays."""
    return [
        run_shared_board_replay(),
        run_independent_doors_replay(),
        run_acceptance_replay(),
    ]
