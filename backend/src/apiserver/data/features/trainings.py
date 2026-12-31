"""Trainings, disciplines, and per-discipline signups.

Tables:
  trainings[training_id] -> JSON of TrainingRow
  disciplines[discipline_id] -> JSON { discipline_id, name, trainer }
  disciplines_by_combo[{name}:{trainer}] -> discipline_id (uniqueness index)
  sign_ups[signup_id] -> JSON of SignUpRow

A sign_up row uses ``user_id = "-1"`` to represent a proeftraining signup (trial
user without an account). Because that sentinel can repeat for the same
(training, discipline), sign_ups uses a generated ``signup_id`` rather than a
composite key. Real-user duplicates are expected to be rejected by the handler
layer, which can scan ``list_sign_ups_for_training`` before inserting.

``date`` and the disciplines-by-combo index key store raw strings — colons in
discipline names or trainer names would collide with the key separator, so
callers should disallow ``:`` in those fields upstream.
"""

import json
import secrets
from dataclasses import dataclass

from freetser import Storage

TRAININGS_TABLE = "trainings"
DISCIPLINES_TABLE = "disciplines"
DISCIPLINES_BY_COMBO_TABLE = "disciplines_by_combo"
SIGN_UPS_TABLE = "sign_ups"


@dataclass
class TrainingRow:
    training_id: str
    date: str
    dik_trainer: str
    cursief_trainer: str
    cancelled: bool
    deleted: bool
    announcement: str


@dataclass
class DisciplineRow:
    discipline_id: str
    name: str
    trainer: str


@dataclass
class SignUpRow:
    signup_id: str
    training_id: str
    discipline_id: str
    user_id: str
    unsigned: bool


def generate_training_id() -> str:
    return secrets.token_urlsafe(16)


def generate_discipline_id() -> str:
    return secrets.token_urlsafe(16)


def generate_signup_id() -> str:
    return secrets.token_urlsafe(16)


# ---------------------------------------------------------------------------
# Trainings
# ---------------------------------------------------------------------------


def serialize_training(row: TrainingRow) -> bytes:
    return json.dumps(
        {
            "training_id": row.training_id,
            "date": row.date,
            "dik_trainer": row.dik_trainer,
            "cursief_trainer": row.cursief_trainer,
            "cancelled": row.cancelled,
            "deleted": row.deleted,
            "announcement": row.announcement,
        }
    ).encode("utf-8")


def deserialize_training(data: bytes) -> TrainingRow:
    d = json.loads(data.decode("utf-8"))
    return TrainingRow(
        training_id=d["training_id"],
        date=d["date"],
        dik_trainer=d["dik_trainer"],
        cursief_trainer=d["cursief_trainer"],
        cancelled=d["cancelled"],
        deleted=d["deleted"],
        announcement=d["announcement"],
    )


def upsert_training(store: Storage, row: TrainingRow) -> None:
    store.overwrite(
        TRAININGS_TABLE, row.training_id, serialize_training(row), expires_at=0
    )


def get_training(store: Storage, training_id: str) -> TrainingRow | None:
    result = store.get(TRAININGS_TABLE, training_id)
    if result is None:
        return None
    return deserialize_training(result[0])


def list_trainings(store: Storage) -> list[TrainingRow]:
    rows = []
    for key in store.list_keys(TRAININGS_TABLE):
        result = store.get(TRAININGS_TABLE, key)
        if result is not None:
            rows.append(deserialize_training(result[0]))
    return rows


def delete_training(store: Storage, training_id: str) -> bool:
    return store.delete(TRAININGS_TABLE, training_id)


# ---------------------------------------------------------------------------
# Disciplines
# ---------------------------------------------------------------------------


def discipline_combo_key(name: str, trainer: str) -> str:
    return f"{name}:{trainer}"


def serialize_discipline(row: DisciplineRow) -> bytes:
    return json.dumps(
        {
            "discipline_id": row.discipline_id,
            "name": row.name,
            "trainer": row.trainer,
        }
    ).encode("utf-8")


def deserialize_discipline(data: bytes) -> DisciplineRow:
    d = json.loads(data.decode("utf-8"))
    return DisciplineRow(
        discipline_id=d["discipline_id"],
        name=d["name"],
        trainer=d["trainer"],
    )


def get_discipline(store: Storage, discipline_id: str) -> DisciplineRow | None:
    result = store.get(DISCIPLINES_TABLE, discipline_id)
    if result is None:
        return None
    return deserialize_discipline(result[0])


def find_discipline_by_combo(
    store: Storage, name: str, trainer: str
) -> DisciplineRow | None:
    result = store.get(DISCIPLINES_BY_COMBO_TABLE, discipline_combo_key(name, trainer))
    if result is None:
        return None
    discipline_id = result[0].decode("utf-8")
    return get_discipline(store, discipline_id)


def get_or_create_discipline(store: Storage, name: str, trainer: str) -> DisciplineRow:
    """Return the existing (name, trainer) discipline or create a new one."""
    existing = find_discipline_by_combo(store, name, trainer)
    if existing is not None:
        return existing

    row = DisciplineRow(
        discipline_id=generate_discipline_id(),
        name=name,
        trainer=trainer,
    )
    store.add(DISCIPLINES_TABLE, row.discipline_id, serialize_discipline(row))
    store.add(
        DISCIPLINES_BY_COMBO_TABLE,
        discipline_combo_key(name, trainer),
        row.discipline_id.encode("utf-8"),
    )
    return row


def list_disciplines(store: Storage) -> list[DisciplineRow]:
    rows = []
    for key in store.list_keys(DISCIPLINES_TABLE):
        result = store.get(DISCIPLINES_TABLE, key)
        if result is not None:
            rows.append(deserialize_discipline(result[0]))
    return rows


def delete_discipline(store: Storage, discipline_id: str) -> bool:
    row = get_discipline(store, discipline_id)
    if row is None:
        return False
    store.delete(DISCIPLINES_TABLE, discipline_id)
    store.delete(
        DISCIPLINES_BY_COMBO_TABLE, discipline_combo_key(row.name, row.trainer)
    )
    return True


# ---------------------------------------------------------------------------
# Sign-ups
# ---------------------------------------------------------------------------


PROEFTRAINING_USER_ID = "-1"


def serialize_sign_up(row: SignUpRow) -> bytes:
    return json.dumps(
        {
            "signup_id": row.signup_id,
            "training_id": row.training_id,
            "discipline_id": row.discipline_id,
            "user_id": row.user_id,
            "unsigned": row.unsigned,
        }
    ).encode("utf-8")


def deserialize_sign_up(data: bytes) -> SignUpRow:
    d = json.loads(data.decode("utf-8"))
    return SignUpRow(
        signup_id=d["signup_id"],
        training_id=d["training_id"],
        discipline_id=d["discipline_id"],
        user_id=d["user_id"],
        unsigned=d["unsigned"],
    )


def upsert_sign_up(store: Storage, row: SignUpRow) -> None:
    store.overwrite(SIGN_UPS_TABLE, row.signup_id, serialize_sign_up(row), expires_at=0)


def get_sign_up(store: Storage, signup_id: str) -> SignUpRow | None:
    result = store.get(SIGN_UPS_TABLE, signup_id)
    if result is None:
        return None
    return deserialize_sign_up(result[0])


def list_sign_ups(store: Storage) -> list[SignUpRow]:
    rows = []
    for key in store.list_keys(SIGN_UPS_TABLE):
        result = store.get(SIGN_UPS_TABLE, key)
        if result is not None:
            rows.append(deserialize_sign_up(result[0]))
    return rows


def list_sign_ups_for_training(store: Storage, training_id: str) -> list[SignUpRow]:
    return [r for r in list_sign_ups(store) if r.training_id == training_id]


def list_sign_ups_for_user(store: Storage, user_id: str) -> list[SignUpRow]:
    return [r for r in list_sign_ups(store) if r.user_id == user_id]


def delete_sign_up(store: Storage, signup_id: str) -> bool:
    return store.delete(SIGN_UPS_TABLE, signup_id)
