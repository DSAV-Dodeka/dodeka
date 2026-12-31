"""Training handlers: member view/signup, trainer schedule, board proeftraining.

CSV upload format (text/csv or raw text in the request body):

    date,dik_trainer,cursief_trainer
    2026-01-15,John Doe,Jane Smith
    2026-01-22,Alice Brown,Bob White

Rows are upserted by ``date`` — existing trainings on that date get their
trainer fields replaced; new dates are added. Nothing is deleted by upload.

Permission model:
  - /members/trainings/*          — require("member")
  - /admin/trainings/*            — require("trainers")  (also open to admin)
  - /admin/trainings/proeftraining/* — require("bestuur") (also open to admin)

Admin is special-cased in the handler so site admins don't need every role tag
to do trainer/board tasks.
"""

import csv
import io
import json
import logging
from datetime import date

from freetser import Request, Response, Storage
from freetser.server import StorageQueue

from apiserver.data.client import AuthClient
from apiserver.data.features.trainings import (
    PROEFTRAINING_USER_ID,
    DisciplineRow,
    SignUpRow,
    TrainingRow,
    delete_discipline,
    delete_sign_up,
    delete_training,
    generate_signup_id,
    generate_training_id,
    get_discipline,
    get_or_create_discipline,
    get_sign_up,
    get_training,
    list_disciplines,
    list_sign_ups_for_training,
    list_sign_ups_for_user,
    list_trainings,
    upsert_sign_up,
    upsert_training,
)
from apiserver.data.user import UserNotFound, get_user
from apiserver.handlers.current_user import resolve_current_user

logger = logging.getLogger("apiserver.handlers.features.trainings")


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def serialize_training(row: TrainingRow) -> dict:
    return {
        "training_id": row.training_id,
        "date": row.date,
        "dik_trainer": row.dik_trainer,
        "cursief_trainer": row.cursief_trainer,
        "cancelled": row.cancelled,
        "deleted": row.deleted,
        "announcement": row.announcement,
    }


def serialize_discipline(row: DisciplineRow) -> dict:
    return {
        "discipline_id": row.discipline_id,
        "name": row.name,
        "trainer": row.trainer,
    }


def serialize_sign_up(row: SignUpRow) -> dict:
    return {
        "signup_id": row.signup_id,
        "training_id": row.training_id,
        "discipline_id": row.discipline_id,
        "user_id": row.user_id,
        "unsigned": row.unsigned,
    }


def find_training_by_date(store: Storage, iso_date: str) -> TrainingRow | None:
    for row in list_trainings(store):
        if row.date == iso_date:
            return row
    return None


# ---------------------------------------------------------------------------
# Member endpoints
# ---------------------------------------------------------------------------


def list_trainings_handler(store_queue: StorageQueue) -> Response:
    """Return not-deleted trainings, sorted by date ascending."""
    rows = store_queue.execute(list_trainings)
    visible = [r for r in rows if not r.deleted]
    visible.sort(key=lambda r: r.date)
    return Response.json([serialize_training(r) for r in visible])


def list_disciplines_handler(store_queue: StorageQueue) -> Response:
    rows = store_queue.execute(list_disciplines)
    rows.sort(key=lambda r: (r.name, r.trainer))
    return Response.json([serialize_discipline(r) for r in rows])


def list_sign_ups_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        training_id = body["training_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def read(store: Storage) -> list[dict]:
        signups = list_sign_ups_for_training(store, training_id)
        rows = []
        for s in signups:
            entry = serialize_sign_up(s)
            if s.user_id == PROEFTRAINING_USER_ID:
                entry["display_name"] = "Proeftrainer"
            else:
                user = get_user(store, s.user_id)
                if not isinstance(user, UserNotFound):
                    entry["display_name"] = f"{user.firstname} {user.lastname}".strip()
            rows.append(entry)
        return rows

    return Response.json(store_queue.execute(read))


def sign_up_handler(
    req: Request,
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
) -> Response:
    user = resolve_current_user(headers, auth_client, store_queue)
    if user is None:
        return Response.text("Unauthorized", status_code=401)

    try:
        body = json.loads(req.body.decode("utf-8"))
        training_id = body["training_id"]
        discipline_id = body["discipline_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def write(store: Storage) -> dict:
        training = get_training(store, training_id)
        if training is None or training.deleted:
            return {"error": "training_not_found"}
        if get_discipline(store, discipline_id) is None:
            return {"error": "discipline_not_found"}

        for existing in list_sign_ups_for_training(store, training_id):
            if (
                existing.discipline_id == discipline_id
                and existing.user_id == user.user_id
            ):
                if existing.unsigned:
                    existing.unsigned = False
                    upsert_sign_up(store, existing)
                return {"success": True, "signup_id": existing.signup_id}

        row = SignUpRow(
            signup_id=generate_signup_id(),
            training_id=training_id,
            discipline_id=discipline_id,
            user_id=user.user_id,
            unsigned=False,
        )
        upsert_sign_up(store, row)
        return {"success": True, "signup_id": row.signup_id}

    result = store_queue.execute(write)
    if "error" in result:
        return Response.json(result, status_code=404)
    return Response.json(result)


def set_self_unsigned(
    req: Request,
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
    unsigned: bool,
) -> Response:
    user = resolve_current_user(headers, auth_client, store_queue)
    if user is None:
        return Response.text("Unauthorized", status_code=401)

    try:
        body = json.loads(req.body.decode("utf-8"))
        signup_id = body["signup_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def mutate(store: Storage) -> dict:
        row = get_sign_up(store, signup_id)
        if row is None:
            return {"error": "signup_not_found"}
        if row.user_id != user.user_id:
            return {"error": "forbidden"}
        row.unsigned = unsigned
        upsert_sign_up(store, row)
        return {"success": True}

    result = store_queue.execute(mutate)
    if result.get("error") == "signup_not_found":
        return Response.json(result, status_code=404)
    if result.get("error") == "forbidden":
        return Response.json(result, status_code=403)
    return Response.json(result)


def unsign_self_handler(
    req: Request,
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
) -> Response:
    return set_self_unsigned(req, headers, auth_client, store_queue, unsigned=True)


def resign_self_handler(
    req: Request,
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
) -> Response:
    return set_self_unsigned(req, headers, auth_client, store_queue, unsigned=False)


def my_sign_ups_handler(
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
) -> Response:
    user = resolve_current_user(headers, auth_client, store_queue)
    if user is None:
        return Response.text("Unauthorized", status_code=401)
    signups = store_queue.execute(
        lambda store: list_sign_ups_for_user(store, user.user_id)
    )
    return Response.json([serialize_sign_up(s) for s in signups])


# ---------------------------------------------------------------------------
# Trainer endpoints
# ---------------------------------------------------------------------------


def parse_trainings_csv(content: str) -> tuple[list[dict], list[str]]:
    """Return (parsed rows, error messages). Rows are validated dicts."""
    if content.startswith("﻿"):
        content = content[1:]
    reader = csv.DictReader(io.StringIO(content))
    required_columns = {"date", "dik_trainer", "cursief_trainer"}
    missing = required_columns - set(reader.fieldnames or [])
    if missing:
        return [], [f"Missing columns: {sorted(missing)}"]

    rows: list[dict] = []
    errors: list[str] = []
    for idx, raw in enumerate(reader, start=2):
        iso_date = (raw.get("date") or "").strip()
        try:
            date.fromisoformat(iso_date)
        except ValueError:
            errors.append(f"row {idx}: invalid date {iso_date!r}")
            continue
        rows.append(
            {
                "date": iso_date,
                "dik_trainer": (raw.get("dik_trainer") or "").strip(),
                "cursief_trainer": (raw.get("cursief_trainer") or "").strip(),
            }
        )
    return rows, errors


def upload_trainings_csv_handler(req: Request, store_queue: StorageQueue) -> Response:
    content = req.body.decode("utf-8")
    rows, errors = parse_trainings_csv(content)
    if errors:
        return Response.json({"errors": errors}, status_code=400)

    def write(store: Storage) -> dict[str, int]:
        added = 0
        updated = 0
        for raw in rows:
            existing = find_training_by_date(store, raw["date"])
            if existing is None:
                row = TrainingRow(
                    training_id=generate_training_id(),
                    date=raw["date"],
                    dik_trainer=raw["dik_trainer"],
                    cursief_trainer=raw["cursief_trainer"],
                    cancelled=False,
                    deleted=False,
                    announcement="",
                )
                upsert_training(store, row)
                added += 1
            else:
                existing.dik_trainer = raw["dik_trainer"]
                existing.cursief_trainer = raw["cursief_trainer"]
                upsert_training(store, existing)
                updated += 1
        return {"added": added, "updated": updated}

    result = store_queue.execute(write)
    logger.info(f"CSV upload: added={result['added']} updated={result['updated']}")
    return Response.json(result)


def update_training_handler(req: Request, store_queue: StorageQueue) -> Response:
    """Partial update: ``cancelled``, ``deleted``, ``announcement``, trainer fields."""
    try:
        body = json.loads(req.body.decode("utf-8"))
        training_id = body["training_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def mutate(store: Storage) -> dict | None:
        existing = get_training(store, training_id)
        if existing is None:
            return None
        if "dik_trainer" in body:
            existing.dik_trainer = body["dik_trainer"]
        if "cursief_trainer" in body:
            existing.cursief_trainer = body["cursief_trainer"]
        if "cancelled" in body:
            existing.cancelled = bool(body["cancelled"])
        if "deleted" in body:
            existing.deleted = bool(body["deleted"])
        if "announcement" in body:
            existing.announcement = str(body["announcement"])
        upsert_training(store, existing)
        return serialize_training(existing)

    result = store_queue.execute(mutate)
    if result is None:
        return Response.json({"error": "training_not_found"}, status_code=404)
    return Response.json(result)


def hard_delete_training_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        training_id = body["training_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    deleted = store_queue.execute(lambda store: delete_training(store, training_id))
    if not deleted:
        return Response.json({"error": "training_not_found"}, status_code=404)
    logger.info(f"training hard-deleted: {training_id}")
    return Response.json({"success": True})


def set_signup_unsigned_handler(req: Request, store_queue: StorageQueue) -> Response:
    """Trainer-side: flip the ``unsigned`` flag on any signup."""
    try:
        body = json.loads(req.body.decode("utf-8"))
        signup_id = body["signup_id"]
        unsigned = bool(body["unsigned"])
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def mutate(store: Storage) -> dict | None:
        row = get_sign_up(store, signup_id)
        if row is None:
            return None
        row.unsigned = unsigned
        upsert_sign_up(store, row)
        return serialize_sign_up(row)

    result = store_queue.execute(mutate)
    if result is None:
        return Response.json({"error": "signup_not_found"}, status_code=404)
    return Response.json(result)


def upsert_discipline_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        name = body["name"]
        trainer = body["trainer"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    row = store_queue.execute(
        lambda store: get_or_create_discipline(store, name, trainer)
    )
    return Response.json(serialize_discipline(row))


def delete_discipline_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        discipline_id = body["discipline_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    deleted = store_queue.execute(lambda store: delete_discipline(store, discipline_id))
    if not deleted:
        return Response.json({"error": "discipline_not_found"}, status_code=404)
    return Response.json({"success": True})


# ---------------------------------------------------------------------------
# Board endpoints — proeftraining slot management
# ---------------------------------------------------------------------------


def set_proeftraining_count_handler(
    req: Request, store_queue: StorageQueue
) -> Response:
    """Set the number of proeftraining signup slots for (training, discipline).

    Delete all existing proeftraining signups for that pair, then create
    ``count`` fresh ones. Rows for real users are untouched.
    """
    try:
        body = json.loads(req.body.decode("utf-8"))
        training_id = body["training_id"]
        discipline_id = body["discipline_id"]
        count = int(body["count"])
    except (json.JSONDecodeError, KeyError, ValueError, TypeError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)
    if count < 0:
        return Response.text("count must be >= 0", status_code=400)

    def mutate(store: Storage) -> dict:
        if get_training(store, training_id) is None:
            return {"error": "training_not_found"}
        if get_discipline(store, discipline_id) is None:
            return {"error": "discipline_not_found"}

        for existing in list_sign_ups_for_training(store, training_id):
            if (
                existing.discipline_id == discipline_id
                and existing.user_id == PROEFTRAINING_USER_ID
            ):
                delete_sign_up(store, existing.signup_id)

        for slot_index in range(count):
            row = SignUpRow(
                signup_id=generate_signup_id(),
                training_id=training_id,
                discipline_id=discipline_id,
                user_id=PROEFTRAINING_USER_ID,
                unsigned=False,
            )
            upsert_sign_up(store, row)
            del slot_index
        return {"success": True, "count": count}

    result = store_queue.execute(mutate)
    if "error" in result:
        return Response.json(result, status_code=404)
    return Response.json(result)
