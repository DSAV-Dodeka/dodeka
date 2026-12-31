"""Event handlers: list/view for all members, management for board + committees.

Management routes (add/update/delete, list signups) are gated by
``PermissionConfig.require("member")`` at the route level; the handler then
calls ``can_manage_event`` to allow board/admin unconditionally and committee
members only for events tagged with their committee permission.

Unsigning is blocked at or after the event's ``unsigning_until`` date. The
convention ``unsigning_until = "2000-01-01"`` means "never allow unsigning";
the handler just treats any past date the same way.
"""

import json
import logging
from datetime import date

from freetser import Request, Response, Storage
from freetser.server import StorageQueue

from apiserver.data.client import AuthClient
from apiserver.data.features.events import (
    EventRow,
    EventSignupAlreadyExists,
    add_event_signup,
    delete_event,
    generate_event_id,
    get_event,
    is_signed_up,
    list_events,
    list_signups_for_event,
    list_signups_for_user,
    remove_event_signup,
    upsert_event,
)
from apiserver.data.user import UserNotFound, get_user
from apiserver.handlers.current_user import can_manage_event, resolve_current_user

logger = logging.getLogger("apiserver.handlers.features.events")


def serialize_event(row: EventRow) -> dict:
    return {
        "event_id": row.event_id,
        "title": row.title,
        "committee_tag": row.committee_tag,
        "description": row.description,
        "unsigning_until": row.unsigning_until,
    }


def parse_date(value: str) -> date | None:
    try:
        return date.fromisoformat(value)
    except TypeError, ValueError:
        return None


def list_events_handler(store_queue: StorageQueue) -> Response:
    rows = store_queue.execute(list_events)
    rows.sort(key=lambda r: r.title)
    return Response.json([serialize_event(r) for r in rows])


def add_event_handler(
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
        title = body["title"]
        unsigning_until = body["unsigning_until"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    committee_tag = body.get("committee_tag") or None
    description = body.get("description") or None

    if not can_manage_event(user, committee_tag):
        return Response.text("Forbidden", status_code=403)

    row = EventRow(
        event_id=generate_event_id(),
        title=title,
        committee_tag=committee_tag,
        description=description,
        unsigning_until=unsigning_until,
    )
    store_queue.execute(lambda store: upsert_event(store, row))
    logger.info(f"event added: {row.event_id} ({row.title})")
    return Response.json(serialize_event(row))


def update_event_handler(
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
        event_id = body["event_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    existing = store_queue.execute(lambda store: get_event(store, event_id))
    if existing is None:
        return Response.json({"error": "event_not_found"}, status_code=404)

    new_committee_tag = body.get("committee_tag", existing.committee_tag)
    if not can_manage_event(user, existing.committee_tag):
        return Response.text("Forbidden", status_code=403)
    if new_committee_tag != existing.committee_tag and not can_manage_event(
        user, new_committee_tag
    ):
        return Response.text(
            "Forbidden: cannot reassign event to that committee", status_code=403
        )

    updated = EventRow(
        event_id=existing.event_id,
        title=body.get("title", existing.title),
        committee_tag=new_committee_tag,
        description=body.get("description", existing.description),
        unsigning_until=body.get("unsigning_until", existing.unsigning_until),
    )
    store_queue.execute(lambda store: upsert_event(store, updated))
    return Response.json(serialize_event(updated))


def delete_event_handler(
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
        event_id = body["event_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    existing = store_queue.execute(lambda store: get_event(store, event_id))
    if existing is None:
        return Response.json({"error": "event_not_found"}, status_code=404)

    if not can_manage_event(user, existing.committee_tag):
        return Response.text("Forbidden", status_code=403)

    store_queue.execute(lambda store: delete_event(store, event_id))
    logger.info(f"event deleted: {event_id}")
    return Response.json({"success": True})


def resolve_signup_users(store: Storage, user_ids: list[str]) -> dict[str, dict]:
    """user_id -> {firstname, lastname} for display in signup lists."""
    result: dict[str, dict] = {}
    for uid in user_ids:
        user = get_user(store, uid)
        if isinstance(user, UserNotFound):
            continue
        result[uid] = {"firstname": user.firstname, "lastname": user.lastname}
    return result


def list_signups_handler(req: Request, store_queue: StorageQueue) -> Response:
    try:
        body = json.loads(req.body.decode("utf-8"))
        event_id = body["event_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def read(store: Storage) -> list[dict]:
        signups = list_signups_for_event(store, event_id)
        users = resolve_signup_users(store, [s.user_id for s in signups])
        rows = []
        for s in signups:
            entry = {"user_id": s.user_id}
            if s.user_id in users:
                entry.update(users[s.user_id])
            rows.append(entry)
        return rows

    return Response.json(store_queue.execute(read))


def signup_event_handler(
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
        event_id = body["event_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    def write(store: Storage) -> dict:
        if get_event(store, event_id) is None:
            return {"error": "event_not_found"}
        result = add_event_signup(store, event_id, user.user_id)
        if isinstance(result, EventSignupAlreadyExists):
            return {"success": True, "already_signed_up": True}
        return {"success": True, "already_signed_up": False}

    result = store_queue.execute(write)
    if "error" in result:
        return Response.json(result, status_code=404)
    return Response.json(result)


def unsign_event_handler(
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
        event_id = body["event_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    event = store_queue.execute(lambda store: get_event(store, event_id))
    if event is None:
        return Response.json({"error": "event_not_found"}, status_code=404)

    deadline = parse_date(event.unsigning_until)
    if deadline is None or date.today() >= deadline:
        return Response.json({"error": "unsigning_closed"}, status_code=403)

    removed = store_queue.execute(
        lambda store: remove_event_signup(store, event_id, user.user_id)
    )
    return Response.json({"success": True, "was_signed_up": removed})


def my_signups_handler(
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
) -> Response:
    """Return event_ids the current user is signed up for."""
    user = resolve_current_user(headers, auth_client, store_queue)
    if user is None:
        return Response.text("Unauthorized", status_code=401)

    signups = store_queue.execute(
        lambda store: list_signups_for_user(store, user.user_id)
    )
    return Response.json([s.event_id for s in signups])


def is_signed_up_handler(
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
        event_id = body["event_id"]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        return Response.text(f"Invalid request: {e}", status_code=400)

    result = store_queue.execute(
        lambda store: is_signed_up(store, event_id, user.user_id)
    )
    return Response.json({"signed_up": result})
