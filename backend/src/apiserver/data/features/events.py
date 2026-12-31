"""Events + per-user event signups.

Tables:
  events[event_id] -> JSON of EventRow
  event_signups[{event_id}:{user_id}] -> empty bytes

``unsigning_until`` is an ISO 8601 date ("YYYY-MM-DD"). Setting it to
"2000-01-01" means unsigning is disallowed at all times — handlers interpret
this convention, the storage layer does not.

The event_signups key is the composite ``{event_id}:{user_id}`` so (event, user)
uniqueness is enforced by the storage layer itself (``store.add`` raises
EntryAlreadyExists on duplicates). The row body is empty because both fields
are reconstructible from the key.
"""

import json
import secrets
from dataclasses import dataclass

from freetser import Storage
from freetser.storage import EntryAlreadyExists

EVENTS_TABLE = "events"
EVENT_SIGNUPS_TABLE = "event_signups"


@dataclass
class EventRow:
    event_id: str
    title: str
    unsigning_until: str
    committee_tag: str | None = None
    description: str | None = None


@dataclass
class EventSignup:
    event_id: str
    user_id: str


def generate_event_id() -> str:
    return secrets.token_urlsafe(16)


def serialize_event(row: EventRow) -> bytes:
    return json.dumps(
        {
            "event_id": row.event_id,
            "title": row.title,
            "committee_tag": row.committee_tag,
            "description": row.description,
            "unsigning_until": row.unsigning_until,
        }
    ).encode("utf-8")


def deserialize_event(data: bytes) -> EventRow:
    d = json.loads(data.decode("utf-8"))
    return EventRow(
        event_id=d["event_id"],
        title=d["title"],
        committee_tag=d.get("committee_tag"),
        description=d.get("description"),
        unsigning_until=d["unsigning_until"],
    )


def upsert_event(store: Storage, row: EventRow) -> None:
    store.overwrite(EVENTS_TABLE, row.event_id, serialize_event(row), expires_at=0)


def get_event(store: Storage, event_id: str) -> EventRow | None:
    result = store.get(EVENTS_TABLE, event_id)
    if result is None:
        return None
    return deserialize_event(result[0])


def list_events(store: Storage) -> list[EventRow]:
    rows = []
    for key in store.list_keys(EVENTS_TABLE):
        result = store.get(EVENTS_TABLE, key)
        if result is not None:
            rows.append(deserialize_event(result[0]))
    return rows


def delete_event(store: Storage, event_id: str) -> bool:
    """Delete the event and all its signup rows."""
    deleted = store.delete(EVENTS_TABLE, event_id)
    prefix = f"{event_id}:"
    for key in store.list_keys(EVENT_SIGNUPS_TABLE):
        if key.startswith(prefix):
            store.delete(EVENT_SIGNUPS_TABLE, key)
    return deleted


def signup_key(event_id: str, user_id: str) -> str:
    return f"{event_id}:{user_id}"


def is_signed_up(store: Storage, event_id: str, user_id: str) -> bool:
    return store.get(EVENT_SIGNUPS_TABLE, signup_key(event_id, user_id)) is not None


@dataclass
class EventSignupAlreadyExists:
    event_id: str
    user_id: str


def add_event_signup(
    store: Storage, event_id: str, user_id: str
) -> EventSignup | EventSignupAlreadyExists:
    """Idempotent: returns EventSignupAlreadyExists if the row already exists."""
    try:
        store.add(EVENT_SIGNUPS_TABLE, signup_key(event_id, user_id), b"", expires_at=0)
    except EntryAlreadyExists:
        return EventSignupAlreadyExists(event_id=event_id, user_id=user_id)
    return EventSignup(event_id=event_id, user_id=user_id)


def remove_event_signup(store: Storage, event_id: str, user_id: str) -> bool:
    return store.delete(EVENT_SIGNUPS_TABLE, signup_key(event_id, user_id))


def list_signups_for_event(store: Storage, event_id: str) -> list[EventSignup]:
    prefix = f"{event_id}:"
    signups = []
    for key in store.list_keys(EVENT_SIGNUPS_TABLE):
        if key.startswith(prefix):
            signups.append(EventSignup(event_id=event_id, user_id=key[len(prefix) :]))
    return signups


def list_signups_for_user(store: Storage, user_id: str) -> list[EventSignup]:
    suffix = f":{user_id}"
    signups = []
    for key in store.list_keys(EVENT_SIGNUPS_TABLE):
        if key.endswith(suffix):
            signups.append(EventSignup(event_id=key[: -len(suffix)], user_id=user_id))
    return signups
