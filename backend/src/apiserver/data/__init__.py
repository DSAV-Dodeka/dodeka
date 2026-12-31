"""Data layer — database table definitions and operations.

DB_TABLES lists every table used by the application. It is the single
source of truth for both storage initialisation (start_storage_thread)
and full-reset (cmdhandler_reset).
"""

from apiserver.data.features.birthdays import BIRTHDAYS_TABLE
from apiserver.data.features.events import EVENT_SIGNUPS_TABLE, EVENTS_TABLE
from apiserver.data.features.files import FILES_TABLE
from apiserver.data.features.focus import FOCUS_TABLE
from apiserver.data.features.links import LINKS_TABLE
from apiserver.data.features.private_kv import PRIVATE_TABLE
from apiserver.data.features.trainings import (
    DISCIPLINES_BY_COMBO_TABLE,
    DISCIPLINES_TABLE,
    SIGN_UPS_TABLE,
    TRAININGS_TABLE,
)
from apiserver.data.outbox import OUTBOX_TABLE
from apiserver.data.registrations import (
    REGISTRATIONS_BY_BONDSNUMMER_TABLE,
    REGISTRATIONS_BY_EMAIL_TABLE,
    REGISTRATIONS_TABLE,
)
from apiserver.sync import SYSTEM_USERS_TABLE
from apiserver.tooling.codes import CODES_TABLE

DB_TABLES = [
    "users",
    "users_by_email",
    "users_by_bondsnummer",
    REGISTRATIONS_TABLE,
    REGISTRATIONS_BY_EMAIL_TABLE,
    REGISTRATIONS_BY_BONDSNUMMER_TABLE,
    OUTBOX_TABLE,
    "sync_state",
    "sync",
    "sync_decisions",
    "volta_data",
    "metadata",
    "session_cache",
    BIRTHDAYS_TABLE,
    PRIVATE_TABLE,
    SYSTEM_USERS_TABLE,
    CODES_TABLE,
    FILES_TABLE,
    LINKS_TABLE,
    FOCUS_TABLE,
    EVENTS_TABLE,
    EVENT_SIGNUPS_TABLE,
    TRAININGS_TABLE,
    DISCIPLINES_TABLE,
    DISCIPLINES_BY_COMBO_TABLE,
    SIGN_UPS_TABLE,
]
