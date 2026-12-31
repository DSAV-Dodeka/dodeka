"""Resolve the current user from session cookies for handlers.

Route-level ``PermissionConfig.require(...)`` validates permissions but does not
hand the user_id to the handler. Handlers that need the acting user (to record
ownership, to run fine-grained permission checks, etc.) call
``resolve_current_user`` to recover that information. Primary session is tried
first, then secondary as a fallback — matching ``check_access``.
"""

import time

from freetser import Storage
from freetser.server import StorageQueue

from apiserver.data.client import AuthClient
from apiserver.data.user import UserInfo, get_user_info
from apiserver.server import (
    SESSION_COOKIE_PRIMARY,
    SESSION_COOKIE_SECONDARY,
    InvalidSessionToken,
    get_cookie_value,
    validate_session,
)


def resolve_current_user(
    headers: dict[str, str],
    auth_client: AuthClient,
    store_queue: StorageQueue,
) -> UserInfo | None:
    """Return the current user's info + permissions, or None if no valid session."""
    for cookie in (SESSION_COOKIE_PRIMARY, SESSION_COOKIE_SECONDARY):
        token = get_cookie_value(headers, cookie)
        if token is None:
            continue
        validation = validate_session(auth_client, token, store_queue)
        if isinstance(validation, InvalidSessionToken):
            continue
        timestamp = int(time.time())
        user_id = validation.user_id

        def fetch(store: Storage) -> UserInfo | None:
            return get_user_info(store, timestamp, user_id)

        user = store_queue.execute(fetch)
        if user is not None:
            return user
    return None


def can_manage_event(user: UserInfo, committee_tag: str | None) -> bool:
    """Board/admin can always manage; committees can manage events with their tag."""
    if "admin" in user.permissions or "bestuur" in user.permissions:
        return True
    if committee_tag is not None and committee_tag in user.permissions:
        return True
    return False
