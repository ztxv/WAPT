from functools import wraps

from flask import abort, g, session


def note_member(db):
    """Notes who is asking, if we know. Lets everyone through."""

    def wrap(view):
        @wraps(view)
        def noted(*args, **kwargs):
            g.member = db.one("SELECT * FROM members WHERE id = ?", session.get("member_id"))
            return view(*args, **kwargs)

        return noted

    return wrap


def members_only(db):
    """Stops the request unless a member is logged in."""

    def wrap(view):
        @wraps(view)
        def checked(*args, **kwargs):
            g.member = db.one("SELECT * FROM members WHERE id = ?", session.get("member_id"))
            if g.member is None:
                abort(401)
            return view(*args, **kwargs)

        return checked

    return wrap
