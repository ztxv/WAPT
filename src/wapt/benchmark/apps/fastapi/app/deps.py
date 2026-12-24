from typing import Annotated

from fastapi import Depends, HTTPException, Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.db import Db, User

limiter = Limiter(key_func=get_remote_address)


def get_member(request: Request, db: Db) -> User:
    member_id = request.session.get("member_id")
    member = db.get(User, member_id) if member_id else None
    if member is None:
        raise HTTPException(status_code=401, detail="Please log in")
    return member


Member = Annotated[User, Depends(get_member)]
