import hmac

from fastapi import APIRouter, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.db import Db, User
from app.deps import Member, limiter
from app.schemas import Credentials
from app.security import hash_password, password_matches

router = APIRouter()


def check_csrf(request: Request, sent: str) -> None:
    if not hmac.compare_digest(request.session.get("csrf", ""), sent):
        raise HTTPException(status_code=403, detail="Reload the page and try again")


@router.post("/register", status_code=201)
@limiter.limit("10/hour")
def register(request: Request, details: Credentials, db: Db, x_csrf_token: str = Header()):
    check_csrf(request, x_csrf_token)
    user = User(email=details.email.lower(), password_hash=hash_password(details.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        raise HTTPException(status_code=409, detail="That email can't be used") from None
    request.session.clear()
    request.session["member_id"] = user.id
    return {"email": user.email}


@router.post("/login")
@limiter.limit("5/minute")
def login(request: Request, details: Credentials, db: Db, x_csrf_token: str = Header()):
    check_csrf(request, x_csrf_token)
    user = db.scalar(select(User).where(User.email == details.email.lower()))
    if not password_matches(details.password, user.password_hash if user else None):
        raise HTTPException(status_code=401, detail="Wrong email or password")
    request.session.clear()
    request.session["member_id"] = user.id
    return {"email": user.email}


@router.post("/logout", status_code=204)
def logout(request: Request):
    request.session.clear()


@router.get("/me")
def me(member: Member):
    return {"email": member.email}
