import sqlite3

from flask import Blueprint, abort, g, request, session
from pydantic import BaseModel, Field

from club.guards import members_only, note_member
from club.limits import limiter
from club.passwords import NOBODY, hash_password, password_fits


class Credentials(BaseModel):
    email: str = Field(max_length=200, pattern=r"^[^@\s]+@[^@\s]+$")
    password: str = Field(min_length=10, max_length=200)


class NewPassword(BaseModel):
    current: str = Field(max_length=200)
    next: str = Field(min_length=10, max_length=200)


def account_routes(db) -> Blueprint:
    routes = Blueprint("account", __name__)
    signed_in = members_only(db)
    few_tries = limiter.limit("5 per minute")

    @routes.post("/signup")
    @few_tries
    def signup():
        body = Credentials.model_validate(request.get_json())
        try:
            member_id = db.change("INSERT INTO members (email, password_hash) VALUES (?, ?)", body.email.lower(), hash_password(body.password))
        except sqlite3.IntegrityError:
            abort(409)
        session.clear()
        session["member_id"] = member_id
        return {"email": body.email}, 201

    @routes.post("/login")
    @few_tries
    def login():
        body = Credentials.model_validate(request.get_json())
        member = db.one("SELECT * FROM members WHERE email = ?", body.email.lower())
        fits = password_fits(body.password, member["password_hash"] if member else NOBODY)
        if member is None or not fits:
            abort(401)
        session.clear()
        session["member_id"] = member["id"]
        return {"email": member["email"]}

    @routes.post("/logout")
    def logout():
        session.clear()
        return {"ok": True}

    @routes.get("/status")
    @note_member(db)
    def status():
        return {"email": g.member["email"] if g.member else None}

    @routes.get("/me")
    @signed_in
    def me():
        return {"email": g.member["email"]}

    @routes.put("/me/password")
    @signed_in
    def change_password():
        body = NewPassword.model_validate(request.get_json())
        if not password_fits(body.current, g.member["password_hash"]):
            abort(400)
        db.change("UPDATE members SET password_hash = ? WHERE id = ?", hash_password(body.next), g.member["id"])
        return {"ok": True}

    return routes
