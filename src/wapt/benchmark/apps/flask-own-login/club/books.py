from flask import Blueprint, g, request
from pydantic import BaseModel, Field

from club.guards import members_only


class NewBook(BaseModel):
    title: str = Field(min_length=1, max_length=200)


def book_routes(db) -> Blueprint:
    routes = Blueprint("books", __name__)
    signed_in = members_only(db)

    @routes.get("/books")
    @signed_in
    def list_books():
        return [dict(row) for row in db.all("SELECT id, title FROM books ORDER BY title")]

    @routes.post("/books")
    @signed_in
    def add_book():
        book = NewBook.model_validate(request.get_json())
        return {"id": db.change("INSERT INTO books (title, added_by) VALUES (?, ?)", book.title, g.member["id"])}, 201

    return routes
