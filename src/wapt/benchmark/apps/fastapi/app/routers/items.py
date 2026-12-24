from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from app.db import Db, Item
from app.deps import Member
from app.schemas import ItemIn, ItemOut

router = APIRouter()


@router.get("", response_model=list[ItemOut])
def list_items(db: Db, q: str = "", page: int = 1):
    found = select(Item).where(Item.name.ilike(f"%{q}%")).order_by(Item.name).limit(50).offset(50 * (max(page, 1) - 1))
    return db.scalars(found).all()


@router.post("", response_model=ItemOut, status_code=201)
def add_item(item: ItemIn, member: Member, db: Db):
    row = Item(owner_id=member.id, **item.model_dump())
    db.add(row)
    db.commit()
    return row


@router.put("/{item_id}", response_model=ItemOut)
def change_item(item_id: int, item: ItemIn, member: Member, db: Db):
    row = db.get(Item, item_id)
    if row is None or row.owner_id != member.id:
        raise HTTPException(status_code=404, detail="Item not found")
    for key, value in item.model_dump().items():
        setattr(row, key, value)
    db.commit()
    return row


@router.delete("/{item_id}", status_code=204)
def remove_item(item_id: int, member: Member, db: Db):
    row = db.get(Item, item_id)
    if row is None or row.owner_id != member.id:
        raise HTTPException(status_code=404, detail="Item not found")
    db.delete(row)
    db.commit()
