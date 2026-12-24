from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from app.db import Db, Item, Loan
from app.deps import Member
from app.schemas import LoanIn, LoanOut

router = APIRouter()


@router.get("", response_model=list[LoanOut])
def my_loans(member: Member, db: Db):
    return db.scalars(select(Loan).where(Loan.borrower_id == member.id).order_by(Loan.due)).all()


@router.post("", response_model=LoanOut, status_code=201)
def borrow(loan: LoanIn, member: Member, db: Db):
    if db.get(Item, loan.item_id) is None:
        raise HTTPException(status_code=404, detail="Item not found")
    if db.scalar(select(Loan).where(Loan.item_id == loan.item_id)):
        raise HTTPException(status_code=409, detail="Someone else has it right now")
    row = Loan(item_id=loan.item_id, borrower_id=member.id, due=loan.due)
    db.add(row)
    db.commit()
    return row


@router.get("/{loan_id}", response_model=LoanOut)
def one_loan(loan_id: int, member: Member, db: Db):
    loan = db.get(Loan, loan_id)
    if loan is None or loan.borrower_id != member.id:
        raise HTTPException(status_code=404, detail="Loan not found")
    return loan


@router.delete("/{loan_id}", status_code=204)
def give_back(loan_id: int, member: Member, db: Db):
    loan = db.get(Loan, loan_id)
    if loan is None or loan.borrower_id != member.id:
        raise HTTPException(status_code=404, detail="Loan not found")
    db.delete(loan)
    db.commit()
