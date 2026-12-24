from datetime import date

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=200)


class ItemIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=2000)


class ItemOut(ItemIn):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_id: int


class LoanIn(BaseModel):
    item_id: int
    due: date


class LoanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    item_id: int
    due: date
