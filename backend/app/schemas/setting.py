from datetime import datetime

from pydantic import BaseModel


class SettingResponse(BaseModel):
    key: str
    value: str
    updated_at: datetime


class SettingUpdate(BaseModel):
    value: str