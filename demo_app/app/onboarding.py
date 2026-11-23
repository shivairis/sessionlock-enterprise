"""Workspace registration helpers. Pending records never grant workspace access."""
import hashlib,re
from zoneinfo import ZoneInfo,ZoneInfoNotFoundError
from pydantic import BaseModel,EmailStr,Field,field_validator

class WorkspaceSignup(BaseModel):
    full_name: str = Field(min_length=2,max_length=120)
    email: EmailStr
    password: str = Field(min_length=12,max_length=72)
    organization: str = Field(min_length=2,max_length=120)
    slug: str = Field(min_length=3,max_length=60,pattern=r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
    industry: str = Field(min_length=2,max_length=80)
    country: str = Field(min_length=2,max_length=80)
    timezone: str = 'Asia/Kolkata'
    team_size: str = '1–10'
    @field_validator('full_name','organization','industry','country')
    @classmethod
    def nonblank(cls,value):
        if not value.strip():raise ValueError('Required')
        return value.strip()
    @field_validator('password')
    @classmethod
    def password_strength(cls,value):
        if len(value.encode())>72 or not re.search('[A-Za-z]',value) or not re.search('[0-9]',value):raise ValueError('Use letters and numbers, up to 72 bytes')
        return value
    @field_validator('timezone')
    @classmethod
    def valid_timezone(cls,value):
        try:ZoneInfo(value)
        except (ZoneInfoNotFoundError,ValueError):raise ValueError('Choose a valid time zone')
        return value
    @field_validator('team_size')
    @classmethod
    def valid_size(cls,value):
        if value not in {'1–10','11–50','51–200','201–1000','1000+'}:raise ValueError('Invalid team size')
        return value

def digest_token(token):return hashlib.sha256(token.encode()).hexdigest()
