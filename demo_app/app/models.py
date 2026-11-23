from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import Column, String, DateTime, Enum as SQLEnum, Text, Integer, ForeignKey, Boolean, JSON, UniqueConstraint
from sqlalchemy.orm import relationship, declarative_base
from app.secret_storage import AuthenticatorSecret

Base = declarative_base()


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"
    OPERATOR = "operator"


class User(Base):
    __tablename__ = "users"
    
    id = Column(String(36), primary_key=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=False)
    role = Column(SQLEnum(Role), nullable=False, default=Role.OPERATOR)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False)
    totp_secret = Column(AuthenticatorSecret(), nullable=True)
    totp_enabled = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)
    
    tenant = relationship("Tenant", back_populates="users")
    sessions = relationship("Session", back_populates="user")
    audit_logs = relationship("AuditLog", back_populates="user")


class Tenant(Base):
    __tablename__ = "tenants"
    
    id = Column(String(36), primary_key=True)
    name = Column(String(255), nullable=False)
    slug = Column(String(100), unique=True, nullable=False, index=True)
    settings = Column(JSON, default={})
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    users = relationship("User", back_populates="tenant")
    sessions = relationship("Session", back_populates="tenant")


class Session(Base):
    __tablename__ = "sessions"
    
    id = Column(String(36), primary_key=True)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=False)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False)
    session_token = Column(String(255), unique=True, nullable=False, index=True)
    ip_address = Column(String(45), nullable=False)
    user_agent = Column(Text, nullable=False)
    device_fingerprint = Column(String(64), nullable=True)
    risk_score = Column(Integer, default=0)
    status = Column(String(20), default="active")
    totp_verified = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_activity = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    revoked_reason = Column(String(255), nullable=True)
    
    user = relationship("User", back_populates="sessions")
    tenant = relationship("Tenant", back_populates="sessions")
    biometrics = relationship("BiometricData", back_populates="session")


class BiometricData(Base):
    __tablename__ = "biometric_data"
    
    id = Column(String(36), primary_key=True)
    session_id = Column(String(36), ForeignKey("sessions.id"), nullable=False)
    keystroke_features = Column(JSON, nullable=True)
    mouse_features = Column(JSON, nullable=True)
    touch_features = Column(JSON, nullable=True)
    anomaly_score = Column(Integer, default=0)
    collected_at = Column(DateTime, default=datetime.utcnow)
    
    session = relationship("Session", back_populates="biometrics")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    
    id = Column(String(36), primary_key=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True)
    session_id = Column(String(36), ForeignKey("sessions.id"), nullable=True)
    action = Column(String(100), nullable=False)
    resource_type = Column(String(100), nullable=True)
    resource_id = Column(String(100), nullable=True)
    risk_score = Column(Integer, default=0)
    decision = Column(String(20), nullable=True)
    details = Column(JSON, default={})
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    previous_hash = Column(String(64), nullable=True)
    current_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    
    user = relationship("User", back_populates="audit_logs")


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: str
    role: Role = Role.OPERATOR
    tenant_id: str


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: Role
    tenant_id: str
    totp_enabled: bool
    is_active: bool
    created_at: datetime
    
    class Config:
        from_attributes = True


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    totp_code: Optional[str] = None


class TransferRequest(BaseModel):
    recipient: EmailStr
    amount: float = Field(gt=0)
    description: Optional[str] = None


class RiskAssessmentResponse(BaseModel):
    session_id: str
    risk_score: dict
    action: str
    reason: str
    step_up_methods: list[str] = []


class BiometricRequest(BaseModel):
    session_id: str
    keystroke_features: Optional[dict] = None
    mouse_features: Optional[dict] = None
    touch_features: Optional[dict] = None

class Transfer(Base):
    __tablename__ = "transfers"
    id = Column(String(36), primary_key=True)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=False)
    session_id = Column(String(36), ForeignKey("sessions.id"), nullable=False)
    tenant_id = Column(String(36), nullable=False)
    recipient = Column(String(255), nullable=False)
    amount = Column(String(40), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="pending")
    created_at = Column(DateTime, default=datetime.utcnow)


class Incident(Base):
    __tablename__ = 'incidents'
    id = Column(String(36),primary_key=True)
    tenant_id = Column(String(36),nullable=False,index=True)
    title = Column(String(255),nullable=False)
    severity = Column(String(20),default='medium')
    status = Column(String(20),default='open')
    assignee = Column(String(255),default='Unassigned')
    notes = Column(Text,default='')
    session_id = Column(String(36),nullable=True)
    created_at = Column(DateTime,default=datetime.utcnow)


class SignupEnrollment(Base):
    __tablename__ = 'signup_enrollments'
    token_hash = Column(String(64),primary_key=True)
    payload = Column(JSON,nullable=False)
    expires_at = Column(DateTime,nullable=False)
    attempts = Column(Integer,nullable=False,default=0)
    completed = Column(Boolean,nullable=False,default=False)


class BiometricProfile(Base):
    __tablename__ = 'biometric_profiles'
    user_id = Column(String(36),ForeignKey('users.id'),primary_key=True)
    tenant_id = Column(String(36),nullable=False)
    baseline = Column(JSON,nullable=False)
    enabled = Column(Boolean,nullable=False,default=True)
    enrolled_at = Column(DateTime,default=datetime.utcnow)


class RequestObservation(Base):
    __tablename__ = 'request_observations'
    id = Column(String(36),primary_key=True)
    session_id = Column(String(36),index=True,nullable=False)
    tenant_id = Column(String(36),nullable=False)
    recorded_at = Column(DateTime,default=datetime.utcnow,index=True)


class PasskeyCredential(Base):
    __tablename__ = 'passkey_credentials'
    id = Column(String(36),primary_key=True)
    user_id = Column(String(36),ForeignKey('users.id'),nullable=False,index=True)
    tenant_id = Column(String(36),nullable=False)
    credential_id = Column(Text,unique=True,nullable=False)
    public_key = Column(Text,nullable=False)
    sign_count = Column(Integer,nullable=False,default=0)
    name = Column(String(100),nullable=False)
    rp_id = Column(String(255),nullable=False)
    transports = Column(JSON,default=list)
    backed_up = Column(Boolean,default=False)
    created_at = Column(DateTime,default=datetime.utcnow)
    last_used_at = Column(DateTime,nullable=True)


class PasskeyChallenge(Base):
    __tablename__ = 'passkey_challenges'
    token_hash = Column(String(64),primary_key=True)
    challenge = Column(Text,nullable=False)
    purpose = Column(String(20),nullable=False)
    user_id = Column(String(36),nullable=True)
    session_id = Column(String(36),nullable=True)
    expires_at = Column(DateTime,nullable=False)
    used = Column(Boolean,default=False,nullable=False)
    credential_name = Column(String(100),nullable=True)


class EnforcementReplay(Base):
    __tablename__ = "enforcement_replays"

    id = Column(String(36), primary_key=True)
    tenant_id = Column(String(36), nullable=False, index=True)
    user_id = Column(String(36), nullable=False)
    scenario = Column(String(40), nullable=False)
    status = Column(String(20), nullable=False)
    evidence = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ConnectedWebsite(Base):
    __tablename__ = "connected_websites"
    __table_args__ = (UniqueConstraint("tenant_id", "origin"),)

    id = Column(String(36), primary_key=True)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    origin = Column(String(255), nullable=False)
    key_digest = Column(String(64), unique=True)
    key_hint = Column(String(24))
    sandbox = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    tenant = relationship("Tenant")


class WebsiteSession(Base):
    __tablename__ = "website_sessions"
    __table_args__ = (UniqueConstraint("website_id", "external_digest"),)

    id = Column(String(36), primary_key=True)
    website_id = Column(String(36), ForeignKey("connected_websites.id"), nullable=False, index=True)
    external_digest = Column(String(64), nullable=False)
    baseline = Column(JSON, nullable=False)
    current = Column(JSON, nullable=False)
    decision = Column(JSON, nullable=False, default=dict)
    state = Column(String(20), nullable=False, default="active")
    revision = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)


class SignInWindow(Base):
    __tablename__ = "signin_windows"

    scope = Column(String(64), primary_key=True)
    window = Column(Integer, primary_key=True)
    attempts = Column(Integer, nullable=False)


class AuthenticatorUse(Base):
    __tablename__ = "authenticator_uses"

    user_id = Column(String(36), primary_key=True)
    counter = Column(Integer, nullable=False)
