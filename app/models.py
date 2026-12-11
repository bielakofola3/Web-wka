from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from sqlalchemy.sql import func
import os

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg2://myco:myco@localhost:5432/mycoforum")

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
#s
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    posts = relationship("Post", back_populates="author")
    comments = relationship("Comment", back_populates="author")

class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    username_key = Column(String(64), primary_key=True)
    failed_attempts = Column(Integer, nullable=False, default=0)
    window_started_at = Column(Integer, nullable=False)
    locked_until = Column(Integer, nullable=True)

class TOTPFactor(Base):
    __tablename__ = "totp_factors"
    user_id = Column(Integer, ForeignKey("users.id"), primary_key=True)
    encrypted_secret = Column(String(512), nullable=False)
    enabled = Column(Boolean, nullable=False, default=False)
    last_counter = Column(Integer, nullable=False, default=-1)

class WebAuthnCredential(Base):
    __tablename__ = "webauthn_credentials"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    credential_id = Column(String(1024), unique=True, nullable=False)
    public_key = Column(String(2048), nullable=False)
    sign_count = Column(Integer, nullable=False, default=0)
    transports = Column(String(256), nullable=True)
    label = Column(String(80), nullable=False, default="Passkey")

class MFARecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    code_hash = Column(String(64), nullable=False, unique=True)

class WebAuthnChallenge(Base):
    __tablename__ = "webauthn_challenges"
    token = Column(String(64), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    purpose = Column(String(32), nullable=False)
    challenge = Column(String(256), nullable=False)
    expires_at = Column(Integer, nullable=False)
    consumed = Column(Boolean, nullable=False, default=False)

class Post(Base):
    __tablename__ = "posts"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    content = Column(Text, nullable=False)
    image_filename = Column(String(64), nullable=True)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    author = relationship("User", back_populates="posts")
    comments = relationship("Comment", back_populates="post", cascade="all, delete-orphan")

class Comment(Base):
    __tablename__ = "comments"
    id = Column(Integer, primary_key=True, index=True)
    content = Column(Text, nullable=False)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    post_id = Column(Integer, ForeignKey("posts.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    author = relationship("User", back_populates="comments")
    post = relationship("Post", back_populates="comments")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    Base.metadata.create_all(bind=engine)
