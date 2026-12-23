import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlencode, urlparse

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from passlib.context import CryptContext
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sso_central.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

JWT_SECRET = os.getenv("JWT_SECRET", "thao_super_secret_key_change_me_2026")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "120"))

ALLOWED_REDIRECT_ORIGINS = {
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:8002",
    "http://localhost:8002",
    "http://127.0.0.1:8003",
    "http://localhost:8003",
    "http://127.0.0.1:8005",
    "http://localhost:8005",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "https://central-hub-0jsk.onrender.com",
    "https://iris-fastapi-5myq.onrender.com",
    "https://breast-cancer-svm-api-f3vr.onrender.com",
    "https://air-quality-forecast-platform-818y.onrender.com",
    "https://moviematch-kxlm.onrender.com",
}

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# --- DATABASE MODELS ---
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    full_name = Column(String(100), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="user")  # user | admin
    allowed_apps = Column(String(100), default="da1,da2,da3,da4")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ApiKey(Base):
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    key_name = Column(String(80), nullable=False)
    api_key = Column(String(120), unique=True, index=True, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


Base.metadata.create_all(bind=engine)


# --- SCHEMAS ---
class RegisterRequest(BaseModel):
    username: str
    full_name: str
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


class CreateApiKeyRequest(BaseModel):
    key_name: str


class VerifyRequest(BaseModel):
    token: Optional[str] = None
    api_key: Optional[str] = None
    app_id: Optional[str] = None  # ví dụ: "da1", "da2", "da3", "da4"


# --- APP INIT ---
app = FastAPI(title="Central SSO & Identity Service", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Khi deploy có thể giới hạn domain hub và da1-da4
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_access_token(user: User) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role,
        "allowed_apps": user.allowed_apps.split(",") if user.allowed_apps else [],
        "exp": expire,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token đã hết hạn, vui lòng đăng nhập lại qua SSO.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token không hợp lệ.")


def _is_allowed_redirect(redirect_uri: Optional[str]) -> Optional[str]:
    if not redirect_uri:
        return None
    parsed = urlparse(redirect_uri.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return redirect_uri.strip() if origin in ALLOWED_REDIRECT_ORIGINS else None


# --- ROUTES ---
@app.get("/health")
def health_check():
    return {"status": "ok", "service": "sso-service"}


@app.post("/api/auth/register")
def register(data: RegisterRequest, db: Session = Depends(get_db)):
    username = data.username.strip().lower()
    if len(username) < 3 or len(data.password) < 4:
        raise HTTPException(status_code=400, detail="Username tối thiểu 3 ký tự, mật khẩu tối thiểu 4 ký tự.")

    if db.query(User).filter(User.username == username).first():
        raise HTTPException(status_code=409, detail="Tên đăng nhập đã tồn tại.")

    user = User(
        username=username,
        full_name=data.full_name.strip() or username,
        password_hash=pwd_context.hash(data.password),
        role="user",
        allowed_apps="da1,da2,da3,da4",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user)
    return {
        "message": "Đăng ký thành công",
        "access_token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": user.role,
            "allowed_apps": user.allowed_apps.split(","),
        },
    }


@app.post("/api/auth/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    username = data.username.strip().lower()
    user = db.query(User).filter(User.username == username).first()
    if not user or not pwd_context.verify(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Sai tên đăng nhập hoặc mật khẩu.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Tài khoản đã bị khóa.")

    token = create_access_token(user)
    return {
        "message": "Đăng nhập SSO thành công",
        "access_token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": user.role,
            "allowed_apps": user.allowed_apps.split(","),
        },
    }


@app.post("/api/auth/verify")
def verify_identity(data: VerifyRequest, db: Session = Depends(get_db)):
    """Endpoint để 4 dự án (da1-da4) gọi kiểm tra JWT hoặc API Key."""
    if data.token:
        payload = decode_token(data.token)
        allowed = payload.get("allowed_apps", [])
        if data.app_id and data.app_id not in allowed and payload.get("role") != "admin":
            raise HTTPException(status_code=403, detail=f"Tài khoản không có quyền truy cập {data.app_id}.")
        return {
            "valid": True,
            "auth_type": "jwt",
            "user_id": int(payload["sub"]),
            "username": payload["username"],
            "full_name": payload["full_name"],
            "role": payload["role"],
        }

    if data.api_key:
        key_obj = db.query(ApiKey).filter(ApiKey.api_key == data.api_key, ApiKey.is_active == True).first()
        if not key_obj:
            raise HTTPException(status_code=401, detail="API Key không hợp lệ hoặc đã bị thu hồi.")
        user = db.query(User).filter(User.id == key_obj.user_id, User.is_active == True).first()
        if not user:
            raise HTTPException(status_code=403, detail="Chủ sở hữu API Key không hợp lệ.")
        allowed = user.allowed_apps.split(",") if user.allowed_apps else []
        if data.app_id and data.app_id not in allowed and user.role != "admin":
            raise HTTPException(status_code=403, detail=f"API Key không có quyền truy cập {data.app_id}.")
        return {
            "valid": True,
            "auth_type": "api_key",
            "user_id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": user.role,
        }

    raise HTTPException(status_code=400, detail="Thiếu token hoặc api_key để xác thực.")


@app.get("/api/auth/sso-redirect")
def sso_redirect(
    redirect_uri: str = Query(...),
    authorization: Optional[str] = Header(None),
):
    safe_target = _is_allowed_redirect(redirect_uri)
    if not safe_target:
        raise HTTPException(status_code=400, detail="redirect_uri không nằm trong danh sách cho phép.")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Thiếu token SSO.")

    token = authorization.split(" ", 1)[1].strip()
    decode_token(token)

    sep = "&" if "?" in safe_target else "?"
    return RedirectResponse(
        url=f"{safe_target}{sep}{urlencode({'sso_token': token})}",
        status_code=302,
    )


@app.post("/api/keys")
def create_api_key(
    data: CreateApiKeyRequest,
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Cần đăng nhập SSO để tạo API Key.")
    payload = decode_token(authorization.split(" ", 1)[1])
    user_id = int(payload["sub"])

    raw_key = f"mlhub_{secrets.token_urlsafe(24)}"
    new_key = ApiKey(user_id=user_id, key_name=data.key_name.strip() or "Default Key", api_key=raw_key)
    db.add(new_key)
    db.commit()
    return {"key_name": new_key.key_name, "api_key": raw_key}


@app.get("/api/keys")
def list_api_keys(
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Cần đăng nhập SSO.")
    payload = decode_token(authorization.split(" ", 1)[1])
    user_id = int(payload["sub"])
    keys = db.query(ApiKey).filter(ApiKey.user_id == user_id, ApiKey.is_active == True).all()
    return [{"id": k.id, "key_name": k.key_name, "api_key": k.api_key} for k in keys]


@app.get("/api/auth/me")
def get_me(
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Cần đăng nhập SSO.")
    token = authorization.split(" ", 1)[1]
    payload = decode_token(token)
    user_id = int(payload["sub"])
    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=404, detail="Không tìm thấy tài khoản.")
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role,
        "allowed_apps": user.allowed_apps.split(",") if user.allowed_apps else [],
    }


app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def serve_sso_ui(redirect_uri: Optional[str] = None):
    if redirect_uri and not _is_allowed_redirect(redirect_uri):
        raise HTTPException(status_code=400, detail="redirect_uri không hợp lệ.")
    return FileResponse("static/index.html")