from pydantic import BaseModel, EmailStr
from typing import Optional
from datetime import datetime, date


# ---------- Users ----------
class UserCreate(BaseModel):
    # בכוונה אין כאן role: הרשמה תמיד נותנת תפקיד "user"
    name: str
    email: EmailStr
    userName: str
    password: str


class UserOut(BaseModel):
    id: int
    name: str
    email: EmailStr
    role: str
    is_active: bool
    created_at: datetime
    userName: Optional[str] = None

    class Config:
        from_attributes = True


# ---------- Projects ----------
class ProjectCreate(BaseModel):
    name: str
    description: Optional[str] = None


class ProjectUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None


class ProjectOut(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    owner_id: Optional[int] = None
    created_at: datetime

    class Config:
        from_attributes = True


# ---------- Tasks ----------
class TaskCreate(BaseModel):
    title: str
    description: Optional[str] = None
    status: Optional[str] = "todo"
    priority: Optional[str] = "low"
    user_id: Optional[int] = None
    project_id: Optional[int] = None
    due_date: date
    estimated_hours: int


class TaskUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    user_id: Optional[int] = None
    project_id: Optional[int] = None
    due_date: Optional[date] = None
    estimated_hours: Optional[int] = None


class TaskOut(BaseModel):
    id: int
    title: str
    description: Optional[str] = None
    status: str
    priority: str
    user_id: Optional[int] = None
    project_id: Optional[int] = None
    created_at: datetime
    due_date: Optional[date] = None
    estimated_hours: Optional[int] = None

    class Config:
        from_attributes = True


# ---------- Comments ----------
class CommentCreate(BaseModel):
    content: str
    task_id: int


class CommentOut(BaseModel):
    id: int
    content: str
    task_id: int
    user_id: int
    created_at: datetime

    class Config:
        from_attributes = True


# ---------- Auth ----------
class LoginRequest(BaseModel):
    userName: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"