import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer
from sqlalchemy.orm import Session
from database import SessionLocal
import models
from security import decode_access_token

# מגדיר שהקריאות מצפות לכותרת Authorization: Bearer <token>
bearer = HTTPBearer(auto_error=False)


def get_db():
    """פותחת חיבור למסד לכל בקשה וסוגרת בסיומה."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(creds=Depends(bearer), db: Session = Depends(get_db)):
    """קוראת את הטוקן ומחזירה את המשתמש. אין טוקן או טוקן לא תקין = 401."""
    error = HTTPException(
        status_code=401,
        detail="לא מחובר או שהטוקן אינו תקין",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if creds is None:
        raise error
    try:
        payload = decode_access_token(creds.credentials)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise error
    user = db.get(models.User, user_id)
    if user is None or not user.is_active:
        raise error
    return user


def forbid_secretary(user: models.User = Depends(get_current_user)):
    """לפעולות כתיבה: מזכיר מקבל 403 (קריאה בלבד)."""
    if user.role == "secretary":
        raise HTTPException(status_code=403, detail="למזכיר יש הרשאת קריאה בלבד")
    return user