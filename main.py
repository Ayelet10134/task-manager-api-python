from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
import models
import schemas
from deps import get_db, get_current_user, forbid_secretary
from security import hash_password, verify_password, create_access_token

app = FastAPI(title="מערכת ניהול משימות")


def check_owner(owner_id, user):
    """משתמש רגיל (user) רשאי לגעת רק ברשומות שלו. מנהל ומזכיר עוברים."""
    if user.role == "user" and owner_id != user.id:
        raise HTTPException(status_code=403, detail="אין לך הרשאה לנתון הזה")


# =====================================================
# Auth: פתוחים לכולם (בלי טוקן)
# =====================================================
@app.post("/register", response_model=schemas.UserOut, status_code=status.HTTP_201_CREATED)
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    exists = db.query(models.User).filter(
        (models.User.email == user.email) | (models.User.userName == user.userName)
    ).first()
    if exists:
        raise HTTPException(status_code=400, detail="האימייל או שם המשתמש כבר קיימים")
    new_user = models.User(
        name=user.name,
        email=user.email,
        role="user",  # הרשמה תמיד נותנת הרשאת משתמש
        userName=user.userName,
        password=hash_password(user.password),
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@app.post("/login", response_model=schemas.TokenResponse)
def login(credentials: schemas.LoginRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.userName == credentials.userName).first()
    # אותה הודעה גם אם המשתמש לא קיים וגם אם הסיסמה שגויה: לא חושפים מי קיים
    if not user or not user.password or not verify_password(credentials.password, user.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="שם משתמש או סיסמה שגויים",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="המשתמש אינו פעיל")
    token = create_access_token(user.id, user.userName)
    return {"access_token": token, "token_type": "bearer"}


# =====================================================
# Users: דורשים טוקן
# =====================================================
@app.get("/users", response_model=list[schemas.UserOut])
def get_users(db: Session = Depends(get_db), current=Depends(get_current_user)):
    if current.role == "user":
        return [current]  # משתמש רגיל רואה רק את עצמו
    return db.query(models.User).all()


@app.get("/users/{user_id}", response_model=schemas.UserOut)
def get_user(user_id: int, db: Session = Depends(get_db), current=Depends(get_current_user)):
    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="המשתמש לא נמצא")
    check_owner(user.id, current)
    return user


@app.delete("/users/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), current=Depends(get_current_user)):
    if current.role != "admin":
        raise HTTPException(status_code=403, detail="רק מנהל יכול למחוק משתמשים")
    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="המשתמש לא נמצא")
    db.delete(user)
    db.commit()
    return {"message": "המשתמש נמחק"}


# =====================================================
# Projects
# =====================================================
@app.get("/projects", response_model=list[schemas.ProjectOut])
def get_projects(db: Session = Depends(get_db), current=Depends(get_current_user)):
    q = db.query(models.Project)
    if current.role == "user":
        q = q.filter(models.Project.owner_id == current.id)
    return q.all()


@app.get("/projects/{project_id}", response_model=schemas.ProjectOut)
def get_project(project_id: int, db: Session = Depends(get_db), current=Depends(get_current_user)):
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="הפרויקט לא נמצא")
    check_owner(project.owner_id, current)
    return project


@app.post("/projects", response_model=schemas.ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(data: schemas.ProjectCreate, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    project = models.Project(**data.model_dump(), owner_id=current.id)
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


@app.put("/projects/{project_id}", response_model=schemas.ProjectOut)
def update_project(project_id: int, data: schemas.ProjectUpdate, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="הפרויקט לא נמצא")
    check_owner(project.owner_id, current)
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(project, field, value)
    db.commit()
    db.refresh(project)
    return project


@app.delete("/projects/{project_id}")
def delete_project(project_id: int, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="הפרויקט לא נמצא")
    check_owner(project.owner_id, current)
    db.delete(project)
    db.commit()
    return {"message": "הפרויקט נמחק"}


# =====================================================
# Tasks
# =====================================================
@app.get("/tasks", response_model=list[schemas.TaskOut])
def get_tasks(db: Session = Depends(get_db), current=Depends(get_current_user)):
    q = db.query(models.Task)
    if current.role == "user":
        q = q.filter(models.Task.user_id == current.id)
    return q.all()


@app.get("/tasks/{task_id}", response_model=schemas.TaskOut)
def get_task(task_id: int, db: Session = Depends(get_db), current=Depends(get_current_user)):
    task = db.get(models.Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="המשימה לא נמצאה")
    check_owner(task.user_id, current)
    return task


@app.post("/tasks", response_model=schemas.TaskOut, status_code=status.HTTP_201_CREATED)
def create_task(data: schemas.TaskCreate, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    values = data.model_dump()
    if current.role == "user":
        values["user_id"] = current.id  # משתמש יוצר משימות רק לעצמו
    task = models.Task(**values)
    db.add(task)
    db.commit()
    db.refresh(task)
    return task


@app.put("/tasks/{task_id}", response_model=schemas.TaskOut)
def update_task(task_id: int, data: schemas.TaskUpdate, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    task = db.get(models.Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="המשימה לא נמצאה")
    check_owner(task.user_id, current)
    changes = data.model_dump(exclude_unset=True)
    if current.role == "user":
        changes.pop("user_id", None)  # משתמש לא יכול להעביר משימה למישהו אחר
    for field, value in changes.items():
        setattr(task, field, value)
    db.commit()
    db.refresh(task)
    return task


@app.delete("/tasks/{task_id}")
def delete_task(task_id: int, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    task = db.get(models.Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="המשימה לא נמצאה")
    check_owner(task.user_id, current)
    db.delete(task)
    db.commit()
    return {"message": "המשימה נמחקה"}


# =====================================================
# Comments (הערות)
# =====================================================
@app.get("/comments", response_model=list[schemas.CommentOut])
def get_comments(db: Session = Depends(get_db), current=Depends(get_current_user)):
    q = db.query(models.Comment)
    if current.role == "user":
        q = q.filter(models.Comment.user_id == current.id)
    return q.all()


@app.get("/comments/{comment_id}", response_model=schemas.CommentOut)
def get_comment(comment_id: int, db: Session = Depends(get_db), current=Depends(get_current_user)):
    comment = db.get(models.Comment, comment_id)
    if not comment:
        raise HTTPException(status_code=404, detail="ההערה לא נמצאה")
    check_owner(comment.user_id, current)
    return comment


@app.post("/comments", response_model=schemas.CommentOut, status_code=status.HTTP_201_CREATED)
def create_comment(data: schemas.CommentCreate, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    task = db.get(models.Task, data.task_id)
    if not task:
        raise HTTPException(status_code=404, detail="המשימה לא נמצאה")
    check_owner(task.user_id, current)  # משתמש יכול להגיב רק על משימה שלו
    comment = models.Comment(content=data.content, task_id=data.task_id, user_id=current.id)
    db.add(comment)
    db.commit()
    db.refresh(comment)
    return comment


@app.delete("/comments/{comment_id}")
def delete_comment(comment_id: int, db: Session = Depends(get_db), current=Depends(forbid_secretary)):
    comment = db.get(models.Comment, comment_id)
    if not comment:
        raise HTTPException(status_code=404, detail="ההערה לא נמצאה")
    check_owner(comment.user_id, current)
    db.delete(comment)
    db.commit()
    return {"message": "ההערה נמחקה"}