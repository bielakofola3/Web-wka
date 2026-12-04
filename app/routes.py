from fastapi import APIRouter, Depends, Request, Form, HTTPException, status
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from slowapi import Limiter
from slowapi.util import get_remote_address
from .models import get_db, User, Post, Comment
from .csrf import get_csrf_token, verify_csrf_token
from .auth import (
    hash_password, verify_password, get_user_by_username, get_user_by_email,
    create_user, is_common_password
)
import logging

router = APIRouter()
templates = Jinja2Templates(directory="templates")
logger = logging.getLogger("mycoforum.security")
logging.basicConfig(level=logging.INFO)

limiter = Limiter(key_func=get_remote_address)

def get_current_user(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return db.query(User).filter(User.id == user_id).first()

@router.get("/", response_class=HTMLResponse)
def index(request: Request, db: Session = Depends(get_db)):
    posts = db.query(Post).order_by(Post.created_at.desc()).limit(20).all()
    user = get_current_user(request, db)
    return templates.TemplateResponse(request, "index.html", {
        "posts": posts, "user": user, "csrf_token": get_csrf_token(request)
    })

@router.get("/register", response_class=HTMLResponse)
def register_form(request: Request):
    return templates.TemplateResponse(request, "register.html", {
        "error": None, "csrf_token": get_csrf_token(request)
    })

@router.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    if is_common_password(password):
        return templates.TemplateResponse(request, "register.html", {
            "error": "Hasło zbyt słabe lub popularne (min. 8 znaków)",
            "csrf_token": get_csrf_token(request)
        })
    if get_user_by_username(db, username) or get_user_by_email(db, email):
        return templates.TemplateResponse(request, "register.html", {
            "error": "Użytkownik lub email już istnieje",
            "csrf_token": get_csrf_token(request)
        })
    user = create_user(db, username, email, password)
    logger.info(f"Nowa rejestracja: {username} z IP {request.client.host}")
    return RedirectResponse("/login", status_code=303)

@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return templates.TemplateResponse(request, "login.html", {
        "error": None, "csrf_token": get_csrf_token(request)
    })

@router.post("/login")
@limiter.limit("5/minute")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_user_by_username(db, username)
    if not user or not verify_password(password, user.password_hash):
        logger.warning(f"Nieudane logowanie: {username} z IP {request.client.host}")
        return templates.TemplateResponse(request, "login.html", {
            "error": "Nieprawidłowy login lub hasło",
            "csrf_token": get_csrf_token(request)
        })
    # Nowa sesja
    request.session.clear()
    request.session["user_id"] = user.id
    request.session["username"] = user.username
    get_csrf_token(request)
    logger.info(f"Logowanie: {username} z IP {request.client.host}")
    return RedirectResponse("/", status_code=303)

@router.post("/logout")
def logout(request: Request, csrf_token: str = Form("")):
    verify_csrf_token(request, csrf_token)
    request.session.clear()
    return RedirectResponse("/", status_code=303)

@router.get("/account/password", response_class=HTMLResponse)
def change_password_form(request: Request, changed: bool = False, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "change_password.html", {
        "user": user,
        "csrf_token": get_csrf_token(request),
        "error": None,
        "changed": changed,
    })

@router.post("/account/password")
@limiter.limit("5/minute")
def change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)

    error = None
    if not verify_password(current_password, user.password_hash):
        error = "Nieprawidłowe aktualne hasło."
    elif new_password != confirm_password:
        error = "Nowe hasła nie są takie same."
    elif is_common_password(new_password):
        error = "Nowe hasło jest zbyt słabe lub popularne (minimum 8 znaków)."

    if error:
        return templates.TemplateResponse(request, "change_password.html", {
            "user": user,
            "csrf_token": get_csrf_token(request),
            "error": error,
            "changed": False,
        })

    user.password_hash = hash_password(new_password)
    db.commit()
    request.session.pop("csrf_token", None)
    get_csrf_token(request)
    return RedirectResponse("/account/password?changed=true", status_code=303)

@router.get("/post/new", response_class=HTMLResponse)
def new_post_form(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "new_post.html", {
        "user": user, "csrf_token": get_csrf_token(request)
    })

@router.post("/post/new")
def create_post(
    request: Request,
    title: str = Form(...),
    content: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401)
    # Walidacja
    if len(title) < 3 or len(title) > 200 or len(content) < 10:
        raise HTTPException(status_code=400, detail="Nieprawidłowe dane")
    post = Post(title=title.strip(), content=content.strip(), author_id=user.id)
    db.add(post)
    db.commit()
    return RedirectResponse(f"/post/{post.id}", status_code=303)

@router.get("/post/{post_id}", response_class=HTMLResponse)
def view_post(request: Request, post_id: int, db: Session = Depends(get_db)):
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404)
    user = get_current_user(request, db)
    return templates.TemplateResponse(request, "post.html", {
        "post": post, "user": user, "comments": post.comments,
        "csrf_token": get_csrf_token(request)
    })

@router.post("/post/{post_id}/comment")
def add_comment(
    request: Request,
    post_id: int,
    content: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401)
    if len(content) < 2:
        raise HTTPException(status_code=400)
    comment = Comment(content=content.strip(), author_id=user.id, post_id=post_id)
    db.add(comment)
    db.commit()
    return RedirectResponse(f"/post/{post_id}", status_code=303)

@router.post("/post/{post_id}/delete")
def delete_post(
    request: Request,
    post_id: int,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post or not user or post.author_id != user.id:
        raise HTTPException(status_code=403)
    db.delete(post)
    db.commit()
    return RedirectResponse("/", status_code=303)

# Podobnie edycja – do dodania
