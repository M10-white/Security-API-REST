from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import sqlite3
import logging
import os
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

DB = "tp.db"
SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 15

app = FastAPI()

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    lambda r, e: JSONResponse(status_code=429, content={"error": "Too many requests"})
)
app.add_middleware(SlowAPIMiddleware)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")
security = HTTPBearer()

class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=3, max_length=100)

class NoteCreate(BaseModel):
    title: str = Field(min_length=1, max_length=100)
    body: str = Field(min_length=1, max_length=500)

@app.on_event("startup")
def init():
    con = sqlite3.connect(DB)
    cur = con.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS notes(
            id INTEGER PRIMARY KEY,
            owner_id INTEGER,
            title TEXT,
            body TEXT
        )
    """)

    users = [
        (1, "alice", pwd_context.hash("alice123"), "user"),
        (2, "bob", pwd_context.hash("bob123"), "user"),
        (3, "admin", pwd_context.hash("admin123"), "admin")
    ]

    for u in users:
        cur.execute("INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?)", u)

    cur.execute("INSERT OR IGNORE INTO notes VALUES (1, 1, 'alice-note', 'secret alice')")
    cur.execute("INSERT OR IGNORE INTO notes VALUES (2, 2, 'bob-note', 'secret bob')")

    con.commit()
    con.close()

def create_access_token(data: dict):
    to_encode = data.copy()
    now = datetime.utcnow()
    expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": now})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

@app.get("/health")
def health():
    return {"ok": True}

@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, data: LoginRequest):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT id, password, role FROM users WHERE username = ?", (data.username,))
    user = cur.fetchone()
    con.close()

    if not user or not pwd_context.verify(data.password, user["password"]):
        logging.warning(f"Login failed for user: {data.username}")
        raise HTTPException(status_code=401, detail="Invalid credentials")

    logging.info(f"Login success for user: {data.username}")

    token = create_access_token({"sub": str(user["id"]), "role": user["role"]})
    return {"access_token": token}

@app.get("/notes/{note_id}")
def get_note(note_id: int, user=Depends(get_current_user)):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (note_id,))
    row = cur.fetchone()
    con.close()

    if not row:
        raise HTTPException(status_code=404, detail="Not found")

    if user["role"] != "admin" and int(user["sub"]) != row["owner_id"]:
        logging.warning(f"Unauthorized access attempt to note {note_id}")
        raise HTTPException(status_code=403, detail="Forbidden")

    return {"id": row["id"], "title": row["title"], "body": row["body"]}

@app.get("/search")
def search(title: str = "", user=Depends(get_current_user)):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    cur = con.cursor()

    if user["role"] == "admin":
        cur.execute(
            "SELECT id, owner_id, title, body FROM notes WHERE title LIKE ?",
            (f"%{title}%",)
        )
    else:
        cur.execute(
            "SELECT id, owner_id, title, body FROM notes WHERE title LIKE ? AND owner_id = ?",
            (f"%{title}%", int(user["sub"]))
        )

    rows = cur.fetchall()
    con.close()

    return [{"id": r["id"], "owner_id": r["owner_id"], "title": r["title"], "body": r["body"]} for r in rows]

@app.post("/notes")
def create_note(note: NoteCreate, user=Depends(get_current_user)):
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.execute(
        "INSERT INTO notes(owner_id, title, body) VALUES (?, ?, ?)",
        (int(user["sub"]), note.title, note.body)
    )
    con.commit()
    con.close()

    logging.info(f"Note created by user {user['sub']}")

    return {"created": True}
