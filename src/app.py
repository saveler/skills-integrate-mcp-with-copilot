"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

TEACHERS_FILE = current_dir / "teachers.json"
SESSION_COOKIE = "teacher_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_HASH_ITERATIONS = 310_000
sessions: dict[str, tuple[str, float]] = {}


class TeacherLogin(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


def _decode_password_hash(encoded_hash: str) -> tuple[bytes, bytes]:
    try:
        algorithm, encoded_salt, encoded_digest = encoded_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            raise ValueError("Unsupported password hash algorithm")
        salt = base64.b64decode(encoded_salt, validate=True)
        digest = base64.b64decode(encoded_digest, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Invalid teacher password hash") from error

    if len(salt) != 16 or len(digest) != hashlib.sha256().digest_size:
        raise ValueError("Invalid teacher password hash")
    return salt, digest


def _load_teacher_accounts() -> dict[str, str]:
    try:
        data = json.loads(TEACHERS_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Teacher accounts are not configured on this server",
        ) from error
    except json.JSONDecodeError as error:
        raise HTTPException(
            status_code=503,
            detail="Teacher account configuration is invalid",
        ) from error

    if not isinstance(data, dict) or not isinstance(data.get("teachers"), list):
        raise HTTPException(
            status_code=503,
            detail="Teacher account configuration is invalid",
        )

    accounts: dict[str, str] = {}
    for account in data["teachers"]:
        if (
            not isinstance(account, dict)
            or not isinstance(account.get("username"), str)
            or not account["username"]
            or not isinstance(account.get("password_hash"), str)
        ):
            raise HTTPException(
                status_code=503,
                detail="Teacher account configuration is invalid",
            )
        try:
            _decode_password_hash(account["password_hash"])
        except ValueError as error:
            raise HTTPException(
                status_code=503,
                detail="Teacher account configuration is invalid",
            ) from error
        if account["username"] in accounts:
            raise HTTPException(
                status_code=503,
                detail="Teacher account configuration contains duplicate usernames",
            )
        accounts[account["username"]] = account["password_hash"]

    if not accounts:
        raise HTTPException(
            status_code=503,
            detail="No teacher accounts are configured on this server",
        )
    return accounts


def _verify_password(password: str, encoded_hash: str) -> bool:
    salt, expected_digest = _decode_password_hash(encoded_hash)
    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def _current_teacher(request: Request) -> str | None:
    session_id = request.cookies.get(SESSION_COOKIE)
    session = sessions.get(session_id) if session_id else None
    if session is None:
        return None

    username, expires_at = session
    if expires_at <= time.time():
        sessions.pop(session_id, None)
        return None
    return username


def require_teacher(request: Request) -> str:
    username = _current_teacher(request)
    if username is None:
        raise HTTPException(status_code=401, detail="Teacher login required")
    return username


# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


@app.get("/auth/status")
def get_auth_status(request: Request):
    return {"authenticated": _current_teacher(request) is not None}


@app.post("/auth/login")
def login(credentials: TeacherLogin, response: Response):
    accounts = _load_teacher_accounts()
    encoded_hash = accounts.get(credentials.username)
    if encoded_hash is None or not _verify_password(credentials.password, encoded_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    now = time.time()
    expired_sessions = [
        session_id
        for session_id, (_, expires_at) in sessions.items()
        if expires_at <= now
    ]
    for session_id in expired_sessions:
        sessions.pop(session_id, None)

    session_id = secrets.token_urlsafe(32)
    sessions[session_id] = (
        credentials.username,
        now + SESSION_TTL_SECONDS,
    )
    response.set_cookie(
        key=SESSION_COOKIE,
        value=session_id,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        samesite="strict",
        path="/",
    )
    return {"message": "Logged in successfully"}


@app.post("/auth/logout")
def logout(request: Request, response: Response):
    session_id = request.cookies.get(SESSION_COOKIE)
    if session_id:
        sessions.pop(session_id, None)
    response.delete_cookie(
        key=SESSION_COOKIE,
        httponly=True,
        secure=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        samesite="strict",
        path="/",
    )
    return {"message": "Logged out successfully"}


@app.post(
    "/activities/{activity_name}/signup",
    dependencies=[Depends(require_teacher)],
)
def signup_for_activity(activity_name: str, email: str):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete(
    "/activities/{activity_name}/unregister",
    dependencies=[Depends(require_teacher)],
)
def unregister_from_activity(activity_name: str, email: str):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
