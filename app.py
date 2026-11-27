"""MovieHub Flask application with account-scoped cross-device library sync."""

import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
import uuid
from functools import wraps
from pathlib import Path

from flask import Flask, abort, g, jsonify, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = Path(os.environ.get("MOVIEHUB_STORAGE_DIR", BASE_DIR / "storage"))
UPLOAD_DIR = STORAGE_DIR / "movies"
POSTER_DIR = STORAGE_DIR / "posters"
DATABASE_PATH = Path(os.environ.get("MOVIEHUB_DATABASE", STORAGE_DIR / "moviehub.db"))
SCHEMA_PATH = BASE_DIR / "moviehubschema.sql"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_BYTES", str(2 * 1024 * 1024 * 1024))),
    DATABASE=str(DATABASE_PATH),
    UPLOAD_FOLDER=str(UPLOAD_DIR),
    POSTER_FOLDER=str(POSTER_DIR),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "").lower() == "true",
)

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
POSTER_DIR.mkdir(parents=True, exist_ok=True)
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

LOGIN_ATTEMPTS = {}
INITIALIZED_DATABASES = set()
DATABASE_INIT_LOCK = threading.Lock()


def get_db():
    if "db" not in g:
        db = sqlite3.connect(app.config["DATABASE"])
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 5000")
        g.db = db
    return g.db


def ensure_database():
    path = str(Path(app.config["DATABASE"]).resolve())
    if path in INITIALIZED_DATABASES:
        return
    with DATABASE_INIT_LOCK:
        if path in INITIALIZED_DATABASES:
            return
        db = get_db()
        with SCHEMA_PATH.open(encoding="utf-8") as schema_file:
            db.executescript(schema_file.read())
        db.commit()
        INITIALIZED_DATABASES.add(path)


@app.before_request
def initialize_database():
    ensure_database()


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob: https://images.unsplash.com https://placehold.co; "
        "media-src 'self' blob: https://commondatastorage.googleapis.com; "
        "connect-src 'self' https://images.unsplash.com https://commondatastorage.googleapis.com; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    )
    return response


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Sign in to sync your library."}), 401
        return func(*args, **kwargs)
    return wrapper


def verify_csrf():
    token = request.headers.get("X-CSRF-Token")
    if not token or not secrets.compare_digest(token, session.get("csrf_token", "")):
        abort(403, description="Invalid or missing CSRF token")


def authenticated_user():
    return get_db().execute(
        "SELECT id, name, email FROM users WHERE id = ?", (session.get("user_id"),)
    ).fetchone()


def csrf_response(user, status=200):
    return jsonify({
        "user": {"id": str(user["id"]), "name": user["name"], "email": user["email"]},
        "csrf_token": session["csrf_token"],
    }), status


@app.get("/")
@app.get("/moviehub.html")
def home():
    return send_file(BASE_DIR / "moviehub.html")


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    name = str(data.get("name") or email.split("@")[0]).strip()
    if not email or "@" not in email or len(password) < 6 or not name:
        return jsonify({"error": "Enter a valid email, name, and password (at least 6 characters)."}), 400

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
            (name, email, generate_password_hash(password)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with that email already exists."}), 409

    session.clear()
    session["user_id"] = cursor.lastrowid
    session["csrf_token"] = secrets.token_urlsafe(32)
    return csrf_response({"id": cursor.lastrowid, "name": name, "email": email}, 201)


@app.post("/api/auth/login")
def login():
    ip = request.remote_addr or "unknown"
    now = time.time()
    attempts = [timestamp for timestamp in LOGIN_ATTEMPTS.get(ip, []) if now - timestamp < 60]
    if len(attempts) >= 10:
        LOGIN_ATTEMPTS[ip] = attempts
        return jsonify({"error": "Too many login attempts. Try again in 1 minute."}), 429
    attempts.append(now)
    LOGIN_ATTEMPTS[ip] = attempts

    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    user = get_db().execute(
        "SELECT id, name, email, password_hash FROM users WHERE email = ?", (email,)
    ).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Email or password is incorrect."}), 401

    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return csrf_response(user)


@app.get("/api/auth/me")
def current_session():
    user = authenticated_user()
    if user is None:
        return jsonify({"user": None})
    session.setdefault("csrf_token", secrets.token_urlsafe(32))
    return csrf_response(user)


@app.post("/api/auth/logout")
@login_required
def logout():
    verify_csrf()
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/library")
@login_required
def get_library():
    row = get_db().execute(
        "SELECT movies_json, watch_history_json FROM library_state WHERE user_id = ?",
        (session["user_id"],),
    ).fetchone()
    if row is None:
        return jsonify({"has_state": False, "movies": [], "watch_history": {}})
    return jsonify({
        "has_state": True,
        "movies": json.loads(row["movies_json"]),
        "watch_history": json.loads(row["watch_history_json"]),
    })


@app.put("/api/library")
@login_required
def save_library():
    verify_csrf()
    if request.content_length and request.content_length > 8 * 1024 * 1024:
        return jsonify({"error": "Library data is too large to sync."}), 413
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("movies"), list):
        return jsonify({"error": "Library data must contain a movies list."}), 400
    watch_history = data.get("watch_history", {})
    if not isinstance(watch_history, dict):
        return jsonify({"error": "Watch history must be an object."}), 400
    try:
        movies_json = app.json.dumps(data["movies"])
        history_json = app.json.dumps(watch_history)
    except (TypeError, ValueError):
        return jsonify({"error": "Library data could not be saved."}), 400

    db = get_db()
    db.execute(
        """INSERT INTO library_state (user_id, movies_json, watch_history_json, updated_at)
           VALUES (?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(user_id) DO UPDATE SET
               movies_json = excluded.movies_json,
               watch_history_json = excluded.watch_history_json,
               updated_at = CURRENT_TIMESTAMP""",
        (session["user_id"], movies_json, history_json),
    )
    db.commit()
    return jsonify({"ok": True})


@app.post("/api/movies/upload")
@login_required
def upload_movie():
    verify_csrf()
    video_file = request.files.get("video")
    if video_file is None or not video_file.filename.lower().endswith(".mp4"):
        return jsonify({"error": "Choose an MP4 video file."}), 400

    title = str(request.form.get("title") or "").strip()
    genre = str(request.form.get("genre") or "Drama").strip()
    description = str(request.form.get("description") or "").strip()
    try:
        year = int(request.form.get("year", ""))
    except (TypeError, ValueError):
        return jsonify({"error": "Enter a valid movie year."}), 400
    if not title or not genre or not 1900 <= year <= 2035:
        return jsonify({"error": "Enter a title, genre, and valid year."}), 400

    movie_id = uuid.uuid4().hex
    upload_dir = Path(app.config["UPLOAD_FOLDER"])
    poster_dir = Path(app.config["POSTER_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    poster_dir.mkdir(parents=True, exist_ok=True)
    raw_path = upload_dir / f"{movie_id}_raw.mp4"
    final_path = upload_dir / f"{movie_id}.mp4"
    poster_file = request.files.get("poster")
    if poster_file and poster_file.filename and poster_file.mimetype not in {"image/jpeg", "image/png", "image/webp"}:
        return jsonify({"error": "Poster must be a JPG, PNG, or WebP image."}), 400
    poster_extension = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp"}.get(
        poster_file.mimetype if poster_file else ""
    )
    poster_path = poster_dir / f"{movie_id}.{poster_extension or 'jpg'}"
    try:
        video_file.save(raw_path)
        if poster_file and poster_file.filename:
            poster_file.save(poster_path)

        try:
            subprocess.run(
                ["ffmpeg", "-y", "-i", str(raw_path), "-c", "copy", "-movflags", "+faststart", str(final_path)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            raw_path.unlink(missing_ok=True)
            if not poster_path.exists():
                subprocess.run(
                    ["ffmpeg", "-y", "-ss", "00:00:02", "-i", str(final_path), "-vframes", "1",
                     "-vf", "scale=400:600:force_original_aspect_ratio=increase,crop=400:600", str(poster_path)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
        except (OSError, subprocess.CalledProcessError):
            if raw_path.exists():
                raw_path.replace(final_path)

        db = get_db()
        db.execute(
            """INSERT INTO movies
               (title, description, year, genre, video_filename, poster_filename, owner_id)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (title, description, year, genre, final_path.name,
             poster_path.name if poster_path.exists() else None, session["user_id"]),
        )
        db.commit()
        user = authenticated_user()
        return jsonify({
            "id": movie_id,
            "video_url": f"/api/stream/{movie_id}",
            "poster_url": f"/api/posters/{movie_id}" if poster_path.exists() else None,
            "owner_id": str(user["id"]),
            "owner_name": user["name"],
        }), 201
    except (OSError, sqlite3.Error):
        for path in (raw_path, final_path, poster_path):
            path.unlink(missing_ok=True)
        app.logger.exception("Movie upload failed")
        return jsonify({"error": "The movie could not be stored on the server."}), 500


def owned_movie(movie_id):
    return get_db().execute(
        "SELECT * FROM movies WHERE video_filename = ? AND owner_id = ?",
        (f"{movie_id}.mp4", session["user_id"]),
    ).fetchone()


@app.get("/api/posters/<movie_id>")
@login_required
def get_poster(movie_id):
    if not re.fullmatch(r"[a-f0-9]{32}", movie_id):
        abort(404)
    movie = owned_movie(movie_id)
    if not movie or not movie["poster_filename"]:
        abort(404)
    filename = os.path.basename(movie["poster_filename"])
    return send_file(POSTER_DIR / filename, conditional=True)


@app.delete("/api/movies/<movie_id>")
@login_required
def delete_movie(movie_id):
    verify_csrf()
    if not re.fullmatch(r"[a-f0-9]{32}", movie_id):
        abort(404)
    db = get_db()
    movie = owned_movie(movie_id)
    if movie is None:
        abort(404)
    video_path = Path(app.config["UPLOAD_FOLDER"]) / os.path.basename(movie["video_filename"])
    poster_path = Path(app.config["POSTER_FOLDER"]) / os.path.basename(movie["poster_filename"]) if movie["poster_filename"] else None
    db.execute("DELETE FROM movies WHERE id = ?", (movie["id"],))
    library = db.execute(
        "SELECT movies_json, watch_history_json FROM library_state WHERE user_id = ?",
        (session["user_id"],),
    ).fetchone()
    if library:
        movies = [item for item in json.loads(library["movies_json"]) if str(item.get("id")) != movie_id]
        history = json.loads(library["watch_history_json"])
        history.pop(movie_id, None)
        db.execute(
            """UPDATE library_state
               SET movies_json = ?, watch_history_json = ?, updated_at = CURRENT_TIMESTAMP
               WHERE user_id = ?""",
            (app.json.dumps(movies), app.json.dumps(history), session["user_id"]),
        )
    db.commit()
    video_path.unlink(missing_ok=True)
    if poster_path:
        poster_path.unlink(missing_ok=True)
    return jsonify({"ok": True})


@app.get("/api/stream/<movie_id>")
@login_required
def stream_video(movie_id):
    if not re.fullmatch(r"[a-f0-9]{32}", movie_id):
        abort(404)
    movie = owned_movie(movie_id)
    if not movie:
        abort(404)
    safe_name = os.path.basename(movie["video_filename"])
    file_path = Path(app.config["UPLOAD_FOLDER"]) / safe_name
    if not file_path.is_file():
        abort(404)

    file_size = file_path.stat().st_size
    start, end = 0, file_size - 1
    status_code = 200
    range_header = request.headers.get("Range")
    if range_header:
        match = re.fullmatch(r"bytes=(\d+)-(\d*)", range_header.strip())
        if not match:
            return "", 416, {"Content-Range": f"bytes */{file_size}"}
        start = int(match.group(1))
        end = min(int(match.group(2)), file_size - 1) if match.group(2) else file_size - 1
        if start >= file_size or start > end:
            return "", 416, {"Content-Range": f"bytes */{file_size}"}
        status_code = 206
    length = max(0, end - start + 1)
    etag = hashlib.sha256(f"{safe_name}-{file_size}-{file_path.stat().st_mtime_ns}".encode()).hexdigest()

    def chunks():
        with file_path.open("rb") as video:
            video.seek(start)
            remaining = length
            while remaining:
                chunk = video.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    response = app.response_class(
        chunks(), status=status_code,
        headers={
            "Content-Type": "video/mp4",
            "Accept-Ranges": "bytes",
            "Content-Length": str(length),
            "ETag": etag,
            "Cache-Control": "private, no-store",
        },
    )
    if status_code == 206:
        response.headers["Content-Range"] = f"bytes {start}-{end}/{file_size}"
    return response


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
