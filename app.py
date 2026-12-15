
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash
)
from urllib.parse import urlparse
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import re
import sqlite3
import ipaddress
import os
import joblib
import math

from utils.url_features import extract_url_features, FEATURE_COLUMNS


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "CYBERSHIELD_SECRET_KEY",
    "cybershield-local-development-key-change-before-deployment"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)

DATABASE = os.path.join(BASE_DIR, "cybershield.db")
MODEL_PATH = os.path.join(BASE_DIR, "models", "phishing_model.pkl")


# ==========================================
# LOGIN RATE LIMIT CONFIGURATION
# ==========================================

MAX_FAILED_ATTEMPTS = 5
LOGIN_WINDOW_MINUTES = 10
LOGIN_COOLDOWN_MINUTES = 5


# ==========================================
# MACHINE LEARNING MODEL LOADING
# ==========================================

ml_model = None
feature_columns = FEATURE_COLUMNS

try:
    if os.path.exists(MODEL_PATH):
        model_bundle = joblib.load(MODEL_PATH)

        ml_model = model_bundle["model"]
        feature_columns = model_bundle["feature_columns"]

        print("Machine Learning model loaded successfully!")
    else:
        print("ML model not found. Rule-based analysis will work.")

except Exception as error:
    ml_model = None
    print("ML model loading failed:", error)


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def init_db():

    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    user_columns = [
        row[1] for row in conn.execute(
            "PRAGMA table_info(users)"
        ).fetchall()
    ]

    if "email" not in user_columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN email TEXT"
        )

    if "role" not in user_columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'"
        )

    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_users_email ON users(email)
        WHERE email IS NOT NULL
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            status TEXT NOT NULL,
            event_time TEXT NOT NULL,
            risk_level TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS url_analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            analysis_time TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score INTEGER NOT NULL
        )
    """)

    # Login rate limiting table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_rate_limits (
            identifier TEXT PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            window_started_at TEXT NOT NULL,
            blocked_until TEXT
        )
    """)

    conn.commit()
    conn.close()


# ==========================================
# AUTOMATIC LOGIN EVENT MONITORING
# ==========================================

def record_login_event(username, status):

    now = datetime.now()

    event_time = now.isoformat(timespec="seconds")

    window_start = (
        now - timedelta(minutes=10)
    ).isoformat(timespec="seconds")

    conn = get_db()
    cursor = conn.cursor()

    try:

        if status == "failed":

            cursor.execute("""
                INSERT INTO login_events
                (username, status, event_time, risk_level)
                VALUES (?, ?, ?, ?)
            """, (
                username,
                "failed",
                event_time,
                "Pending"
            ))

            event_id = cursor.lastrowid

            failed_count = cursor.execute("""
                SELECT COUNT(*)
                FROM login_events
                WHERE username = ?
                AND status = 'failed'
                AND event_time >= ?
            """, (
                username,
                window_start
            )).fetchone()[0]

            if failed_count >= 3:

                risk = "High"

                reason = (
                    "3 or more failed login attempts "
                    "within 10 minutes"
                )

                cursor.execute("""
                    UPDATE login_events
                    SET risk_level = ?
                    WHERE id = ?
                """, (risk, event_id))

                existing_alert = cursor.execute("""
                    SELECT id FROM alerts
                    WHERE username = ?
                    AND reason = ?
                    AND created_at >= ?
                """, (
                    username,
                    reason,
                    window_start
                )).fetchone()

                if existing_alert is None:

                    cursor.execute("""
                        INSERT INTO alerts
                        (username, reason, created_at, status)
                        VALUES (?, ?, ?, ?)
                    """, (
                        username,
                        reason,
                        event_time,
                        "Open"
                    ))

            elif failed_count == 2:

                risk = "Medium"

                cursor.execute("""
                    UPDATE login_events
                    SET risk_level = ?
                    WHERE id = ?
                """, (risk, event_id))

            else:

                risk = "Normal"

                cursor.execute("""
                    UPDATE login_events
                    SET risk_level = ?
                    WHERE id = ?
                """, (risk, event_id))

        else:

            risk = "Normal"

            cursor.execute("""
                INSERT INTO login_events
                (username, status, event_time, risk_level)
                VALUES (?, ?, ?, ?)
            """, (
                username,
                "success",
                event_time,
                risk
            ))

        conn.commit()
        return risk

    finally:
        conn.close()


# ==========================================
# LOGIN RATE LIMITING FUNCTIONS
# ==========================================

def check_login_rate_limit(identifier):

    now = datetime.now()

    conn = get_db()

    try:

        row = conn.execute("""
            SELECT failed_attempts, window_started_at, blocked_until
            FROM login_rate_limits
            WHERE identifier = ?
        """, (identifier,)).fetchone()

        if row is None:
            return 0

        failed_attempts, window_started_at, blocked_until = row

        # Check active cooldown
        if blocked_until:

            block_time = datetime.fromisoformat(blocked_until)

            if block_time > now:

                remaining = (
                    block_time - now
                ).total_seconds()

                return math.ceil(remaining)

        # Reset expired counting window
        window_start = datetime.fromisoformat(window_started_at)

        if now - window_start >= timedelta(
            minutes=LOGIN_WINDOW_MINUTES
        ):

            conn.execute("""
                UPDATE login_rate_limits
                SET failed_attempts = 0,
                    window_started_at = ?,
                    blocked_until = NULL
                WHERE identifier = ?
            """, (
                now.isoformat(timespec="seconds"),
                identifier
            ))

            conn.commit()

        elif blocked_until:

            # Previous cooldown has expired
            conn.execute("""
                UPDATE login_rate_limits
                SET failed_attempts = 0,
                    window_started_at = ?,
                    blocked_until = NULL
                WHERE identifier = ?
            """, (
                now.isoformat(timespec="seconds"),
                identifier
            ))

            conn.commit()

        return 0

    finally:
        conn.close()


def record_failed_login_attempt(identifier):

    now = datetime.now()

    now_text = now.isoformat(timespec="seconds")

    conn = get_db()

    try:

        row = conn.execute("""
            SELECT failed_attempts, window_started_at
            FROM login_rate_limits
            WHERE identifier = ?
        """, (identifier,)).fetchone()

        if row is None:

            failed_attempts = 1

            conn.execute("""
                INSERT INTO login_rate_limits
                (identifier, failed_attempts, window_started_at, blocked_until)
                VALUES (?, ?, ?, NULL)
            """, (
                identifier,
                failed_attempts,
                now_text
            ))

        else:

            previous_attempts, window_started_at = row

            window_start = datetime.fromisoformat(window_started_at)

            if now - window_start >= timedelta(
                minutes=LOGIN_WINDOW_MINUTES
            ):

                failed_attempts = 1

                conn.execute("""
                    UPDATE login_rate_limits
                    SET failed_attempts = 1,
                        window_started_at = ?,
                        blocked_until = NULL
                    WHERE identifier = ?
                """, (
                    now_text,
                    identifier
                ))

            else:

                failed_attempts = previous_attempts + 1

                conn.execute("""
                    UPDATE login_rate_limits
                    SET failed_attempts = ?
                    WHERE identifier = ?
                """, (
                    failed_attempts,
                    identifier
                ))

        # Apply temporary cooldown
        if failed_attempts >= MAX_FAILED_ATTEMPTS:

            blocked_until = (
                now + timedelta(minutes=LOGIN_COOLDOWN_MINUTES)
            ).isoformat(timespec="seconds")

            conn.execute("""
                UPDATE login_rate_limits
                SET blocked_until = ?
                WHERE identifier = ?
            """, (
                blocked_until,
                identifier
            ))

            conn.commit()

            return LOGIN_COOLDOWN_MINUTES * 60

        conn.commit()

        return 0

    finally:
        conn.close()


def reset_login_rate_limit(identifier):

    conn = get_db()

    try:

        conn.execute("""
            DELETE FROM login_rate_limits
            WHERE identifier = ?
        """, (identifier,))

        conn.commit()

    finally:
        conn.close()


# ==========================================
# LOGIN REQUIRED DECORATOR
# ==========================================

def login_required(route_function):

    @wraps(route_function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login to access CyberShield AI.", "warning")
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return wrapper


# ==========================================
# ADMIN REQUIRED DECORATOR
# ==========================================

def admin_required(route_function):

    @wraps(route_function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            flash("Access denied. Admin permission required.", "error")
            return redirect(url_for("home"))

        return route_function(*args, **kwargs)

    return wrapper


# ==========================================
# USER REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password or not confirm_password:
            flash("Please fill in all fields.", "error")

        elif not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            flash(
                "Username must be 3-30 characters and contain only "
                "letters, numbers or underscores.",
                "error"
            )

        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.", "error")

        elif len(email) > 254:
            flash("Email address is too long.", "error")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")

        elif len(password) > 128:
            flash("Password is too long.", "error")

        elif password != confirm_password:
            flash("Passwords do not match.", "error")

        else:
            conn = get_db()

            try:
                password_hash = generate_password_hash(password)

                conn.execute("""
                    INSERT INTO users
                    (username, email, password_hash, role, created_at)
                    VALUES (?, ?, ?, 'user', ?)
                """, (
                    username,
                    email,
                    password_hash,
                    datetime.now().isoformat(timespec="seconds")
                ))

                conn.commit()

                flash("Registration successful! Please login.", "success")
                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                flash(
                    "Username or email is already registered.",
                    "error"
                )

            finally:
                conn.close()

    return render_template("register.html")


# ==========================================
# USER LOGIN - MONITORING + RATE LIMITING
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        username_or_email = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get("password", "")

        if not username_or_email or not password:

            flash(
                "Please enter username/email and password.",
                "error"
            )

        else:

            conn = get_db()

            user = conn.execute("""
                SELECT id, username, password_hash, role
                FROM users
                WHERE username = ? COLLATE NOCASE
                   OR email = ? COLLATE NOCASE
            """, (
                username_or_email,
                username_or_email
            )).fetchone()

            conn.close()

            # Use the registered username as the rate-limit key
            # so username and email login share the same limit.
            rate_limit_identifier = (
                user[1].casefold()
                if user
                else username_or_email.casefold()[:254]
            )

            remaining_seconds = check_login_rate_limit(
                rate_limit_identifier
            )

            if remaining_seconds > 0:

                remaining_minutes = max(
                    1,
                    math.ceil(remaining_seconds / 60)
                )

                flash(
                    "Too many failed login attempts. "
                    f"Please try again after {remaining_minutes} minute(s).",
                    "error"
                )

            elif user and check_password_hash(user[2], password):

                # Record successful login
                record_login_event(user[1], "success")

                # Reset failed attempts after successful login
                reset_login_rate_limit(rate_limit_identifier)

                session.clear()
                session.permanent = True

                session["user_id"] = user[0]
                session["username"] = user[1]
                session["role"] = user[3] or "user"

                flash(
                    "Login successful. Welcome to CyberShield AI!",
                    "success"
                )

                return redirect(url_for("home"))

            else:

                attempted_username = (
                    user[1] if user
                    else username_or_email[:100]
                )

                # Automatic security event monitoring
                record_login_event(
                    attempted_username,
                    "failed"
                )

                # Update rate-limit counter
                cooldown_seconds = record_failed_login_attempt(
                    rate_limit_identifier
                )

                if cooldown_seconds > 0:

                    flash(
                        "Too many failed attempts. "
                        "Login temporarily blocked for 5 minutes.",
                        "error"
                    )

                else:

                    flash(
                        "Invalid username/email or password.",
                        "error"
                    )

    return render_template("login.html")


# ==========================================
# USER LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash("You have been logged out successfully.", "success")

    return redirect(url_for("login"))


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/admin")
@admin_required
def admin_dashboard():

    conn = get_db()

    total_users = conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_logins = conn.execute(
        "SELECT COUNT(*) FROM login_events"
    ).fetchone()[0]

    total_alerts = conn.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    high_risk_events = conn.execute("""
        SELECT COUNT(*) FROM login_events
        WHERE risk_level = 'High'
    """).fetchone()[0]

    conn.close()

    return render_template(
        "admin.html",
        total_users=total_users,
        total_logins=total_logins,
        total_alerts=total_alerts,
        high_risk_events=high_risk_events
    )


# ==========================================
# MACHINE LEARNING URL PREDICTION
# ==========================================

def predict_url_with_ml(url):

    if ml_model is None:
        return "Unavailable", None

    try:
        features = extract_url_features(url)

        input_data = [[
            features[column]
            for column in feature_columns
        ]]

        prediction = int(ml_model.predict(input_data)[0])

        probabilities = ml_model.predict_proba(input_data)[0]
        classes = list(ml_model.classes_)

        phishing_index = classes.index(0)

        phishing_probability = (
            float(probabilities[phishing_index]) * 100
        )

        if prediction == 0:
            ml_prediction = "Phishing"
        else:
            ml_prediction = "Legitimate"

        return ml_prediction, round(phishing_probability, 2)

    except Exception as error:
        print("ML prediction error:", error)
        return "Unavailable", None


# ==========================================
# RULE-BASED URL ANALYSIS
# ==========================================

def analyze_url_rules(url):

    score = 0
    reasons = []

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

    except ValueError:
        return "Invalid", 0, [
            "Please enter a valid HTTP or HTTPS URL"
        ]

    if (
        parsed.scheme.lower() not in ["http", "https"]
        or not hostname
        or any(char.isspace() for char in url)
    ):
        return "Invalid", 0, [
            "Please enter a valid HTTP or HTTPS URL"
        ]

    hostname = hostname.lower()
    full_url = url.lower()

    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    if parsed.scheme.lower() != "https":
        score += 1
        reasons.append("URL does not use HTTPS")

    try:
        ipaddress.ip_address(hostname)
        score += 2
        reasons.append("URL uses an IP address")
    except ValueError:
        pass

    if "@" in parsed.netloc:
        score += 2
        reasons.append("URL contains @ symbol")

    if len(hostname.split(".")) > 3:
        score += 1
        reasons.append("URL contains multiple subdomains")

    if "-" in hostname:
        score += 1
        reasons.append("Hostname contains a hyphen")

    suspicious_words = [
        "login", "verify", "bank",
        "password", "account", "update",
        "signin", "confirm", "wallet",
        "billing"
    ]

    for word in suspicious_words:
        if word in full_url:
            score += 1
            reasons.append(f"Suspicious word found: {word}")

    shorteners = [
        "bit.ly", "tinyurl.com",
        "t.co", "is.gd", "cutt.ly"
    ]

    if hostname in shorteners:
        score += 2
        reasons.append("URL uses a shortening service")

    try:
        port = parsed.port

        if port is not None and port not in [80, 443]:
            score += 1
            reasons.append("URL uses a non-standard port")

    except ValueError:
        return "Invalid", 0, [
            "URL contains an invalid port"
        ]

    if hostname.count(".") >= 4:
        score += 1
        reasons.append("Hostname contains many dot-separated parts")

    if score <= 1:
        risk = "Low"
    elif score <= 3:
        risk = "Medium"
    else:
        risk = "High"

    if not reasons:
        reasons.append(
            "No suspicious indicators detected by current rules"
        )

    return risk, score, reasons


# ==========================================
# COMBINED RULE + ML ANALYSIS
# ==========================================

def analyze_url(url):

    rule_risk, score, reasons = analyze_url_rules(url)

    if rule_risk == "Invalid":
        return (
            rule_risk,
            score,
            reasons,
            "Unavailable",
            None,
            ml_model is not None
        )

    ml_prediction, phishing_probability = predict_url_with_ml(url)

    final_risk = rule_risk

    risk_values = {
        "Low": 0,
        "Medium": 1,
        "High": 2
    }

    if phishing_probability is not None:

        if phishing_probability >= 75:
            ml_risk = "High"
        elif phishing_probability >= 40:
            ml_risk = "Medium"
        else:
            ml_risk = "Low"

        if risk_values[ml_risk] > risk_values[final_risk]:
            final_risk = ml_risk

    return (
        final_risk,
        score,
        reasons,
        ml_prediction,
        phishing_probability,
        ml_model is not None
    )


# ==========================================
# USER DASHBOARD
# ==========================================

@app.route("/")
@login_required
def home():

    conn = get_db()

    total_logins = conn.execute(
        "SELECT COUNT(*) FROM login_events"
    ).fetchone()[0]

    failed_logins = conn.execute("""
        SELECT COUNT(*) FROM login_events
        WHERE status = 'failed'
    """).fetchone()[0]

    high_risk_events = conn.execute("""
        SELECT COUNT(*) FROM login_events
        WHERE risk_level = 'High'
    """).fetchone()[0]

    total_alerts = conn.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    total_urls = conn.execute(
        "SELECT COUNT(*) FROM url_analyses"
    ).fetchone()[0]

    high_risk_urls = conn.execute("""
        SELECT COUNT(*) FROM url_analyses
        WHERE risk_level = 'High'
    """).fetchone()[0]

    conn.close()

    return render_template(
        "index.html",
        total_logins=total_logins,
        failed_logins=failed_logins,
        high_risk_events=high_risk_events,
        total_alerts=total_alerts,
        total_urls=total_urls,
        high_risk_urls=high_risk_urls,
        current_user=session.get("username"),
        current_role=session.get("role")
    )


# ==========================================
# PHISHGUARD
# ==========================================

@app.route("/phishguard", methods=["GET", "POST"])
@login_required
def phishguard():

    risk = None
    score = None
    reasons = []
    submitted_url = ""
    ml_prediction = None
    phishing_probability = None
    model_available = ml_model is not None

    if request.method == "POST":

        submitted_url = request.form.get("url", "").strip()

        if submitted_url:

            (
                risk,
                score,
                reasons,
                ml_prediction,
                phishing_probability,
                model_available
            ) = analyze_url(submitted_url)

            conn = get_db()

            conn.execute("""
                INSERT INTO url_analyses
                (url, analysis_time, risk_level, risk_score)
                VALUES (?, ?, ?, ?)
            """, (
                submitted_url,
                datetime.now().isoformat(timespec="seconds"),
                risk,
                score
            ))

            conn.commit()
            conn.close()

        else:
            risk = "Invalid"
            reasons = ["Please enter a URL"]

    return render_template(
        "phishguard.html",
        risk=risk,
        score=score,
        reasons=reasons,
        submitted_url=submitted_url,
        ml_prediction=ml_prediction,
        phishing_probability=phishing_probability,
        model_available=model_available
    )


# ==========================================
# URL ANALYSIS HISTORY
# ==========================================

@app.route("/history")
@login_required
def history():

    conn = get_db()

    url_history = conn.execute("""
        SELECT url, analysis_time, risk_level, risk_score
        FROM url_analyses
        ORDER BY id DESC
        LIMIT 100
    """).fetchall()

    conn.close()

    return render_template(
        "history.html",
        history=url_history
    )


# ==========================================
# LOGINSHIELD - ADMIN ONLY
# MANUAL DEMO EVENT SIMULATOR
# ==========================================

@app.route("/loginshield", methods=["GET", "POST"])
@admin_required
def loginshield():

    message = None
    risk = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        status = request.form.get("status", "").strip()

        if (
            not username
            or len(username) > 100
            or status not in ["success", "failed"]
        ):
            message = "Please enter valid demo login details."

        else:
            now = datetime.now()
            event_time = now.isoformat(timespec="seconds")

            window_start = (
                now - timedelta(minutes=10)
            ).isoformat(timespec="seconds")

            conn = get_db()
            cursor = conn.cursor()

            if status == "failed":

                cursor.execute("""
                    INSERT INTO login_events
                    (username, status, event_time, risk_level)
                    VALUES (?, ?, ?, ?)
                """, (
                    username,
                    status,
                    event_time,
                    "Pending"
                ))

                event_id = cursor.lastrowid

                failed_count = cursor.execute("""
                    SELECT COUNT(*)
                    FROM login_events
                    WHERE username = ?
                    AND status = 'failed'
                    AND event_time >= ?
                """, (
                    username,
                    window_start
                )).fetchone()[0]

                if failed_count >= 3:

                    risk = "High"

                    reason = (
                        "3 or more failed login attempts "
                        "within 10 minutes"
                    )

                    cursor.execute("""
                        UPDATE login_events
                        SET risk_level = ?
                        WHERE id = ?
                    """, (risk, event_id))

                    existing_alert = cursor.execute("""
                        SELECT id FROM alerts
                        WHERE username = ?
                        AND reason = ?
                        AND created_at >= ?
                    """, (
                        username,
                        reason,
                        window_start
                    )).fetchone()

                    if existing_alert is None:

                        cursor.execute("""
                            INSERT INTO alerts
                            (username, reason, created_at, status)
                            VALUES (?, ?, ?, ?)
                        """, (
                            username,
                            reason,
                            event_time,
                            "Open"
                        ))

                        message = "Security alert generated!"

                    else:
                        message = (
                            "High risk detected. An alert already "
                            "exists for this 10-minute window."
                        )

                elif failed_count == 2:

                    risk = "Medium"

                    cursor.execute("""
                        UPDATE login_events
                        SET risk_level = ?
                        WHERE id = ?
                    """, (risk, event_id))

                    message = "Repeated failed login attempts detected."

                else:

                    risk = "Normal"

                    cursor.execute("""
                        UPDATE login_events
                        SET risk_level = ?
                        WHERE id = ?
                    """, (risk, event_id))

                    message = "Failed login event recorded."

            else:

                risk = "Normal"

                cursor.execute("""
                    INSERT INTO login_events
                    (username, status, event_time, risk_level)
                    VALUES (?, ?, ?, ?)
                """, (
                    username,
                    status,
                    event_time,
                    risk
                ))

                message = "Successful demo login event recorded."

            conn.commit()
            conn.close()

    conn = get_db()

    history_data = conn.execute("""
        SELECT username, status, event_time, risk_level
        FROM login_events
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()

    conn.close()

    return render_template(
        "loginshield.html",
        message=message,
        risk=risk,
        history=history_data
    )


# ==========================================
# SECURITY ALERTS - ADMIN ONLY
# ==========================================

@app.route("/alerts")
@admin_required
def alerts():

    conn = get_db()

    alert_history = conn.execute("""
        SELECT username, reason, created_at, status
        FROM alerts
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "alerts.html",
        alerts=alert_history
    )


# ==========================================
# START APPLICATION
# ==========================================

init_db()


if __name__ == "__main__":
    app.run(debug=True)
