
import sqlite3
from datetime import datetime

DB_NAME = "phishguard.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


# INITIALIZE DATABASE
def initialize_db():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            scanned_item TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            scan_date TEXT NOT NULL
        )
    """)

    cursor.execute("PRAGMA table_info(scan_history)")
    columns = [column[1] for column in cursor.fetchall()]

    if "user_id" not in columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN user_id INTEGER REFERENCES users(id)
        """)

    if "ml_prediction" not in columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN ml_prediction TEXT
        """)

    if "ml_confidence" not in columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN ml_confidence REAL
        """)

    connection.commit()
    connection.close()


# REGISTER USER
def create_user(username, password_hash):

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            INSERT INTO users
            (username, password_hash, created_at)
            VALUES (?, ?, ?)
        """, (
            username,
            password_hash,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


# GET USER FOR LOGIN
def get_user_by_username(username):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, username, password_hash
        FROM users
        WHERE username = ?
    """, (username,))

    user = cursor.fetchone()
    connection.close()

    return user


# SAVE USER SCAN WITH AI DETAILS
def save_scan(
    scan_type,
    scanned_item,
    risk_score,
    risk_level,
    user_id=None,
    ml_prediction=None,
    ml_confidence=None
):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (
            scan_type,
            scanned_item,
            risk_score,
            risk_level,
            scan_date,
            user_id,
            ml_prediction,
            ml_confidence
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_type,
        scanned_item,
        risk_score,
        risk_level,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        user_id,
        ml_prediction,
        ml_confidence
    ))

    connection.commit()
    connection.close()


# GET USER HISTORY
def get_history(user_id=None):

    connection = get_connection()
    cursor = connection.cursor()

    if user_id is None:
        cursor.execute("""
            SELECT id, scan_type, scanned_item,
                   risk_score, risk_level, scan_date
            FROM scan_history
            ORDER BY id DESC
        """)
    else:
        cursor.execute("""
            SELECT id, scan_type, scanned_item,
                   risk_score, risk_level, scan_date
            FROM scan_history
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,))

    records = cursor.fetchall()
    connection.close()

    return records


# GET INDIVIDUAL SCAN WITH AI DETAILS
def get_scan_by_id(scan_id, user_id=None):

    connection = get_connection()
    cursor = connection.cursor()

    if user_id is None:
        cursor.execute("""
            SELECT id, scan_type, scanned_item,
                   risk_score, risk_level, scan_date,
                   ml_prediction, ml_confidence
            FROM scan_history
            WHERE id = ?
        """, (scan_id,))
    else:
        cursor.execute("""
            SELECT id, scan_type, scanned_item,
                   risk_score, risk_level, scan_date,
                   ml_prediction, ml_confidence
            FROM scan_history
            WHERE id = ? AND user_id = ?
        """, (scan_id, user_id))

    record = cursor.fetchone()
    connection.close()

    return record


# SECURITY ANALYTICS DASHBOARD
def get_dashboard_stats(user_id):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            COUNT(*),

            SUM(CASE WHEN scan_type = 'url'
                THEN 1 ELSE 0 END),

            SUM(CASE WHEN scan_type = 'message'
                THEN 1 ELSE 0 END),

            SUM(CASE WHEN scan_type = 'qr'
                THEN 1 ELSE 0 END),

            SUM(CASE WHEN ml_prediction IN
                ('PHISHING', 'SCAM')
                THEN 1 ELSE 0 END),

            SUM(CASE WHEN ml_prediction IN
                ('LEGITIMATE', 'NORMAL')
                THEN 1 ELSE 0 END)

        FROM scan_history
        WHERE user_id = ?
    """, (user_id,))

    result = cursor.fetchone()
    connection.close()

    return {
        "total_scans": result[0] or 0,
        "url_scans": result[1] or 0,
        "message_scans": result[2] or 0,
        "qr_scans": result[3] or 0,
        "phishing_detected": result[4] or 0,
        "safe_detected": result[5] or 0
    }


# ADVANCED SECURITY REPORT DATA
def get_advanced_report_data(user_id):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            scan_type,
            scanned_item,
            risk_score,
            risk_level,
            scan_date,
            ml_prediction,
            ml_confidence

        FROM scan_history

        WHERE user_id = ?

        ORDER BY id DESC
    """, (user_id,))

    records = cursor.fetchall()
    connection.close()

    return records


# DATABASE TEST
if __name__ == "__main__":

    initialize_db()

    print("--------------------------------")
    print("PHISHGUARD DATABASE UPDATED")
    print("Users table: READY")
    print("Scan History: READY")
    print("User ID migration: READY")
    print("AI Prediction column: READY")
    print("AI Confidence column: READY")
    print("Analytics Dashboard: READY")
    print("Advanced Report Data: READY")
    print("--------------------------------")
