
import sqlite3
from datetime import datetime

DB_NAME = "phishguard.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


# INITIALIZE DATABASE
def initialize_db():

    connection = get_connection()
    cursor = connection.cursor()

    # USERS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # SCAN HISTORY TABLE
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

    # ADD USER ID TO EXISTING DATABASE
    cursor.execute("PRAGMA table_info(scan_history)")
    columns = [column[1] for column in cursor.fetchall()]

    if "user_id" not in columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN user_id INTEGER REFERENCES users(id)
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


# SAVE USER SCAN
def save_scan(scan_type, scanned_item, risk_score,
              risk_level, user_id=None):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (scan_type, scanned_item, risk_score,
         risk_level, scan_date, user_id)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        scan_type,
        scanned_item,
        risk_score,
        risk_level,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        user_id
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


# GET INDIVIDUAL SCAN
def get_scan_by_id(scan_id, user_id=None):

    connection = get_connection()
    cursor = connection.cursor()

    if user_id is None:
        cursor.execute("""
            SELECT id, scan_type, scanned_item,
                   risk_score, risk_level, scan_date
            FROM scan_history
            WHERE id = ?
        """, (scan_id,))
    else:
        cursor.execute("""
            SELECT id, scan_type, scanned_item,
                   risk_score, risk_level, scan_date
            FROM scan_history
            WHERE id = ? AND user_id = ?
        """, (scan_id, user_id))

    record = cursor.fetchone()
    connection.close()

    return record


if __name__ == "__main__":

    initialize_db()

    print("--------------------------------")
    print("PHISHGUARD DATABASE UPDATED")
    print("Users table: READY")
    print("Scan History: READY")
    print("User ID migration: READY")
    print("--------------------------------")
