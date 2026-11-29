
import sqlite3
from datetime import datetime


DB_NAME = "phishguard.db"


# Initialize database
def initialize_db():

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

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

    connection.commit()
    connection.close()


# Save scan results
def save_scan(scan_type, scanned_item, risk_score, risk_level):

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (scan_type, scanned_item, risk_score, risk_level, scan_date)
        VALUES (?, ?, ?, ?, ?)
    """, (
        scan_type,
        scanned_item,
        risk_score,
        risk_level,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    connection.commit()
    connection.close()


# Retrieve all scan history
def get_history():

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, scan_type, scanned_item,
               risk_score, risk_level, scan_date
        FROM scan_history
        ORDER BY id DESC
    """)

    records = cursor.fetchall()

    connection.close()

    return records


# Retrieve individual scan by ID
def get_scan_by_id(scan_id):

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, scan_type, scanned_item,
               risk_score, risk_level, scan_date
        FROM scan_history
        WHERE id = ?
    """, (scan_id,))

    record = cursor.fetchone()

    connection.close()

    return record


# Test database initialization
if __name__ == "__main__":

    initialize_db()

    print("PhishGuard database initialized successfully!")
