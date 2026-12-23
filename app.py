
from flask import Flask, render_template
import csv
import sqlite3
from collections import Counter

app = Flask(__name__)

DB = "alerts.db"

def connect_db():
    return sqlite3.connect(DB)

def create_table():
    con = connect_db()
    con.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            message TEXT,
            severity TEXT,
            status TEXT DEFAULT 'Open'
        )
    """)
    con.commit()
    con.close()

def analyze_logs():
    with open("logs.csv", newline="") as file:
        logs = list(csv.DictReader(file))

    failed_ips = [
        row["ip"] for row in logs
        if row["status"] == "FAILED"
    ]

    counts = Counter(failed_ips)

    con = connect_db()

    for ip, count in counts.items():
        if count >= 3:
            message = f"{count} failed login attempts"
            exists = con.execute(
                "SELECT id FROM alerts WHERE ip=? AND message=?",
                (ip, message)
            ).fetchone()

            if not exists:
                con.execute("""
                    INSERT INTO alerts
                    (ip, message, severity)
                    VALUES (?, ?, ?)
                """, (ip, message, "High"))

    con.commit()
    con.close()

@app.route("/")
def dashboard():
    create_table()
    analyze_logs()

    with open("logs.csv", newline="") as file:
        logs = list(csv.DictReader(file))

    con = connect_db()
    alerts = con.execute(
        "SELECT * FROM alerts ORDER BY id DESC"
    ).fetchall()
    con.close()

    total = len(logs)
    failed = sum(
        1 for row in logs if row["status"] == "FAILED"
    )

    return render_template(
        "index.html",
        logs=logs,
        alerts=alerts,
        total=total,
        failed=failed
    )

if __name__ == "__main__":
    app.run(debug=True)
