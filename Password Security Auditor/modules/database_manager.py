import sqlite3
import os
import bcrypt
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'security.db')

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_connection()
    c = conn.cursor()

    c.execute('''CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_name TEXT NOT NULL,
        username TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        password_hint TEXT,
        created_at TEXT DEFAULT (datetime('now')),
        updated_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS audit_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id INTEGER,
        account_name TEXT,
        strength_score INTEGER,
        security_level TEXT,
        risk_level TEXT,
        length_score INTEGER,
        complexity_score INTEGER,
        uniqueness_score INTEGER,
        common_password INTEGER DEFAULT 0,
        has_upper INTEGER DEFAULT 0,
        has_lower INTEGER DEFAULT 0,
        has_digit INTEGER DEFAULT 0,
        has_special INTEGER DEFAULT 0,
        password_length INTEGER,
        recommendations TEXT,
        audited_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY (account_id) REFERENCES accounts(id)
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS security_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_title TEXT,
        total_accounts INTEGER,
        reused_count INTEGER,
        avg_score REAL,
        weak_count INTEGER,
        moderate_count INTEGER,
        strong_count INTEGER,
        very_strong_count INTEGER,
        report_data TEXT,
        generated_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT
    )''')

    # Insert defaults
    c.execute("INSERT OR IGNORE INTO settings VALUES ('min_length', '12')")
    c.execute("INSERT OR IGNORE INTO settings VALUES ('require_upper', '1')")
    c.execute("INSERT OR IGNORE INTO settings VALUES ('require_lower', '1')")
    c.execute("INSERT OR IGNORE INTO settings VALUES ('require_digit', '1')")
    c.execute("INSERT OR IGNORE INTO settings VALUES ('require_special', '1')")
    c.execute("INSERT OR IGNORE INTO settings VALUES ('mfa_reminder', '1')")

    conn.commit()
    conn.close()
    _seed_sample_data()

def _seed_sample_data():
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM accounts")
    if c.fetchone()[0] > 0:
        conn.close()
        return

    sample = [
        ("Gmail", "john.doe@gmail.com", "password123", "Email account"),
        ("GitHub", "johndoe", "P@ssw0rd!2024", "Code repository"),
        ("Netflix", "john.doe@gmail.com", "password123", "Streaming"),
        ("LinkedIn", "john.doe", "Linkedin@2024#Secure", "Professional network"),
        ("Amazon", "johndoe", "admin123", "Shopping"),
        ("Twitter", "john_doe", "Tw!tt3r#2024$X", "Social media"),
        ("Dropbox", "johndoe@mail.com", "qwerty", "File storage"),
        ("Slack", "john.work", "W0rk$l@ck!2024", "Work messaging"),
    ]

    for acc_name, uname, pwd, hint in sample:
        hashed = bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()
        c.execute(
            "INSERT INTO accounts (account_name, username, password_hash, password_hint) VALUES (?,?,?,?)",
            (acc_name, uname, hashed, hint)
        )

    conn.commit()
    conn.close()

def hash_password(plain):
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()

def check_password(plain, hashed):
    try:
        return bcrypt.checkpw(plain.encode(), hashed.encode())
    except Exception:
        return False

def get_all_accounts():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM accounts ORDER BY account_name").fetchall()
    conn.close()
    return [dict(r) for r in rows]

def add_account(account_name, username, password, hint=""):
    hashed = hash_password(password)
    conn = get_connection()
    conn.execute(
        "INSERT INTO accounts (account_name, username, password_hash, password_hint) VALUES (?,?,?,?)",
        (account_name, username, hashed, hint)
    )
    conn.commit()
    conn.close()

def delete_account(account_id):
    conn = get_connection()
    conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))
    conn.execute("DELETE FROM audit_history WHERE account_id=?", (account_id,))
    conn.commit()
    conn.close()

def save_audit(data):
    import json
    conn = get_connection()
    conn.execute('''INSERT INTO audit_history
        (account_id, account_name, strength_score, security_level, risk_level,
         length_score, complexity_score, uniqueness_score, common_password,
         has_upper, has_lower, has_digit, has_special, password_length, recommendations)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
        (data.get('account_id'), data.get('account_name'), data.get('strength_score'),
         data.get('security_level'), data.get('risk_level'), data.get('length_score'),
         data.get('complexity_score'), data.get('uniqueness_score'), int(data.get('is_common', False)),
         int(data.get('has_upper', False)), int(data.get('has_lower', False)),
         int(data.get('has_digit', False)), int(data.get('has_special', False)),
         data.get('length'), json.dumps(data.get('recommendations', [])))
    )
    conn.commit()
    conn.close()

def get_audit_history(limit=50):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM audit_history ORDER BY audited_at DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def save_report(report_data):
    import json
    conn = get_connection()
    conn.execute('''INSERT INTO security_reports
        (report_title, total_accounts, reused_count, avg_score, weak_count,
         moderate_count, strong_count, very_strong_count, report_data)
        VALUES (?,?,?,?,?,?,?,?,?)''',
        (report_data['title'], report_data['total_accounts'], report_data['reused_count'],
         report_data['avg_score'], report_data['weak_count'], report_data['moderate_count'],
         report_data['strong_count'], report_data['very_strong_count'],
         json.dumps(report_data))
    )
    rid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    conn.commit()
    conn.close()
    return rid

def get_reports(limit=20):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM security_reports ORDER BY generated_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_report_by_id(report_id):
    import json
    conn = get_connection()
    row = conn.execute("SELECT * FROM security_reports WHERE id=?", (report_id,)).fetchone()
    conn.close()
    if row:
        d = dict(row)
        try:
            d['report_data'] = json.loads(d['report_data'])
        except Exception:
            pass
        return d
    return None

def get_settings():
    conn = get_connection()
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    conn.close()
    return {r['key']: r['value'] for r in rows}

def update_settings(settings_dict):
    conn = get_connection()
    for k, v in settings_dict.items():
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (k, v))
    conn.commit()
    conn.close()

def get_dashboard_stats():
    conn = get_connection()
    total = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
    audits = conn.execute("SELECT COUNT(*) FROM audit_history").fetchone()[0]
    avg_score = conn.execute("SELECT AVG(strength_score) FROM audit_history").fetchone()[0] or 0
    weak = conn.execute("SELECT COUNT(*) FROM audit_history WHERE security_level='Weak'").fetchone()[0]
    conn.close()
    return {'total_accounts': total, 'total_audits': audits, 'avg_score': round(avg_score, 1), 'weak_count': weak}
