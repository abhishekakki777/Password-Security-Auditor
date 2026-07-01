# 🔒 Password Security Auditor

A professional cybersecurity web application for evaluating password strength, detecting reused passwords, and generating security reports.

---

## ✅ Features

| Feature | Description |
|---|---|
| Password Analyzer | Strength score (0–100), entropy bits, crack time estimate |
| Complexity Checker | Uppercase, lowercase, digits, special characters |
| Reuse Detection | Detects passwords shared across multiple accounts |
| Common PW Check | Flags against 50+ known common/breached passwords |
| Recommendations | Personalized, priority-ranked security guidance |
| Audit Reports | Full PDF export via ReportLab |
| Dark UI | Cyberpunk-themed glassmorphism dashboard |
| Secure Storage | bcrypt-hashed passwords, SQLite, SQL-injection safe |

---

## 📁 Project Structure

```
PasswordSecurityAuditor/
├── app.py                          # Flask application & routes
├── requirements.txt
├── database/
│   └── security.db                 # SQLite DB (auto-created)
├── static/
│   ├── css/style.css
│   └── js/script.js
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── analyzer.html
│   ├── reuse.html
│   ├── recommendations.html
│   ├── reports.html
│   └── settings.html
├── modules/
│   ├── analyzer.py                 # Password strength algorithm
│   ├── reuse_detector.py           # Reuse detection logic
│   ├── recommendation_engine.py    # Personalized recommendations
│   ├── report_generator.py         # PDF report generation
│   └── database_manager.py         # SQLite CRUD + bcrypt
└── reports/                        # Generated PDF files
```

---

## 🚀 Setup & Run Instructions

### Step 1 — Prerequisites

- Python 3.9 or higher
- pip (comes with Python)

Verify:
```bash
python --version
pip --version
```

---

### Step 2 — Navigate to project folder

```bash
cd PasswordSecurityAuditor
```

---

### Step 3 — (Recommended) Create a virtual environment

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

---

### Step 4 — Install dependencies

```bash
pip install -r requirements.txt
```

This installs:
- `Flask` — web framework
- `Werkzeug` — Flask dependency
- `reportlab` — PDF generation
- `bcrypt` — secure password hashing

---

### Step 5 — Run the application

```bash
python app.py
```

You should see:
```
 * Running on http://127.0.0.1:5000
```

---

### Step 6 — Open in browser

Visit: **http://127.0.0.1:5000**

The database is created automatically on first run and seeded with 8 sample accounts.

---

## 🧪 Sample Accounts (Pre-loaded)

| Account | Username | Password | Notes |
|---|---|---|---|
| Gmail | john.doe@gmail.com | password123 | Weak + Reused |
| GitHub | johndoe | P@ssw0rd!2024 | Strong |
| Netflix | john.doe@gmail.com | password123 | Reused with Gmail |
| LinkedIn | john.doe | Linkedin@2024#Secure | Very Strong |
| Amazon | johndoe | admin123 | Common PW |
| Twitter | john_doe | Tw!tt3r#2024$X | Very Strong |
| Dropbox | johndoe@mail.com | qwerty | Common PW |
| Slack | john.work | W0rk$l@ck!2024 | Strong |

---

## 🔐 Security Notes

- Passwords are **never stored in plaintext** — bcrypt hashes only
- All DB queries use **parameterized statements** (no SQL injection)
- Input validation on all API endpoints
- PDF reports are generated server-side and downloaded on demand

---

## 📄 Generating a PDF Report

1. Go to **Audit Reports** page
2. Click **Generate New Report**
3. Click **Export PDF** on any report card
4. PDF downloads automatically

---

## 🛠 Troubleshooting

| Issue | Solution |
|---|---|
| `ModuleNotFoundError` | Run `pip install -r requirements.txt` |
| Port 5000 in use | Change port in `app.py`: `app.run(port=5001)` |
| DB errors | Delete `database/security.db` and restart |
| PDF fails | Ensure `reportlab` is installed: `pip install reportlab` |

---

## 📚 Tech Stack

- **Backend**: Python 3, Flask 3.0
- **Database**: SQLite3 (via Python stdlib)
- **Security**: bcrypt password hashing
- **PDF**: ReportLab
- **Frontend**: Vanilla HTML5, CSS3, JavaScript (no frameworks)
- **Fonts**: JetBrains Mono, Inter (Google Fonts)
