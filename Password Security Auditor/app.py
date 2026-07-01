import os, sys, json
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash
from modules import database_manager as db
from modules import analyzer, reuse_detector, recommendation_engine, report_generator

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Init DB on startup
with app.app_context():
    db.init_db()

# ─── PAGES ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    stats = db.get_dashboard_stats()
    recent_audits = db.get_audit_history(limit=5)
    accounts = db.get_all_accounts()
    reuse = reuse_detector.detect_reused_passwords(accounts)
    return render_template('dashboard.html', stats=stats, recent_audits=recent_audits, reuse=reuse)

@app.route('/analyzer')
def analyzer_page():
    accounts = db.get_all_accounts()
    return render_template('analyzer.html', accounts=accounts)

@app.route('/reuse')
def reuse_page():
    accounts = db.get_all_accounts()
    reuse = reuse_detector.detect_reused_passwords(accounts)
    return render_template('reuse.html', accounts=accounts, reuse=reuse)

@app.route('/recommendations')
def recommendations_page():
    history = db.get_audit_history(limit=20)
    return render_template('recommendations.html', history=history)

@app.route('/reports')
def reports_page():
    reports = db.get_reports()
    return render_template('reports.html', reports=reports)

@app.route('/settings')
def settings_page():
    settings = db.get_settings()
    return render_template('settings.html', settings=settings)

# ─── API ENDPOINTS ─────────────────────────────────────────────────────────────

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    data = request.get_json(force=True)
    password = data.get('password', '')
    account_id = data.get('account_id')
    account_name = data.get('account_name', 'Anonymous')

    if not password:
        return jsonify({'error': 'Password is required'}), 400

    analysis = analyzer.analyze_password(password)
    entropy = analyzer.get_entropy_bits(password)
    crack_time = analyzer.estimate_crack_time(password)

    # Reuse check
    accounts = db.get_all_accounts()
    reused_in = reuse_detector.check_single_password_reuse(password, accounts, exclude_id=account_id)
    is_reused = len(reused_in) > 0

    # Recommendations
    recs = recommendation_engine.generate_recommendations(analysis, is_reused=is_reused)

    result = {
        **analysis,
        'entropy_bits': entropy,
        'crack_time': crack_time,
        'is_reused': is_reused,
        'reused_in': reused_in,
        'recommendations': recs,
        'account_name': account_name,
        'account_id': account_id,
    }

    # Save audit
    db.save_audit({**result, 'account_id': account_id, 'account_name': account_name})

    return jsonify(result)

@app.route('/api/accounts', methods=['GET'])
def api_accounts():
    return jsonify(db.get_all_accounts())

@app.route('/api/accounts', methods=['POST'])
def api_add_account():
    data = request.get_json(force=True)
    name = data.get('account_name', '').strip()
    username = data.get('username', '').strip()
    password = data.get('password', '')
    hint = data.get('hint', '').strip()

    if not name or not username or not password:
        return jsonify({'error': 'Account name, username and password are required'}), 400
    if len(password) < 1:
        return jsonify({'error': 'Password cannot be empty'}), 400

    db.add_account(name, username, password, hint)
    return jsonify({'success': True, 'message': f'Account "{name}" added successfully'})

@app.route('/api/accounts/<int:account_id>', methods=['DELETE'])
def api_delete_account(account_id):
    db.delete_account(account_id)
    return jsonify({'success': True})

@app.route('/api/reuse-report', methods=['GET'])
def api_reuse_report():
    accounts = db.get_all_accounts()
    report = reuse_detector.detect_reused_passwords(accounts)
    return jsonify(report)

@app.route('/api/generate-report', methods=['POST'])
def api_generate_report():
    accounts = db.get_all_accounts()
    if not accounts:
        return jsonify({'error': 'No accounts to audit'}), 400

    audit_results = []
    for acc in accounts:
        # We don't store plaintext, so derive a lightweight record from audit history
        history = db.get_connection().execute(
            "SELECT * FROM audit_history WHERE account_id=? ORDER BY audited_at DESC LIMIT 1",
            (acc['id'],)
        ).fetchone()
        db.get_connection().close()

        if history:
            r = dict(history)
            r['account_name'] = acc['account_name']
            r['is_reused'] = False
        else:
            r = {
                'account_id': acc['id'],
                'account_name': acc['account_name'],
                'strength_score': 0,
                'security_level': 'Unknown',
                'risk_level': 'Unknown',
                'is_reused': False,
            }
        audit_results.append(r)

    # Get latest reuse report
    reuse = reuse_detector.detect_reused_passwords(accounts)
    # Mark reused
    reused_ids = set(reuse.get('reused_account_ids', []))
    for r in audit_results:
        if r.get('account_id') in reused_ids:
            r['is_reused'] = True

    report_data = report_generator.generate_report_data(accounts, audit_results, reuse)
    report_id = db.save_report(report_data)

    return jsonify({'success': True, 'report_id': report_id, 'report': report_data})

@app.route('/api/export-pdf/<int:report_id>', methods=['GET'])
def api_export_pdf(report_id):
    report = db.get_report_by_id(report_id)
    if not report:
        return jsonify({'error': 'Report not found'}), 404

    report_data = report.get('report_data', report)
    pdf_path = report_generator.generate_pdf_report(report_data)
    if not pdf_path or not os.path.exists(pdf_path):
        return jsonify({'error': 'PDF generation failed'}), 500

    return send_file(pdf_path, as_attachment=True,
                     download_name=f'security_report_{report_id}.pdf',
                     mimetype='application/pdf')

@app.route('/api/settings', methods=['POST'])
def api_update_settings():
    data = request.get_json(force=True)
    allowed = {'min_length', 'require_upper', 'require_lower', 'require_digit', 'require_special', 'mfa_reminder'}
    filtered = {k: v for k, v in data.items() if k in allowed}
    db.update_settings(filtered)
    return jsonify({'success': True})

@app.route('/api/audit-history', methods=['GET'])
def api_audit_history():
    history = db.get_audit_history(limit=50)
    return jsonify(history)

@app.route('/api/dashboard-stats', methods=['GET'])
def api_dashboard_stats():
    stats = db.get_dashboard_stats()
    accounts = db.get_all_accounts()
    reuse = reuse_detector.detect_reused_passwords(accounts)
    stats['reused_count'] = reuse['reused_count']
    stats['reuse_risk'] = reuse['overall_risk']
    return jsonify(stats)

if __name__ == '__main__':
    import webbrowser, threading
    def open_browser():
        webbrowser.open('http://127.0.0.1:5000')
    threading.Timer(1.2, open_browser).start()
    app.run(debug=False, port=5000)
