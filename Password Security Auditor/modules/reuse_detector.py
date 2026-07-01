import bcrypt
from collections import defaultdict

def detect_reused_passwords(accounts: list, plain_passwords: dict = None) -> dict:
    """
    Detect reused passwords among accounts.
    accounts: list of account dicts with id, account_name, username, password_hash
    plain_passwords: optional dict of {account_id: plain_password} for direct comparison
    Returns a report of reused passwords.
    """
    # Group by password hash
    hash_groups = defaultdict(list)
    for acc in accounts:
        hash_groups[acc['password_hash']].append(acc)

    reused_groups = []
    reused_account_ids = set()

    for pw_hash, group in hash_groups.items():
        if len(group) > 1:
            reused_groups.append({
                'accounts': [{'id': a['id'], 'account_name': a['account_name'], 'username': a['username']} for a in group],
                'count': len(group),
                'risk': 'Critical' if len(group) >= 3 else 'High'
            })
            for a in group:
                reused_account_ids.add(a['id'])

    total = len(accounts)
    reused_count = len(reused_account_ids)
    unique_count = total - reused_count

    risk_score = 0
    if total > 0:
        reuse_ratio = reused_count / total
        risk_score = int(reuse_ratio * 100)

    if risk_score >= 70:
        overall_risk = "Critical"
    elif risk_score >= 40:
        overall_risk = "High"
    elif risk_score >= 20:
        overall_risk = "Medium"
    else:
        overall_risk = "Low"

    return {
        'total_accounts': total,
        'reused_count': reused_count,
        'unique_count': unique_count,
        'reused_groups': reused_groups,
        'risk_score': risk_score,
        'overall_risk': overall_risk,
        'reused_account_ids': list(reused_account_ids),
    }

def check_single_password_reuse(password: str, accounts: list, exclude_id: int = None) -> list:
    """Check if a plain password matches any stored account hash."""
    matches = []
    for acc in accounts:
        if exclude_id and acc['id'] == exclude_id:
            continue
        try:
            if bcrypt.checkpw(password.encode(), acc['password_hash'].encode()):
                matches.append({'id': acc['id'], 'account_name': acc['account_name'], 'username': acc['username']})
        except Exception:
            continue
    return matches
