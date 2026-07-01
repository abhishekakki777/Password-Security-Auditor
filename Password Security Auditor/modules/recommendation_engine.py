def generate_recommendations(analysis: dict, is_reused: bool = False) -> list:
    """Generate personalized security recommendations based on analysis."""
    recs = []

    # Length
    length = analysis.get('length', 0)
    if length < 8:
        recs.append({
            'priority': 'Critical',
            'icon': '📏',
            'category': 'Length',
            'title': 'Password is dangerously short',
            'detail': f'Your password is only {length} characters. Use at least 12 characters (16+ recommended).',
            'action': 'Increase password length to minimum 12 characters immediately.'
        })
    elif length < 12:
        recs.append({
            'priority': 'High',
            'icon': '📏',
            'category': 'Length',
            'title': 'Password length is insufficient',
            'detail': f'Your password is {length} characters. Security best practices recommend at least 12 characters.',
            'action': 'Extend your password to at least 12 characters.'
        })
    elif length < 16:
        recs.append({
            'priority': 'Medium',
            'icon': '📏',
            'category': 'Length',
            'title': 'Consider a longer password',
            'detail': f'Your password is {length} characters. Consider using 16+ characters for stronger protection.',
            'action': 'Try extending to 16+ characters using a passphrase.'
        })

    # Uppercase
    if not analysis.get('has_upper'):
        recs.append({
            'priority': 'High',
            'icon': '🔠',
            'category': 'Complexity',
            'title': 'No uppercase letters detected',
            'detail': 'Uppercase letters significantly increase password entropy and crack resistance.',
            'action': 'Add at least 2 uppercase letters (A–Z) to your password.'
        })

    # Lowercase
    if not analysis.get('has_lower'):
        recs.append({
            'priority': 'High',
            'icon': '🔡',
            'category': 'Complexity',
            'title': 'No lowercase letters detected',
            'detail': 'Lowercase letters are essential for character variety and entropy.',
            'action': 'Add lowercase letters (a–z) to your password.'
        })

    # Digits
    if not analysis.get('has_digit'):
        recs.append({
            'priority': 'High',
            'icon': '🔢',
            'category': 'Complexity',
            'title': 'No numbers detected',
            'detail': 'Numbers add to the character pool, making brute-force attacks harder.',
            'action': 'Include at least 2 numbers (0–9) in your password.'
        })

    # Special chars
    if not analysis.get('has_special'):
        recs.append({
            'priority': 'High',
            'icon': '💠',
            'category': 'Complexity',
            'title': 'No special characters detected',
            'detail': 'Special characters (!@#$%^&*) drastically increase password strength.',
            'action': 'Add at least 2 special characters such as !, @, #, $, %, &.'
        })

    # Common password
    if analysis.get('is_common'):
        recs.append({
            'priority': 'Critical',
            'icon': '🚨',
            'category': 'Common Password',
            'title': 'This is a known common password',
            'detail': 'This password appears in breach databases and hacker wordlists. It can be cracked instantly.',
            'action': 'Change this password immediately to something completely unique.'
        })

    # Sequential patterns
    if analysis.get('has_sequential'):
        recs.append({
            'priority': 'Medium',
            'icon': '🔄',
            'category': 'Pattern',
            'title': 'Sequential pattern detected',
            'detail': 'Keyboard walks (qwerty, 12345) or alphabetical sequences reduce password security significantly.',
            'action': 'Remove sequential patterns and use random character combinations.'
        })

    # Repeated characters
    if analysis.get('has_repeated'):
        recs.append({
            'priority': 'Low',
            'icon': '🔁',
            'category': 'Pattern',
            'title': 'Repeated characters detected',
            'detail': 'Repeating the same character 3+ times reduces password entropy.',
            'action': 'Replace repeated characters with varied, random characters.'
        })

    # Reuse
    if is_reused:
        recs.append({
            'priority': 'Critical',
            'icon': '♻️',
            'category': 'Reuse',
            'title': 'Password is reused across accounts',
            'detail': 'Using the same password on multiple accounts means a single breach compromises all of them.',
            'action': 'Use a unique, strong password for every account. Consider a password manager.'
        })

    # MFA recommendation (always)
    recs.append({
        'priority': 'Medium',
        'icon': '🛡️',
        'category': 'Multi-Factor Auth',
        'title': 'Enable Multi-Factor Authentication',
        'detail': 'MFA prevents 99.9% of account compromise attacks even if your password is leaked.',
        'action': 'Enable MFA/2FA on all critical accounts (email, banking, social media).'
    })

    # Password manager
    recs.append({
        'priority': 'Low',
        'icon': '🗝️',
        'category': 'Best Practice',
        'title': 'Use a password manager',
        'detail': 'Password managers generate and store strong, unique passwords for every site securely.',
        'action': 'Consider using Bitwarden, 1Password, or similar trusted password manager.'
    })

    # Score-based overall
    score = analysis.get('strength_score', 0)
    if score >= 80:
        recs.append({
            'priority': 'Info',
            'icon': '✅',
            'category': 'Assessment',
            'title': 'Password strength is excellent',
            'detail': 'Your password meets or exceeds security best practices. Keep it up!',
            'action': 'Rotate this password every 6–12 months and never share it.'
        })

    # Sort: Critical → High → Medium → Low → Info
    priority_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
    recs.sort(key=lambda r: priority_order.get(r['priority'], 5))

    return recs

def get_priority_color(priority: str) -> str:
    colors = {
        'Critical': '#ff4757',
        'High': '#ff6b35',
        'Medium': '#ffa502',
        'Low': '#2ed573',
        'Info': '#1e90ff'
    }
    return colors.get(priority, '#888')
