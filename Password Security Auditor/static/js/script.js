// ─── CLOCK ───────────────────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('topbar-time');
  if (el) {
    const now = new Date();
    el.textContent = now.toLocaleTimeString('en-US', { hour12: false });
  }
}
setInterval(updateClock, 1000);
updateClock();

// ─── THREAT BADGE ─────────────────────────────────────────────────────────────
async function updateThreatBadge() {
  try {
    const res = await fetch('/api/dashboard-stats');
    const data = await res.json();
    const el = document.getElementById('threat-text');
    if (!el) return;
    const score = data.avg_score || 0;
    const reused = data.reused_count || 0;
    let level = 'SECURE';
    let color = '#2ed573';
    if (reused > 0 || score < 40) { level = 'AT RISK'; color = '#ff4757'; }
    else if (score < 60) { level = 'WARNING'; color = '#ffa502'; }
    el.textContent = level;
    el.style.color = color;
    const dot = document.querySelector('.pulse-dot');
    if (dot) dot.style.background = color;
  } catch (e) {}
}
updateThreatBadge();

// ─── SIDEBAR TOGGLE ───────────────────────────────────────────────────────────
function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('open');
}

// ─── TOAST NOTIFICATIONS ──────────────────────────────────────────────────────
function showToast(message, type = 'info', duration = 3500) {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const icons = { success: '✓', error: '✕', info: 'ℹ' };
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span>${icons[type] || 'ℹ'}</span><span>${message}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    toast.style.transition = 'all .3s';
    setTimeout(() => toast.remove(), 300);
  }, duration);
}

// ─── ANIMATE NUMBERS ──────────────────────────────────────────────────────────
function animateCount(el, target, duration = 800) {
  if (!el) return;
  const start = parseInt(el.textContent) || 0;
  const step = (target - start) / (duration / 16);
  let current = start;
  const timer = setInterval(() => {
    current += step;
    if ((step > 0 && current >= target) || (step < 0 && current <= target)) {
      el.textContent = target;
      clearInterval(timer);
    } else {
      el.textContent = Math.round(current);
    }
  }, 16);
}

// Animate stat cards on page load
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.stat-value, .rsb-num, .rs-val').forEach(el => {
    const val = parseInt(el.textContent);
    if (!isNaN(val) && val > 0) {
      el.textContent = '0';
      setTimeout(() => animateCount(el, val), 200);
    }
  });

  // Animate progress bars
  document.querySelectorAll('.mini-bar').forEach(bar => {
    const w = bar.style.width;
    bar.style.width = '0%';
    setTimeout(() => { bar.style.transition = 'width .8s ease'; bar.style.width = w; }, 100);
  });

  // Animate risk meter
  document.querySelectorAll('.risk-meter-fill').forEach(fill => {
    const w = fill.style.width;
    fill.style.width = '0%';
    setTimeout(() => { fill.style.transition = 'width 1.2s ease'; fill.style.width = w; }, 300);
  });

  // Animate report bars
  document.querySelectorAll('.rb-seg').forEach(seg => {
    const w = seg.style.width;
    seg.style.width = '0%';
    setTimeout(() => { seg.style.transition = 'width 1s ease'; seg.style.width = w; }, 400);
  });
});

// ─── KEYBOARD SHORTCUTS ───────────────────────────────────────────────────────
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    const modal = document.getElementById('report-modal');
    if (modal) modal.style.display = 'none';
    const sidebar = document.getElementById('sidebar');
    if (sidebar && sidebar.classList.contains('open')) sidebar.classList.remove('open');
  }
});

// ─── CLOSE SIDEBAR ON OUTSIDE CLICK (MOBILE) ──────────────────────────────────
document.addEventListener('click', e => {
  const sidebar = document.getElementById('sidebar');
  const hamburger = document.getElementById('hamburger');
  if (sidebar && sidebar.classList.contains('open') &&
      !sidebar.contains(e.target) && e.target !== hamburger) {
    sidebar.classList.remove('open');
  }
});
