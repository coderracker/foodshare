const API = {
  token: () => localStorage.getItem('fs_token'),
  user: () => JSON.parse(localStorage.getItem('fs_user') || 'null'),
  setSession(token, user) {
    localStorage.setItem('fs_token', token);
    localStorage.setItem('fs_user', JSON.stringify(user));
  },
  clearSession() {
    localStorage.removeItem('fs_token');
    localStorage.removeItem('fs_user');
  },
  async req(path, { method = 'GET', body } = {}) {
    const headers = { 'Content-Type': 'application/json' };
    const t = API.token();
    if (t) headers.Authorization = `Bearer ${t}`;
    const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  },
  requireRole(role) {
    const u = API.user();
    if (!API.token() || !u || u.role !== role) {
      window.location.href = '/';
      throw new Error('redirecting');
    }
    return u;
  }
};

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso.replace(' ', 'T') + (iso.endsWith('Z') ? '' : 'Z'));
  if (isNaN(d)) return iso;
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function tagHtml(status) {
  return `<span class="tag ${status}">${status.replace('_', ' ')}</span>`;
}

// Escape any server-supplied text before inserting into innerHTML, so a hotel/NGO
// can't stash <script> or event-handler markup in a food item name, org name, note, etc.
function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
