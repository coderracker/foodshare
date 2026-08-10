const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-production';
if (!process.env.JWT_SECRET) {
  console.warn('[warn] JWT_SECRET is not set — using an insecure default. Set a real JWT_SECRET env var before deploying anywhere real.');
}

app.use(express.json());

// basic security headers (no external dependency)
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer-when-downgrade');
  next();
});

// lightweight in-memory rate limiter for auth endpoints (per IP, sliding window)
// prevents brute-force login/registration spam; fine for a single-instance deployment
const rateBuckets = new Map();
function rateLimit({ windowMs, max }) {
  return (req, res, next) => {
    const key = req.ip + ':' + req.path;
    const now = Date.now();
    const bucket = rateBuckets.get(key) || [];
    const recent = bucket.filter(t => now - t < windowMs);
    if (recent.length >= max) {
      return res.status(429).json({ error: 'Too many attempts. Try again in a minute.' });
    }
    recent.push(now);
    rateBuckets.set(key, recent);
    next();
  };
}
const authLimiter = rateLimit({ windowMs: 60_000, max: 10 });

app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers ----------
function sign(user) {
  return jwt.sign(
    { id: user.id, role: user.role, verification_status: user.verification_status, org_name: user.org_name },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function auth(requiredRole) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Missing token' });
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (requiredRole && payload.role !== requiredRole) {
        return res.status(403).json({ error: 'Forbidden for this role' });
      }
      req.user = payload;
      next();
    } catch {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
  };
}

function requireVerified(req, res, next) {
  if (req.user.role === 'admin') return next();
  // Always re-check the current DB state, not the status baked into the JWT at login time —
  // otherwise a revoked account stays able to act until its token expires.
  const current = db.prepare('SELECT verification_status FROM users WHERE id = ?').get(req.user.id);
  if (!current || current.verification_status !== 'verified') {
    return res.status(403).json({ error: 'Account pending verification. An admin must approve your account before you can use this feature.' });
  }
  next();
}

function publicUser(row) {
  if (!row) return null;
  const { password_hash, ...rest } = row;
  return rest;
}

// ---------- auth routes ----------
app.post('/api/auth/register', authLimiter, (req, res) => {
  const { role, org_name, email, password, phone, address, reg_number } = req.body || {};
  if (!['hotel', 'ngo'].includes(role)) return res.status(400).json({ error: 'role must be hotel or ngo' });
  if (!org_name || !email || !password || !reg_number) {
    return res.status(400).json({ error: 'org_name, email, password, and reg_number are required' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
  const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  if (!emailOk) return res.status(400).json({ error: 'Enter a valid email address' });
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) return res.status(409).json({ error: 'An account with this email already exists' });

  const hash = bcrypt.hashSync(password, 10);
  const info = db.prepare(`
    INSERT INTO users (role, org_name, email, password_hash, phone, address, reg_number, verification_status)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
  `).run(role, org_name, email, hash, phone || null, address || null, reg_number);

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json({
    message: 'Registered. Your account is pending verification by an admin before you can donate or claim food.',
    user: publicUser(user)
  });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  res.json({ token: sign(user), user: publicUser(user) });
});

app.get('/api/auth/me', auth(), (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  res.json({ user: publicUser(user) });
});

// ---------- donation lifecycle: auto-expire stale listings ----------
function sweepExpired() {
  db.prepare(`
    UPDATE donations SET status = 'expired'
    WHERE status = 'available' AND datetime(expiry_time) < datetime('now')
  `).run();
}

// ---------- hotel routes ----------
app.post('/api/donations', auth('hotel'), requireVerified, (req, res) => {
  const { food_item, category, quantity, unit, servings_estimate, expiry_time, pickup_window_start, pickup_window_end, notes } = req.body || {};
  if (!food_item || !category || !quantity || !expiry_time || !pickup_window_start || !pickup_window_end) {
    return res.status(400).json({ error: 'food_item, category, quantity, expiry_time, pickup_window_start, pickup_window_end are required' });
  }
  const info = db.prepare(`
    INSERT INTO donations (hotel_id, food_item, category, quantity, unit, servings_estimate, expiry_time, pickup_window_start, pickup_window_end, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(req.user.id, food_item, category, quantity, unit || 'kg', servings_estimate || null, expiry_time, pickup_window_start, pickup_window_end, notes || null);
  const donation = db.prepare('SELECT * FROM donations WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json({ donation });
});

app.get('/api/donations/mine', auth('hotel'), (req, res) => {
  sweepExpired();
  const rows = db.prepare(`
    SELECT d.*, n.org_name AS ngo_name, n.phone AS ngo_phone
    FROM donations d LEFT JOIN users n ON n.id = d.claimed_by
    WHERE d.hotel_id = ? ORDER BY d.created_at DESC
  `).all(req.user.id);
  res.json({ donations: rows });
});

app.patch('/api/donations/:id/cancel', auth('hotel'), (req, res) => {
  const donation = db.prepare('SELECT * FROM donations WHERE id = ?').get(req.params.id);
  if (!donation || donation.hotel_id !== req.user.id) return res.status(404).json({ error: 'Not found' });
  if (donation.status !== 'available') return res.status(400).json({ error: 'Only available listings can be cancelled' });
  db.prepare(`UPDATE donations SET status = 'cancelled' WHERE id = ?`).run(donation.id);
  res.json({ message: 'Cancelled' });
});

// ---------- ngo routes ----------
app.get('/api/donations/available', auth('ngo'), requireVerified, (req, res) => {
  sweepExpired();
  const rows = db.prepare(`
    SELECT d.*, h.org_name AS hotel_name, h.address AS hotel_address, h.phone AS hotel_phone
    FROM donations d JOIN users h ON h.id = d.hotel_id
    WHERE d.status = 'available'
    ORDER BY d.expiry_time ASC
  `).all();
  res.json({ donations: rows });
});

app.post('/api/donations/:id/claim', auth('ngo'), requireVerified, (req, res) => {
  const donation = db.prepare('SELECT * FROM donations WHERE id = ?').get(req.params.id);
  if (!donation) return res.status(404).json({ error: 'Not found' });
  if (donation.status !== 'available') return res.status(409).json({ error: 'This donation is no longer available' });
  db.prepare(`
    UPDATE donations SET status = 'claimed', claimed_by = ?, claimed_at = datetime('now') WHERE id = ?
  `).run(req.user.id, donation.id);
  const updated = db.prepare('SELECT * FROM donations WHERE id = ?').get(donation.id);
  res.json({ donation: updated });
});

app.patch('/api/donations/:id/confirm-pickup', auth('ngo'), (req, res) => {
  const donation = db.prepare('SELECT * FROM donations WHERE id = ?').get(req.params.id);
  if (!donation || donation.claimed_by !== req.user.id) return res.status(404).json({ error: 'Not found' });
  if (donation.status !== 'claimed') return res.status(400).json({ error: 'Only claimed donations can be confirmed picked up' });
  db.prepare(`UPDATE donations SET status = 'picked_up', picked_up_at = datetime('now') WHERE id = ?`).run(donation.id);
  res.json({ message: 'Pickup confirmed' });
});

app.get('/api/donations/claimed', auth('ngo'), (req, res) => {
  const rows = db.prepare(`
    SELECT d.*, h.org_name AS hotel_name, h.address AS hotel_address, h.phone AS hotel_phone
    FROM donations d JOIN users h ON h.id = d.hotel_id
    WHERE d.claimed_by = ? ORDER BY d.claimed_at DESC
  `).all(req.user.id);
  res.json({ donations: rows });
});

// ---------- admin (verification) ----------
app.get('/api/admin/pending', auth('admin'), (req, res) => {
  const rows = db.prepare(`SELECT * FROM users WHERE verification_status = 'pending' ORDER BY created_at ASC`).all();
  res.json({ users: rows.map(publicUser) });
});

app.get('/api/admin/all', auth('admin'), (req, res) => {
  const rows = db.prepare(`SELECT * FROM users WHERE role != 'admin' ORDER BY created_at DESC`).all();
  res.json({ users: rows.map(publicUser) });
});

app.patch('/api/admin/users/:id/verify', auth('admin'), (req, res) => {
  const { decision } = req.body || {}; // 'verified' | 'rejected' | 'pending' (revoke)
  if (!['verified', 'rejected', 'pending'].includes(decision)) {
    return res.status(400).json({ error: 'decision must be verified, rejected, or pending' });
  }
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  if (user.role === 'admin') return res.status(400).json({ error: 'Cannot change verification status of an admin account' });
  db.prepare(`UPDATE users SET verification_status = ? WHERE id = ?`).run(decision, user.id);
  res.json({ message: decision === 'pending' ? 'Verification revoked' : `User ${decision}` });
});

// ---------- analytics ----------
app.get('/api/analytics/hotel', auth('hotel'), (req, res) => {
  sweepExpired();
  const totals = db.prepare(`
    SELECT
      COUNT(*) AS total_listings,
      COALESCE(SUM(CASE WHEN status = 'picked_up' THEN quantity ELSE 0 END), 0) AS kg_donated,
      COALESCE(SUM(CASE WHEN status = 'picked_up' THEN servings_estimate ELSE 0 END), 0) AS servings_donated,
      SUM(CASE WHEN status = 'available' THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN status = 'claimed' THEN 1 ELSE 0 END) AS claimed,
      SUM(CASE WHEN status = 'picked_up' THEN 1 ELSE 0 END) AS completed,
      SUM(CASE WHEN status = 'expired' THEN 1 ELSE 0 END) AS expired,
      SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled
    FROM donations WHERE hotel_id = ?
  `).get(req.user.id);
  const byCategory = db.prepare(`
    SELECT category, COUNT(*) AS count, COALESCE(SUM(quantity),0) AS quantity
    FROM donations WHERE hotel_id = ? GROUP BY category
  `).all(req.user.id);
  res.json({ totals, byCategory });
});

app.get('/api/analytics/ngo', auth('ngo'), (req, res) => {
  const totals = db.prepare(`
    SELECT
      COUNT(*) AS total_claims,
      COALESCE(SUM(CASE WHEN status = 'picked_up' THEN quantity ELSE 0 END), 0) AS kg_received,
      COALESCE(SUM(CASE WHEN status = 'picked_up' THEN servings_estimate ELSE 0 END), 0) AS servings_received,
      SUM(CASE WHEN status = 'claimed' THEN 1 ELSE 0 END) AS pending_pickup,
      SUM(CASE WHEN status = 'picked_up' THEN 1 ELSE 0 END) AS completed
    FROM donations WHERE claimed_by = ?
  `).get(req.user.id);
  res.json({ totals });
});

app.get('/api/analytics/platform', (req, res) => {
  sweepExpired();
  const totals = db.prepare(`
    SELECT
      COUNT(*) AS total_listings,
      COALESCE(SUM(CASE WHEN status = 'picked_up' THEN quantity ELSE 0 END), 0) AS kg_saved,
      COALESCE(SUM(CASE WHEN status = 'picked_up' THEN servings_estimate ELSE 0 END), 0) AS meals_saved,
      (SELECT COUNT(*) FROM users WHERE role = 'hotel' AND verification_status = 'verified') AS active_hotels,
      (SELECT COUNT(*) FROM users WHERE role = 'ngo' AND verification_status = 'verified') AS active_ngos
    FROM donations
  `).get();
  // rough CO2e estimate: 2.5 kg CO2e avoided per kg of food rescued from landfill (indicative figure for display only)
  const co2_saved_kg = Math.round(totals.kg_saved * 2.5 * 10) / 10;
  res.json({ totals: { ...totals, co2_saved_kg } });
});

app.listen(PORT, () => {
  console.log(`FoodShare running at http://localhost:${PORT}`);
});
