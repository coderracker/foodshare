const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'foodshare.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  role TEXT NOT NULL CHECK(role IN ('hotel','ngo','admin')),
  org_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  phone TEXT,
  address TEXT,
  reg_number TEXT,             -- FSSAI/business no. for hotels, NGO registration no. for NGOs
  verification_status TEXT NOT NULL DEFAULT 'pending' CHECK(verification_status IN ('pending','verified','rejected')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS donations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hotel_id INTEGER NOT NULL REFERENCES users(id),
  food_item TEXT NOT NULL,
  category TEXT NOT NULL,          -- cooked / packaged / produce / bakery / other
  quantity REAL NOT NULL,
  unit TEXT NOT NULL DEFAULT 'kg',
  servings_estimate INTEGER,
  expiry_time TEXT NOT NULL,        -- ISO datetime by which food must be picked up
  pickup_window_start TEXT NOT NULL,
  pickup_window_end TEXT NOT NULL,
  notes TEXT,
  status TEXT NOT NULL DEFAULT 'available' CHECK(status IN ('available','claimed','picked_up','expired','cancelled')),
  claimed_by INTEGER REFERENCES users(id),
  claimed_at TEXT,
  picked_up_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_donations_status ON donations(status);
CREATE INDEX IF NOT EXISTS idx_donations_hotel ON donations(hotel_id);
CREATE INDEX IF NOT EXISTS idx_donations_ngo ON donations(claimed_by);
`);

// seed a default admin account (change password after first login in a real deployment)
const adminExists = db.prepare(`SELECT id FROM users WHERE role = 'admin' LIMIT 1`).get();
if (!adminExists) {
  const bcrypt = require('bcryptjs');
  const hash = bcrypt.hashSync('admin123', 10);
  db.prepare(`
    INSERT INTO users (role, org_name, email, password_hash, verification_status)
    VALUES ('admin', 'Platform Admin', 'admin@foodshare.local', ?, 'verified')
  `).run(hash);
  console.log('Seeded default admin -> email: admin@foodshare.local  password: admin123');
}

module.exports = db;
