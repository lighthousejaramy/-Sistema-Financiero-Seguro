const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3001;

// ─── SECURITY MIDDLEWARE ───────────────────────────────────────────────
app.use(helmet());
app.use(cors({ origin: process.env.FRONTEND_URL || 'http://localhost:3000', credentials: true }));
app.use(express.json({ limit: '10kb' }));

// Rate limiting
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });
app.use('/api/', limiter);
app.use('/api/auth/', authLimiter);

// ─── DATABASE (RDS PostgreSQL) ─────────────────────────────────────────
const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 5432,
  database: process.env.DB_NAME || 'financial_db',
  user: process.env.DB_USER || 'admin',
  password: process.env.DB_PASSWORD || 'secret',
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: true } : false,
  max: 10,
});

// ─── JWT MIDDLEWARE ────────────────────────────────────────────────────
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access denied' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET || 'dev-secret');
    next();
  } catch {
    res.status(403).json({ error: 'Invalid token' });
  }
};

// Role-based access control
const authorize = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Forbidden' });
  next();
};

// ─── AUTH ROUTES ───────────────────────────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing credentials' });
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE username = $1 AND active = true', [username]);
    if (!rows[0] || !await bcrypt.compare(password, rows[0].password_hash))
      return res.status(401).json({ error: 'Invalid credentials' });

    // Log access
    await pool.query('INSERT INTO audit_logs (user_id, action, ip_address) VALUES ($1, $2, $3)',
      [rows[0].id, 'LOGIN', req.ip]);

    const token = jwt.sign(
      { id: rows[0].id, username: rows[0].username, role: rows[0].role },
      process.env.JWT_SECRET || 'dev-secret',
      { expiresIn: '8h' }
    );
    res.json({ token, user: { id: rows[0].id, username: rows[0].username, role: rows[0].role, full_name: rows[0].full_name } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/logout', authenticateToken, async (req, res) => {
  await pool.query('INSERT INTO audit_logs (user_id, action, ip_address) VALUES ($1, $2, $3)',
    [req.user.id, 'LOGOUT', req.ip]);
  res.json({ message: 'Logged out successfully' });
});

// ─── ACCOUNTS ROUTES ──────────────────────────────────────────────────
app.get('/api/accounts', authenticateToken, async (req, res) => {
  try {
    let query, params;
    if (req.user.role === 'admin' || req.user.role === 'auditor') {
      query = 'SELECT id, account_number, account_type, balance, status, owner_name FROM accounts ORDER BY created_at DESC';
      params = [];
    } else {
      query = 'SELECT id, account_number, account_type, balance, status, owner_name FROM accounts WHERE user_id = $1';
      params = [req.user.id];
    }
    const { rows } = await pool.query(query, params);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: 'DB error' }); }
});

app.post('/api/accounts', authenticateToken, authorize('admin'), async (req, res) => {
  const { account_type, owner_name, user_id } = req.body;
  const account_number = 'ACC' + Date.now();
  try {
    const { rows } = await pool.query(
      'INSERT INTO accounts (account_number, account_type, owner_name, user_id, balance, status) VALUES ($1, $2, $3, $4, 0, $5) RETURNING *',
      [account_number, account_type, owner_name, user_id, 'active']
    );
    await pool.query('INSERT INTO audit_logs (user_id, action, details) VALUES ($1, $2, $3)',
      [req.user.id, 'CREATE_ACCOUNT', JSON.stringify({ account_id: rows[0].id })]);
    res.status(201).json(rows[0]);
  } catch (err) { res.status(500).json({ error: 'DB error' }); }
});

// ─── TRANSACTIONS ROUTES ──────────────────────────────────────────────
app.get('/api/transactions', authenticateToken, async (req, res) => {
  try {
    let query, params;
    if (['admin', 'auditor'].includes(req.user.role)) {
      query = 'SELECT t.*, a.account_number FROM transactions t JOIN accounts a ON t.account_id = a.id ORDER BY t.created_at DESC LIMIT 100';
      params = [];
    } else {
      query = 'SELECT t.*, a.account_number FROM transactions t JOIN accounts a ON t.account_id = a.id WHERE a.user_id = $1 ORDER BY t.created_at DESC';
      params = [req.user.id];
    }
    const { rows } = await pool.query(query, params);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: 'DB error' }); }
});

app.post('/api/transactions', authenticateToken, authorize('admin', 'operator'), async (req, res) => {
  const { account_id, type, amount, description } = req.body;
  if (!account_id || !type || !amount) return res.status(400).json({ error: 'Missing fields' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: acc } = await client.query('SELECT * FROM accounts WHERE id = $1 FOR UPDATE', [account_id]);
    if (!acc[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Account not found' }); }
    const newBalance = type === 'deposit' ? acc[0].balance + parseFloat(amount) : acc[0].balance - parseFloat(amount);
    if (newBalance < 0) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Insufficient funds' }); }
    await client.query('UPDATE accounts SET balance = $1 WHERE id = $2', [newBalance, account_id]);
    const { rows } = await client.query(
      'INSERT INTO transactions (account_id, type, amount, description, balance_after, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *',
      [account_id, type, amount, description, newBalance, req.user.id]
    );
    await client.query('INSERT INTO audit_logs (user_id, action, details) VALUES ($1, $2, $3)',
      [req.user.id, 'TRANSACTION', JSON.stringify({ tx_id: rows[0].id, type, amount })]);
    await client.query('COMMIT');
    res.status(201).json(rows[0]);
  } catch (err) { await client.query('ROLLBACK'); res.status(500).json({ error: 'Transaction failed' }); }
  finally { client.release(); }
});

// ─── USERS MANAGEMENT (admin only) ───────────────────────────────────
app.get('/api/users', authenticateToken, authorize('admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, username, full_name, role, email, active, created_at FROM users ORDER BY created_at DESC');
  res.json(rows);
});

app.post('/api/users', authenticateToken, authorize('admin'), async (req, res) => {
  const { username, password, full_name, email, role } = req.body;
  const hash = await bcrypt.hash(password, 12);
  try {
    const { rows } = await pool.query(
      'INSERT INTO users (username, password_hash, full_name, email, role, active) VALUES ($1, $2, $3, $4, $5, true) RETURNING id, username, full_name, role',
      [username, hash, full_name, email, role]
    );
    res.status(201).json(rows[0]);
  } catch (err) { res.status(400).json({ error: 'User already exists or invalid data' }); }
});

app.patch('/api/users/:id/status', authenticateToken, authorize('admin'), async (req, res) => {
  const { active } = req.body;
  await pool.query('UPDATE users SET active = $1 WHERE id = $2', [active, req.params.id]);
  await pool.query('INSERT INTO audit_logs (user_id, action, details) VALUES ($1, $2, $3)',
    [req.user.id, active ? 'ACTIVATE_USER' : 'DEACTIVATE_USER', JSON.stringify({ target_user: req.params.id })]);
  res.json({ message: 'Status updated' });
});

// ─── AUDIT LOGS (admin + auditor) ─────────────────────────────────────
app.get('/api/audit-logs', authenticateToken, authorize('admin', 'auditor'), async (req, res) => {
  const { rows } = await pool.query(
    'SELECT al.*, u.username FROM audit_logs al LEFT JOIN users u ON al.user_id = u.id ORDER BY al.created_at DESC LIMIT 200'
  );
  res.json(rows);
});

// ─── DASHBOARD STATS ──────────────────────────────────────────────────
app.get('/api/dashboard/stats', authenticateToken, authorize('admin', 'auditor'), async (req, res) => {
  const [users, accounts, txToday, totalBalance] = await Promise.all([
    pool.query('SELECT COUNT(*) FROM users WHERE active = true'),
    pool.query('SELECT COUNT(*) FROM accounts WHERE status = $1', ['active']),
    pool.query("SELECT COUNT(*) FROM transactions WHERE DATE(created_at) = CURRENT_DATE"),
    pool.query('SELECT SUM(balance) FROM accounts'),
  ]);
  res.json({
    activeUsers: parseInt(users.rows[0].count),
    activeAccounts: parseInt(accounts.rows[0].count),
    transactionsToday: parseInt(txToday.rows[0].count),
    totalBalance: parseFloat(totalBalance.rows[0].sum || 0),
  });
});

app.get('/api/health', (req, res) => res.json({ status: 'ok', timestamp: new Date() }));

app.listen(PORT, () => console.log(`Financial API running on port ${PORT}`));
