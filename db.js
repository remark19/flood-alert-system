const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');

const dataDir = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : __dirname;
if (process.env.DATA_DIR) fs.mkdirSync(dataDir, { recursive: true });
const dbPath = path.join(dataDir, 'database.sqlite');

const db = new sqlite3.Database(dbPath, (err) => {
    if (err) console.error('Database error:', err.message);
    else console.log(`Connected to SQLite database at ${dbPath}`);
});

// Promise wrappers around the callback-based sqlite3 API.
function run(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) reject(err);
            else resolve({ lastID: this.lastID, changes: this.changes });
        });
    });
}

function get(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

function all(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

// ALTER TABLE statements are not idempotent, so ignore "duplicate column" errors.
async function addColumnIfMissing(table, column, definition) {
    try {
        await run(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    } catch (err) {
        if (!/duplicate column name/i.test(err.message)) {
            console.error(`Migration error (${table}.${column}):`, err.message);
        }
    }
}

async function initDb() {
    // --- Existing tables -----------------------------------------------------
    await run(`CREATE TABLE IF NOT EXISTS subscribers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        barangay TEXT NOT NULL,
        mobile TEXT,
        last_sent_at DATETIME
    )`);

    await run(`CREATE TABLE IF NOT EXISTS alert_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        sent_count INTEGER NOT NULL,
        total_recipients INTEGER NOT NULL,
        signal_strength INTEGER,
        sent_at DATETIME DEFAULT (datetime('now', 'localtime'))
    )`);

    await run(`CREATE TABLE IF NOT EXISTS arduino_water_level (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        distance_cm REAL NOT NULL,
        status TEXT NOT NULL,
        signal_strength INTEGER,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    await addColumnIfMissing('subscribers', 'last_sent_at', 'DATETIME');
    await addColumnIfMissing('alert_logs', 'signal_strength', 'INTEGER');
    await addColumnIfMissing('arduino_water_level', 'signal_strength', 'INTEGER');

    // --- Authentication tables ----------------------------------------------
    await run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        display_name TEXT,
        role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'superadmin')),
        is_active INTEGER NOT NULL DEFAULT 1,
        must_change_password INTEGER NOT NULL DEFAULT 0,
        created_at DATETIME DEFAULT (datetime('now', 'localtime')),
        last_login_at DATETIME
    )`);

    await run(`CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT,
        action TEXT NOT NULL,
        details TEXT,
        ip TEXT,
        created_at DATETIME DEFAULT (datetime('now', 'localtime'))
    )`);

    // --- Bootstrap the first superadmin -------------------------------------
    const { c } = await get(`SELECT COUNT(*) AS c FROM users`);
    if (c === 0) {
        const username = (process.env.ADMIN_USERNAME || 'admin').trim();
        const password = process.env.ADMIN_PASSWORD || 'ChangeMe123!';
        const hash = await bcrypt.hash(password, 12);

        await run(
            `INSERT INTO users (username, password_hash, display_name, role, must_change_password)
             VALUES (?, ?, ?, 'superadmin', 1)`,
            [username, hash, 'System Administrator']
        );
        console.log(`[SEED] Created superadmin "${username}". You must change its password on first login.`);
    }
}

module.exports = { db, run, get, all, initDb };
