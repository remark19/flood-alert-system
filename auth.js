const express = require('express');
const bcrypt = require('bcryptjs');
const { run, get, all } = require('./db');

// express-rate-limit v7 exports the factory as both the default and a named export.
const rateLimitModule = require('express-rate-limit');
const rateLimit = rateLimitModule.rateLimit || rateLimitModule.default || rateLimitModule;

const ROLES = ['viewer', 'operator', 'superadmin'];
const SESSION_COOKIE = 'hydroguard.sid';

// Used when the username does not exist so response timing does not reveal it.
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing-only', 12);

function publicUser(user) {
    return {
        id: user.id,
        username: user.username,
        display_name: user.display_name,
        role: user.role,
        must_change_password: !!user.must_change_password,
        last_login_at: user.last_login_at
    };
}

// Record an administrative action. `user` may be a user row, a username string, or null.
async function audit(user, action, details, req) {
    const isRow = user && typeof user === 'object';
    const userId = isRow ? user.id : null;
    const username = isRow ? user.username : (typeof user === 'string' ? user : null);

    try {
        await run(
            `INSERT INTO audit_log (user_id, username, action, details, ip) VALUES (?, ?, ?, ?, ?)`,
            [
                userId,
                username,
                action,
                details ? String(details).slice(0, 2000) : null,
                req ? (req.ip || null) : null
            ]
        );
    } catch (err) {
        console.error('Audit log write failed:', err.message);
    }
}

// Resolve the session user from the database on every request so role changes,
// deactivation, and deletion take effect immediately.
async function attachUser(req, res, next) {
    req.user = null;
    if (!req.session || !req.session.userId) return next();

    try {
        const user = await get(
            `SELECT id, username, display_name, role, is_active, must_change_password, last_login_at
             FROM users WHERE id = ?`,
            [req.session.userId]
        );

        if (!user || !user.is_active) {
            return req.session.destroy(() => next());
        }

        req.user = user;
        next();
    } catch (err) {
        next(err);
    }
}

function requireAuth(req, res, next) {
    if (req.user) return next();
    return res.status(401).json({ success: false, message: 'Authentication required.' });
}

function requireRole(...roles) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({ success: false, message: 'Authentication required.' });
        }
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ success: false, message: 'Insufficient permissions.' });
        }
        next();
    };
}

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: { success: false, message: 'Too many login attempts. Please try again in 15 minutes.' }
});

const authRouter = express.Router();

authRouter.post('/login', loginLimiter, async (req, res, next) => {
    try {
        const { username, password } = req.body || {};

        if (!username || !password) {
            return res.status(400).json({ success: false, message: 'Username and password are required.' });
        }

        const cleanUsername = String(username).trim();
        const user = await get(
            `SELECT * FROM users WHERE username = ? COLLATE NOCASE`,
            [cleanUsername]
        );

        const ok = await bcrypt.compare(String(password), user ? user.password_hash : DUMMY_HASH);

        if (!user || !user.is_active || !ok) {
            await audit(cleanUsername, 'login_failed', 'Invalid credentials', req);
            return res.status(401).json({ success: false, message: 'Invalid username or password.' });
        }

        // Regenerate to prevent session fixation, then persist the new session.
        await new Promise((resolve, reject) => {
            req.session.regenerate((err) => (err ? reject(err) : resolve()));
        });
        req.session.userId = user.id;
        await new Promise((resolve, reject) => {
            req.session.save((err) => (err ? reject(err) : resolve()));
        });

        await run(`UPDATE users SET last_login_at = datetime('now', 'localtime') WHERE id = ?`, [user.id]);
        await audit(user, 'login_success', null, req);

        res.json({ success: true, user: publicUser(user) });
    } catch (err) {
        next(err);
    }
});

authRouter.post('/logout', (req, res) => {
    const currentUser = req.user;
    req.session.destroy(async () => {
        res.clearCookie(SESSION_COOKIE);
        if (currentUser) await audit(currentUser, 'logout', null, req);
        res.json({ success: true });
    });
});

authRouter.get('/me', (req, res) => {
    if (!req.user) return res.json({ authenticated: false, user: null });
    res.json({ authenticated: true, user: publicUser(req.user) });
});

authRouter.post('/change-password', requireAuth, async (req, res, next) => {
    try {
        const { currentPassword, newPassword } = req.body || {};

        if (!newPassword || String(newPassword).length < 8) {
            return res.status(400).json({ success: false, message: 'New password must be at least 8 characters.' });
        }

        const user = await get(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
        const ok = await bcrypt.compare(String(currentPassword || ''), user.password_hash);

        if (!ok) {
            return res.status(400).json({ success: false, message: 'Current password is incorrect.' });
        }

        const hash = await bcrypt.hash(String(newPassword), 12);
        await run(
            `UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?`,
            [hash, user.id]
        );

        await audit(req.user, 'password_changed', null, req);
        res.json({ success: true, message: 'Password updated successfully.' });
    } catch (err) {
        next(err);
    }
});

// --- Superadmin-only account and audit management ---------------------------
const adminRouter = express.Router();

const USER_COLUMNS = `id, username, display_name, role, is_active, must_change_password, created_at, last_login_at`;

adminRouter.get('/users', requireRole('superadmin'), async (req, res, next) => {
    try {
        const users = await all(`SELECT ${USER_COLUMNS} FROM users ORDER BY id`);
        res.json({ success: true, users });
    } catch (err) {
        next(err);
    }
});

adminRouter.post('/users', requireRole('superadmin'), async (req, res, next) => {
    try {
        const { username, password, display_name, role } = req.body || {};
        const cleanUsername = String(username || '').trim();

        if (!/^[a-zA-Z0-9._-]{3,32}$/.test(cleanUsername)) {
            return res.status(400).json({
                success: false,
                message: 'Username must be 3-32 characters using letters, numbers, dot, dash, or underscore.'
            });
        }
        if (!ROLES.includes(role)) {
            return res.status(400).json({ success: false, message: 'Invalid role.' });
        }
        if (!password || String(password).length < 8) {
            return res.status(400).json({ success: false, message: 'Password must be at least 8 characters.' });
        }

        const hash = await bcrypt.hash(String(password), 12);
        let result;

        try {
            result = await run(
                `INSERT INTO users (username, password_hash, display_name, role, must_change_password)
                 VALUES (?, ?, ?, ?, 1)`,
                [cleanUsername, hash, String(display_name || cleanUsername).trim(), role]
            );
        } catch (err) {
            if (/UNIQUE/i.test(err.message)) {
                return res.status(409).json({ success: false, message: 'That username already exists.' });
            }
            throw err;
        }

        await audit(req.user, 'user_created', `${cleanUsername} (${role})`, req);
        const user = await get(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`, [result.lastID]);
        res.json({ success: true, user });
    } catch (err) {
        next(err);
    }
});

adminRouter.patch('/users/:id', requireRole('superadmin'), async (req, res, next) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isInteger(id)) {
            return res.status(400).json({ success: false, message: 'Invalid user id.' });
        }

        const target = await get(`SELECT * FROM users WHERE id = ?`, [id]);
        if (!target) {
            return res.status(404).json({ success: false, message: 'User not found.' });
        }

        const { role, is_active, display_name, password } = req.body || {};
        const updates = [];
        const params = [];

        if (role !== undefined) {
            if (!ROLES.includes(role)) {
                return res.status(400).json({ success: false, message: 'Invalid role.' });
            }
            if (target.id === req.user.id && role !== 'superadmin') {
                return res.status(400).json({ success: false, message: 'You cannot remove your own superadmin role.' });
            }
            updates.push('role = ?');
            params.push(role);
        }

        if (is_active !== undefined) {
            const active = is_active ? 1 : 0;
            if (target.id === req.user.id && active === 0) {
                return res.status(400).json({ success: false, message: 'You cannot deactivate your own account.' });
            }
            updates.push('is_active = ?');
            params.push(active);
        }

        if (display_name !== undefined) {
            updates.push('display_name = ?');
            params.push(String(display_name).trim());
        }

        if (password) {
            if (String(password).length < 8) {
                return res.status(400).json({ success: false, message: 'Password must be at least 8 characters.' });
            }
            updates.push('password_hash = ?', 'must_change_password = ?');
            params.push(await bcrypt.hash(String(password), 12), 1);
        }

        if (updates.length === 0) {
            return res.status(400).json({ success: false, message: 'Nothing to update.' });
        }

        params.push(id);
        await run(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
        await audit(req.user, 'user_updated', `user #${id}`, req);

        const user = await get(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`, [id]);
        res.json({ success: true, user });
    } catch (err) {
        next(err);
    }
});

adminRouter.delete('/users/:id', requireRole('superadmin'), async (req, res, next) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isInteger(id)) {
            return res.status(400).json({ success: false, message: 'Invalid user id.' });
        }
        if (id === req.user.id) {
            return res.status(400).json({ success: false, message: 'You cannot delete your own account.' });
        }

        const target = await get(`SELECT username FROM users WHERE id = ?`, [id]);
        if (!target) {
            return res.status(404).json({ success: false, message: 'User not found.' });
        }

        await run(`DELETE FROM users WHERE id = ?`, [id]);
        await audit(req.user, 'user_deleted', target.username, req);
        res.json({ success: true });
    } catch (err) {
        next(err);
    }
});

adminRouter.get('/audit-log', requireRole('superadmin'), async (req, res, next) => {
    try {
        const requested = parseInt(req.query.limit, 10) || 200;
        const limit = Math.min(Math.max(requested, 1), 500);
        const entries = await all(
            `SELECT id, user_id, username, action, details, ip, created_at
             FROM audit_log ORDER BY id DESC LIMIT ?`,
            [limit]
        );
        res.json({ success: true, entries });
    } catch (err) {
        next(err);
    }
});

module.exports = {
    ROLES,
    SESSION_COOKIE,
    attachUser,
    requireAuth,
    requireRole,
    audit,
    publicUser,
    authRouter,
    adminRouter
};
