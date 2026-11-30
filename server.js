require('dotenv').config();

const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bodyParser = require('body-parser');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const rateLimitModule = require('express-rate-limit');
const rateLimit = rateLimitModule.rateLimit || rateLimitModule.default || rateLimitModule;

const { db, initDb } = require('./db');
const {
    SESSION_COOKIE,
    attachUser,
    requireRole,
    audit,
    authRouter,
    adminRouter
} = require('./auth');

const app = express();
const PORT = process.env.PORT || 3000;
// Optional bind address. Leave unset to listen on all interfaces (IPv4 + IPv6),
// which keeps both http://localhost and http://127.0.0.1 working.
const HOST = process.env.HOST || null;
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : __dirname;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

if (process.env.DATA_DIR) fs.mkdirSync(DATA_DIR, { recursive: true });

// Fail fast in production instead of silently using an insecure session secret.
if (IS_PRODUCTION) {
    if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
        console.error('Production requires SESSION_SECRET of at least 32 characters in .env');
        process.exit(1);
    }
    if (process.env.COOKIE_SECURE !== 'true') {
        console.error('Production requires COOKIE_SECURE=true in .env (the site is served over HTTPS)');
        process.exit(1);
    }
}

const BREVO_API_KEY = process.env.BREVO_API_KEY;

// The app runs behind Cloudflare Tunnel: Express must trust the proxy hop so
// req.ip is the visitor's real IP (used by rate limiting) and secure cookies work.
app.set('trust proxy', 1);

app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Content-Security-Policy', [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data: https:",
        "connect-src 'self'",
        "frame-ancestors 'none'"
    ].join('; '));
    next();
});

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

// --- Liveness probe for Cloudflare Tunnel / process monitoring -------------
app.get('/health', (req, res) => {
    res.status(200).json({ success: true, status: 'ok', uptime_seconds: Math.floor(process.uptime()) });
});

// --- Sessions --------------------------------------------------------------
app.use(session({
    store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
    name: SESSION_COOKIE,
    secret: process.env.SESSION_SECRET || 'insecure-dev-secret-change-me',
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: process.env.COOKIE_SECURE === 'true',
        maxAge: 8 * 60 * 60 * 1000
    }
}));

// --- CSRF defense: reject cross-origin state-changing requests --------------
app.use((req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
        const source = req.get('origin') || req.get('referer');
        if (source) {
            let sourceHost;
            try {
                sourceHost = new URL(source).host;
            } catch (err) {
                return res.status(403).json({ success: false, message: 'Blocked cross-origin request.' });
            }
            // Behind Cloudflare Tunnel the public hostname arrives in X-Forwarded-Host.
            const forwardedHost = req.get('x-forwarded-host');
            const expectedHost = (forwardedHost || req.get('host') || '').split(',')[0].trim();
            if (sourceHost !== expectedHost) {
                return res.status(403).json({ success: false, message: 'Blocked cross-origin request.' });
            }
        }
    }
    next();
});

// Attach the logged-in user (if any) to every request.
app.use(attachUser);

// --- Force a password change before privileged actions ----------------------
const PASSWORD_CHANGE_ALLOWLIST = new Set([
    '/api/auth/me',
    '/api/auth/logout',
    '/api/auth/change-password'
]);

app.use((req, res, next) => {
    if (!req.user || !req.user.must_change_password) return next();
    if (PASSWORD_CHANGE_ALLOWLIST.has(req.path)) return next();
    // Public, non-privileged endpoints remain usable while the flag is set.
    if (['/api/water-level', '/api/register', '/api/subscriber-count', '/health'].includes(req.path)) {
        return next();
    }
    return res.status(403).json({
        success: false,
        message: 'Password change required before continuing.'
    });
});

// --- Authentication & account management ------------------------------------
app.use('/api/auth', authRouter);
app.use('/api', adminRouter);

// --- Device authentication for the Arduino bridge --------------------------
function requireDeviceKey(req, res, next) {
    const expected = process.env.DEVICE_API_KEY || '';
    const provided = req.get('x-device-key') || '';

    if (!expected) {
        return res.status(500).json({ success: false, message: 'Device key is not configured on the server.' });
    }

    const expectedBuf = Buffer.from(expected);
    const providedBuf = Buffer.from(provided);

    const matches = expectedBuf.length === providedBuf.length
        && crypto.timingSafeEqual(expectedBuf, providedBuf);

    if (!matches) {
        return res.status(401).json({ success: false, message: 'Invalid device key.' });
    }
    next();
}

// --- Resident registration (public) ----------------------------------------
const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, message: 'Too many registrations from this IP. Please try again later.' }
});

app.post('/api/register', registerLimiter, (req, res) => {
    const { email, barangay, mobile } = req.body;
    const cleanMobile = mobile ? mobile.trim() : '';
    const cleanEmail = (email && email.trim()) ? email.trim() : `sms-${cleanMobile}@no-email.local`;

    if (!cleanMobile) {
        return res.json({ success: false, message: 'Mobile number is required!' });
    }

    db.run(`INSERT INTO subscribers (email, barangay, mobile) VALUES (?, ?, ?)`, [cleanEmail, barangay, cleanMobile], function (err) {
        if (err) {
            return res.json({ success: false, message: 'This account is already pre-registered!' });
        }
        res.json({ success: true, message: 'Successfully pre-registered for SMS & Email alerts!' });
    });
});

// --- Public resident count (no PII) ----------------------------------------
app.get('/api/subscriber-count', (req, res) => {
    db.get(`SELECT COUNT(*) AS count FROM subscribers`, [], (err, row) => {
        if (err) return res.status(500).json({ success: false, message: err.message });
        res.json({ success: true, count: row ? row.count : 0 });
    });
});

// --- Subscriber database (operator and above) ------------------------------
app.get('/api/subscribers', requireRole('operator', 'superadmin'), (req, res) => {
    db.all(`SELECT * FROM subscribers`, [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ count: rows.length, subscribers: rows });
    });
});

app.delete('/api/subscribers/:email', requireRole('superadmin'), async (req, res) => {
    const emailToDelete = decodeURIComponent(req.params.email);

    db.run(`DELETE FROM subscribers WHERE email = ?`, [emailToDelete], async function (err) {
        if (err) {
            return res.status(500).json({ success: false, message: 'Database error while deleting user.' });
        }
        if (this.changes === 0) {
            return res.json({ success: false, message: 'User not found in database.' });
        }
        await audit(req.user, 'subscriber_deleted', emailToDelete, req);
        res.json({ success: true, message: `Removed ${emailToDelete} from database.` });
    });
});

// --- Shared broadcast helper ------------------------------------------------
function sendEmergencyBroadcast(severity, message) {
    const safeSeverity = (severity || 'INFO').toUpperCase();
    return new Promise((resolve) => {
        db.all(`SELECT email, barangay, mobile FROM subscribers`, [], async (err, rows) => {
            if (err || !rows || rows.length === 0) {
                return resolve({
                    success: false,
                    message: 'No registered subscribers found in database to notify.',
                    sentCount: 0,
                    totalRecipients: 0
                });
            }

            const emailPromises = rows.map(async (sub) => {
                let sentOk = false;

                // 1. PRIORITY: Send SMS to Mobile Number first (via Brevo Transactional SMS API)
                if (sub.mobile && sub.mobile.trim()) {
                    let formattedMobile = sub.mobile.trim().replace(/[\s-]/g, '');
                    if (formattedMobile.startsWith('09')) {
                        formattedMobile = '+63' + formattedMobile.slice(1);
                    } else if (!formattedMobile.startsWith('+')) {
                        formattedMobile = '+' + formattedMobile;
                    }

                    try {
                        const smsRes = await fetch('https://api.brevo.com/v3/transactionalSMS/sms', {
                            method: 'POST',
                            headers: {
                                'accept': 'application/json',
                                'api-key': BREVO_API_KEY,
                                'content-type': 'application/json'
                            },
                            body: JSON.stringify({
                                sender: 'HydroGuard',
                                recipient: formattedMobile,
                                content: `[${safeSeverity}] HydroGuard Flood Alert (${sub.barangay}): ${message}`
                            })
                        });

                        if (smsRes.ok) {
                            console.log(`[SMS SENT] To ${formattedMobile}: [${safeSeverity}] ${message}`);
                            sentOk = true;
                        } else {
                            const smsErr = await smsRes.json();
                            console.error(`[SMS FAILED] ${formattedMobile}:`, smsErr.message || smsErr);
                        }
                    } catch (smsCatchErr) {
                        console.error(`[SMS ERROR] ${formattedMobile}:`, smsCatchErr.message);
                    }
                }

                // 2. FALLBACK: If SMS failed or no mobile number, send to Optional Email
                if (!sentOk && sub.email && !sub.email.endsWith('@no-email.local')) {
                    console.log(`[FALLBACK TO EMAIL] Sending to ${sub.email}...`);
                    try {
                        const response = await fetch('https://api.brevo.com/v3/smtp/email', {
                            method: 'POST',
                            headers: {
                                'accept': 'application/json',
                                'api-key': BREVO_API_KEY,
                                'content-type': 'application/json'
                            },
                            body: JSON.stringify({
                                sender: { email: process.env.GMAIL_USER || 'no-reply@hydroguard.local', name: 'HydroGuard DRRMO' },
                                to: [{ email: sub.email }],
                                subject: `🚨 [${safeSeverity}] Emergency Flood Evacuation Notice`,
                                htmlContent: `<h3>Emergency Alert</h3><p><strong>Severity:</strong> ${safeSeverity}</p><p>${message}</p><p>Barangay: ${sub.barangay}</p>`
                            })
                        });

                        if (response.ok) {
                            sentOk = true;
                        } else {
                            const result = await response.json();
                            console.error(`Brevo API error for ${sub.email}:`, result);
                        }
                    } catch (mailErr) {
                        console.error(`Failed to send email to ${sub.email}:`, mailErr);
                    }
                }

                if (sentOk) {
                    db.run(
                        `UPDATE subscribers SET last_sent_at = datetime('now', 'localtime') WHERE email = ?`,
                        [sub.email],
                        (updateErr) => {
                            if (updateErr) console.error(`Failed to update last_sent_at for ${sub.email}:`, updateErr.message);
                        }
                    );
                    return true;
                }
                return false;
            });

            const results = await Promise.all(emailPromises);
            const sentCount = results.filter(success => success === true).length;

            db.run(
                `INSERT INTO alert_logs (severity, message, sent_count, total_recipients, signal_strength, sent_at) VALUES (?, ?, ?, ?, (SELECT signal_strength FROM arduino_water_level WHERE id = 1), datetime('now', 'localtime'))`,
                [safeSeverity, message || '', sentCount, rows.length],
                (logErr) => {
                    if (logErr) console.error('Failed to save alert log:', logErr.message);
                }
            );

            resolve({
                success: true,
                message: `Successfully broadcasted alerts to ${sentCount} recipient(s) via Email & SMS log!`,
                sentCount,
                totalRecipients: rows.length
            });
        });
    });
}

// --- Broadcast (operator and above) ----------------------------------------
app.post('/api/broadcast', requireRole('operator', 'superadmin'), async (req, res) => {
    const { severity, message } = req.body;
    const result = await sendEmergencyBroadcast(severity, message);
    await audit(req.user, 'broadcast', `${(severity || 'INFO').toUpperCase()}: ${message || ''}`, req);
    res.json(result);
});

// --- Alert history (any authenticated staff) -------------------------------
app.get('/api/alert-history', requireRole('viewer', 'operator', 'superadmin'), (req, res) => {
    db.all(`SELECT id, severity, message, sent_count, total_recipients, signal_strength, sent_at FROM alert_logs ORDER BY sent_at DESC`, [], (err, rows) => {
        if (err) {
            console.error('Failed to fetch alert history', err.message);
            return res.status(500).json({ error: err.message });
        }
        res.json({ alerts: rows });
    });
});

app.get('/api/alert-logs', requireRole('viewer', 'operator', 'superadmin'), (req, res) => {
    db.all(`SELECT * FROM alert_logs ORDER BY id DESC LIMIT 20`, [], (err, rows) => {
        if (err) {
            return res.status(500).json({ success: false, message: err.message });
        }
        res.json({ success: true, logs: rows || [] });
    });
});

// --- Auto-alert state for Arduino sensor readings --------------------------
let lastAutoAlertStatus = 'SAFE';
let lastAutoAlertTime = 0;
let isAutoBroadcasting = false;
const AUTO_ALERT_COOLDOWN_MS = 5 * 60 * 1000; // 5 minutes before re-sending same alert level

// Sensor ingest (device key required)
app.post('/api/water-level', requireDeviceKey, (req, res) => {
    const { distance_cm, status, signal_strength } = req.body;
    const dist = parseFloat(distance_cm);

    if (isNaN(dist)) {
        return res.status(400).json({ success: false, message: 'Invalid distance_cm value' });
    }

    // Skip invalid sensor readings (no echo = -1)
    if (dist < 0) {
        console.log(`[SENSOR] Skipping invalid reading: ${dist} cm (no echo)`);
        return res.json({ success: true, distance_cm: dist, status: 'UNKNOWN', skipped: true, autoAlertTriggered: false });
    }

    let finalStatus = status ? String(status).toUpperCase() : '';
    if (!finalStatus) {
        if (dist <= 3.0) finalStatus = 'CRITICAL';
        else if (dist <= 5.0) finalStatus = 'DANGER';
        else if (dist <= 8.5) finalStatus = 'WARNING';
        else finalStatus = 'SAFE';
    }

    const rssi = (signal_strength !== undefined && signal_strength !== null) ? parseInt(signal_strength) : null;

    db.run(
        `INSERT INTO arduino_water_level (id, distance_cm, status, signal_strength, updated_at)
         VALUES (1, ?, ?, ?, datetime('now', 'localtime'))
         ON CONFLICT(id) DO UPDATE SET
            distance_cm = excluded.distance_cm,
            status = excluded.status,
            signal_strength = excluded.signal_strength,
            updated_at = datetime('now', 'localtime')`,
        [dist, finalStatus, rssi],
        function (err) {
            if (err) {
                return res.status(500).json({ success: false, message: err.message });
            }

            let autoAlertTriggered = false;
            if (finalStatus === 'SAFE') {
                lastAutoAlertStatus = 'SAFE';
            } else if (finalStatus === 'WARNING' || finalStatus === 'DANGER' || finalStatus === 'CRITICAL') {
                const now = Date.now();
                const statusChanged = finalStatus !== lastAutoAlertStatus;
                const cooldownPassed = (now - lastAutoAlertTime) >= AUTO_ALERT_COOLDOWN_MS;

                if (!isAutoBroadcasting && (statusChanged || cooldownPassed)) {
                    isAutoBroadcasting = true;
                    lastAutoAlertStatus = finalStatus;
                    lastAutoAlertTime = now;
                    autoAlertTriggered = true;

                    const autoMessage = finalStatus === 'CRITICAL'
                        ? `[AUTO-ALERT] Arduino Sensor (COM10) detected CRITICAL water level (${dist} cm)! Immediate evacuation required!`
                        : finalStatus === 'DANGER'
                            ? `[AUTO-ALERT] Arduino Sensor (COM10) detected DANGER water level (${dist} cm)! Prepare for immediate evacuation!`
                            : `[AUTO-ALERT] Arduino Sensor (COM10) detected WARNING water level (${dist} cm). Please stay alert and monitor updates.`;

                    console.log(`[AUTO-BROADCAST] Triggering ${finalStatus} email alert at ${dist} cm...`);
                    sendEmergencyBroadcast(finalStatus, autoMessage)
                        .then((result) => console.log(`[AUTO-BROADCAST] ${result.message}`))
                        .catch((broadcastErr) => console.error('[AUTO-BROADCAST] Error:', broadcastErr))
                        .finally(() => { isAutoBroadcasting = false; });
                }
            }

            res.json({ success: true, distance_cm: dist, status: finalStatus, autoAlertTriggered });
        }
    );
});

// Latest reading (public dashboard)
app.get('/api/water-level', (req, res) => {
    db.get(`SELECT * FROM arduino_water_level WHERE id = 1`, [], (err, row) => {
        if (err) {
            return res.status(500).json({ success: false, message: err.message });
        }
        res.json({ success: true, reading: row || null });
    });
});

// --- Error handler ----------------------------------------------------------
app.use((err, req, res, next) => {
    console.error('Unhandled request error:', err);
    if (res.headersSent) return next(err);
    res.status(500).json({ success: false, message: 'Internal server error.' });
});

// --- Start after the database schema is ready ------------------------------
initDb()
    .then(() => {
        const onListen = () => {
            console.log(`Server running at http://localhost:${PORT} (bind: ${HOST || 'all interfaces'})`);
        };
        if (HOST) app.listen(PORT, HOST, onListen);
        else app.listen(PORT, onListen);
    })
    .catch((err) => {
        console.error('Failed to initialize database:', err);
        process.exit(1);
    });
