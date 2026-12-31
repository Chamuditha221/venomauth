const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const querystring = require('querystring');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('trust proxy', 1);
app.disable('x-powered-by');

// ==========================================
// CRYPTOGRAPHIC SECRET INITIALIZATION
// ==========================================
function loadOrCreateJwtSecret() {
    if (process.env.JWT_SECRET && process.env.JWT_SECRET.length >= 32) {
        return process.env.JWT_SECRET;
    }
    const baseDir = process.env.DB_PATH ? path.dirname(path.resolve(process.env.DB_PATH)) : __dirname;
    const secretFile = path.join(baseDir, '.venom_jwt_secret');
    try {
        if (fs.existsSync(secretFile)) {
            const stored = fs.readFileSync(secretFile, 'utf8').trim();
            if (stored.length >= 64) return stored;
        }
        const generated = crypto.randomBytes(64).toString('hex');
        fs.writeFileSync(secretFile, generated, { mode: 0o600 });
        return generated;
    } catch (e) {
        return crypto.randomBytes(64).toString('hex');
    }
}

const JWT_SECRET = loadOrCreateJwtSecret();

// ==========================================
// SECURITY HEADERS & BODY PARSING
// ==========================================
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (req.path.startsWith('/api/')) {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.setHeader('Pragma', 'no-cache');
    }
    next();
});

app.use(cors({
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',') : true,
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Venom-Signature', 'X-Venom-Timestamp', 'X-Venom-Nonce']
}));

app.use(express.json({ limit: '64kb' }));
app.use(express.urlencoded({ extended: true, limit: '64kb' }));
app.use(express.text({ type: 'text/plain', limit: '64kb' }));

// ==========================================
// SLIDING-WINDOW RATE LIMITER & BRUTE-FORCE GUARD
// ==========================================
function createRateLimiter({ windowMs, max, keyPrefix, message }) {
    const store = new Map();
    setInterval(() => {
        const now = Date.now();
        for (const [k, entry] of store.entries()) {
            if (now - entry.start >= windowMs) store.delete(k);
        }
    }, Math.min(windowMs, 60000)).unref();

    return (req, res, next) => {
        const ip = req.ip || req.socket.remoteAddress || 'unknown';
        const key = `${keyPrefix}:${ip}`;
        const now = Date.now();
        let entry = store.get(key);
        if (!entry || now - entry.start >= windowMs) {
            entry = { count: 1, start: now };
            store.set(key, entry);
            return next();
        }
        entry.count += 1;
        if (entry.count > max) {
            return res.status(429).json({
                success: false,
                code: 'RATE_LIMITED',
                error: message || 'Too many requests. Please wait before trying again.'
            });
        }
        next();
    };
}

const apiLimiter = createRateLimiter({
    windowMs: 60 * 1000,
    max: 600,
    keyPrefix: 'api',
    message: 'API rate limit exceeded. Slow down.'
});

const authLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 30,
    keyPrefix: 'auth',
    message: 'Too many authentication attempts. Try again in 15 minutes.'
});

const clientValidateLimiter = createRateLimiter({
    windowMs: 60 * 1000,
    max: 30,
    keyPrefix: 'client_auth',
    message: 'Loader validation rate limit exceeded. Try again shortly.'
});

const clientRuntimeLimiter = createRateLimiter({
    windowMs: 60 * 1000,
    max: 300,
    keyPrefix: 'client_runtime',
    message: 'Client telemetry rate limit exceeded. Try again shortly.'
});

app.use('/api/', apiLimiter);

// Per-username brute-force lockout store
const failedLogins = new Map();
const MAX_FAILED_ATTEMPTS = 6;
const LOCKOUT_MS = 5 * 60 * 1000;

function checkLoginLockout(usernameKey) {
    const rec = failedLogins.get(usernameKey);
    if (!rec) return null;
    if (rec.lockedUntil && Date.now() < rec.lockedUntil) {
        const secs = Math.ceil((rec.lockedUntil - Date.now()) / 1000);
        return `Account temporarily locked due to failed attempts. Retry in ${secs}s.`;
    }
    if (rec.lockedUntil && Date.now() >= rec.lockedUntil) {
        failedLogins.delete(usernameKey);
    }
    return null;
}

function recordFailedLogin(usernameKey) {
    const rec = failedLogins.get(usernameKey) || { count: 0, lockedUntil: 0 };
    rec.count += 1;
    if (rec.count >= MAX_FAILED_ATTEMPTS) {
        rec.lockedUntil = Date.now() + LOCKOUT_MS;
    }
    failedLogins.set(usernameKey, rec);
    return rec.count >= MAX_FAILED_ATTEMPTS;
}

function clearFailedLogin(usernameKey) {
    failedLogins.delete(usernameKey);
}

// Replay-protection nonce cache (5 minute TTL)
const usedNonces = new Map();
setInterval(() => {
    const now = Date.now();
    for (const [nonce, exp] of usedNonces.entries()) {
        if (now > exp) usedNonces.delete(nonce);
    }
}, 60 * 1000).unref();

// Static file serving (avoid exposing server source / database / secret files)
app.get('/', (req, res) => {
    const pubPath = path.join(__dirname, 'public', 'index.html');
    const rootPath = path.join(__dirname, 'index.html');
    if (fs.existsSync(pubPath)) {
        res.sendFile(pubPath);
    } else if (fs.existsSync(rootPath)) {
        res.sendFile(rootPath);
    } else {
        res.send('VENOM AUTH Server Online');
    }
});

app.get(['/index.html', '/app.js', '/style.css'], (req, res) => {
    res.sendFile(path.join(__dirname, req.path.replace(/^\//, '')));
});
app.use('/css', express.static(path.join(__dirname, 'css')));
app.use('/js', express.static(path.join(__dirname, 'js')));
app.use('/public', express.static(path.join(__dirname, 'public')));

// ==========================================
// DATABASE & SECURITY HELPERS
// ==========================================
function dbGet(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, row) => err ? reject(err) : resolve(row));
    });
}

function dbAll(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => err ? reject(err) : resolve(rows));
    });
}

function dbRun(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) reject(err);
            else resolve(this);
        });
    });
}

async function addAuditLog(action, details, operator = 'SYSTEM') {
    try {
        await dbRun(`INSERT INTO logs (action, details, operator) VALUES (?, ?, ?)`, [action, details, operator]);
    } catch (e) {
        console.error('Audit Log Error:', e);
    }
}

async function authenticateToken(req, res, next) {
    try {
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];
        if (!token) return res.status(401).json({ success: false, error: 'Unauthorized. No token provided.' });

        let decoded;
        try {
            decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
        } catch (err) {
            return res.status(403).json({ success: false, error: 'Forbidden. Invalid or expired token.' });
        }

        const user = await dbGet(
            `SELECT id, username, role, app_id, is_banned, token_version FROM users WHERE id = ?`,
            [decoded.id]
        );
        if (!user) {
            return res.status(401).json({ success: false, error: 'Session invalid. Account no longer exists.' });
        }
        if (user.is_banned === 1) {
            return res.status(403).json({ success: false, error: 'Account Banned. Access terminated.' });
        }
        if ((decoded.tv || 1) !== (user.token_version || 1)) {
            return res.status(401).json({ success: false, error: 'Session revoked. Please log in again.' });
        }

        req.user = {
            id: user.id,
            username: user.username,
            role: user.role,
            app_id: user.app_id,
            app_accounts: Array.isArray(decoded.app_accounts) ? decoded.app_accounts : null
        };
        next();
    } catch (err) {
        res.status(500).json({ success: false, error: 'Authentication verification failed.' });
    }
}

async function optionalAuthenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) {
        req.user = null;
        return next();
    }
    return authenticateToken(req, res, next);
}

function canManageTargetUser(actor, targetUser) {
    if (!actor || !targetUser) return false;
    if (actor.role === 'admin') return true;
    if (actor.role === 'reseller' || actor.role === 'developer') {
        return targetUser.role === 'user' && targetUser.created_by === actor.username;
    }
    return false;
}

function generateVenomKey() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const segment = () => {
        let out = '';
        for (let i = 0; i < 4; i++) {
            out += chars[crypto.randomInt(0, chars.length)];
        }
        return out;
    };
    return `VENOM-${segment()}-${segment()}-${segment()}-${segment()}`;
}

function generateAppSecret() {
    return 'v_sec_' + crypto.randomBytes(16).toString('hex');
}

function signClientPayload(appSecret, payloadString) {
    return crypto.createHmac('sha256', appSecret).update(payloadString).digest('hex');
}

function timingSafeHexEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const bufA = Buffer.from(a.trim().toLowerCase(), 'utf8');
    const bufB = Buffer.from(b.trim().toLowerCase(), 'utf8');
    if (bufA.length !== bufB.length || bufA.length === 0) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

// PRICING MATRIX FUNCTION (LKR) FOR RESELLER CORE APPS
function calculateLKRPrice(category, durationDays) {
    const days = parseInt(durationDays, 10) || 30;
    const cat = (category || '').toUpperCase();

    if (cat.includes('INTERNAL')) {
        if (days <= 7) return 150;
        if (days <= 14) return 250;
        if (days <= 30) return 400;
        if (days <= 60) return 800;
        if (days <= 90) return 1300;
        if (days <= 365) return 3500;
        return 7000;
    } else {
        if (days <= 7) return 100;
        if (days <= 14) return 180;
        if (days <= 30) return 300;
        if (days <= 60) return 600;
        if (days <= 90) return 1000;
        if (days <= 365) return 2500;
        return 5000;
    }
}

app.get('/api/v1/health', (req, res) => {
    res.json({ success: true, status: 'ONLINE', security: 'HARDENED_HMAC_V2' });
});

// ==========================================
// 1. AUTHENTICATION & PROFILE
// ==========================================

function fetchJsonHttps(url) {
    return new Promise((resolve, reject) => {
        https.get(url, { timeout: 8000 }, (resp) => {
            let data = '';
            resp.on('data', chunk => { data += chunk; });
            resp.on('end', () => {
                try {
                    resolve({ status: resp.statusCode, data: JSON.parse(data) });
                } catch (e) {
                    reject(new Error('Invalid JSON response from provider'));
                }
            });
        }).on('error', reject).on('timeout', function () {
            this.destroy(new Error('HTTPS request timed out'));
        });
    });
}

app.get('/api/v1/auth/config', (req, res) => {
    const clientId = (process.env.GOOGLE_CLIENT_ID || '').trim();
    res.json({
        success: true,
        google_enabled: clientId.length > 0,
        google_client_id: clientId
    });
});

app.post('/api/v1/auth/google', authLimiter, async (req, res) => {
    try {
        const googleClientId = (process.env.GOOGLE_CLIENT_ID || '').trim();
        if (!googleClientId) {
            return res.status(503).json({
                success: false,
                code: 'GOOGLE_NOT_CONFIGURED',
                error: 'Google Sign-In is not configured yet. Add GOOGLE_CLIENT_ID to Render Environment Variables.'
            });
        }

        const { credential } = req.body;
        if (!credential || typeof credential !== 'string') {
            return res.status(400).json({ success: false, error: 'Missing Google ID token credential.' });
        }

        const verifyRes = await fetchJsonHttps(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
        if (verifyRes.status !== 200 || !verifyRes.data) {
            return res.status(401).json({ success: false, error: 'Invalid Google authentication token.' });
        }

        const info = verifyRes.data;
        const validIssuer = info.iss === 'accounts.google.com' || info.iss === 'https://accounts.google.com';
        const isEmailVerified = info.email_verified === 'true' || info.email_verified === true;
        const nowSec = Math.floor(Date.now() / 1000);
        if (!validIssuer || info.aud !== googleClientId || !isEmailVerified || !info.sub || !info.email || Number(info.exp) <= nowSec) {
            return res.status(401).json({ success: false, error: 'Google token verification failed.' });
        }

        let user = await dbGet(
            `SELECT * FROM users WHERE google_id = ? OR LOWER(email) = LOWER(?)`,
            [info.sub, info.email]
        );

        if (user) {
            if (user.role !== 'developer') {
                return res.status(403).json({
                    success: false,
                    error: 'Google Sign-In is strictly restricted to Developer accounts.'
                });
            }
            if (user.is_banned === 1) {
                return res.status(403).json({ success: false, error: 'Account Banned. Access terminated.' });
            }
            await dbRun(
                `UPDATE users SET google_id = ?, email = ?, avatar_url = ? WHERE id = ?`,
                [info.sub, info.email, info.picture || null, user.id]
            );
        } else {
            const basePrefix = (info.email.split('@')[0] || 'dev').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 18) || 'dev';
            let candidateUsername = basePrefix;
            if (candidateUsername.length < 3) candidateUsername = 'dev_' + candidateUsername;

            const existingName = await dbGet(`SELECT id FROM users WHERE LOWER(username) = LOWER(?)`, [candidateUsername]);
            if (existingName) {
                candidateUsername = `${candidateUsername.slice(0, 22)}_${crypto.randomBytes(2).toString('hex')}`;
            }

            const randomSecretPass = crypto.randomBytes(32).toString('hex');
            const hash = await bcrypt.hash(randomSecretPass, 10);

            const insertRes = await dbRun(
                `INSERT INTO users (username, password_hash, email, google_id, avatar_url, role, app_id, credits, due_lkr, created_by, hwid_enabled)
                 VALUES (?, ?, ?, ?, ?, 'developer', 1, 100, 0, 'GOOGLE_OAUTH', 1)`,
                [candidateUsername, hash, info.email, info.sub, info.picture || null]
            );
            user = await dbGet(`SELECT * FROM users WHERE id = ?`, [insertRes.lastID]);
            await addAuditLog('GOOGLE_DEV_REGISTER', `New Developer '${user.username}' registered via Google (${info.email})`, user.username);
        }

        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role, tv: user.token_version || 1 },
            JWT_SECRET,
            { algorithm: 'HS256', expiresIn: '12h' }
        );

        await addAuditLog('GOOGLE_DEV_LOGIN', `Developer '${user.username}' signed in with Google`, user.username);

        res.json({
            success: true,
            token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                avatar_url: user.avatar_url,
                role: user.role,
                app_id: user.app_id,
                hwid: user.hwid,
                hwid_enabled: user.hwid_enabled,
                sub_expires_at: user.sub_expires_at,
                credits: user.credits,
                due_lkr: user.due_lkr || 0,
                is_banned: user.is_banned
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Google authentication error.' });
    }
});

app.post('/api/v1/auth/register', authLimiter, optionalAuthenticateToken, async (req, res) => {
    try {
        const { username, password, role, app_id, duration_days, expires_at, hwid_enabled, credits } = req.body;
        const cleanCustomExpiry = typeof expires_at === 'string' ? expires_at.trim() : '';
        const hasCustomExpiry = cleanCustomExpiry.length > 0;
        let parsedCustomDateMs = null;

        if (hasCustomExpiry) {
            if (!/^\d{4}-\d{2}-\d{2}$/.test(cleanCustomExpiry)) {
                return res.status(400).json({ success: false, error: 'Invalid expiration date format (expected YYYY-MM-DD)' });
            }
            parsedCustomDateMs = Date.parse(`${cleanCustomExpiry}T23:59:59.000Z`);
            if (Number.isNaN(parsedCustomDateMs) || new Date(parsedCustomDateMs).toISOString().slice(0, 10) !== cleanCustomExpiry) {
                return res.status(400).json({ success: false, error: 'Invalid calendar expiration date' });
            }
            if (parsedCustomDateMs < Date.now()) {
                return res.status(400).json({ success: false, error: 'Expiration date cannot be in the past' });
            }
        }
        if (!username || !password) {
            return res.status(400).json({ success: false, error: 'Username and password are required.' });
        }

        const cleanUsername = String(username).trim();
        if (cleanUsername.length < 3 || cleanUsername.length > 32 || !/^[a-zA-Z0-9_.-]+$/.test(cleanUsername)) {
            return res.status(400).json({ success: false, error: 'Username must be 3-32 characters (letters, numbers, _, ., -).' });
        }
        if (String(password).length < 6) {
            return res.status(400).json({ success: false, error: 'Password must be at least 6 characters long.' });
        }

        let createdBy = 'SELF_REGISTER';
        let userRole = 'developer';
        let appIdVal = 1;
        let userCredits = 100;
        let applyDuration = false;

        if (!req.user) {
            // Public self-registration strictly restricted to Developer role only
            if (role && role !== 'developer') {
                return res.status(403).json({ success: false, error: 'Unauthorized role assignment. Public registration is restricted to Developer accounts.' });
            }
        } else {
            // Authenticated operator creating a managed account
            createdBy = req.user.username;
            if (req.user.role === 'admin') {
                if (role === 'admin') {
                    return res.status(403).json({ success: false, error: 'Additional Admin accounts cannot be created via API.' });
                }
                userRole = ['reseller', 'developer', 'user'].includes(role) ? role : 'user';
                appIdVal = app_id ? parseInt(app_id, 10) : 1;
                if (userRole === 'reseller' && credits !== undefined) {
                    userCredits = Math.max(0, parseInt(credits, 10) || 0);
                }
                applyDuration = userRole === 'user' && (!!duration_days || hasCustomExpiry);
            } else if (req.user.role === 'reseller') {
                if (role && role !== 'user') {
                    return res.status(403).json({ success: false, error: 'Resellers can only create Customer accounts.' });
                }
                userRole = 'user';
                appIdVal = app_id ? parseInt(app_id, 10) : 1;
                if (appIdVal !== 1 && appIdVal !== 2) {
                    return res.status(403).json({ success: false, error: 'Resellers can only create accounts for Core Applications.' });
                }
                applyDuration = !!duration_days || hasCustomExpiry;
            } else if (req.user.role === 'developer') {
                if (role && role !== 'user') {
                    return res.status(403).json({ success: false, error: 'Developers can only create Customer accounts.' });
                }
                userRole = 'user';
                appIdVal = parseInt(app_id, 10);
                if (!appIdVal) {
                    return res.status(400).json({ success: false, error: 'Target Application ID is required.' });
                }
                const ownedApp = await dbGet(`SELECT id FROM apps WHERE id = ? AND owner_username = ?`, [appIdVal, req.user.username]);
                if (!ownedApp) {
                    return res.status(403).json({ success: false, error: 'Permission denied. You do not own this Application.' });
                }
                applyDuration = !!duration_days || hasCustomExpiry;
            } else {
                return res.status(403).json({ success: false, error: 'Permission denied.' });
            }
        }

        if (userRole === 'user') {
            const conflictSameApp = await dbGet(
                `SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND app_id = ?`,
                [cleanUsername, appIdVal]
            );
            if (conflictSameApp) {
                return res.status(400).json({
                    success: false,
                    error: `Username '${cleanUsername}' already exists under this Application.`
                });
            }

            // Prevent any Developer/Reseller/Admin from creating a customer username already used by another Developer or account
            const conflictOther = await dbGet(
                `SELECT id, role, created_by FROM users
                 WHERE LOWER(username) = LOWER(?)
                   AND (role != 'user' OR LOWER(COALESCE(created_by, '')) != LOWER(?))`,
                [cleanUsername, createdBy]
            );
            if (conflictOther) {
                return res.status(400).json({
                    success: false,
                    error: `Username '${cleanUsername}' is already taken by another Developer or account.`
                });
            }
        } else {
            const existing = await dbGet(`SELECT id FROM users WHERE LOWER(username) = LOWER(?)`, [cleanUsername]);
            if (existing) {
                return res.status(400).json({
                    success: false,
                    error: `Username '${cleanUsername}' is already registered.`
                });
            }
        }

        const hash = await bcrypt.hash(String(password), 10);
        const isHwidEnabled = hwid_enabled === false || hwid_enabled === 0 ? 0 : 1;

        let subExpiresStr = null;
        let costLKR = 0;
        let effectiveDays = null;

        if (applyDuration) {
            if (hasCustomExpiry) {
                const nowUtc = new Date();
                const todayUtcMs = Date.UTC(nowUtc.getUTCFullYear(), nowUtc.getUTCMonth(), nowUtc.getUTCDate());
                const targetUtcMidnightMs = Date.parse(`${cleanCustomExpiry}T00:00:00.000Z`);
                const calendarDiffDays = Math.round((targetUtcMidnightMs - todayUtcMs) / (24 * 60 * 60 * 1000));
                effectiveDays = Math.min(36500, Math.max(1, calendarDiffDays));
                subExpiresStr = `${cleanCustomExpiry} 23:59:59`;
            } else {
                effectiveDays = Math.min(36500, Math.max(1, parseInt(duration_days, 10) || 30));
                const exp = new Date();
                exp.setDate(exp.getDate() + effectiveDays);
                subExpiresStr = exp.toISOString().replace('T', ' ').substring(0, 19);
            }

            const appObj = await dbGet(`SELECT category FROM apps WHERE id = ?`, [appIdVal]);
            const cat = appObj ? appObj.category : 'EXTERNAL CHEAT';
            costLKR = calculateLKRPrice(cat, effectiveDays);
        }

        await dbRun(
            `INSERT INTO users (username, password_hash, role, app_id, sub_expires_at, credits, due_lkr, created_by, hwid_enabled) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
            [cleanUsername, hash, userRole, appIdVal, subExpiresStr, userCredits, createdBy, isHwidEnabled]
        );

        let newResellerDue = 0;
        if (req.user && req.user.role === 'reseller' && costLKR > 0) {
            const creatorUser = await dbGet(`SELECT id, due_lkr FROM users WHERE id = ?`, [req.user.id]);
            if (creatorUser) {
                await dbRun(`UPDATE users SET due_lkr = due_lkr + ? WHERE id = ?`, [costLKR, creatorUser.id]);
                newResellerDue = (creatorUser.due_lkr || 0) + costLKR;
            }
        }

        await addAuditLog('USER_REGISTER', `Registered account: ${cleanUsername} (Role: ${userRole}, App ID: ${appIdVal}, Duration: ${applyDuration ? effectiveDays : 'None'}d, Cost: LKR ${costLKR})`, createdBy);
        res.json({
            success: true,
            cost_lkr: costLKR,
            new_due_lkr: newResellerDue,
            sub_expires_at: subExpiresStr,
            message: `Account '${cleanUsername}' created successfully!`
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Registration failed.' });
    }
});

app.post('/api/v1/auth/login', authLimiter, async (req, res) => {
    try {
        const { username, password, portal } = req.body;
        if (!username || !password) {
            return res.status(400).json({ success: false, error: 'Username and password are required.' });
        }

        const cleanUsername = String(username).trim();
        const lockKey = cleanUsername.toLowerCase();
        const lockMsg = checkLoginLockout(lockKey);
        if (lockMsg) {
            return res.status(429).json({ success: false, code: 'ACCOUNT_LOCKED', error: lockMsg });
        }

        const user = await dbGet(`SELECT * FROM users WHERE username = ? AND role != 'user'`, [cleanUsername]);
        if (!user) {
            recordFailedLogin(lockKey);
            return res.status(401).json({ success: false, error: 'Invalid username or password.' });
        }

        if (user.is_banned === 1) {
            return res.status(403).json({ success: false, error: 'Account Banned. Access terminated.' });
        }

        if (portal === 'reseller' && user.role !== 'reseller') {
            return res.status(403).json({ success: false, error: 'This login section is strictly for Reseller accounts.' });
        }
        if (portal === 'developer' && user.role !== 'developer') {
            return res.status(403).json({ success: false, error: 'Please use the Reseller or Admin login section for this account.' });
        }
        if (portal === 'admin' && user.role !== 'admin') {
            return res.status(403).json({ success: false, error: 'Admin privileges required for this login section.' });
        }

        const validPass = await bcrypt.compare(String(password), user.password_hash);
        if (!validPass) {
            const locked = recordFailedLogin(lockKey);
            if (locked) {
                await addAuditLog('LOGIN_LOCKOUT', `Temporary lockout triggered for '${cleanUsername}' due to repeated failed logins`, 'SECURITY');
            }
            return res.status(401).json({ success: false, error: 'Invalid username or password.' });
        }

        clearFailedLogin(lockKey);

        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role, tv: user.token_version || 1 },
            JWT_SECRET,
            { algorithm: 'HS256', expiresIn: '12h' }
        );

        await addAuditLog('USER_LOGIN', `User '${cleanUsername}' (${user.role}) logged into portal`, cleanUsername);

        res.json({
            success: true,
            token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email || null,
                avatar_url: user.avatar_url || null,
                role: user.role,
                app_id: user.app_id,
                hwid: user.hwid,
                hwid_enabled: user.hwid_enabled,
                sub_expires_at: user.sub_expires_at,
                credits: user.credits,
                due_lkr: user.due_lkr || 0,
                is_banned: user.is_banned
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Authentication error.' });
    }
});

// Dedicated Customer Login Portal (for users created by any Developer, Reseller, or Admin)
app.post('/api/v1/auth/customer-login', authLimiter, async (req, res) => {
    try {
        const { username, password, app_id } = req.body;
        if (!username || !password) {
            return res.status(400).json({ success: false, error: 'Username and password are required.' });
        }

        const cleanUsername = String(username).trim();
        const lockKey = `cust:${cleanUsername.toLowerCase()}`;
        const lockMsg = checkLoginLockout(lockKey);
        if (lockMsg) {
            return res.status(429).json({ success: false, code: 'ACCOUNT_LOCKED', error: lockMsg });
        }

        const params = [cleanUsername];
        let sql = `
            SELECT u.*, a.app_name, a.version AS app_version, a.maintenance_mode
            FROM users u
            LEFT JOIN apps a ON u.app_id = a.id
            WHERE LOWER(u.username) = LOWER(?) AND u.role = 'user'
        `;
        if (app_id) {
            sql += ` AND u.app_id = ?`;
            params.push(parseInt(app_id, 10));
        }
        sql += ` ORDER BY u.id DESC`;

        const candidates = await dbAll(sql, params);
        if (!candidates || candidates.length === 0) {
            recordFailedLogin(lockKey);
            return res.status(401).json({ success: false, error: 'Invalid customer username or password.' });
        }

        const matched = [];
        for (const cand of candidates) {
            if (await bcrypt.compare(String(password), cand.password_hash)) {
                matched.push(cand);
            }
        }

        if (matched.length === 0) {
            const locked = recordFailedLogin(lockKey);
            if (locked) {
                await addAuditLog('LOGIN_LOCKOUT', `Temporary lockout triggered for customer '${cleanUsername}'`, 'SECURITY');
            }
            return res.status(401).json({ success: false, error: 'Invalid customer username or password.' });
        }

        const primaryUser = (app_id ? matched[0] : matched.find(m => m.is_banned !== 1)) || matched[0];
        if (primaryUser.is_banned === 1) {
            return res.status(403).json({ success: false, error: 'Account Banned. Access terminated.' });
        }

        clearFailedLogin(lockKey);

        const appAccounts = matched
            .filter(m => m.is_banned !== 1)
            .map(m => ({ uid: m.id, app_id: m.app_id }));

        const token = jwt.sign(
            {
                id: primaryUser.id,
                username: primaryUser.username,
                role: primaryUser.role,
                tv: primaryUser.token_version || 1,
                app_accounts: appAccounts
            },
            JWT_SECRET,
            { algorithm: 'HS256', expiresIn: '12h' }
        );

        await addAuditLog('CUSTOMER_PORTAL_LOGIN', `Customer '${primaryUser.username}' logged into EXE Control Panel (App #${primaryUser.app_id})`, primaryUser.username);

        res.json({
            success: true,
            token,
            user: {
                id: primaryUser.id,
                username: primaryUser.username,
                role: primaryUser.role,
                app_id: primaryUser.app_id,
                app_name: primaryUser.app_name || `App #${primaryUser.app_id}`,
                app_version: primaryUser.app_version || '1.0.0',
                maintenance_mode: primaryUser.maintenance_mode || 0,
                hwid: primaryUser.hwid,
                hwid_enabled: primaryUser.hwid_enabled,
                sub_expires_at: primaryUser.sub_expires_at,
                credits: primaryUser.credits,
                due_lkr: primaryUser.due_lkr || 0,
                is_banned: primaryUser.is_banned
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Customer authentication error.' });
    }
});

app.patch('/api/v1/auth/change-password', authenticateToken, async (req, res) => {
    try {
        const { current_password, new_password } = req.body;
        if (!current_password || !new_password) {
            return res.status(400).json({ success: false, error: 'Current and new password required.' });
        }
        if (String(new_password).length < 6) {
            return res.status(400).json({ success: false, error: 'New password must be at least 6 characters.' });
        }

        const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
        if (!user) return res.status(404).json({ success: false, error: 'User not found.' });

        const validPass = await bcrypt.compare(String(current_password), user.password_hash);
        if (!validPass) {
            return res.status(401).json({ success: false, error: 'Incorrect current password.' });
        }

        const hash = await bcrypt.hash(String(new_password), 10);
        await dbRun(`UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?`, [hash, user.id]);

        const newToken = jwt.sign(
            { id: user.id, username: user.username, role: user.role, tv: (user.token_version || 1) + 1 },
            JWT_SECRET,
            { algorithm: 'HS256', expiresIn: '12h' }
        );

        await addAuditLog('USER_SELF_PASS_CHANGE', `User '${user.username}' changed their password`, user.username);
        res.json({ success: true, token: newToken, message: 'Password updated successfully!' });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to update password.' });
    }
});

app.get('/api/v1/auth/me', authenticateToken, async (req, res) => {
    try {
        const user = await dbGet(
            `SELECT u.id, u.username, u.email, u.avatar_url, u.role, u.app_id, u.hwid, u.hwid_enabled, u.sub_expires_at, u.credits, u.due_lkr, u.is_banned, u.created_at,
                    a.app_name, a.version AS app_version, a.maintenance_mode
             FROM users u
             LEFT JOIN apps a ON u.app_id = a.id
             WHERE u.id = ?`,
            [req.user.id]
        );
        if (!user) return res.status(404).json({ success: false, error: 'User not found.' });
        res.json({ success: true, user });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to load profile.' });
    }
});

app.post('/api/v1/hwid/reset', authenticateToken, async (req, res) => {
    try {
        const targetUsername = req.body.username ? String(req.body.username).trim() : req.user.username;
        const targetUser = await dbGet(`SELECT * FROM users WHERE username = ?`, [targetUsername]);
        if (!targetUser) return res.status(404).json({ success: false, error: 'Target user not found.' });

        if (targetUser.id !== req.user.id && !canManageTargetUser(req.user, targetUser)) {
            return res.status(403).json({ success: false, error: 'Permission denied. Cannot reset HWID for this account.' });
        }

        await dbRun(`UPDATE users SET hwid = NULL WHERE id = ?`, [targetUser.id]);
        await addAuditLog('HWID_RESET', `HWID lock profile unlocked for '${targetUsername}'`, req.user.username);
        res.json({ success: true, message: `HWID cleared for ${targetUsername}. Next execution will auto-bind.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to reset HWID.' });
    }
});

app.patch('/api/v1/users/:id/toggle-hwid-lock', authenticateToken, async (req, res) => {
    try {
        const userId = parseInt(req.params.id, 10);
        const userObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        if (!canManageTargetUser(req.user, userObj)) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const newStatus = userObj.hwid_enabled === 1 ? 0 : 1;
        await dbRun(`UPDATE users SET hwid_enabled = ? WHERE id = ?`, [newStatus, userId]);

        await addAuditLog('HWID_LOCK_TOGGLE', `HWID Lock for '${userObj.username}' set to ${newStatus ? 'ENABLED' : 'DISABLED'}`, req.user.username);
        res.json({ success: true, hwid_enabled: newStatus, message: `HWID Lock for '${userObj.username}' is now ${newStatus ? 'Enabled' : 'Disabled'}.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to toggle HWID lock.' });
    }
});

// Clear Reseller LKR Due balance (Admin Only)
app.post('/api/v1/resellers/:id/clear-due', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'admin') return res.status(403).json({ success: false, error: 'Permission denied.' });
        const resellerId = parseInt(req.params.id, 10);
        const resellerObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [resellerId]);
        if (!resellerObj) return res.status(404).json({ success: false, error: 'Reseller not found.' });

        await dbRun(`UPDATE users SET due_lkr = 0 WHERE id = ?`, [resellerId]);
        await addAuditLog('RESELLER_DUE_CLEAR', `Cleared LKR Due balance for Reseller '${resellerObj.username}' (Previous: LKR ${resellerObj.due_lkr})`, req.user.username);

        res.json({ success: true, message: `LKR Due balance cleared for Reseller '${resellerObj.username}'.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to clear due balance.' });
    }
});

// ==========================================
// 2. MULTI-TENANT APPLICATION MANAGER
// ==========================================

app.get('/api/v1/apps', authenticateToken, async (req, res) => {
    try {
        let apps;
        if (req.query.scope === 'all' && req.user.role === 'admin') {
            apps = await dbAll(`SELECT * FROM apps ORDER BY id ASC`);
        } else if (req.user.role === 'admin' || req.user.role === 'reseller') {
            apps = await dbAll(`SELECT * FROM apps WHERE id IN (1, 2) OR owner_username = 'admin' ORDER BY id ASC`);
        } else {
            apps = await dbAll(`SELECT * FROM apps WHERE owner_username = ? AND id NOT IN (1, 2) ORDER BY id ASC`, [req.user.username]);
        }
        res.json({ success: true, apps });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to load applications.' });
    }
});

app.post('/api/v1/apps', authenticateToken, async (req, res) => {
    try {
        if (req.user.role === 'admin') {
            return res.status(403).json({ success: false, error: 'Admin is strictly restricted to the 2 pre-set Core External and Internal applications.' });
        }
        if (req.user.role !== 'developer') {
            return res.status(403).json({ success: false, error: 'Only Developers can create custom applications.' });
        }

        const { app_name, version } = req.body;
        if (!app_name || !String(app_name).trim()) {
            return res.status(400).json({ success: false, error: 'Application name required.' });
        }

        const appSecret = generateAppSecret();
        const appVersion = version ? String(version).trim() : '1.0.0';
        const appCategory = 'CUSTOM';

        const result = await dbRun(
            `INSERT INTO apps (app_name, app_secret, category, version, owner_username) VALUES (?, ?, ?, ?, ?)`,
            [String(app_name).trim(), appSecret, appCategory, appVersion, req.user.username]
        );

        await addAuditLog('APP_CREATE', `Developer '${req.user.username}' created application '${String(app_name).trim()}' (Version: v${appVersion})`, req.user.username);

        res.json({
            success: true,
            app: {
                id: result.lastID,
                app_name: String(app_name).trim(),
                app_secret: appSecret,
                category: appCategory,
                version: appVersion,
                owner_username: req.user.username,
                maintenance_mode: 0
            },
            message: `Application '${String(app_name).trim()}' created successfully!`
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to create application.' });
    }
});

app.post('/api/v1/apps/:id/rotate-secret', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const newSecret = generateAppSecret();
        await dbRun(`UPDATE apps SET app_secret = ? WHERE id = ?`, [newSecret, appId]);
        await addAuditLog('APP_SECRET_ROTATE', `Rotated app_secret for '${appObj.app_name}'`, req.user.username);

        res.json({ success: true, app_secret: newSecret, message: `Secret rotated for '${appObj.app_name}'. Update your Loader binary!` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to rotate secret.' });
    }
});

app.patch('/api/v1/apps/:id/version', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const { version } = req.body;
        if (!version || !String(version).trim()) {
            return res.status(400).json({ success: false, error: 'New version string required.' });
        }

        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const cleanVer = String(version).trim();
        await dbRun(`UPDATE apps SET version = ? WHERE id = ?`, [cleanVer, appId]);
        await addAuditLog('APP_VERSION_UPDATE', `Updated version for '${appObj.app_name}' from v${appObj.version} to v${cleanVer}`, req.user.username);

        res.json({ success: true, version: cleanVer, message: `Application '${appObj.app_name}' version updated to v${cleanVer}` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to update version.' });
    }
});

app.patch('/api/v1/apps/:id/toggle-maintenance', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const newStatus = appObj.maintenance_mode === 1 ? 0 : 1;
        await dbRun(`UPDATE apps SET maintenance_mode = ? WHERE id = ?`, [newStatus, appId]);

        await addAuditLog('APP_MAINTENANCE_TOGGLE', `Maintenance mode for '${appObj.app_name}' set to ${newStatus ? 'ON' : 'OFF'}`, req.user.username);
        res.json({ success: true, maintenance_mode: newStatus, message: `Maintenance status updated for ${appObj.app_name}.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to toggle maintenance.' });
    }
});

app.delete('/api/v1/apps/:id', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        if (appId === 1 || appId === 2) {
            return res.status(403).json({ success: false, error: 'Core External and Internal applications cannot be deleted.' });
        }

        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        await dbRun(`DELETE FROM apps WHERE id = ?`, [appId]);
        await dbRun(`DELETE FROM app_features WHERE app_id = ?`, [appId]);
        await dbRun(`DELETE FROM user_features WHERE app_id = ?`, [appId]);
        await dbRun(`DELETE FROM client_sessions WHERE app_id = ?`, [appId]);
        await addAuditLog('APP_DELETE', `Deleted application '${appObj.app_name}'`, req.user.username);

        res.json({ success: true, message: `Application '${appObj.app_name}' deleted.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to delete application.' });
    }
});

// ==========================================
// 2B. DYNAMIC REMOTE EXE FUNCTION CONTROLLER
// ==========================================

function parseUtcMs(tsVal) {
    if (!tsVal) return 0;
    const s = String(tsVal).trim();
    if (!s) return 0;
    if (/[zZ]|[+-]\d{2}:?\d{2}$/.test(s)) {
        const ms = Date.parse(s);
        return isNaN(ms) ? 0 : ms;
    }
    const iso = s.includes('T') ? `${s}Z` : `${s.replace(' ', 'T')}Z`;
    const ms = Date.parse(iso);
    return isNaN(ms) ? 0 : ms;
}

async function getCustomerExeOnlineStatus(userId, appId) {
    const sess = await dbGet(
        `SELECT session_token, last_seen FROM client_sessions WHERE user_id = ? AND app_id = ? ORDER BY last_seen DESC LIMIT 1`,
        [userId, appId]
    );
    if (!sess) return false;
    const lastMs = parseUtcMs(sess.last_seen);
    const elapsedMs = lastMs > 0 ? (Date.now() - lastMs) : Infinity;
    const alive = elapsedMs <= 45 * 1000;
    // Only garbage-collect abandoned sessions (>24h idle); temporary network/PC lag must NEVER kick an active EXE session.
    if (lastMs > 0 && elapsedMs > 24 * 60 * 60 * 1000) {
        await dbRun(`DELETE FROM client_sessions WHERE session_token = ?`, [sess.session_token]);
        const rem = await dbGet(`SELECT COUNT(*) AS cnt FROM client_sessions WHERE user_id = ? AND app_id = ?`, [userId, appId]);
        if (!rem || Number(rem.cnt) === 0) {
            await dbRun(`DELETE FROM user_features WHERE user_id = ? AND app_id = ?`, [userId, appId]);
        }
    }
    return alive;
}

async function resolveCustomerAccountContext(reqUser, requestedAppId = null) {
    const primary = await dbGet(`SELECT id, username, role, app_id, sub_expires_at, hwid, hwid_enabled FROM users WHERE id = ?`, [reqUser.id]);
    if (!primary) return null;

    let accounts = Array.isArray(reqUser.app_accounts) && reqUser.app_accounts.length > 0
        ? reqUser.app_accounts
        : [{ uid: primary.id, app_id: primary.app_id }];

    // Deduplicate and verify each account belongs to the same authenticated username
    const verified = [];
    const seenAppIds = new Set();
    for (const acc of accounts) {
        const uid = parseInt(acc.uid, 10);
        const aid = parseInt(acc.app_id, 10);
        if (!uid || !aid || seenAppIds.has(aid)) continue;
        const row = await dbGet(
            `SELECT u.id, u.username, u.app_id, u.is_banned, u.sub_expires_at, u.hwid, u.hwid_enabled,
                    a.app_name, a.version, a.maintenance_mode
             FROM users u
             INNER JOIN apps a ON u.app_id = a.id
             WHERE u.id = ? AND u.app_id = ? AND LOWER(u.username) = LOWER(?)`,
            [uid, aid, primary.username]
        );
        if (row && row.is_banned !== 1) {
            seenAppIds.add(aid);
            verified.push(row);
        }
    }
    if (verified.length === 0) return null;

    const reqAid = requestedAppId ? parseInt(requestedAppId, 10) : null;
    const active = (reqAid && verified.find(v => v.app_id === reqAid)) || verified[0];
    return { primary, accounts: verified, active };
}

async function getAppFeaturesPayload(appId, userId = null) {
    const rows = await dbAll(
        `SELECT feature_key, feature_type, feature_value, user_controllable FROM app_features WHERE app_id = ? ORDER BY feature_key ASC`,
        [appId]
    );

    const userMap = new Map();
    if (userId) {
        const userRows = await dbAll(
            `SELECT feature_key, feature_value FROM user_features WHERE user_id = ? AND app_id = ?`,
            [userId, appId]
        );
        for (const ur of userRows) {
            userMap.set(ur.feature_key, ur.feature_value);
        }
    }

    const featuresObj = {};
    for (const row of rows) {
        let effectiveVal = row.feature_value;
        const canUserControl = row.user_controllable !== 0;

        if (canUserControl && userId) {
            const appEnabled = row.feature_value !== 'false' && row.feature_value !== '0';
            if (row.feature_type === 'boolean') {
                effectiveVal = userMap.has(row.feature_key)
                    ? (appEnabled ? userMap.get(row.feature_key) : 'false')
                    : 'false';
            } else if (row.feature_type === 'action') {
                effectiveVal = appEnabled
                    ? (userMap.has(row.feature_key) ? userMap.get(row.feature_key) : 'idle')
                    : 'disabled';
            } else if (userMap.has(row.feature_key)) {
                effectiveVal = userMap.get(row.feature_key);
            }
        }

        if (row.feature_type === 'boolean') {
            featuresObj[row.feature_key] = effectiveVal === 'true' || effectiveVal === '1';
        } else if (row.feature_type === 'number') {
            const num = Number(effectiveVal);
            featuresObj[row.feature_key] = isNaN(num) ? 0 : num;
        } else {
            featuresObj[row.feature_key] = String(effectiveVal ?? '');
        }
    }
    return {
        featuresObj,
        featuresCanonical: JSON.stringify(featuresObj)
    };
}

app.get('/api/v1/apps/:id/features', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const features = await dbAll(`SELECT * FROM app_features WHERE app_id = ? ORDER BY feature_key ASC`, [appId]);
        res.json({ success: true, features });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to load application features.' });
    }
});

app.post('/api/v1/apps/:id/features', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const { feature_key, feature_type, feature_value, description, user_controllable } = req.body;
        const cleanKey = String(feature_key || '').trim();
        if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(cleanKey)) {
            return res.status(400).json({ success: false, error: 'Feature key must be 1-64 chars (letters, numbers, _, ., -).' });
        }

        const cleanType = ['boolean', 'number', 'string', 'action'].includes(feature_type) ? feature_type : 'boolean';
        let cleanValue = String(feature_value ?? 'true').trim();
        if (cleanType === 'boolean' || cleanType === 'action') {
            cleanValue = (cleanValue === 'false' || cleanValue === '0' || cleanValue === 'off') ? 'false' : 'true';
        } else if (cleanType === 'number') {
            if (isNaN(Number(cleanValue)) || cleanValue === '') {
                return res.status(400).json({ success: false, error: 'Invalid numeric value.' });
            }
        }

        const isUserControllable = (user_controllable === false || user_controllable === 0 || user_controllable === '0') ? 0 : 1;
        const cleanDesc = String(description || '').trim().slice(0, 160);
        await dbRun(
            `INSERT INTO app_features (app_id, feature_key, feature_type, feature_value, user_controllable, description, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
             ON CONFLICT(app_id, feature_key) DO UPDATE SET
                feature_type = excluded.feature_type,
                feature_value = excluded.feature_value,
                user_controllable = excluded.user_controllable,
                description = excluded.description,
                updated_at = CURRENT_TIMESTAMP`,
            [appId, cleanKey, cleanType, cleanValue, isUserControllable, cleanDesc]
        );

        await addAuditLog('APP_FEATURE_SET', `Set feature '${cleanKey}=${cleanValue}' (${cleanType}) on '${appObj.app_name}'`, req.user.username);
        res.json({ success: true, message: `Feature '${cleanKey}' saved on '${appObj.app_name}'!` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to save feature.' });
    }
});

app.patch('/api/v1/apps/:id/features/:featureId/toggle', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const featureId = parseInt(req.params.featureId, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const feat = await dbGet(`SELECT * FROM app_features WHERE id = ? AND app_id = ?`, [featureId, appId]);
        if (!feat) return res.status(404).json({ success: false, error: 'Feature not found.' });
        if (feat.feature_type !== 'boolean' && feat.feature_type !== 'action') {
            return res.status(400).json({ success: false, error: 'Only boolean and action features can be enabled/disabled.' });
        }

        const nextVal = feat.feature_value === 'true' ? 'false' : 'true';
        await dbRun(`UPDATE app_features SET feature_value = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [nextVal, featureId]);
        await addAuditLog('APP_FEATURE_TOGGLE', `Toggled '${feat.feature_key}' to ${nextVal.toUpperCase()} on '${appObj.app_name}'`, req.user.username);

        res.json({ success: true, feature_value: nextVal, message: `'${feat.feature_key}' is now ${nextVal === 'true' ? 'ENABLED' : 'DISABLED'}.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to toggle feature.' });
    }
});

app.patch('/api/v1/apps/:id/features/:featureId/toggle-user-control', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const featureId = parseInt(req.params.featureId, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const feat = await dbGet(`SELECT * FROM app_features WHERE id = ? AND app_id = ?`, [featureId, appId]);
        if (!feat) return res.status(404).json({ success: false, error: 'Feature not found.' });

        const nextCtrl = feat.user_controllable === 0 ? 1 : 0;
        await dbRun(`UPDATE app_features SET user_controllable = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [nextCtrl, featureId]);
        await addAuditLog('APP_FEATURE_USER_CTRL', `Customer control for '${feat.feature_key}' set to ${nextCtrl ? 'ALLOWED' : 'LOCKED'} on '${appObj.app_name}'`, req.user.username);

        res.json({ success: true, user_controllable: nextCtrl, message: `Customer control for '${feat.feature_key}' is now ${nextCtrl ? 'Allowed' : 'Locked'}.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to update customer control setting.' });
    }
});

app.delete('/api/v1/apps/:id/features/:featureId', authenticateToken, async (req, res) => {
    try {
        const appId = parseInt(req.params.id, 10);
        const featureId = parseInt(req.params.featureId, 10);
        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appId]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role !== 'admin' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const feat = await dbGet(`SELECT * FROM app_features WHERE id = ? AND app_id = ?`, [featureId, appId]);
        if (!feat) return res.status(404).json({ success: false, error: 'Feature not found.' });

        await dbRun(`DELETE FROM app_features WHERE id = ?`, [featureId]);
        await dbRun(`DELETE FROM user_features WHERE app_id = ? AND feature_key = ?`, [appId, feat.feature_key]);
        await addAuditLog('APP_FEATURE_DELETE', `Removed feature '${feat.feature_key}' from '${appObj.app_name}'`, req.user.username);

        res.json({ success: true, message: `Feature '${feat.feature_key}' deleted.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to delete feature.' });
    }
});

// ==========================================
// 2C. CUSTOMER PERSONAL EXE CONTROL PANEL API
// ==========================================

app.get('/api/v1/customer/features', authenticateToken, async (req, res) => {
    try {
        const ctx = await resolveCustomerAccountContext(req.user, req.query.app_id);
        if (!ctx) return res.status(404).json({ success: false, error: 'Customer account not found.' });

        const targetAcc = ctx.active;
        const appObj = {
            id: targetAcc.app_id,
            app_name: targetAcc.app_name,
            version: targetAcc.version,
            maintenance_mode: targetAcc.maintenance_mode
        };

        const appsSummary = [];
        for (const acc of ctx.accounts) {
            const online = await getCustomerExeOnlineStatus(acc.id, acc.app_id);
            appsSummary.push({
                id: acc.app_id,
                app_name: acc.app_name || `App #${acc.app_id}`,
                version: acc.version || '1.0.0',
                maintenance_mode: acc.maintenance_mode || 0,
                exe_online: online,
                selected: acc.app_id === targetAcc.app_id
            });
        }

        const activeSummary = appsSummary.find(a => a.id === targetAcc.app_id);
        const exeOnline = activeSummary ? activeSummary.exe_online : false;

        const appRows = await dbAll(`SELECT * FROM app_features WHERE app_id = ? ORDER BY feature_key ASC`, [targetAcc.app_id]);
        const userRows = await dbAll(
            `SELECT feature_key, feature_value FROM user_features WHERE user_id = ? AND app_id = ?`,
            [targetAcc.id, targetAcc.app_id]
        );
        const userMap = new Map(userRows.map(r => [r.feature_key, r.feature_value]));

        const features = appRows.map(row => {
            const appEnabled = (row.feature_type === 'boolean' || row.feature_type === 'action')
                ? (row.feature_value === 'true' || row.feature_value === '1')
                : true;
            const userControllable = row.user_controllable !== 0;
            let effectiveValue = row.feature_value;

            if (userControllable) {
                if (row.feature_type === 'boolean') {
                    effectiveValue = userMap.has(row.feature_key)
                        ? (appEnabled ? userMap.get(row.feature_key) : 'false')
                        : 'false';
                } else if (row.feature_type === 'action') {
                    effectiveValue = appEnabled
                        ? (userMap.has(row.feature_key) ? userMap.get(row.feature_key) : 'idle')
                        : 'disabled';
                } else if (userMap.has(row.feature_key)) {
                    effectiveValue = userMap.get(row.feature_key);
                }
            }

            return {
                id: row.id,
                app_id: targetAcc.app_id,
                feature_key: row.feature_key,
                feature_type: row.feature_type,
                app_value: row.feature_value,
                effective_value: effectiveValue,
                app_enabled: appEnabled,
                user_controllable: userControllable,
                description: row.description || ''
            };
        });

        res.json({
            success: true,
            app: appObj,
            exe_online: exeOnline,
            apps: appsSummary,
            features
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to load your EXE controls.' });
    }
});

app.post('/api/v1/customer/features', authenticateToken, async (req, res) => {
    try {
        const { feature_key, feature_value, app_id } = req.body;
        const cleanKey = String(feature_key || '').trim();
        if (!cleanKey) return res.status(400).json({ success: false, error: 'Feature key required.' });

        const ctx = await resolveCustomerAccountContext(req.user, app_id);
        if (!ctx) return res.status(404).json({ success: false, error: 'Customer account not found.' });
        const targetAcc = ctx.active;

        const exeOnline = await getCustomerExeOnlineStatus(targetAcc.id, targetAcc.app_id);
        if (!exeOnline) {
            return res.status(409).json({
                success: false,
                code: 'EXE_OFFLINE',
                error: `Your '${targetAcc.app_name}' PC EXE panel is OFFLINE. Open the EXE and log in first.`
            });
        }

        const appFeat = await dbGet(`SELECT * FROM app_features WHERE app_id = ? AND feature_key = ?`, [targetAcc.app_id, cleanKey]);
        if (!appFeat) return res.status(404).json({ success: false, error: 'Feature not found for this application.' });
        if (appFeat.user_controllable === 0) {
            return res.status(403).json({ success: false, error: 'This feature is locked by the Developer and cannot be changed.' });
        }

        let cleanVal = String(feature_value ?? '').trim();
        if (appFeat.feature_type === 'boolean') {
            const appEnabled = appFeat.feature_value === 'true' || appFeat.feature_value === '1';
            if (!appEnabled) {
                return res.status(403).json({ success: false, error: 'This function is currently disabled globally by the Developer.' });
            }
            cleanVal = (cleanVal === 'true' || cleanVal === '1' || cleanVal === 'on') ? 'true' : 'false';
        } else if (appFeat.feature_type === 'action') {
            const appEnabled = appFeat.feature_value !== 'false' && appFeat.feature_value !== '0';
            if (!appEnabled) {
                return res.status(403).json({ success: false, error: 'This Load button is currently disabled globally by the Developer.' });
            }
            cleanVal = cleanVal ? cleanVal.slice(0, 64) : `trigger:${Date.now()}`;
        } else if (appFeat.feature_type === 'number') {
            if (cleanVal === '' || isNaN(Number(cleanVal))) {
                return res.status(400).json({ success: false, error: 'Invalid numeric value.' });
            }
        } else {
            cleanVal = cleanVal.slice(0, 128);
        }

        await dbRun(
            `INSERT INTO user_features (user_id, app_id, feature_key, feature_value, updated_at)
             VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
             ON CONFLICT(user_id, app_id, feature_key) DO UPDATE SET
                feature_value = excluded.feature_value,
                updated_at = CURRENT_TIMESTAMP`,
            [targetAcc.id, targetAcc.app_id, cleanKey, cleanVal]
        );

        await addAuditLog('CUSTOMER_EXE_CONTROL', `Customer '${targetAcc.username}' set '${cleanKey}=${cleanVal}' on App '${targetAcc.app_name}' (#${targetAcc.app_id})`, targetAcc.username);
        res.json({
            success: true,
            app_id: targetAcc.app_id,
            feature_key: cleanKey,
            feature_value: cleanVal,
            message: appFeat.feature_type === 'action' ? `Triggered '${cleanKey}' on your EXE!` : `Updated '${cleanKey}' on your EXE!`
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to update EXE control.' });
    }
});

// ==========================================
// 3. LICENSE KEYS
// ==========================================

app.get('/api/v1/keys', authenticateToken, async (req, res) => {
    try {
        let keys;
        if (req.user.role === 'admin') {
            keys = await dbAll(`
                SELECT k.*, a.app_name, a.category 
                FROM license_keys k 
                LEFT JOIN apps a ON k.app_id = a.id 
                ORDER BY k.created_at DESC
            `);
        } else {
            keys = await dbAll(`
                SELECT k.*, a.app_name, a.category 
                FROM license_keys k 
                LEFT JOIN apps a ON k.app_id = a.id 
                WHERE k.created_by = ?
                ORDER BY k.created_at DESC
            `, [req.user.username]);
        }
        res.json({ success: true, keys });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to fetch keys.' });
    }
});

app.post('/api/v1/keys/generate', authenticateToken, async (req, res) => {
    try {
        if (!['admin', 'reseller', 'developer'].includes(req.user.role)) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const { app_id, duration_days, amount } = req.body;
        const count = Math.min(100, Math.max(1, parseInt(amount, 10) || 1));
        const days = Math.min(36500, Math.max(1, parseInt(duration_days, 10) || 30));
        const appIdVal = parseInt(app_id, 10) || 1;

        const appObj = await dbGet(`SELECT * FROM apps WHERE id = ?`, [appIdVal]);
        if (!appObj) return res.status(404).json({ success: false, error: 'Application not found.' });

        if (req.user.role === 'reseller' && appIdVal !== 1 && appIdVal !== 2) {
            return res.status(403).json({ success: false, error: 'Resellers can only generate keys for Core Applications.' });
        }
        if (req.user.role === 'developer' && appObj.owner_username !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied. You can only generate keys for your own Applications.' });
        }

        const unitCostLKR = calculateLKRPrice(appObj.category, days);
        const totalCostLKR = unitCostLKR * count;

        const generatedKeys = [];
        for (let i = 0; i < count; i++) {
            const keyCode = generateVenomKey();
            await dbRun(
                `INSERT INTO license_keys (key_code, app_id, duration_days, cost_lkr, created_by) VALUES (?, ?, ?, ?, ?)`,
                [keyCode, appIdVal, days, unitCostLKR, req.user.username]
            );
            generatedKeys.push(keyCode);
        }

        let updatedDue = 0;
        if (req.user.role === 'reseller') {
            await dbRun(`UPDATE users SET due_lkr = due_lkr + ? WHERE id = ?`, [totalCostLKR, req.user.id]);
            const updatedUser = await dbGet(`SELECT due_lkr FROM users WHERE id = ?`, [req.user.id]);
            updatedDue = updatedUser ? updatedUser.due_lkr : 0;
        }

        await addAuditLog('KEY_GENERATE', `Generated ${count} key(s) for app '${appObj.app_name}' (${days} days)`, req.user.username);
        res.json({
            success: true,
            count,
            keys: generatedKeys,
            unit_cost_lkr: unitCostLKR,
            total_cost_lkr: totalCostLKR,
            new_due_lkr: updatedDue,
            message: `Generated ${count} key(s) bound to ${appObj.app_name}!`
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to generate keys.' });
    }
});

app.post('/api/v1/keys/claim', authenticateToken, async (req, res) => {
    try {
        const { key_code } = req.body;
        if (!key_code || !String(key_code).trim()) {
            return res.status(400).json({ success: false, error: 'Key code required.' });
        }

        const cleanKey = String(key_code).trim();
        const keyObj = await dbGet(`SELECT * FROM license_keys WHERE key_code = ?`, [cleanKey]);
        if (!keyObj) return res.status(404).json({ success: false, error: 'Invalid or non-existent key.' });
        if (keyObj.is_used) return res.status(400).json({ success: false, error: 'License key has already been redeemed.' });

        const userObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        // Atomic redemption check to prevent race conditions
        const claimResult = await dbRun(
            `UPDATE license_keys SET is_used = 1, used_by = ?, used_at = CURRENT_TIMESTAMP WHERE key_code = ? AND is_used = 0`,
            [userObj.username, cleanKey]
        );
        if (!claimResult || claimResult.changes === 0) {
            return res.status(400).json({ success: false, error: 'License key has already been redeemed.' });
        }

        let currentExpiry = userObj.sub_expires_at ? new Date(userObj.sub_expires_at) : new Date();
        if (isNaN(currentExpiry.getTime()) || currentExpiry < new Date()) {
            currentExpiry = new Date();
        }

        currentExpiry.setDate(currentExpiry.getDate() + keyObj.duration_days);
        const newExpiryStr = currentExpiry.toISOString().replace('T', ' ').substring(0, 19);

        await dbRun(
            `UPDATE users SET sub_expires_at = ?, app_id = ? WHERE id = ?`,
            [newExpiryStr, keyObj.app_id, userObj.id]
        );

        await addAuditLog('KEY_CLAIM', `Key '${cleanKey}' claimed by '${userObj.username}'. Extended sub by ${keyObj.duration_days} days.`, userObj.username);

        res.json({
            success: true,
            message: `Key successfully claimed! Subscription extended until ${newExpiryStr}`,
            sub_expires_at: newExpiryStr
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to claim license key.' });
    }
});

app.delete('/api/v1/keys/:code', authenticateToken, async (req, res) => {
    try {
        const keyCode = req.params.code;
        const keyObj = await dbGet(`SELECT * FROM license_keys WHERE key_code = ?`, [keyCode]);

        if (!keyObj) return res.status(404).json({ success: false, error: 'Key not found.' });

        if (req.user.role !== 'admin' && keyObj.created_by !== req.user.username) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        await dbRun(`DELETE FROM license_keys WHERE key_code = ?`, [keyCode]);
        await addAuditLog('KEY_DELETE', `Terminated key '${keyCode}'`, req.user.username);

        res.json({ success: true, message: `Key ${keyCode} deleted.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to delete key.' });
    }
});

// ==========================================
// 4. USER & CUSTOMER DIRECTORY
// ==========================================

app.get('/api/v1/users', authenticateToken, async (req, res) => {
    try {
        let users;
        if (req.user.role === 'admin') {
            users = await dbAll(`
                SELECT u.id, u.username, u.role, u.app_id, u.hwid, u.hwid_enabled, u.sub_expires_at, u.credits, u.due_lkr, u.is_banned, u.created_by, u.created_at, a.app_name 
                FROM users u 
                LEFT JOIN apps a ON u.app_id = a.id
                ORDER BY u.id DESC
            `);
            const creatorCounters = new Map();
            for (let i = users.length - 1; i >= 0; i--) {
                const u = users[i];
                if (u.role === 'user') {
                    const key = String(u.created_by || 'SYSTEM').toLowerCase();
                    const nextNum = (creatorCounters.get(key) || 0) + 1;
                    creatorCounters.set(key, nextNum);
                    u.display_id = nextNum;
                } else {
                    u.display_id = u.id;
                }
            }
        } else {
            users = await dbAll(`
                SELECT u.id, u.username, u.role, u.app_id, u.hwid, u.hwid_enabled, u.sub_expires_at, u.credits, u.due_lkr, u.is_banned, u.created_by, u.created_at, a.app_name 
                FROM users u 
                LEFT JOIN apps a ON u.app_id = a.id
                WHERE u.created_by = ? AND u.role = 'user'
                ORDER BY u.id DESC
            `, [req.user.username]);
            const total = users.length;
            users.forEach((u, idx) => {
                u.display_id = total - idx;
            });
        }
        res.json({ success: true, users });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to fetch users.' });
    }
});

app.patch('/api/v1/users/:id/toggle-ban', authenticateToken, async (req, res) => {
    try {
        const userId = parseInt(req.params.id, 10);
        const userObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        if (!canManageTargetUser(req.user, userObj)) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }
        if (userObj.id === req.user.id || userObj.role === 'admin') {
            return res.status(403).json({ success: false, error: 'Admin accounts cannot be banned.' });
        }

        const newStatus = userObj.is_banned === 1 ? 0 : 1;
        await dbRun(`UPDATE users SET is_banned = ?, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?`, [newStatus, userId]);
        if (newStatus === 1) {
            await dbRun(`DELETE FROM client_sessions WHERE user_id = ?`, [userId]);
        }

        await addAuditLog('USER_BAN_TOGGLE', `User '${userObj.username}' status set to ${newStatus ? 'BANNED' : 'ACTIVE'}`, req.user.username);
        res.json({ success: true, is_banned: newStatus, message: `User '${userObj.username}' is now ${newStatus ? 'Banned' : 'Unbanned'}.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to toggle ban.' });
    }
});

app.patch('/api/v1/users/:id/subscription', authenticateToken, async (req, res) => {
    try {
        const userId = parseInt(req.params.id, 10);
        const { add_days } = req.body;
        const days = Math.min(36500, Math.max(1, parseInt(add_days, 10) || 30));

        const userObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        if (!canManageTargetUser(req.user, userObj)) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        let currentExp = userObj.sub_expires_at ? new Date(userObj.sub_expires_at) : new Date();
        if (isNaN(currentExp.getTime()) || currentExp < new Date()) currentExp = new Date();
        currentExp.setDate(currentExp.getDate() + days);

        const newExpStr = currentExp.toISOString().replace('T', ' ').substring(0, 19);
        await dbRun(`UPDATE users SET sub_expires_at = ? WHERE id = ?`, [newExpStr, userId]);

        if (req.user.role === 'reseller' && userObj.app_id) {
            const appObj = await dbGet(`SELECT category FROM apps WHERE id = ?`, [userObj.app_id]);
            const cat = appObj ? appObj.category : 'EXTERNAL CHEAT';
            const costLKR = calculateLKRPrice(cat, days);
            await dbRun(`UPDATE users SET due_lkr = due_lkr + ? WHERE id = ?`, [costLKR, req.user.id]);
        }

        await addAuditLog('USER_SUB_EXTEND', `Extended subscription for '${userObj.username}' by ${days} days until ${newExpStr}`, req.user.username);
        res.json({ success: true, sub_expires_at: newExpStr, message: `Subscription for ${userObj.username} extended by ${days} days.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to update subscription.' });
    }
});

app.patch('/api/v1/users/:id/credits', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'admin') {
            return res.status(403).json({ success: false, error: 'Permission denied. Admin only.' });
        }

        const userId = parseInt(req.params.id, 10);
        const newCredits = Math.max(0, parseInt(req.body.credits, 10) || 0);

        const userObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        await dbRun(`UPDATE users SET credits = ? WHERE id = ?`, [newCredits, userId]);
        await addAuditLog('USER_CREDITS_UPDATE', `Set credits for '${userObj.username}' to ${newCredits}`, req.user.username);

        res.json({ success: true, credits: newCredits, message: `Credits for ${userObj.username} set to ${newCredits}.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to update credits.' });
    }
});

app.patch('/api/v1/users/:id/reset-password', authenticateToken, async (req, res) => {
    try {
        const userId = parseInt(req.params.id, 10);
        const { new_password } = req.body;
        if (!new_password || String(new_password).length < 6) {
            return res.status(400).json({ success: false, error: 'New password must be at least 6 characters.' });
        }

        const userObj = await dbGet(`SELECT * FROM users WHERE id = ?`, [userId]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        if (!canManageTargetUser(req.user, userObj)) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }

        const hash = await bcrypt.hash(String(new_password), 10);
        await dbRun(`UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?`, [hash, userId]);

        await addAuditLog('USER_PASSWORD_RESET', `Password reset for '${userObj.username}'`, req.user.username);
        res.json({ success: true, message: `Password for '${userObj.username}' reset successfully.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to reset password.' });
    }
});

app.delete('/api/v1/users/:id', authenticateToken, async (req, res) => {
    try {
        const userId = parseInt(req.params.id, 10);
        const userObj = await dbGet(`SELECT id, username, role, created_by FROM users WHERE id = ?`, [userId]);
        if (!userObj) return res.status(404).json({ success: false, error: 'User not found.' });

        if (!canManageTargetUser(req.user, userObj)) {
            return res.status(403).json({ success: false, error: 'Permission denied.' });
        }
        if (userObj.role === 'admin' || userObj.id === req.user.id) {
            return res.status(403).json({ success: false, error: 'Admin accounts cannot be deleted.' });
        }

        await dbRun(`DELETE FROM client_sessions WHERE user_id = ?`, [userId]);
        await dbRun(`DELETE FROM user_features WHERE user_id = ?`, [userId]);
        await dbRun(`DELETE FROM users WHERE id = ?`, [userId]);
        await addAuditLog('USER_DELETE', `Deleted user '${userObj.username}' (${userObj.role})`, req.user.username);

        res.json({ success: true, message: `User '${userObj.username}' removed.` });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to delete user.' });
    }
});

// ==========================================
// 5. HARDENED ANTI-CRACK CLIENT LOADER REST API
// ==========================================

async function autoSyncAppFeatures(appId, appName, incomingFeatures) {
    if (!Array.isArray(incomingFeatures) || incomingFeatures.length === 0) return 0;

    const existingCountRow = await dbGet(`SELECT COUNT(*) AS cnt FROM app_features WHERE app_id = ?`, [appId]);
    let currentCount = existingCountRow ? Number(existingCountRow.cnt) : 0;
    let autoAdded = 0;

    for (const item of incomingFeatures.slice(0, 100)) {
        if (currentCount >= 150) break;

        let fKey = '';
        let fType = 'boolean';
        let fVal = 'true';
        let fDesc = 'Auto-synced from EXE';
        let fUserCtrl = 1;

        if (typeof item === 'string') {
            fKey = item.trim();
        } else if (item && typeof item === 'object') {
            fKey = String(item.key || item.feature_key || '').trim();
            const reqType = item.type || item.feature_type;
            fType = ['boolean', 'number', 'string', 'action'].includes(reqType) ? reqType : 'boolean';
            if (fType === 'boolean' || fType === 'action') {
                const rawVal = String(item.value ?? item.default ?? 'true').trim().toLowerCase();
                fVal = (rawVal === 'false' || rawVal === '0') ? 'false' : 'true';
            } else if (fType === 'number') {
                const num = Number(item.value ?? item.default ?? 0);
                fVal = isNaN(num) ? '0' : String(num);
            } else {
                fVal = String(item.value ?? item.default ?? '').trim().slice(0, 128);
            }
            fDesc = String(item.description || 'Auto-synced from EXE').trim().slice(0, 160);
            fUserCtrl = (item.user_controllable === false || item.user_controllable === 0) ? 0 : 1;
        }

        if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(fKey)) continue;

        const insRes = await dbRun(
            `INSERT OR IGNORE INTO app_features (app_id, feature_key, feature_type, feature_value, user_controllable, description)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [appId, fKey, fType, fVal, fUserCtrl, fDesc]
        );
        if (insRes && insRes.changes > 0) {
            currentCount += 1;
            autoAdded += 1;
        } else if (fType === 'action') {
            await dbRun(
                `UPDATE app_features SET feature_type = 'action', description = ?, updated_at = CURRENT_TIMESTAMP
                 WHERE app_id = ? AND feature_key = ? AND feature_type != 'action'`,
                [fDesc, appId, fKey]
            );
        }
    }

    if (autoAdded > 0) {
        await addAuditLog('APP_FEATURES_AUTO_SYNC', `Auto-registered ${autoAdded} new EXE function(s) on '${appName}'`, 'CLIENT_LOADER');
    }
    return autoAdded;
}

app.get('/api/v1/client/challenge', clientRuntimeLimiter, (req, res) => {
    const nonce = crypto.randomBytes(16).toString('hex');
    const serverTime = Date.now();
    res.json({
        success: true,
        nonce,
        server_time: serverTime
    });
});

// Auto-register EXE functions immediately on EXE startup (before any user logs in!)
app.post('/api/v1/client/sync-features', clientRuntimeLimiter, async (req, res) => {
    try {
        const body = (req.body && typeof req.body === 'object') ? req.body : {};
        const app_secret = body.app_secret;
        const reqNonce = body.nonce || req.headers['x-venom-nonce'];
        const reqTimestamp = body.timestamp || req.headers['x-venom-timestamp'];
        const reqSignature = body.signature || req.headers['x-venom-signature'];
        const incomingFeatures = body.available_features;

        if (!app_secret || !reqNonce || !reqTimestamp || !reqSignature || !Array.isArray(incomingFeatures)) {
            return res.status(400).json({ success: false, code: 'INVALID_PARAMETERS', error: 'Signed sync payload required.' });
        }

        const cleanSecret = String(app_secret).trim();
        const appObj = await dbGet(`SELECT * FROM apps WHERE app_secret = ?`, [cleanSecret]);
        if (!appObj) {
            return res.status(401).json({ success: false, code: 'INVALID_APP_SECRET', error: 'Invalid application secret.' });
        }

        const nowMs = Date.now();
        let tsNum = Number(reqTimestamp);
        if (tsNum > 0 && tsNum < 1e12) tsNum *= 1000;
        if (isNaN(tsNum) || Math.abs(nowMs - tsNum) > 300 * 1000) {
            return res.status(403).json({ success: false, code: 'TIMESTAMP_EXPIRED', error: 'Sync timestamp expired.' });
        }

        const cleanNonce = String(reqNonce).trim();
        const nonceKey = `sync:${appObj.id}:${cleanNonce}`;
        if (usedNonces.has(nonceKey)) {
            return res.status(403).json({ success: false, code: 'REPLAY_DETECTED', error: 'Duplicate sync nonce.' });
        }
        usedNonces.set(nonceKey, nowMs + 5 * 60 * 1000);

        const expectedSig = signClientPayload(appObj.app_secret, `${reqTimestamp}:${cleanNonce}:${appObj.app_secret}:sync`);
        if (!timingSafeHexEqual(String(reqSignature), expectedSig)) {
            return res.status(403).json({ success: false, code: 'INVALID_SIGNATURE', error: 'Sync signature verification failed.' });
        }

        const added = await autoSyncAppFeatures(appObj.id, appObj.app_name, incomingFeatures);
        const { featuresObj } = await getAppFeaturesPayload(appObj.id);

        res.json({
            success: true,
            added_count: added,
            features: featuresObj,
            message: `Synced EXE functions for '${appObj.app_name}'.`
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to sync EXE functions.' });
    }
});

app.post('/api/v1/client/validate', clientValidateLimiter, async (req, res) => {
    try {
        let parsedBody = {};
        if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
            parsedBody = req.body;
        } else if (typeof req.body === 'string' && req.body.trim().length > 0) {
            try {
                parsedBody = JSON.parse(req.body);
            } catch (e) {
                parsedBody = querystring.parse(req.body);
            }
        } else if (req.query && Object.keys(req.query).length > 0) {
            parsedBody = req.query;
        }

        const app_secret = parsedBody.app_secret || parsedBody.appSecret || parsedBody.AppSecret || parsedBody.secret;
        const username = parsedBody.username || parsedBody.Username || parsedBody.user || parsedBody.User;
        const password = parsedBody.password || parsedBody.Password || parsedBody.pass || parsedBody.Pass;
        const hwid = parsedBody.hwid || parsedBody.Hwid || parsedBody.HWID || parsedBody.serial;
        const clientVersion = parsedBody.app_version || parsedBody.version;
        const reqNonce = parsedBody.nonce || req.headers['x-venom-nonce'];
        const reqTimestamp = parsedBody.timestamp || req.headers['x-venom-timestamp'];
        const reqSignature = parsedBody.signature || req.headers['x-venom-signature'];

        if (!app_secret || !username || !password) {
            return res.status(400).json({
                success: false,
                code: 'INVALID_PARAMETERS',
                error: 'Missing required credentials (app_secret, username, password).'
            });
        }

        const cleanAppSecret = String(app_secret).trim();
        const cleanUsername = String(username).trim();
        const cleanPassword = String(password);
        const cleanHwid = hwid ? String(hwid).trim() : '';

        const appObj = await dbGet(`SELECT * FROM apps WHERE app_secret = ?`, [cleanAppSecret]);
        if (!appObj) {
            return res.status(401).json({ success: false, code: 'INVALID_APP_SECRET', error: 'Invalid application secret.' });
        }

        const resTimestamp = Date.now();
        const resNonce = reqNonce ? String(reqNonce).trim() : crypto.randomBytes(16).toString('hex');

        const sendSignedError = (status, code, errorMsg) => {
            const sigPayload = `false|${code}|${cleanUsername}|${cleanHwid}|||${resNonce}|${resTimestamp}`;
            return res.status(status).json({
                success: false,
                code,
                error: errorMsg,
                timestamp: resTimestamp,
                nonce: resNonce,
                signature: signClientPayload(appObj.app_secret, sigPayload)
            });
        };

        // Anti-Replay: Timestamp freshness check (if provided by hardened client)
        if (reqTimestamp !== undefined && reqTimestamp !== null && reqTimestamp !== '') {
            let tsNum = Number(reqTimestamp);
            if (tsNum > 0 && tsNum < 1e12) tsNum *= 1000; // convert seconds to ms if needed
            if (isNaN(tsNum) || Math.abs(resTimestamp - tsNum) > 120 * 1000) {
                return sendSignedError(403, 'TIMESTAMP_EXPIRED', 'Request timestamp expired or clock skewed. Anti-replay protection triggered.');
            }
        }

        // Anti-Replay: Single-use nonce check (if provided by hardened client)
        if (reqNonce) {
            const nonceKey = `${appObj.id}:${String(reqNonce).trim()}`;
            if (usedNonces.has(nonceKey)) {
                return sendSignedError(403, 'REPLAY_DETECTED', 'Duplicate nonce rejected. Anti-replay protection triggered.');
            }
            usedNonces.set(nonceKey, resTimestamp + 5 * 60 * 1000);
        }

        // Optional Request HMAC Signature Check (for hardened C#/C++ loaders)
        if (reqSignature) {
            const expectedReqPayload = `${reqTimestamp || ''}:${reqNonce || ''}:${appObj.app_secret}:${cleanUsername}:${cleanHwid}`;
            const expectedSig = signClientPayload(appObj.app_secret, expectedReqPayload);
            if (!timingSafeHexEqual(String(reqSignature), expectedSig)) {
                await addAuditLog('ANTI_CRACK_SIG_FAIL', `Tampered request signature detected for user '${cleanUsername}' on '${appObj.app_name}'`, 'SECURITY');
                return sendSignedError(403, 'INVALID_SIGNATURE', 'Request integrity signature verification failed.');
            }
        }

        // Strict Version Lock
        if (clientVersion && String(clientVersion).trim() !== String(appObj.version).trim()) {
            return sendSignedError(426, 'VERSION_MISMATCH', `Outdated Version! Client Version (v${String(clientVersion).trim()}) does not match Application Version (v${appObj.version}). Please download the latest update.`);
        }

        if (appObj.maintenance_mode === 1) {
            return sendSignedError(503, 'APP_UNDER_MAINTENANCE', `Application '${appObj.app_name}' is currently down for maintenance. Please check back later.`);
        }

        // Per-account brute-force check on client loader too
        const clientLockKey = `client:${appObj.id}:${cleanUsername.toLowerCase()}`;
        const lockMsg = checkLoginLockout(clientLockKey);
        if (lockMsg) {
            return sendSignedError(429, 'ACCOUNT_LOCKED', lockMsg);
        }

        const user = await dbGet(
            `SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND app_id = ? ORDER BY id DESC`,
            [cleanUsername, appObj.id]
        );

        if (!user) {
            recordFailedLogin(clientLockKey);
            const existsOtherApp = await dbGet(`SELECT id FROM users WHERE LOWER(username) = LOWER(?)`, [cleanUsername]);
            if (existsOtherApp) {
                return sendSignedError(403, 'APPLICATION_MISMATCH', 'Access Denied! Account not registered for this application.');
            }
            return sendSignedError(401, 'INVALID_USER', 'Invalid username or password.');
        }

        if (user.is_banned === 1) {
            return sendSignedError(403, 'ACCOUNT_BANNED', 'Account Banned. Access denied.');
        }

        // Strict bcrypt password verification ONLY (no plaintext hash bypass)
        const validPass = await bcrypt.compare(cleanPassword, user.password_hash);
        if (!validPass) {
            recordFailedLogin(clientLockKey);
            return sendSignedError(401, 'INVALID_PASSWORD', 'Incorrect password.');
        }

        clearFailedLogin(clientLockKey);

        const subExpMs = parseUtcMs(user.sub_expires_at);
        if (!user.sub_expires_at || !subExpMs || subExpMs < Date.now()) {
            return sendSignedError(403, 'SUBSCRIPTION_EXPIRED', 'Subscription expired. Redeem a key in the portal to renew access.');
        }

        const hwidLocked = user.hwid_enabled !== 0 && user.hwid_enabled !== false;
        if (hwidLocked) {
            if (!cleanHwid || cleanHwid.length < 4 || cleanHwid === 'GENERIC_CLIENT_HWID') {
                return sendSignedError(400, 'HWID_REQUIRED', 'Valid hardware identifier (HWID) is required.');
            }
            if (!user.hwid) {
                await dbRun(`UPDATE users SET hwid = ? WHERE id = ?`, [cleanHwid, user.id]);
                await addAuditLog('HWID_AUTO_BIND', `Bound new HWID [${cleanHwid}] for '${cleanUsername}'`, 'CLIENT_LOADER');
            } else if (user.hwid !== cleanHwid) {
                return sendSignedError(403, 'HWID_MISMATCH', 'Hardware Mismatch (HWID Lock). Unlock profile in VENOM AUTH portal before executing on new device.');
            }
        }

        const sessionToken = crypto.randomBytes(24).toString('hex');
        const utcNowIso = new Date().toISOString();
        if (hwidLocked) {
            // Single-device mode: new login supersedes prior session for this user/app.
            await dbRun(`DELETE FROM client_sessions WHERE user_id = ? AND app_id = ?`, [user.id, appObj.id]);
            await dbRun(`DELETE FROM user_features WHERE user_id = ? AND app_id = ?`, [user.id, appObj.id]);
        } else {
            // Multi-session mode (HWID lock disabled): allow concurrent logins, prune only stale >24h sessions.
            const existingSessions = await dbAll(
                `SELECT session_token, last_seen FROM client_sessions WHERE user_id = ? AND app_id = ?`,
                [user.id, appObj.id]
            );
            const cutoffMs = Date.now() - 24 * 60 * 60 * 1000;
            for (const s of existingSessions) {
                const sMs = parseUtcMs(s.last_seen);
                if (sMs > 0 && sMs < cutoffMs) {
                    await dbRun(`DELETE FROM client_sessions WHERE session_token = ?`, [s.session_token]);
                }
            }
        }
        await dbRun(
            `INSERT INTO client_sessions (session_token, user_id, app_id, hwid, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?)`,
            [sessionToken, user.id, appObj.id, cleanHwid, utcNowIso, utcNowIso]
        );

        // Auto-register EXE functions sent by authenticated loader (never overwrites existing portal settings!)
        await autoSyncAppFeatures(appObj.id, appObj.app_name, parsedBody.available_features);

        const { featuresObj, featuresCanonical } = await getAppFeaturesPayload(appObj.id, user.id);
        const sigPayload = `true|AUTH_SUCCESSFUL|${user.username}|${cleanHwid}|${user.sub_expires_at}|${appObj.version}|${sessionToken}|${resNonce}|${resTimestamp}|${featuresCanonical}`;
        const responseSignature = signClientPayload(appObj.app_secret, sigPayload);

        await addAuditLog('CLIENT_AUTH_SUCCESS', `Client Loader authenticated user '${user.username}' on App '${appObj.app_name}'`, 'CLIENT_LOADER');

        res.json({
            success: true,
            code: 'AUTH_SUCCESSFUL',
            message: 'Authentication successful. Access granted.',
            timestamp: resTimestamp,
            nonce: resNonce,
            signature: responseSignature,
            data: {
                username: user.username,
                sub_expires_at: user.sub_expires_at,
                app_version: appObj.version,
                hwid_locked: user.hwid_enabled === 1,
                session_token: sessionToken,
                features: featuresObj
            }
        });
    } catch (err) {
        console.error('[CLIENT VALIDATE ERROR]', err);
        res.status(500).json({ success: false, error: 'Client validation server error.' });
    }
});

// Live Heartbeat & Real-Time Remote EXE Feature Sync
app.post('/api/v1/client/heartbeat', clientRuntimeLimiter, async (req, res) => {
    try {
        const body = (req.body && typeof req.body === 'object') ? req.body : {};
        const app_secret = body.app_secret;
        const session_token = body.session_token;
        const hwid = body.hwid ? String(body.hwid).trim() : '';
        const reqNonce = body.nonce || req.headers['x-venom-nonce'];
        const reqTimestamp = body.timestamp || req.headers['x-venom-timestamp'];
        const reqSignature = body.signature || req.headers['x-venom-signature'];

        if (!app_secret || !session_token) {
            return res.status(400).json({ success: false, code: 'INVALID_PARAMETERS', error: 'Missing app_secret or session_token.' });
        }

        const appObj = await dbGet(`SELECT * FROM apps WHERE app_secret = ?`, [String(app_secret).trim()]);
        if (!appObj) {
            return res.status(401).json({ success: false, code: 'INVALID_APP_SECRET', error: 'Invalid application secret.' });
        }

        const resTimestamp = Date.now();
        const resNonce = reqNonce ? String(reqNonce).trim() : crypto.randomBytes(16).toString('hex');
        const cleanSession = String(session_token).trim();

        const sendSignedErr = (status, code, errorMsg) => {
            const sigPayload = `false|${code}||${hwid}|||${resNonce}|${resTimestamp}|{}`;
            return res.status(status).json({
                success: false,
                code,
                error: errorMsg,
                timestamp: resTimestamp,
                nonce: resNonce,
                signature: signClientPayload(appObj.app_secret, sigPayload)
            });
        };

        if (reqTimestamp !== undefined && reqTimestamp !== null && reqTimestamp !== '') {
            let tsNum = Number(reqTimestamp);
            if (tsNum > 0 && tsNum < 1e12) tsNum *= 1000;
            if (isNaN(tsNum) || Math.abs(resTimestamp - tsNum) > 300 * 1000) {
                return sendSignedErr(403, 'TIMESTAMP_EXPIRED', 'Heartbeat timestamp expired.');
            }
        }

        if (reqNonce) {
            const nonceKey = `hb:${appObj.id}:${resNonce}`;
            if (usedNonces.has(nonceKey)) {
                return sendSignedErr(403, 'REPLAY_DETECTED', 'Duplicate heartbeat nonce.');
            }
            usedNonces.set(nonceKey, resTimestamp + 5 * 60 * 1000);
        }

        if (reqSignature) {
            const expectedReqPayload = `${reqTimestamp || ''}:${reqNonce || ''}:${appObj.app_secret}:${cleanSession}:${hwid}`;
            const expectedSig = signClientPayload(appObj.app_secret, expectedReqPayload);
            if (!timingSafeHexEqual(String(reqSignature), expectedSig)) {
                return sendSignedErr(403, 'INVALID_SIGNATURE', 'Heartbeat signature invalid.');
            }
        }

        if (appObj.maintenance_mode === 1) {
            return sendSignedErr(503, 'APP_UNDER_MAINTENANCE', 'Application is under maintenance.');
        }

        const session = await dbGet(`SELECT * FROM client_sessions WHERE session_token = ? AND app_id = ?`, [cleanSession, appObj.id]);
        if (!session) {
            return sendSignedErr(401, 'SESSION_REVOKED', 'Session expired or terminated. Please re-authenticate.');
        }

        const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [session.user_id]);
        if (!user || user.is_banned === 1) {
            await dbRun(`DELETE FROM client_sessions WHERE session_token = ?`, [cleanSession]);
            return sendSignedErr(403, 'ACCOUNT_BANNED', 'Account banned or removed.');
        }
        const subExpMs = parseUtcMs(user.sub_expires_at);
        if (!user.sub_expires_at || !subExpMs || subExpMs < Date.now()) {
            return sendSignedErr(403, 'SUBSCRIPTION_EXPIRED', 'Subscription expired.');
        }
        if ((user.hwid_enabled === 1 || user.hwid_enabled === undefined) && session.hwid && hwid && session.hwid !== hwid) {
            return sendSignedErr(403, 'HWID_MISMATCH', 'Session HWID mismatch.');
        }

        await dbRun(`UPDATE client_sessions SET last_seen = ? WHERE session_token = ?`, [new Date().toISOString(), cleanSession]);

        const { featuresObj, featuresCanonical } = await getAppFeaturesPayload(appObj.id, user.id);
        const sigPayload = `true|HEARTBEAT_OK|${user.username}|${hwid}|${user.sub_expires_at}|${appObj.version}|${cleanSession}|${resNonce}|${resTimestamp}|${featuresCanonical}`;
        const responseSignature = signClientPayload(appObj.app_secret, sigPayload);

        res.json({
            success: true,
            code: 'HEARTBEAT_OK',
            timestamp: resTimestamp,
            nonce: resNonce,
            signature: responseSignature,
            data: {
                username: user.username,
                sub_expires_at: user.sub_expires_at,
                app_version: appObj.version,
                features: featuresObj
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Heartbeat server error.' });
    }
});

// 2-Way EXE Button Sync: Toggle a feature directly from inside the EXE and sync to Web Portal
app.post('/api/v1/client/toggle-feature', clientRuntimeLimiter, async (req, res) => {
    try {
        const body = (req.body && typeof req.body === 'object') ? req.body : {};
        const { app_secret, session_token, feature_key, feature_value } = body;
        const hwid = body.hwid ? String(body.hwid).trim() : '';
        const reqNonce = body.nonce || req.headers['x-venom-nonce'];
        const reqTimestamp = body.timestamp || req.headers['x-venom-timestamp'];
        const reqSignature = body.signature || req.headers['x-venom-signature'];

        if (!app_secret || !session_token || !feature_key || !reqNonce || !reqTimestamp || !reqSignature) {
            return res.status(400).json({ success: false, code: 'INVALID_PARAMETERS', error: 'Signed toggle parameters required.' });
        }

        const cleanKey = String(feature_key).trim();
        if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(cleanKey)) {
            return res.status(400).json({ success: false, code: 'INVALID_FEATURE_KEY', error: 'Invalid feature key format.' });
        }

        const appObj = await dbGet(`SELECT * FROM apps WHERE app_secret = ?`, [String(app_secret).trim()]);
        if (!appObj) {
            return res.status(401).json({ success: false, code: 'INVALID_APP_SECRET', error: 'Invalid application secret.' });
        }

        const nowMs = Date.now();
        let tsNum = Number(reqTimestamp);
        if (tsNum > 0 && tsNum < 1e12) tsNum *= 1000;
        if (isNaN(tsNum) || Math.abs(nowMs - tsNum) > 300 * 1000) {
            return res.status(403).json({ success: false, code: 'TIMESTAMP_EXPIRED', error: 'Toggle timestamp expired.' });
        }

        const cleanNonce = String(reqNonce).trim();
        const nonceKey = `tgl:${appObj.id}:${cleanNonce}`;
        if (usedNonces.has(nonceKey)) {
            return res.status(403).json({ success: false, code: 'REPLAY_DETECTED', error: 'Duplicate toggle nonce.' });
        }
        usedNonces.set(nonceKey, nowMs + 5 * 60 * 1000);

        const cleanSession = String(session_token).trim();
        const expectedSig = signClientPayload(appObj.app_secret, `${reqTimestamp}:${cleanNonce}:${appObj.app_secret}:${cleanSession}:${cleanKey}`);
        if (!timingSafeHexEqual(String(reqSignature), expectedSig)) {
            return res.status(403).json({ success: false, code: 'INVALID_SIGNATURE', error: 'Toggle signature verification failed.' });
        }

        const session = await dbGet(`SELECT * FROM client_sessions WHERE session_token = ? AND app_id = ?`, [cleanSession, appObj.id]);
        if (!session) {
            return res.status(401).json({ success: false, code: 'SESSION_REVOKED', error: 'Session expired or terminated.' });
        }

        const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [session.user_id]);
        if (!user || user.is_banned === 1) {
            return res.status(403).json({ success: false, code: 'ACCOUNT_BANNED', error: 'Account banned.' });
        }
        const subExpMs = parseUtcMs(user.sub_expires_at);
        if (!user.sub_expires_at || !subExpMs || subExpMs < Date.now()) {
            return res.status(403).json({ success: false, code: 'SUBSCRIPTION_EXPIRED', error: 'Subscription expired.' });
        }

        // Auto-register the feature on this app if it wasn't registered yet
        await autoSyncAppFeatures(appObj.id, appObj.app_name, [cleanKey]);

        const appFeat = await dbGet(`SELECT * FROM app_features WHERE app_id = ? AND feature_key = ?`, [appObj.id, cleanKey]);
        if (!appFeat || appFeat.user_controllable === 0) {
            return res.status(403).json({ success: false, code: 'FEATURE_LOCKED', error: 'Feature locked by Developer.' });
        }
        if ((appFeat.feature_type === 'boolean' || appFeat.feature_type === 'action') && appFeat.feature_value !== 'true' && appFeat.feature_value !== '1') {
            return res.status(403).json({ success: false, code: 'FEATURE_DISABLED', error: 'Feature disabled globally by Developer.' });
        }

        let cleanVal;
        if (appFeat.feature_type === 'action') {
            const rawStr = String(feature_value ?? '').trim();
            cleanVal = rawStr ? rawStr.slice(0, 64) : 'loaded';
        } else {
            cleanVal = (feature_value === true || String(feature_value).toLowerCase() === 'true' || String(feature_value) === '1') ? 'true' : 'false';
        }
        await dbRun(
            `INSERT INTO user_features (user_id, app_id, feature_key, feature_value, updated_at)
             VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
             ON CONFLICT(user_id, app_id, feature_key) DO UPDATE SET
                feature_value = excluded.feature_value,
                updated_at = CURRENT_TIMESTAMP`,
            [user.id, appObj.id, cleanKey, cleanVal]
        );

        const { featuresObj } = await getAppFeaturesPayload(appObj.id, user.id);
        res.json({
            success: true,
            feature_key: cleanKey,
            feature_value: appFeat.feature_type === 'action' ? cleanVal : (cleanVal === 'true'),
            features: featuresObj
        });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to toggle feature from EXE.' });
    }
});

// Sync actual initial button states from a freshly opened EXE session into user_features
app.post('/api/v1/client/sync-user-states', clientRuntimeLimiter, async (req, res) => {
    try {
        const body = (req.body && typeof req.body === 'object') ? req.body : {};
        const { app_secret, session_token, states, reset_missing } = body;
        const reqNonce = body.nonce || req.headers['x-venom-nonce'];
        const reqTimestamp = body.timestamp || req.headers['x-venom-timestamp'];
        const reqSignature = body.signature || req.headers['x-venom-signature'];

        if (!app_secret || !session_token || !states || typeof states !== 'object' || !reqNonce || !reqTimestamp || !reqSignature) {
            return res.status(400).json({ success: false, code: 'INVALID_PARAMETERS', error: 'Signed state sync payload required.' });
        }

        const appObj = await dbGet(`SELECT * FROM apps WHERE app_secret = ?`, [String(app_secret).trim()]);
        if (!appObj) {
            return res.status(401).json({ success: false, code: 'INVALID_APP_SECRET', error: 'Invalid application secret.' });
        }

        const nowMs = Date.now();
        let tsNum = Number(reqTimestamp);
        if (tsNum > 0 && tsNum < 1e12) tsNum *= 1000;
        if (isNaN(tsNum) || Math.abs(nowMs - tsNum) > 300 * 1000) {
            return res.status(403).json({ success: false, code: 'TIMESTAMP_EXPIRED', error: 'State sync timestamp expired.' });
        }

        const cleanNonce = String(reqNonce).trim();
        const nonceKey = `st:${appObj.id}:${cleanNonce}`;
        if (usedNonces.has(nonceKey)) {
            return res.status(403).json({ success: false, code: 'REPLAY_DETECTED', error: 'Duplicate state sync nonce.' });
        }
        usedNonces.set(nonceKey, nowMs + 5 * 60 * 1000);

        const cleanSession = String(session_token).trim();
        const expectedSig = signClientPayload(appObj.app_secret, `${reqTimestamp}:${cleanNonce}:${appObj.app_secret}:${cleanSession}:states`);
        if (!timingSafeHexEqual(String(reqSignature), expectedSig)) {
            return res.status(403).json({ success: false, code: 'INVALID_SIGNATURE', error: 'State sync signature invalid.' });
        }

        const session = await dbGet(`SELECT * FROM client_sessions WHERE session_token = ? AND app_id = ?`, [cleanSession, appObj.id]);
        if (!session) {
            return res.status(401).json({ success: false, code: 'SESSION_REVOKED', error: 'Session expired or terminated.' });
        }

        const user = await dbGet(`SELECT * FROM users WHERE id = ?`, [session.user_id]);
        if (!user || user.is_banned === 1) {
            return res.status(403).json({ success: false, code: 'ACCOUNT_BANNED', error: 'Account banned.' });
        }

        if (reset_missing === true) {
            let allowReset = user.hwid_enabled !== 0 && user.hwid_enabled !== false;
            if (!allowReset) {
                const cntRow = await dbGet(
                    `SELECT COUNT(*) AS cnt FROM client_sessions WHERE user_id = ? AND app_id = ?`,
                    [user.id, appObj.id]
                );
                allowReset = !cntRow || Number(cntRow.cnt) <= 1;
            }
            if (allowReset) {
                await dbRun(`DELETE FROM user_features WHERE user_id = ? AND app_id = ?`, [user.id, appObj.id]);
            }
        }

        const allowedRows = await dbAll(
            `SELECT feature_key, feature_type, feature_value, user_controllable FROM app_features WHERE app_id = ?`,
            [appObj.id]
        );
        const allowedMap = new Map(allowedRows.map(r => [r.feature_key, r]));

        for (const [rawKey, rawVal] of Object.entries(states).slice(0, 120)) {
            const cleanKey = String(rawKey || '').trim();
            const appFeat = allowedMap.get(cleanKey);
            if (!appFeat || appFeat.user_controllable === 0) continue;
            if (appFeat.feature_type !== 'boolean' && appFeat.feature_type !== 'action') continue;

            const appEnabled = appFeat.feature_value === 'true' || appFeat.feature_value === '1';
            const isTrue = rawVal === true || String(rawVal).toLowerCase() === 'true' || String(rawVal) === '1' || String(rawVal).toLowerCase() === 'loaded';
            let cleanVal;
            if (appFeat.feature_type === 'action') {
                cleanVal = appEnabled ? (isTrue ? 'loaded' : 'idle') : 'disabled';
            } else {
                cleanVal = (appEnabled && isTrue) ? 'true' : 'false';
            }

            await dbRun(
                `INSERT INTO user_features (user_id, app_id, feature_key, feature_value, updated_at)
                 VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                 ON CONFLICT(user_id, app_id, feature_key) DO UPDATE SET
                    feature_value = excluded.feature_value,
                    updated_at = CURRENT_TIMESTAMP`,
                [user.id, appObj.id, cleanKey, cleanVal]
            );
        }

        const { featuresObj } = await getAppFeaturesPayload(appObj.id, user.id);
        res.json({ success: true, features: featuresObj });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to sync initial EXE button states.' });
    }
});

// Cleanly close EXE session & reset live user toggles back to OFF
app.post('/api/v1/client/logout', clientRuntimeLimiter, async (req, res) => {
    try {
        const body = (req.body && typeof req.body === 'object') ? req.body : {};
        const { app_secret, session_token } = body;
        const reqNonce = body.nonce || req.headers['x-venom-nonce'];
        const reqTimestamp = body.timestamp || req.headers['x-venom-timestamp'];
        const reqSignature = body.signature || req.headers['x-venom-signature'];

        if (!app_secret || !session_token || !reqNonce || !reqTimestamp || !reqSignature) {
            return res.status(400).json({ success: false, error: 'Signed logout payload required.' });
        }

        const appObj = await dbGet(`SELECT * FROM apps WHERE app_secret = ?`, [String(app_secret).trim()]);
        if (!appObj) {
            return res.status(401).json({ success: false, error: 'Invalid application secret.' });
        }

        const nowMs = Date.now();
        let tsNum = Number(reqTimestamp);
        if (tsNum > 0 && tsNum < 1e12) tsNum *= 1000;
        if (isNaN(tsNum) || Math.abs(nowMs - tsNum) > 300 * 1000) {
            return res.status(403).json({ success: false, error: 'Logout timestamp expired.' });
        }

        const cleanNonce = String(reqNonce).trim();
        const nonceKey = `lo:${appObj.id}:${cleanNonce}`;
        if (usedNonces.has(nonceKey)) {
            return res.status(403).json({ success: false, error: 'Duplicate logout nonce.' });
        }
        usedNonces.set(nonceKey, nowMs + 5 * 60 * 1000);

        const cleanSession = String(session_token).trim();
        const expectedSig = signClientPayload(appObj.app_secret, `${reqTimestamp}:${cleanNonce}:${appObj.app_secret}:${cleanSession}:logout`);
        if (!timingSafeHexEqual(String(reqSignature), expectedSig)) {
            return res.status(403).json({ success: false, error: 'Logout signature invalid.' });
        }

        const session = await dbGet(`SELECT * FROM client_sessions WHERE session_token = ? AND app_id = ?`, [cleanSession, appObj.id]);
        if (session) {
            await dbRun(`DELETE FROM client_sessions WHERE session_token = ? AND app_id = ?`, [cleanSession, appObj.id]);
            const rem = await dbGet(
                `SELECT COUNT(*) AS cnt FROM client_sessions WHERE user_id = ? AND app_id = ?`,
                [session.user_id, appObj.id]
            );
            if (!rem || Number(rem.cnt) === 0) {
                await dbRun(`DELETE FROM user_features WHERE user_id = ? AND app_id = ?`, [session.user_id, appObj.id]);
            }
        }
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Logout cleanup failed.' });
    }
});

// ==========================================
// 6. SYSTEM LOGS
// ==========================================

app.get('/api/v1/logs', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'admin') return res.status(403).json({ success: false, error: 'Permission denied.' });
        const logs = await dbAll(`SELECT * FROM logs ORDER BY id DESC LIMIT 100`);
        res.json({ success: true, logs });
    } catch (err) {
        res.status(500).json({ success: false, error: 'Failed to load logs.' });
    }
});

app.listen(PORT, () => {
    console.log(`[VENOM AUTH Core] Hardened Server running on port ${PORT}`);
});
