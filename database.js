const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const DATABASE_URL = (process.env.DATABASE_URL || '').trim();

async function getSeedPayload() {
    const extSecret = process.env.CORE_EXT_SECRET || ('v_sec_ext_' + crypto.randomBytes(16).toString('hex'));
    const intSecret = process.env.CORE_INT_SECRET || ('v_sec_int_' + crypto.randomBytes(16).toString('hex'));

    const adminPass = process.env.ADMIN_PASSWORD || 'VenomAdmin@2026!';
    const venomAdminPass = process.env.VENOM_ADMIN_PASSWORD || 'VenomRoot@2026!';
    const devPass = process.env.DEV_DEMO_PASSWORD || 'VenomDev@2026!';
    const resellerPass = process.env.RESELLER_DEMO_PASSWORD || 'VenomReseller@2026!';

    const [adminHash, venomAdminHash, devHash, resellerHash] = await Promise.all([
        bcrypt.hash(adminPass, 10),
        bcrypt.hash(venomAdminPass, 10),
        bcrypt.hash(devPass, 10),
        bcrypt.hash(resellerPass, 10)
    ]);

    return { extSecret, intSecret, adminHash, venomAdminHash, devHash, resellerHash };
}

if (DATABASE_URL) {
    // ==========================================
    // POSTGRESQL ENGINE (NEON / SUPABASE - PERMANENT CLOUD DB)
    // ==========================================
    const { Pool } = require('pg');
    const useSsl = !/localhost|127\.0\.0\.1|sslmode=disable/i.test(DATABASE_URL);
    const pool = new Pool({
        connectionString: DATABASE_URL,
        ssl: useSsl ? { rejectUnauthorized: false } : false,
        max: 10,
        idleTimeoutMillis: 30000
    });

    function toPgSql(sql, isInsertRun = false) {
        let idx = 0;
        let out = sql.replace(/\?/g, () => '$' + (++idx));
        const wasOrIgnore = /INSERT\s+OR\s+IGNORE\s+INTO/i.test(out);
        out = out.replace(/INSERT\s+OR\s+IGNORE\s+INTO/gi, 'INSERT INTO');
        if (wasOrIgnore && !/ON\s+CONFLICT/i.test(out)) {
            out = out.trim().replace(/;$/, '') + ' ON CONFLICT DO NOTHING';
        }
        if (isInsertRun && /^\s*INSERT\b/i.test(out) && !/\bRETURNING\b/i.test(out) && !/\bINTO\s+client_sessions\b/i.test(out)) {
            out = out.trim().replace(/;$/, '') + ' RETURNING id';
        }
        return out;
    }

    const readyPromise = (async () => {
        const client = await pool.connect();
        try {
            console.log('[VENOM AUTH Database] PostgreSQL Cloud Engine Connected (Persistent Mode).');

            await client.query(`CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                email TEXT DEFAULT NULL,
                google_id TEXT DEFAULT NULL,
                avatar_url TEXT DEFAULT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                app_id INTEGER DEFAULT 1,
                hwid TEXT DEFAULT NULL,
                hwid_enabled INTEGER DEFAULT 1,
                sub_expires_at TEXT DEFAULT NULL,
                credits INTEGER DEFAULT 100,
                due_lkr INTEGER DEFAULT 0,
                is_banned INTEGER DEFAULT 0,
                token_version INTEGER DEFAULT 1,
                created_by TEXT DEFAULT 'SYSTEM',
                created_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
            )`);

            await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER DEFAULT 1`);
            await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT DEFAULT NULL`);
            await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS google_id TEXT DEFAULT NULL`);
            await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT DEFAULT NULL`);

            await client.query(`CREATE TABLE IF NOT EXISTS apps (
                id SERIAL PRIMARY KEY,
                app_name TEXT NOT NULL,
                app_secret TEXT UNIQUE NOT NULL,
                category TEXT DEFAULT 'EXTERNAL CHEAT',
                version TEXT DEFAULT '1.0.0',
                owner_username TEXT NOT NULL,
                maintenance_mode INTEGER DEFAULT 0,
                created_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
            )`);

            await client.query(`CREATE TABLE IF NOT EXISTS license_keys (
                id SERIAL PRIMARY KEY,
                key_code TEXT UNIQUE NOT NULL,
                app_id INTEGER NOT NULL,
                duration_days INTEGER NOT NULL DEFAULT 30,
                cost_lkr INTEGER DEFAULT 0,
                is_used INTEGER DEFAULT 0,
                used_by TEXT DEFAULT NULL,
                used_at TEXT DEFAULT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
            )`);

            await client.query(`CREATE TABLE IF NOT EXISTS logs (
                id SERIAL PRIMARY KEY,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                operator TEXT NOT NULL,
                created_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
            )`);

            await client.query(`CREATE TABLE IF NOT EXISTS app_features (
                id SERIAL PRIMARY KEY,
                app_id INTEGER NOT NULL,
                feature_key TEXT NOT NULL,
                feature_type TEXT NOT NULL DEFAULT 'boolean',
                feature_value TEXT NOT NULL DEFAULT 'true',
                user_controllable INTEGER DEFAULT 1,
                description TEXT DEFAULT '',
                updated_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                UNIQUE(app_id, feature_key)
            )`);
            await client.query(`ALTER TABLE app_features ADD COLUMN IF NOT EXISTS user_controllable INTEGER DEFAULT 1`);

            await client.query(`CREATE TABLE IF NOT EXISTS user_features (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                app_id INTEGER NOT NULL,
                feature_key TEXT NOT NULL,
                feature_value TEXT NOT NULL,
                updated_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                UNIQUE(user_id, app_id, feature_key)
            )`);

            await client.query(`CREATE TABLE IF NOT EXISTS client_sessions (
                session_token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                app_id INTEGER NOT NULL,
                hwid TEXT DEFAULT '',
                created_at TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                last_seen TEXT DEFAULT TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
            )`);

            const seed = await getSeedPayload();
            await client.query(
                `INSERT INTO apps (id, app_name, app_secret, category, version, owner_username) VALUES
                (1, 'VENOM EXTERNAL CHEAT CORE', $1, 'EXTERNAL CHEAT', '1.0.0', 'admin'),
                (2, 'VENOM INTERNAL CHEAT CORE', $2, 'INTERNAL CHEAT', '2.0.0', 'admin')
                ON CONFLICT (id) DO NOTHING`,
                [seed.extSecret, seed.intSecret]
            );

            await client.query(
                `INSERT INTO users (id, username, password_hash, role, app_id, due_lkr, created_by) VALUES
                (1, 'admin', $1, 'admin', 1, 0, 'SYSTEM'),
                (2, 'venomadmin', $2, 'admin', 1, 0, 'SYSTEM'),
                (3, 'developer1', $3, 'developer', 2, 0, 'SELF_REGISTER'),
                (4, 'reseller1', $4, 'reseller', 2, 1600, 'admin')
                ON CONFLICT (id) DO NOTHING`,
                [seed.adminHash, seed.venomAdminHash, seed.devHash, seed.resellerHash]
            );

            await client.query(`SELECT setval(pg_get_serial_sequence('apps', 'id'), COALESCE((SELECT MAX(id) FROM apps), 1), true)`);
            await client.query(`SELECT setval(pg_get_serial_sequence('users', 'id'), COALESCE((SELECT MAX(id) FROM users), 1), true)`);
        } finally {
            client.release();
        }
    })().catch((err) => {
        console.error('[VENOM AUTH Database] PostgreSQL Init Error:', err);
    });

    module.exports = {
        isPostgres: true,
        ready: readyPromise,
        get(sql, params = [], cb) {
            readyPromise
                .then(() => pool.query(toPgSql(sql, false), params))
                .then((res) => cb(null, res.rows[0]))
                .catch((err) => cb(err));
        },
        all(sql, params = [], cb) {
            readyPromise
                .then(() => pool.query(toPgSql(sql, false), params))
                .then((res) => cb(null, res.rows))
                .catch((err) => cb(err));
        },
        run(sql, params = [], cb) {
            readyPromise
                .then(() => pool.query(toPgSql(sql, true), params))
                .then((res) => {
                    const ctx = {
                        lastID: res.rows && res.rows[0] && res.rows[0].id ? res.rows[0].id : 0,
                        changes: res.rowCount || 0
                    };
                    if (cb) cb.call(ctx, null);
                })
                .catch((err) => {
                    if (cb) cb(err);
                });
        }
    };
} else {
    // ==========================================
    // SQLITE FALLBACK ENGINE (LOCAL DEVELOPMENT)
    // ==========================================
    const sqlite3 = require('sqlite3').verbose();
    const dbPath = process.env.DB_PATH ? path.resolve(process.env.DB_PATH) : path.join(__dirname, 'venom_auth.db');
    const dbDir = path.dirname(dbPath);
    if (!fs.existsSync(dbDir)) {
        fs.mkdirSync(dbDir, { recursive: true });
    }

    const db = new sqlite3.Database(dbPath, (err) => {
        if (err) {
            console.error('Error connecting to SQLite database:', err);
        } else {
            console.log('[VENOM AUTH Database] SQLite Database Engine Connected (Local Mode).');
        }
    });

    db.serialize(async () => {
        db.run(`CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT DEFAULT NULL,
            google_id TEXT DEFAULT NULL,
            avatar_url TEXT DEFAULT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            app_id INTEGER DEFAULT 1,
            hwid TEXT DEFAULT NULL,
            hwid_enabled INTEGER DEFAULT 1,
            sub_expires_at DATETIME DEFAULT NULL,
            credits INTEGER DEFAULT 100,
            due_lkr INTEGER DEFAULT 0,
            is_banned INTEGER DEFAULT 0,
            token_version INTEGER DEFAULT 1,
            created_by TEXT DEFAULT 'SYSTEM',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )`);

        db.run(`ALTER TABLE users ADD COLUMN token_version INTEGER DEFAULT 1`, () => {});
        db.run(`ALTER TABLE users ADD COLUMN email TEXT DEFAULT NULL`, () => {});
        db.run(`ALTER TABLE users ADD COLUMN google_id TEXT DEFAULT NULL`, () => {});
        db.run(`ALTER TABLE users ADD COLUMN avatar_url TEXT DEFAULT NULL`, () => {});

        db.run(`CREATE TABLE IF NOT EXISTS apps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name TEXT NOT NULL,
            app_secret TEXT UNIQUE NOT NULL,
            category TEXT DEFAULT 'EXTERNAL CHEAT',
            version TEXT DEFAULT '1.0.0',
            owner_username TEXT NOT NULL,
            maintenance_mode INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS license_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT UNIQUE NOT NULL,
            app_id INTEGER NOT NULL,
            duration_days INTEGER NOT NULL DEFAULT 30,
            cost_lkr INTEGER DEFAULT 0,
            is_used INTEGER DEFAULT 0,
            used_by TEXT DEFAULT NULL,
            used_at DATETIME DEFAULT NULL,
            created_by TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            operator TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS app_features (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            app_id INTEGER NOT NULL,
            feature_key TEXT NOT NULL,
            feature_type TEXT NOT NULL DEFAULT 'boolean',
            feature_value TEXT NOT NULL DEFAULT 'true',
            user_controllable INTEGER DEFAULT 1,
            description TEXT DEFAULT '',
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(app_id, feature_key)
        )`);
        db.run(`ALTER TABLE app_features ADD COLUMN user_controllable INTEGER DEFAULT 1`, () => {});

        db.run(`CREATE TABLE IF NOT EXISTS user_features (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            app_id INTEGER NOT NULL,
            feature_key TEXT NOT NULL,
            feature_value TEXT NOT NULL,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, app_id, feature_key)
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS client_sessions (
            session_token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            app_id INTEGER NOT NULL,
            hwid TEXT DEFAULT '',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
        )`);

        const seed = await getSeedPayload();
        db.run(
            `INSERT OR IGNORE INTO apps (id, app_name, app_secret, category, version, owner_username) VALUES
            (1, 'VENOM EXTERNAL CHEAT CORE', ?, 'EXTERNAL CHEAT', '1.0.0', 'admin'),
            (2, 'VENOM INTERNAL CHEAT CORE', ?, 'INTERNAL CHEAT', '2.0.0', 'admin')`,
            [seed.extSecret, seed.intSecret]
        );

        db.run(
            `INSERT OR IGNORE INTO users (id, username, password_hash, role, app_id, due_lkr, created_by) VALUES
            (1, 'admin', ?, 'admin', 1, 0, 'SYSTEM'),
            (2, 'venomadmin', ?, 'admin', 1, 0, 'SYSTEM'),
            (3, 'developer1', ?, 'developer', 2, 0, 'SELF_REGISTER'),
            (4, 'reseller1', ?, 'reseller', 2, 1600, 'admin')`,
            [seed.adminHash, seed.venomAdminHash, seed.devHash, seed.resellerHash]
        );
    });

    module.exports = db;
}
