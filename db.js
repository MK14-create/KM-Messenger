const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

const dbPath = path.join(__dirname, 'km.db');
let sqlDb = null;

function saveDb() {
  if (!sqlDb) return;
  const data = sqlDb.export();
  fs.writeFileSync(dbPath, Buffer.from(data));
}

const ready = initSqlJs().then((SQL) => {
  if (fs.existsSync(dbPath)) {
    const fileBuffer = fs.readFileSync(dbPath);
    sqlDb = new SQL.Database(fileBuffer);
  } else {
    sqlDb = new SQL.Database();
  }

  sqlDb.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_uid TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at INTEGER DEFAULT (strftime('%s', 'now'))
    );

    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL,
      receiver_id INTEGER NOT NULL,
      text TEXT,
      media_type TEXT DEFAULT 'text',
      file_url TEXT,
      file_name TEXT,
      file_size INTEGER,
      one_time INTEGER DEFAULT 0,
      viewed INTEGER DEFAULT 0,
      is_read INTEGER DEFAULT 0,
      disappear_after INTEGER DEFAULT 0,
      reply_to_id INTEGER DEFAULT NULL,
      reply_preview TEXT DEFAULT NULL,
      reply_sender TEXT DEFAULT NULL,
      reactions TEXT DEFAULT '{}',
      created_at INTEGER DEFAULT (strftime('%s', 'now'))
    );
  `);

  const upgrades = [
    'ALTER TABLE messages ADD COLUMN disappear_after INTEGER DEFAULT 0',
    'ALTER TABLE messages ADD COLUMN reply_to_id INTEGER DEFAULT NULL',
    'ALTER TABLE messages ADD COLUMN reply_preview TEXT DEFAULT NULL',
    'ALTER TABLE messages ADD COLUMN reply_sender TEXT DEFAULT NULL',
    "ALTER TABLE messages ADD COLUMN reactions TEXT DEFAULT '{}'"
  ];
  upgrades.forEach(sql => {
    try { sqlDb.run(sql); } catch (e) {}
  });

  saveDb();
});

const db = {
  ready,
  prepare(sql) {
    return {
      get(...params) {
        const stmt = sqlDb.prepare(sql);
        stmt.bind(params);
        const row = stmt.step() ? stmt.getAsObject() : undefined;
        stmt.free();
        return row;
      },
      all(...params) {
        const stmt = sqlDb.prepare(sql);
        stmt.bind(params);
        const rows = [];
        while (stmt.step()) {
          rows.push(stmt.getAsObject());
        }
        stmt.free();
        return rows;
      },
      run(...params) {
        sqlDb.run(sql, params);
        const res = sqlDb.exec('SELECT last_insert_rowid() AS id');
        const lastInsertRowid = res[0] ? res[0].values[0][0] : 0;
        saveDb();
        return { lastInsertRowid };
      }
    };
  }
};

module.exports = db;
