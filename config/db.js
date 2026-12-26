/**
 * =========================================================================
 * PROJET : ENTRE NOUS - Base de Données SQLite (config/db.js)
 * =========================================================================
 * Aucun serveur externe requis (pas besoin de XAMPP/WAMP).
 * La base est stockée dans un simple fichier "database.sqlite" à la racine.
 */

const path = require('path');
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const bcrypt = require('bcrypt');

let dbPromise = null;

async function getDb() {
    if (!dbPromise) {
        dbPromise = (async () => {
            const db = await open({
                filename: path.join(__dirname, '..', 'database.sqlite'),
                driver: sqlite3.Database
            });

            // Activer les clés étrangères
            await db.exec('PRAGMA foreign_keys = ON;');

            // 1. Table utilisateurs
            await db.exec(`
                CREATE TABLE IF NOT EXISTS utilisateurs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nom TEXT NOT NULL,
                    ident TEXT NOT NULL UNIQUE,
                    mot_de_passe TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
                    actif INTEGER NOT NULL DEFAULT 1,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            `);

            // 2. Table messages
            await db.exec(`
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation TEXT NOT NULL,
                    de INTEGER NOT NULL,
                    texte TEXT NOT NULL,
                    date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    fichier_url TEXT,
                    fichier_nom TEXT,
                    FOREIGN KEY (de) REFERENCES utilisateurs(id) ON DELETE CASCADE
                );
            `);

            // Migration automatique si la base existait déjà sans les colonnes fichier
            const cols = await db.all('PRAGMA table_info(messages)');
            const colNames = cols.map(c => c.name);
            if (!colNames.includes('fichier_url')) {
                await db.exec('ALTER TABLE messages ADD COLUMN fichier_url TEXT');
            }
            if (!colNames.includes('fichier_nom')) {
                await db.exec('ALTER TABLE messages ADD COLUMN fichier_nom TEXT');
            }

            // 3. Créer le compte admin initial s'il n'existe pas encore
            const admin = await db.get('SELECT id FROM utilisateurs WHERE ident = ?', ['admin']);
            if (!admin) {
                const hash = await bcrypt.hash('admin123', 10);
                const result = await db.run(
                    'INSERT INTO utilisateurs (nom, ident, mot_de_passe, role, actif) VALUES (?, ?, ?, ?, 1)',
                    ['dagstech', 'admin', hash, 'admin']
                );
                await db.run(
                    'INSERT INTO messages (conversation, de, texte, date) VALUES (?, ?, ?, ?)',
                    ['general', result.lastID, 'Bienvenue sur Entre Nous !', new Date().toISOString()]
                );
                console.log('Compte initial créé -> ident: admin | mdp: admin123');
            }

            console.log('Base SQLite prête (database.sqlite).');
            return db;
        })();
    }
    return dbPromise;
}

// Petit adaptateur pour garder la même syntaxe [rows] que mysql2
module.exports = {
    async execute(sql, params = []) {
        const db = await getDb();
        const trimmed = sql.trim().toUpperCase();
        if (trimmed.startsWith('SELECT')) {
            const rows = await db.all(sql, params);
            return [rows];
        }
        const result = await db.run(sql, params);
        return [{ insertId: result.lastID, affectedRows: result.changes }];
    }
};