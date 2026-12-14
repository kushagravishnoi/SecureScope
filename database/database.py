import sqlite3
from config import Config


def get_connection():
    """
    Create and return a SQLite database connection.
    """

    connection = sqlite3.connect(
        Config.DATABASE_PATH
    )

    connection.row_factory = sqlite3.Row

    connection.execute(
        "PRAGMA foreign_keys = ON"
    )

    return connection


def initialize_database():
    """
    Create the SecureScope database tables.
    """

    connection = get_connection()

    connection.executescript(
        """

        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT NOT NULL UNIQUE,

            email TEXT NOT NULL UNIQUE,

            password_hash TEXT NOT NULL,

            role TEXT NOT NULL DEFAULT 'analyst',

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP

        );


        CREATE TABLE IF NOT EXISTS projects (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            user_id INTEGER NOT NULL,

            name TEXT NOT NULL,

            description TEXT,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)

                REFERENCES users(id)

                ON DELETE CASCADE

        );


        CREATE TABLE IF NOT EXISTS assessments (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            project_id INTEGER NOT NULL,

            target TEXT NOT NULL,

            target_type TEXT NOT NULL,

            status TEXT NOT NULL DEFAULT 'pending',

            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            completed_at TIMESTAMP,

            FOREIGN KEY (project_id)

                REFERENCES projects(id)

                ON DELETE CASCADE

        );


        CREATE TABLE IF NOT EXISTS assets (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            assessment_id INTEGER NOT NULL,

            target TEXT NOT NULL,

            hostname TEXT,

            ip_address TEXT,

            status TEXT DEFAULT 'unknown',

            response_time REAL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (assessment_id)

                REFERENCES assessments(id)

                ON DELETE CASCADE

        );


        CREATE TABLE IF NOT EXISTS ports (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            asset_id INTEGER NOT NULL,

            port INTEGER NOT NULL,

            protocol TEXT DEFAULT 'TCP',

            state TEXT NOT NULL,

            service TEXT,

            version TEXT,

            banner TEXT,

            FOREIGN KEY (asset_id)

                REFERENCES assets(id)

                ON DELETE CASCADE

        );


        CREATE TABLE IF NOT EXISTS findings (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            assessment_id INTEGER NOT NULL,

            asset_id INTEGER,

            title TEXT NOT NULL,

            description TEXT,

            severity TEXT NOT NULL,

            category TEXT NOT NULL DEFAULT 'General',

            evidence TEXT,

            recommendation TEXT,

            status TEXT DEFAULT 'Open',

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (assessment_id)

                REFERENCES assessments(id)

                ON DELETE CASCADE,

            FOREIGN KEY (asset_id)

                REFERENCES assets(id)

                ON DELETE SET NULL

        );


        CREATE TABLE IF NOT EXISTS domain_scans (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            domain TEXT NOT NULL,

            ip_address TEXT,

            risk_score INTEGER DEFAULT 0,

            risk_level TEXT,

            findings_count INTEGER DEFAULT 0,

            scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP

        );

        """
    )

    columns = {row[1] for row in connection.execute("PRAGMA table_info(findings)")}
    if "category" not in columns:
        connection.execute("ALTER TABLE findings ADD COLUMN category TEXT NOT NULL DEFAULT 'General'")
    connection.commit()
    connection.close()