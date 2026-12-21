
from flask import Flask, render_template
import json
import os
import psycopg2
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates")
)


# DATABASE CONNECTION
def get_db_connection():
    return psycopg2.connect(os.environ["DATABASE_URL"])


# CREATE DATABASE TABLES
def create_tables():
    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS restaurants (
            id SERIAL PRIMARY KEY,
            name VARCHAR(150) NOT NULL,
            address TEXT,
            phone VARCHAR(20),
            status VARCHAR(20) DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            restaurant_id INTEGER REFERENCES restaurants(id),
            name VARCHAR(100) NOT NULL,
            email VARCHAR(150) UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role VARCHAR(20) DEFAULT 'owner',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS menu_categories (
            id SERIAL PRIMARY KEY,
            restaurant_id INTEGER REFERENCES restaurants(id),
            name VARCHAR(150) NOT NULL
        );

        CREATE TABLE IF NOT EXISTS menu_items (
            id SERIAL PRIMARY KEY,
            restaurant_id INTEGER REFERENCES restaurants(id),
            category_id INTEGER REFERENCES menu_categories(id),
            name VARCHAR(200) NOT NULL,
            price NUMERIC(10,2),
            type VARCHAR(20) DEFAULT 'veg',
            available BOOLEAN DEFAULT TRUE
        );
    """)

    connection.commit()
    cursor.close()
    connection.close()


# MAIN QR MENU
@app.route("/")
def home():
    menu_file = BASE_DIR / "menu.json"

    with open(menu_file, "r", encoding="utf-8") as file:
        menu = json.load(file)

    return render_template(
        "menu.html",
        menu=menu,
        categories=menu.get("categories", [])
    )


# DATABASE CONNECTION CHECK
@app.route("/db-check")
def db_check():
    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("SELECT version();")
        cursor.fetchone()

        cursor.close()
        connection.close()

        return "PostgreSQL Connected Successfully!"

    except Exception:
        app.logger.exception("Database connection failed")
        return "Database connection failed", 500


# DATABASE TABLES CHECK
@app.route("/db-tables-check")
def db_tables_check():
    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public'
            ORDER BY table_name;
        """)

        tables = [row[0] for row in cursor.fetchall()]

        cursor.close()
        connection.close()

        required_tables = [
            "restaurants",
            "users",
            "menu_categories",
            "menu_items"
        ]

        all_created = all(
            table in tables for table in required_tables
        )

        return {
            "tables_found": tables,
            "all_required_tables_created": all_created
        }

    except Exception:
        app.logger.exception("Table check failed")
        return "Table check failed", 500


# AUTOMATIC TABLE CREATION ON STARTUP
try:
    create_tables()
    print("ScanMenu database tables are ready!")
except Exception:
    app.logger.exception("Database table creation failed")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
