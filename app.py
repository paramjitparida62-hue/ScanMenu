
from flask import Flask, render_template, request
import json
import os
import psycopg2
from pathlib import Path
from werkzeug.security import generate_password_hash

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

        return {
            "tables_found": tables,
            "all_required_tables_created": all(
                table in tables for table in required_tables
            )
        }

    except Exception:
        app.logger.exception("Table check failed")
        return "Table check failed", 500


# OWNER REGISTRATION
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        restaurant_name = request.form.get(
            "restaurant_name", ""
        ).strip()

        owner_name = request.form.get(
            "owner_name", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        phone = request.form.get(
            "phone", ""
        ).strip()

        password = request.form.get("password", "")

        if not all([
            restaurant_name,
            owner_name,
            email,
            phone,
            password
        ]):
            return render_template(
                "register.html",
                message="Please fill all fields."
            )

        if len(password) < 8:
            return render_template(
                "register.html",
                message="Password must be at least 8 characters."
            )

        connection = None
        cursor = None

        try:
            connection = get_db_connection()
            cursor = connection.cursor()

            cursor.execute(
                "SELECT id FROM users WHERE email = %s",
                (email,)
            )

            if cursor.fetchone():
                return render_template(
                    "register.html",
                    message="This email is already registered."
                )

            cursor.execute("""
                INSERT INTO restaurants (name, phone, status)
                VALUES (%s, %s, 'pending')
                RETURNING id;
            """, (restaurant_name, phone))

            restaurant_id = cursor.fetchone()[0]

            password_hash = generate_password_hash(password)

            cursor.execute("""
                INSERT INTO users
                (restaurant_id, name, email, password_hash, role)
                VALUES (%s, %s, %s, %s, 'owner');
            """, (
                restaurant_id,
                owner_name,
                email,
                password_hash
            ))

            connection.commit()

            return render_template(
                "register.html",
                message="Registration successful! Waiting for admin approval."
            )

        except Exception:
            if connection:
                connection.rollback()

            app.logger.exception("Registration failed")

            return render_template(
                "register.html",
                message="Registration failed. Please try again."
            )

        finally:
            if cursor:
                cursor.close()

            if connection:
                connection.close()

    return render_template("register.html")


# AUTOMATIC DATABASE TABLE CREATION
try:
    create_tables()
    print("ScanMenu database tables are ready!")

except Exception:
    app.logger.exception("Database table creation failed")


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
