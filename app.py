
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


@app.route("/db-check")
def db_check():
    database_url = os.environ.get("DATABASE_URL")

    if not database_url:
        return "DATABASE_URL not configured", 500

    try:
        connection = psycopg2.connect(
            database_url,
            connect_timeout=10
        )

        cursor = connection.cursor()
        cursor.execute("SELECT version();")
        result = cursor.fetchone()

        cursor.close()
        connection.close()

        return "PostgreSQL Connected Successfully!"

    except Exception:
        app.logger.exception("Database connection failed")
        return "Database connection failed. Check Render logs.", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
