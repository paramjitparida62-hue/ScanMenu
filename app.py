
from flask import Flask, render_template
import json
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
