
from flask import Flask, render_template, render_template_string, request, redirect, url_for, session
import json
import os
import hmac
import secrets
import psycopg2
from pathlib import Path
from decimal import Decimal, InvalidOperation
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))
app.secret_key = os.environ.get("SECRET_KEY")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax"
)


# DATABASE
def get_db_connection():
    return psycopg2.connect(os.environ["DATABASE_URL"])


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


# SECURITY
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def valid_csrf():
    submitted = request.form.get("csrf_token", "")
    saved = session.get("csrf_token", "")
    return bool(saved) and hmac.compare_digest(submitted, saved)


def admin_required():
    return session.get("is_admin") is True


def owner_required():
    return session.get("owner_id") is not None


def owner_restaurant_id():
    return session.get("restaurant_id")


# EXISTING MARIGOLD QR MENU - DO NOT CHANGE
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


# NEW PUBLIC QR MENU FOR EACH RESTAURANT
@app.route("/r/<int:restaurant_id>")
def restaurant_qr_menu(restaurant_id):

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT name, status
        FROM restaurants
        WHERE id = %s;
    """, (restaurant_id,))

    restaurant = cursor.fetchone()

    if not restaurant or restaurant[1] != "approved":
        cursor.close()
        connection.close()
        return "Restaurant menu not available.", 404

    cursor.execute("""
        SELECT mc.id, mc.name,
               mi.name, mi.price, mi.type
        FROM menu_categories mc
        LEFT JOIN menu_items mi
            ON mi.category_id = mc.id
            AND mi.restaurant_id = mc.restaurant_id
            AND mi.available = TRUE
        WHERE mc.restaurant_id = %s
        ORDER BY mc.id, mi.id;
    """, (restaurant_id,))

    rows = cursor.fetchall()

    cursor.close()
    connection.close()

    categories = []

    for row in rows:
        category_id = row[0]

        category = next(
            (c for c in categories if c["id"] == category_id),
            None
        )

        if category is None:
            category = {
                "id": category_id,
                "name": row[1],
                "items": []
            }
            categories.append(category)

        if row[2] is not None:
            categories[-1]["items"].append({
                "name": row[2],
                "price": row[3],
                "type": row[4]
            })

    return render_template(
        "restaurant_menu.html",
        restaurant_name=restaurant[0],
        categories=categories
    )


# DATABASE CHECK
@app.route("/db-check")
def db_check():
    try:
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT version()")
        cursor.fetchone()
        cursor.close()
        connection.close()
        return "PostgreSQL Connected Successfully!"
    except Exception:
        app.logger.exception("Database check failed")
        return "Database connection failed", 500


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

        required = [
            "restaurants",
            "users",
            "menu_categories",
            "menu_items"
        ]

        return {
            "tables_found": tables,
            "all_required_tables_created": all(
                table in tables for table in required
            )
        }
    except Exception:
        app.logger.exception("Table check failed")
        return "Table check failed", 500


# OWNER REGISTRATION
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        restaurant_name = request.form.get("restaurant_name", "").strip()
        owner_name = request.form.get("owner_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not all([restaurant_name, owner_name, email, phone, password]):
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

            cursor.execute("""
                INSERT INTO users
                (restaurant_id, name, email, password_hash, role)
                VALUES (%s, %s, %s, %s, 'owner');
            """, (
                restaurant_id,
                owner_name,
                email,
                generate_password_hash(password)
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


# ADMIN LOGIN
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if admin_required():
        return redirect(url_for("admin_dashboard"))

    message = ""

    if request.method == "POST":

        if not valid_csrf():
            return "Invalid request. Refresh the page.", 400

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        admin_username = os.environ.get("ADMIN_USERNAME", "")
        admin_password = os.environ.get("ADMIN_PASSWORD", "")

        username_ok = hmac.compare_digest(username, admin_username)
        password_ok = hmac.compare_digest(password, admin_password)

        if admin_username and admin_password and username_ok and password_ok:
            session.clear()
            session["is_admin"] = True
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("admin_dashboard"))

        message = "Incorrect username or password."

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>ScanMenu Admin Login</title>
      <style>
        body { background:#101010; color:white; font-family:Arial;
          display:flex; justify-content:center; align-items:center;
          min-height:100vh; margin:0; }
        .box { background:#1c1c1c; padding:30px; border-radius:14px;
          width:85%; max-width:360px; border:1px solid #b89550; }
        h2 { color:#d9b66f; text-align:center; }
        input { width:100%; box-sizing:border-box; padding:13px;
          margin:10px 0; border-radius:7px; border:0; }
        button { width:100%; padding:13px; background:#c5a15e;
          border:0; border-radius:7px; font-weight:bold; }
        p { color:#ff8b8b; text-align:center; }
      </style>
    </head>
    <body>
      <form class="box" method="POST">
        <h2>SCANMENU ADMIN</h2>
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <input name="username" placeholder="Admin Username" required>
        <input name="password" type="password" placeholder="Admin Password" required>
        <button type="submit">LOGIN</button>
        <p>{{ message }}</p>
      </form>
    </body>
    </html>
    """, token=csrf_token(), message=message)


# ADMIN DASHBOARD
@app.route("/admin")
def admin_dashboard():

    if not admin_required():
        return redirect(url_for("admin_login"))

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT r.id, r.name, r.phone, r.status, r.created_at,
               u.name, u.email
        FROM restaurants r
        LEFT JOIN users u ON u.restaurant_id = r.id
        ORDER BY r.created_at DESC;
    """)

    restaurants = cursor.fetchall()
    cursor.close()
    connection.close()

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>ScanMenu Admin Dashboard</title>
      <style>
        body { background:#101010; color:white; font-family:Arial; margin:0; padding:20px; }
        h1 { color:#d9b66f; }
        .card { background:#202020; padding:15px; margin:15px 0; border-radius:10px; border:1px solid #555; }
        .pending { color:#ffcf70; }
        .approved { color:#76df9a; }
        button { padding:10px 15px; border:0; border-radius:6px; margin:5px; cursor:pointer; font-weight:bold; }
        .yes { background:#3b9d65; color:white; }
        .no { background:#b83b3b; color:white; }
        .logout { background:#c5a15e; color:black; }
        form { display:inline-block; }
      </style>
    </head>
    <body>
      <h1>SCANMENU ADMIN</h1>
      <p>Restaurant Registration Management</p>

      <form method="POST" action="{{ url_for('admin_logout') }}">
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <button class="logout">Logout</button>
      </form>

      <hr>

      {% for r in restaurants %}
        <div class="card">
          <h3>{{ r[1] }}</h3>
          <p>Owner: {{ r[5] or 'Not available' }}</p>
          <p>Email: {{ r[6] or 'Not available' }}</p>
          <p>Phone: {{ r[2] or 'Not available' }}</p>
          <p>Status:
            <strong class="{{ 'approved' if r[3] == 'approved' else 'pending' }}">
              {{ r[3] }}
            </strong>
          </p>

          {% if r[3] == 'pending' %}
            <form method="POST" action="{{ url_for('admin_decision', restaurant_id=r[0]) }}">
              <input type="hidden" name="csrf_token" value="{{ token }}">
              <input type="hidden" name="decision" value="approved">
              <button class="yes">Approve</button>
            </form>

            <form method="POST" action="{{ url_for('admin_decision', restaurant_id=r[0]) }}">
              <input type="hidden" name="csrf_token" value="{{ token }}">
              <input type="hidden" name="decision" value="rejected">
              <button class="no">Reject</button>
            </form>
          {% endif %}
        </div>
      {% else %}
        <p>No restaurant registrations found.</p>
      {% endfor %}
    </body>
    </html>
    """, restaurants=restaurants, token=csrf_token())


@app.route("/admin/decision/<int:restaurant_id>", methods=["POST"])
def admin_decision(restaurant_id):

    if not admin_required():
        return redirect(url_for("admin_login"))

    if not valid_csrf():
        return "Invalid request. Refresh the page.", 400

    decision = request.form.get("decision")

    if decision not in ["approved", "rejected"]:
        return "Invalid decision.", 400

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE restaurants
        SET status = %s
        WHERE id = %s AND status = 'pending';
    """, (decision, restaurant_id))

    connection.commit()
    cursor.close()
    connection.close()

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/logout", methods=["POST"])
def admin_logout():

    if not admin_required():
        return redirect(url_for("admin_login"))

    if not valid_csrf():
        return "Invalid request.", 400

    session.clear()
    return redirect(url_for("admin_login"))


# OWNER LOGIN
@app.route("/owner/login", methods=["GET", "POST"])
def owner_login():

    if owner_required():
        return redirect(url_for("owner_dashboard"))

    message = ""

    if request.method == "POST":

        if not valid_csrf():
            return "Invalid request. Refresh the page.", 400

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = None
        cursor = None

        try:
            connection = get_db_connection()
            cursor = connection.cursor()

            cursor.execute("""
                SELECT u.id, u.name, u.email, u.password_hash,
                       u.restaurant_id, r.name, r.status
                FROM users u
                JOIN restaurants r ON r.id = u.restaurant_id
                WHERE u.email = %s AND u.role = 'owner';
            """, (email,))

            owner = cursor.fetchone()

            if owner and check_password_hash(owner[3], password):

                if owner[6] != "approved":
                    message = "Your restaurant is not approved yet."
                else:
                    session.clear()
                    session["owner_id"] = owner[0]
                    session["owner_name"] = owner[1]
                    session["restaurant_id"] = owner[4]
                    session["restaurant_name"] = owner[5]
                    session["csrf_token"] = secrets.token_urlsafe(32)

                    return redirect(url_for("owner_dashboard"))
            else:
                message = "Incorrect email or password."

        except Exception:
            app.logger.exception("Owner login failed")
            message = "Login failed. Please try again."

        finally:
            if cursor:
                cursor.close()
            if connection:
                connection.close()

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>ScanMenu Owner Login</title>
      <style>
        body { background:#101010; color:white; font-family:Arial;
          display:flex; justify-content:center; align-items:center;
          min-height:100vh; margin:0; }
        .box { background:#1c1c1c; padding:30px; border-radius:14px;
          width:85%; max-width:360px; border:1px solid #b89550; }
        h2 { color:#d9b66f; text-align:center; }
        input { width:100%; box-sizing:border-box; padding:13px;
          margin:10px 0; border-radius:7px; border:0; }
        button { width:100%; padding:13px; background:#c5a15e;
          border:0; border-radius:7px; font-weight:bold; }
        p { color:#ff8b8b; text-align:center; }
      </style>
    </head>
    <body>
      <form class="box" method="POST">
        <h2>SCANMENU OWNER</h2>
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <input type="email" name="email" placeholder="Owner Email" required>
        <input type="password" name="password" placeholder="Password" required>
        <button type="submit">LOGIN</button>
        <p>{{ message }}</p>
      </form>
    </body>
    </html>
    """, token=csrf_token(), message=message)


# OWNER DASHBOARD + MENU MANAGEMENT
@app.route("/owner/dashboard")
def owner_dashboard():

    if not owner_required():
        return redirect(url_for("owner_login"))

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT name, status, phone
        FROM restaurants
        WHERE id = %s;
    """, (owner_restaurant_id(),))

    restaurant = cursor.fetchone()

    if not restaurant or restaurant[1] != "approved":
        cursor.close()
        connection.close()
        session.clear()
        return redirect(url_for("owner_login"))

    cursor.execute("""
        SELECT id, name
        FROM menu_categories
        WHERE restaurant_id = %s
        ORDER BY name;
    """, (owner_restaurant_id(),))

    categories = cursor.fetchall()

    cursor.execute("""
        SELECT mi.id, mi.name, mi.price, mi.type,
               mi.available, mc.name
        FROM menu_items mi
        LEFT JOIN menu_categories mc ON mc.id = mi.category_id
        WHERE mi.restaurant_id = %s
        ORDER BY mi.id DESC;
    """, (owner_restaurant_id(),))

    items = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>ScanMenu Owner Dashboard</title>
      <style>
        body { background:#101010; color:white; font-family:Arial; padding:20px; margin:0; }
        h1,h2 { color:#d9b66f; }
        .card { background:#202020; padding:20px; border-radius:12px;
          border:1px solid #b89550; margin:15px 0; }
        input,select { box-sizing:border-box; width:100%; padding:12px;
          margin:7px 0; border:0; border-radius:6px; }
        button { padding:11px 15px; border:0; border-radius:6px;
          background:#c5a15e; color:black; font-weight:bold; cursor:pointer; margin:4px 0; }
        .danger { background:#bd4545; color:white; }
        .green { color:#76df9a; }
        .red { color:#ff8b8b; }
        .item { border-bottom:1px solid #555; padding:15px 0; }
        .logout { background:#555; color:white; }
      </style>
    </head>
    <body>

      <h1>SCANMENU OWNER</h1>
      <h3>Welcome, {{ owner_name }}!</h3>

      <div class="card">
        <h2>{{ restaurant[0] }}</h2>
        <p>Phone: {{ restaurant[2] or 'Not available' }}</p>
        <p>Status: <span class="green">{{ restaurant[1] }}</span></p>
        <p>Total Menu Items: {{ items|length }}</p>
        <p>Your QR Menu Link:</p>
        <p><a style="color:#d9b66f" href="{{ url_for('restaurant_qr_menu', restaurant_id=session['restaurant_id'], _external=True) }}" target="_blank">
          {{ url_for('restaurant_qr_menu', restaurant_id=session['restaurant_id'], _external=True) }}
        </a></p>
      </div>

      <div class="card">
        <h2>1. Add Food Category</h2>
        <form method="POST" action="{{ url_for('owner_add_category') }}">
          <input type="hidden" name="csrf_token" value="{{ token }}">
          <input name="category_name" placeholder="Example: Indian Main Course" required>
          <button type="submit">ADD CATEGORY</button>
        </form>
      </div>

      <div class="card">
        <h2>2. Add New Food Item</h2>
        {% if categories %}
        <form method="POST" action="{{ url_for('owner_add_item') }}">
          <input type="hidden" name="csrf_token" value="{{ token }}">
          <input name="item_name" placeholder="Food Item Name" required>
          <input type="number" name="price" placeholder="Price in INR" min="0.01" step="0.01" required>
          <select name="category_id" required>
            <option value="">Select Category</option>
            {% for c in categories %}
              <option value="{{ c[0] }}">{{ c[1] }}</option>
            {% endfor %}
          </select>
          <select name="type" required>
            <option value="veg">Veg</option>
            <option value="non-veg">Non-Veg</option>
          </select>
          <button type="submit">ADD FOOD ITEM</button>
        </form>
        {% else %}
          <p>Please create a food category first.</p>
        {% endif %}
      </div>

      <div class="card">
        <h2>3. Manage Food Items</h2>
        {% for item in items %}
        <div class="item">
          <h3>{{ item[1] }}</h3>
          <p>Category: {{ item[5] or 'Uncategorized' }}</p>
          <p>Price: ₹{{ item[2] }}</p>
          <p>Type: {{ item[3] }}</p>
          <p>Availability:
            {% if item[4] %}
              <span class="green">Available</span>
            {% else %}
              <span class="red">Unavailable</span>
            {% endif %}
          </p>

          <form method="POST" action="{{ url_for('owner_edit_item', item_id=item[0]) }}">
            <input type="hidden" name="csrf_token" value="{{ token }}">
            <input name="item_name" value="{{ item[1] }}" required>
            <input type="number" name="price" value="{{ item[2] }}" min="0.01" step="0.01" required>
            <select name="type">
              <option value="veg" {% if item[3] == 'veg' %}selected{% endif %}>Veg</option>
              <option value="non-veg" {% if item[3] == 'non-veg' %}selected{% endif %}>Non-Veg</option>
            </select>
            <button type="submit">SAVE CHANGES</button>
          </form>

          <form method="POST" action="{{ url_for('owner_toggle_item', item_id=item[0]) }}">
            <input type="hidden" name="csrf_token" value="{{ token }}">
            <button type="submit">
              {% if item[4] %}MARK UNAVAILABLE{% else %}MARK AVAILABLE{% endif %}
            </button>
          </form>

          <form method="POST" action="{{ url_for('owner_delete_item', item_id=item[0]) }}"
                onsubmit="return confirm('Delete this food item?');">
            <input type="hidden" name="csrf_token" value="{{ token }}">
            <button class="danger" type="submit">DELETE ITEM</button>
          </form>
        </div>
        {% else %}
          <p>No food items added yet.</p>
        {% endfor %}
      </div>

      <form method="POST" action="{{ url_for('owner_logout') }}">
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <button class="logout" type="submit">LOGOUT</button>
      </form>

    </body>
    </html>
    """,
    owner_name=session.get("owner_name"),
    restaurant=restaurant,
    categories=categories,
    items=items,
    token=csrf_token())


# ADD CATEGORY
@app.route("/owner/category/add", methods=["POST"])
def owner_add_category():

    if not owner_required():
        return redirect(url_for("owner_login"))

    if not valid_csrf():
        return "Invalid request. Refresh the page.", 400

    name = request.form.get("category_name", "").strip()

    if not name or len(name) > 150:
        return "Invalid category name.", 400

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO menu_categories (restaurant_id, name)
        VALUES (%s, %s);
    """, (owner_restaurant_id(), name))

    connection.commit()
    cursor.close()
    connection.close()

    return redirect(url_for("owner_dashboard"))


# ADD FOOD ITEM
@app.route("/owner/item/add", methods=["POST"])
def owner_add_item():

    if not owner_required():
        return redirect(url_for("owner_login"))

    if not valid_csrf():
        return "Invalid request. Refresh the page.", 400

    name = request.form.get("item_name", "").strip()
    price_text = request.form.get("price", "")
    category_text = request.form.get("category_id", "")
    food_type = request.form.get("type", "")

    if not name or len(name) > 200:
        return "Invalid food name.", 400

    if food_type not in ["veg", "non-veg"]:
        return "Invalid food type.", 400

    try:
        price = Decimal(price_text)
        category_id = int(category_text)
        if not price.is_finite() or price <= 0:
            raise ValueError()
    except (InvalidOperation, ValueError, TypeError):
        return "Enter a valid price and category.", 400

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id FROM menu_categories
        WHERE id = %s AND restaurant_id = %s;
    """, (category_id, owner_restaurant_id()))

    if not cursor.fetchone():
        cursor.close()
        connection.close()
        return "Invalid category.", 400

    cursor.execute("""
        INSERT INTO menu_items
        (restaurant_id, category_id, name, price, type, available)
        VALUES (%s, %s, %s, %s, %s, TRUE);
    """, (
        owner_restaurant_id(),
        category_id,
        name,
        price,
        food_type
    ))

    connection.commit()
    cursor.close()
    connection.close()

    return redirect(url_for("owner_dashboard"))


# EDIT FOOD ITEM
@app.route("/owner/item/<int:item_id>/edit", methods=["POST"])
def owner_edit_item(item_id):

    if not owner_required():
        return redirect(url_for("owner_login"))

    if not valid_csrf():
        return "Invalid request.", 400

    name = request.form.get("item_name", "").strip()
    food_type = request.form.get("type", "")

    try:
        price = Decimal(request.form.get("price", ""))
        if not price.is_finite() or price <= 0:
            raise ValueError()
    except (InvalidOperation, ValueError):
        return "Enter a valid price.", 400

    if not name or len(name) > 200:
        return "Invalid food name.", 400

    if food_type not in ["veg", "non-veg"]:
        return "Invalid food type.", 400

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE menu_items
        SET name = %s, price = %s, type = %s
        WHERE id = %s AND restaurant_id = %s;
    """, (name, price, food_type, item_id, owner_restaurant_id()))

    connection.commit()
    cursor.close()
    connection.close()

    return redirect(url_for("owner_dashboard"))


# DELETE FOOD ITEM
@app.route("/owner/item/<int:item_id>/delete", methods=["POST"])
def owner_delete_item(item_id):

    if not owner_required():
        return redirect(url_for("owner_login"))

    if not valid_csrf():
        return "Invalid request.", 400

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        DELETE FROM menu_items
        WHERE id = %s AND restaurant_id = %s;
    """, (item_id, owner_restaurant_id()))

    connection.commit()
    cursor.close()
    connection.close()

    return redirect(url_for("owner_dashboard"))


# AVAILABLE / UNAVAILABLE
@app.route("/owner/item/<int:item_id>/availability", methods=["POST"])
def owner_toggle_item(item_id):

    if not owner_required():
        return redirect(url_for("owner_login"))

    if not valid_csrf():
        return "Invalid request.", 400

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE menu_items
        SET available = NOT available
        WHERE id = %s AND restaurant_id = %s;
    """, (item_id, owner_restaurant_id()))

    connection.commit()
    cursor.close()
    connection.close()

    return redirect(url_for("owner_dashboard"))


# OWNER LOGOUT
@app.route("/owner/logout", methods=["POST"])
def owner_logout():

    if not owner_required():
        return redirect(url_for("owner_login"))

    if not valid_csrf():
        return "Invalid request.", 400

    session.clear()
    return redirect(url_for("owner_login"))


# STARTUP
try:
    create_tables()
    print("ScanMenu database tables are ready!")
except Exception:
    app.logger.exception("Database table creation failed")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
