import os
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
import jwt
from flask import Flask, jsonify, request, render_template
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URL", "mysql+pymysql://root:password@localhost/contact_db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY", "prod-super-secret-key-change-this"
)

db = SQLAlchemy(app)

EMAIL_REGEX = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"


def is_valid_email(email):
    return re.match(EMAIL_REGEX, email) is not None


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    password = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    contacts = db.relationship(
        "Contact", backref="owner", lazy=True, cascade="all, delete-orphan"
    )

    def to_dict(self):
        return {"id": self.id, "name": self.name, "email": self.email}


class Contact(db.Model):
    __tablename__ = "contacts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    name = db.Column(db.String(100), nullable=False, index=True)
    email = db.Column(db.String(150), nullable=True, index=True)
    phone = db.Column(db.String(20), nullable=False, index=True)
    address = db.Column(db.Text, nullable=True)
    country = db.Column(db.String(100), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "email": self.email or "",
            "phone": self.phone,
            "country": self.country or "",
            "address": self.address or "",
        }

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization")

        if auth_header:
            try:
                token = auth_header.split(" ")[1]
            except IndexError:
                return (
                    jsonify(
                        {"message": "Authentication token missing or invalid", "data": {}}
                    ),
                    401,
                )

        if not token:
            return jsonify({"message": "Authentication failed", "data": {}}), 401

        try:
            data = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
            current_user = db.session.get(User, data["user_id"])
            if not current_user:
                return (
                    jsonify({"message": "User not found or disabled", "data": {}}),
                    401,
                )
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return jsonify({"message": "Authentication failed", "data": {}}), 401

        return f(current_user, *args, **kwargs)

    return decorated


def generate_access_token(user_id):
    payload = {
        "exp": datetime.now(timezone.utc) + timedelta(days=7),  
        "iat": datetime.now(timezone.utc),
        "user_id": user_id,
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


@app.route('/')
def home():
    return render_template('index.html')

@app.route("/user/singup", methods=["POST"])
def signup():
    data = request.get_json() or {}

    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "")

    if not name:
        return jsonify({"message": "Name cannot be left blank", "data": {}}), 400
    if not email:
        return jsonify({"message": "Email cannot be left blank", "data": {}}), 400
    if not is_valid_email(email):
        return jsonify({"message": "Email is not valid", "data": {}}), 400
    if not password or len(password) < 6:
        return (
            jsonify(
                {
                    "message": "Password is required and must be at least 6 characters",
                    "data": {},
                }
            ),
            400,
        )

    if User.query.filter_by(email=email).first():
        return jsonify({"message": "Email already registered", "data": {}}), 400

    hashed_password = generate_password_hash(password)
    new_user = User(name=name, email=email, password=hashed_password)

    try:
        db.session.add(new_user)
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({"message": "Database error occurred", "data": {}}), 500

    access_token = generate_access_token(new_user.id)

    return (
        jsonify(
            {
                "message": "User signup complete",
                "data": {"access_token": access_token, "user": new_user.to_dict()},
            }
        ),
        200,
    )

@app.route("/user/login", methods=["POST"])
def login():
    data = request.get_json() or {}

    email = data.get("email", "").strip()
    password = data.get("password", "")

    if not email:
        return jsonify({"message": "Email is required", "data": {}}), 400
    if not is_valid_email(email):
        return jsonify({"message": "Email is not valid", "data": {}}), 400
    if not password:
        return jsonify({"message": "Password is required", "data": {}}), 400

    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({"message": "Email not registered", "data": {}}), 400

    if not check_password_hash(user.password, password):
        return jsonify({"message": "Invalid credentials", "data": {}}), 401

    access_token = generate_access_token(user.id)

    return (
        jsonify(
            {
                "message": "Login successful",
                "data": {"access_token": access_token, "user": user.to_dict()},
            }
        ),
        200,
    )


@app.route("/user", methods=["GET"])
@token_required
def get_user_details(current_user):
    return (
        jsonify({"message": "User detail", "data": current_user.to_dict()}),
        200,
    )


@app.route("/contact", methods=["POST"])
@token_required
def create_contact(current_user):
    data = request.get_json() or {}

    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    phone = data.get("phone", "").strip()
    country = data.get("country", "").strip()
    address = data.get("address", "").strip()

    if not name:
        return jsonify({"message": "Name is required", "data": {}}), 400
    if not phone:
        return jsonify({"message": "Phone number is required", "data": {}}), 400

    if email and not is_valid_email(email):
        return jsonify({"message": "Email is not valid", "data": {}}), 400

    new_contact = Contact(
        user_id=current_user.id,
        name=name,
        email=email if email else None,
        phone=phone,
        country=country if country else None,
        address=address if address else None,
    )

    try:
        db.session.add(new_contact)
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({"message": "Database error occurred", "data": {}}), 500

    return (
        jsonify({"message": "Contact added", "data": new_contact.to_dict()}),
        200,
    )

@app.route("/contact", methods=["GET"])
@token_required
def list_contacts(current_user):
    try:
        page = int(request.args.get("page", 1))
        limit = int(request.args.get("limit", 10))
    except ValueError:
        return (
            jsonify({"message": "Page and Limit parameters must be integers", "data": {}}),
            400,
        )

    search_name = request.args.get("name", "").strip()
    search_email = request.args.get("email", "").strip()
    search_phone = request.args.get("phone", "").strip()

    sort_by = request.args.get("sort_by", "latest").strip().lower()

    query = Contact.query.filter(Contact.user_id == current_user.id)

    if search_name:
        query = query.filter(Contact.name.ilike(f"%{search_name}%"))
    if search_email:
        query = query.filter(Contact.email.ilike(f"%{search_email}%"))
    if search_phone:
        query = query.filter(Contact.phone.ilike(f"%{search_phone}%"))

    if sort_by == "latest":
        query = query.order_by(Contact.created_at.desc())
    elif sort_by == "oldest":
        query = query.order_by(Contact.created_at.asc())
    elif sort_by == "alphabetically_a_to_z":
        query = query.order_by(Contact.name.asc())
    elif sort_by == "alphabetically_z_to_a":
        query = query.order_by(Contact.name.desc())
    else:
        return (
            jsonify({"message": "Invalid sort_by query option provided", "data": {}}),
            400,
        )
    
    pagination = query.paginate(page=page, per_page=limit, error_out=False)

    contacts_list = [contact.to_dict() for contact in pagination.items]

    return (
        jsonify(
            {
                "message": "Contact list",
                "data": {
                    "list": contacts_list,
                    "has_next": pagination.has_next,
                    "has_prev": pagination.has_prev,
                    "page": pagination.page,
                    "pages": pagination.pages,
                    "per_page": pagination.per_page,
                    "total": pagination.total,
                },
            }
        ),
        200,
    )


@app.errorhandler(Exception)
def handle_unexpected_errors(e):
    return jsonify({"message": "An internal server error occurred", "data": {}}), 500


if __name__ == "__main__":
    with app.app_context():
        db.create_all() 
    app.run(host="0.0.0.0", port=5001, debug=True)