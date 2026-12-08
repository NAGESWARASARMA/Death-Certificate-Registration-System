"""
Death Certificate Registration System (DCRS) - Flask REST API
Stack: Flask, SQLAlchemy (SQLite by default; MySQL/PostgreSQL via DATABASE_URL),
       JWT authentication, Role-Based Access Control, ReportLab for PDF certificates.
"""
import os
import uuid
from datetime import datetime, timedelta, date, time
from functools import wraps

import jwt
from flask import Flask, request, jsonify, send_file, send_from_directory, g
from flask_sqlalchemy import SQLAlchemy
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "change-this-in-production")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "dcrs.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB upload limit
UPLOAD_DIR = os.path.join(BASE_DIR, "storage", "documents")
CERT_DIR = os.path.join(BASE_DIR, "storage", "certificates")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(CERT_DIR, exist_ok=True)
ALLOWED_EXT = {"pdf", "png", "jpg", "jpeg"}

db = SQLAlchemy(app)

ROLES = {"ADMIN", "APPLICANT", "HOSPITAL_STAFF", "REGISTRAR", "VERIFIER"}


# --------------------------------------------------------------------------
# Models (mirror the tables in the design document)
# --------------------------------------------------------------------------
class Hospital(db.Model):
    __tablename__ = "hospital"
    hospital_id = db.Column(db.Integer, primary_key=True)
    hospital_name = db.Column(db.String(150), nullable=False)
    address = db.Column(db.String(255))
    phone = db.Column(db.String(20))
    authorized_person = db.Column(db.String(100))


class User(db.Model):
    __tablename__ = "user"
    user_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(10), default="ACTIVE")
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospital.hospital_id"))


class Applicant(db.Model):
    __tablename__ = "applicant"
    applicant_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.user_id"), unique=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(20))
    address = db.Column(db.String(255))
    relationship_to_deceased = db.Column(db.String(50))


class DeceasedPerson(db.Model):
    __tablename__ = "deceased_person"
    deceased_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    age = db.Column(db.Integer)
    gender = db.Column(db.String(10))
    date_of_birth = db.Column(db.Date)
    date_of_death = db.Column(db.Date, nullable=False)
    time_of_death = db.Column(db.Time)
    place_of_death = db.Column(db.String(150), nullable=False)
    address = db.Column(db.String(255))


class DeathRegistration(db.Model):
    __tablename__ = "death_registration"
    registration_id = db.Column(db.Integer, primary_key=True)
    deceased_id = db.Column(db.Integer, db.ForeignKey("deceased_person.deceased_id"), nullable=False)
    applicant_id = db.Column(db.Integer, db.ForeignKey("applicant.applicant_id"))
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospital.hospital_id"))
    registration_date = db.Column(db.DateTime, default=datetime.utcnow)
    death_date = db.Column(db.Date)
    death_place = db.Column(db.String(150))
    cause_of_death = db.Column(db.String(255))
    status = db.Column(db.String(25), default="SUBMITTED")
    deceased = db.relationship("DeceasedPerson")


class Application(db.Model):
    __tablename__ = "application"
    application_id = db.Column(db.Integer, primary_key=True)
    registration_id = db.Column(db.Integer, db.ForeignKey("death_registration.registration_id"), nullable=False)
    applicant_id = db.Column(db.Integer, db.ForeignKey("applicant.applicant_id"))
    submitted_by = db.Column(db.Integer, db.ForeignKey("user.user_id"))
    submission_date = db.Column(db.DateTime, default=datetime.utcnow)
    # SUBMITTED -> VERIFIED / CORRECTION_REQUESTED -> APPROVED / REJECTED -> CERTIFIED
    status = db.Column(db.String(25), default="SUBMITTED")
    remarks = db.Column(db.String(500))
    registration = db.relationship("DeathRegistration")


class Document(db.Model):
    __tablename__ = "document"
    document_id = db.Column(db.Integer, primary_key=True)
    registration_id = db.Column(db.Integer, db.ForeignKey("death_registration.registration_id"), nullable=False)
    document_type = db.Column(db.String(50), nullable=False)
    document_path = db.Column(db.String(255), nullable=False)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    verification_status = db.Column(db.String(15), default="PENDING")


class Verification(db.Model):
    __tablename__ = "verification"
    verification_id = db.Column(db.Integer, primary_key=True)
    registration_id = db.Column(db.Integer, db.ForeignKey("death_registration.registration_id"), nullable=False)
    verifier_id = db.Column(db.Integer, db.ForeignKey("user.user_id"), nullable=False)
    verification_date = db.Column(db.DateTime, default=datetime.utcnow)
    verification_status = db.Column(db.String(15), nullable=False)  # VERIFIED / REJECTED
    remarks = db.Column(db.String(500))


class Certificate(db.Model):
    __tablename__ = "certificate"
    certificate_id = db.Column(db.Integer, primary_key=True)
    registration_id = db.Column(db.Integer, db.ForeignKey("death_registration.registration_id"), unique=True, nullable=False)
    certificate_number = db.Column(db.String(30), unique=True, nullable=False)
    issue_date = db.Column(db.DateTime, default=datetime.utcnow)
    issued_by = db.Column(db.Integer, db.ForeignKey("user.user_id"))
    certificate_status = db.Column(db.String(15), default="ISSUED")
    certificate_path = db.Column(db.String(255))


# --------------------------------------------------------------------------
# Auth helpers: JWT + Role-Based Access Control
# --------------------------------------------------------------------------
def make_token(user):
    payload = {
        "sub": str(user.user_id),
        "role": user.role,
        "exp": datetime.utcnow() + timedelta(hours=8),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def auth_required(*allowed_roles):
    """Decorator: valid JWT required; if roles are given, user must have one."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return jsonify(error="Missing token"), 401
            try:
                data = jwt.decode(header[7:], app.config["SECRET_KEY"], algorithms=["HS256"])
            except jwt.ExpiredSignatureError:
                return jsonify(error="Token expired"), 401
            except jwt.InvalidTokenError:
                return jsonify(error="Invalid token"), 401
            user = db.session.get(User, int(data["sub"]))
            if not user or user.status != "ACTIVE":
                return jsonify(error="Account inactive"), 403
            if allowed_roles and user.role not in allowed_roles:
                return jsonify(error="Access denied for your role"), 403
            g.user = user
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def require_fields(data, *fields):
    missing = [f for f in fields if not data.get(f)]
    return f"Missing fields: {', '.join(missing)}" if missing else None


def can_view(application):
    """Privacy rule: applicants/hospital staff see only their own applications."""
    u = g.user
    if u.role in ("ADMIN", "REGISTRAR", "VERIFIER"):
        return True
    if u.role == "APPLICANT":
        ap = Applicant.query.filter_by(user_id=u.user_id).first()
        return bool(ap) and application.applicant_id == ap.applicant_id
    if u.role == "HOSPITAL_STAFF":
        return application.submitted_by == u.user_id
    return False


def application_json(a):
    r, d = a.registration, a.registration.deceased
    cert = Certificate.query.filter_by(registration_id=r.registration_id).first()
    return {
        "application_id": a.application_id,
        "registration_id": r.registration_id,
        "status": a.status,
        "remarks": a.remarks,
        "submission_date": a.submission_date.isoformat(),
        "deceased": {
            "name": d.name, "age": d.age, "gender": d.gender,
            "date_of_death": d.date_of_death.isoformat(),
            "place_of_death": d.place_of_death,
        },
        "cause_of_death": r.cause_of_death,
        "certificate_id": cert.certificate_id if cert else None,
        "certificate_number": cert.certificate_number if cert else None,
        "documents": [
            {"document_id": x.document_id, "type": x.document_type,
             "status": x.verification_status}
            for x in Document.query.filter_by(registration_id=r.registration_id)
        ],
    }


# --------------------------------------------------------------------------
# Web page
# --------------------------------------------------------------------------
@app.get("/")
def home():
    return send_from_directory(os.path.join(BASE_DIR, "static"), "index.html")


# --------------------------------------------------------------------------
# Authentication & user management
# --------------------------------------------------------------------------
@app.post("/api/auth/register")
def register_applicant():
    data = request.get_json(silent=True) or {}
    err = require_fields(data, "name", "email", "password")
    if err:
        return jsonify(error=err), 400
    if User.query.filter_by(email=data["email"]).first():
        return jsonify(error="Email already registered"), 409
    user = User(name=data["name"], email=data["email"], phone=data.get("phone"),
                password=generate_password_hash(data["password"]), role="APPLICANT")
    db.session.add(user)
    db.session.flush()
    db.session.add(Applicant(user_id=user.user_id, name=user.name, email=user.email,
                             phone=user.phone, address=data.get("address"),
                             relationship_to_deceased=data.get("relationship_to_deceased")))
    db.session.commit()
    return jsonify(message="Registered", user_id=user.user_id), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    user = User.query.filter_by(email=data.get("email", "")).first()
    if not user or not check_password_hash(user.password, data.get("password", "")):
        return jsonify(error="Invalid credentials"), 401
    if user.status != "ACTIVE":
        return jsonify(error="Account inactive"), 403
    return jsonify(token=make_token(user), role=user.role, name=user.name)


@app.post("/api/admin/users")
@auth_required("ADMIN")
def admin_create_user():
    """Admin creates registrars, verifiers, hospital staff, other admins."""
    data = request.get_json(silent=True) or {}
    err = require_fields(data, "name", "email", "password", "role")
    if err:
        return jsonify(error=err), 400
    if data["role"] not in ROLES:
        return jsonify(error="Invalid role"), 400
    if User.query.filter_by(email=data["email"]).first():
        return jsonify(error="Email already registered"), 409
    user = User(name=data["name"], email=data["email"], phone=data.get("phone"),
                password=generate_password_hash(data["password"]), role=data["role"],
                hospital_id=data.get("hospital_id"))
    db.session.add(user)
    db.session.commit()
    return jsonify(message="User created", user_id=user.user_id), 201


@app.get("/api/admin/users")
@auth_required("ADMIN")
def admin_list_users():
    return jsonify([{"user_id": u.user_id, "name": u.name, "email": u.email,
                     "role": u.role, "status": u.status} for u in User.query.all()])


@app.patch("/api/admin/users/<int:user_id>")
@auth_required("ADMIN")
def admin_update_user(user_id):
    user = db.get_or_404(User, user_id)
    data = request.get_json(silent=True) or {}
    if data.get("role") in ROLES:
        user.role = data["role"]
    if data.get("status") in ("ACTIVE", "INACTIVE"):
        user.status = data["status"]
    db.session.commit()
    return jsonify(message="Updated")


@app.post("/api/admin/hospitals")
@auth_required("ADMIN")
def admin_create_hospital():
    data = request.get_json(silent=True) or {}
    err = require_fields(data, "hospital_name")
    if err:
        return jsonify(error=err), 400
    h = Hospital(hospital_name=data["hospital_name"], address=data.get("address"),
                 phone=data.get("phone"), authorized_person=data.get("authorized_person"))
    db.session.add(h)
    db.session.commit()
    return jsonify(message="Hospital created", hospital_id=h.hospital_id), 201


@app.get("/api/admin/hospitals")
@auth_required("ADMIN")
def admin_list_hospitals():
    return jsonify([{"hospital_id": h.hospital_id, "hospital_name": h.hospital_name,
                     "address": h.address, "phone": h.phone,
                     "authorized_person": h.authorized_person} for h in Hospital.query.all()])


@app.get("/api/admin/reports")
@auth_required("ADMIN", "REGISTRAR")
def reports():
    statuses = ["SUBMITTED", "VERIFIED", "CORRECTION_REQUESTED", "APPROVED", "REJECTED", "CERTIFIED"]
    return jsonify(
        total_applications=Application.query.count(),
        by_status={s: Application.query.filter_by(status=s).count() for s in statuses},
        certificates_issued=Certificate.query.count(),
        total_users=User.query.count(),
    )


# --------------------------------------------------------------------------
# Death registration & applications
# --------------------------------------------------------------------------
@app.post("/api/applications")
@auth_required("APPLICANT", "HOSPITAL_STAFF")
def submit_application():
    """Applicant or hospital staff submits deceased details + application."""
    data = request.get_json(silent=True) or {}
    err = require_fields(data, "deceased_name", "date_of_death", "place_of_death")
    if err:
        return jsonify(error=err), 400
    try:
        dod = date.fromisoformat(data["date_of_death"])
        dob = date.fromisoformat(data["date_of_birth"]) if data.get("date_of_birth") else None
        tod = time.fromisoformat(data["time_of_death"]) if data.get("time_of_death") else None
    except ValueError:
        return jsonify(error="Use ISO formats: YYYY-MM-DD and HH:MM"), 400
    if dod > date.today():
        return jsonify(error="Date of death cannot be in the future"), 400
    if dob and dob > dod:
        return jsonify(error="Date of birth cannot be after date of death"), 400

    applicant = Applicant.query.filter_by(user_id=g.user.user_id).first()
    deceased = DeceasedPerson(
        name=data["deceased_name"], age=data.get("age"), gender=data.get("gender"),
        date_of_birth=dob, date_of_death=dod, time_of_death=tod,
        place_of_death=data["place_of_death"], address=data.get("address"))
    db.session.add(deceased)
    db.session.flush()
    reg = DeathRegistration(
        deceased_id=deceased.deceased_id,
        applicant_id=applicant.applicant_id if applicant else None,
        hospital_id=g.user.hospital_id, death_date=dod,
        death_place=data["place_of_death"], cause_of_death=data.get("cause_of_death"))
    db.session.add(reg)
    db.session.flush()
    appn = Application(registration_id=reg.registration_id, applicant_id=reg.applicant_id,
                       submitted_by=g.user.user_id)
    db.session.add(appn)
    db.session.commit()
    return jsonify(message="Application submitted", application_id=appn.application_id,
                   registration_id=reg.registration_id), 201


@app.get("/api/applications")
@auth_required()
def list_applications():
    q = Application.query
    status = request.args.get("status")
    if status:
        q = q.filter_by(status=status)
    name = request.args.get("deceased_name")
    if name:
        q = (q.join(DeathRegistration, Application.registration_id == DeathRegistration.registration_id)
              .join(DeceasedPerson, DeathRegistration.deceased_id == DeceasedPerson.deceased_id)
              .filter(DeceasedPerson.name.ilike(f"%{name}%")))
    return jsonify([application_json(a) for a in q.order_by(Application.submission_date.desc()) if can_view(a)])


@app.get("/api/applications/<int:app_id>")
@auth_required()
def get_application(app_id):
    a = db.get_or_404(Application, app_id)
    if not can_view(a):
        return jsonify(error="Access denied"), 403
    return jsonify(application_json(a))


@app.put("/api/applications/<int:app_id>")
@auth_required("APPLICANT", "HOSPITAL_STAFF")
def correct_application(app_id):
    """Resubmit after a correction request."""
    a = db.get_or_404(Application, app_id)
    if not can_view(a):
        return jsonify(error="Access denied"), 403
    if a.status != "CORRECTION_REQUESTED":
        return jsonify(error="Only applications with requested corrections can be edited"), 409
    data = request.get_json(silent=True) or {}
    d, r = a.registration.deceased, a.registration
    d.name = data.get("deceased_name", d.name)
    d.place_of_death = data.get("place_of_death", d.place_of_death)
    d.address = data.get("address", d.address)
    r.cause_of_death = data.get("cause_of_death", r.cause_of_death)
    a.status, r.status, a.remarks = "SUBMITTED", "SUBMITTED", None
    db.session.commit()
    return jsonify(message="Application resubmitted")


# --------------------------------------------------------------------------
# Documents
# --------------------------------------------------------------------------
@app.post("/api/applications/<int:app_id>/documents")
@auth_required("APPLICANT", "HOSPITAL_STAFF")
def upload_document(app_id):
    a = db.get_or_404(Application, app_id)
    if not can_view(a):
        return jsonify(error="Access denied"), 403
    file = request.files.get("file")
    doc_type = request.form.get("document_type")
    if not file or not doc_type:
        return jsonify(error="'file' and 'document_type' are required"), 400
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXT:
        return jsonify(error=f"Allowed types: {', '.join(sorted(ALLOWED_EXT))}"), 400
    filename = f"{uuid.uuid4().hex}_{secure_filename(file.filename)}"
    file.save(os.path.join(UPLOAD_DIR, filename))
    doc = Document(registration_id=a.registration_id, document_type=doc_type, document_path=filename)
    db.session.add(doc)
    db.session.commit()
    return jsonify(message="Document uploaded", document_id=doc.document_id), 201


@app.get("/api/documents/<int:doc_id>")
@auth_required()
def download_document(doc_id):
    doc = db.get_or_404(Document, doc_id)
    a = Application.query.filter_by(registration_id=doc.registration_id).first()
    if not can_view(a):
        return jsonify(error="Access denied"), 403
    return send_file(os.path.join(UPLOAD_DIR, doc.document_path))


@app.patch("/api/documents/<int:doc_id>/verify")
@auth_required("VERIFIER", "REGISTRAR")
def verify_document(doc_id):
    doc = db.get_or_404(Document, doc_id)
    status = (request.get_json(silent=True) or {}).get("status")
    if status not in ("VERIFIED", "REJECTED"):
        return jsonify(error="status must be VERIFIED or REJECTED"), 400
    doc.verification_status = status
    db.session.commit()
    return jsonify(message="Document status updated")


# --------------------------------------------------------------------------
# Verification, approval, certificate generation
# --------------------------------------------------------------------------
@app.post("/api/applications/<int:app_id>/verify")
@auth_required("VERIFIER", "REGISTRAR")
def verify_application(app_id):
    a = db.get_or_404(Application, app_id)
    if a.status != "SUBMITTED":
        return jsonify(error=f"Cannot verify an application in status {a.status}"), 409
    data = request.get_json(silent=True) or {}
    if data.get("status") not in ("VERIFIED", "CORRECTION_REQUESTED"):
        return jsonify(error="status must be VERIFIED or CORRECTION_REQUESTED"), 400
    db.session.add(Verification(
        registration_id=a.registration_id, verifier_id=g.user.user_id,
        verification_status="VERIFIED" if data["status"] == "VERIFIED" else "REJECTED",
        remarks=data.get("remarks")))
    a.status = a.registration.status = data["status"]
    a.remarks = data.get("remarks")
    db.session.commit()
    return jsonify(message=f"Application marked {a.status}")


@app.post("/api/applications/<int:app_id>/decision")
@auth_required("REGISTRAR")
def decide_application(app_id):
    a = db.get_or_404(Application, app_id)
    if a.status != "VERIFIED":
        return jsonify(error="Only VERIFIED applications can be approved or rejected"), 409
    data = request.get_json(silent=True) or {}
    if data.get("decision") not in ("APPROVED", "REJECTED"):
        return jsonify(error="decision must be APPROVED or REJECTED"), 400
    a.status = a.registration.status = data["decision"]
    a.remarks = data.get("remarks")
    db.session.commit()
    return jsonify(message=f"Application {a.status}")


def build_certificate_pdf(path, cert, reg):
    d = reg.deceased
    c = canvas.Canvas(path, pagesize=A4)
    w, h = A4
    c.setFont("Helvetica-Bold", 22)
    c.drawCentredString(w / 2, h - 90, "DEATH CERTIFICATE")
    c.setFont("Helvetica", 11)
    c.drawCentredString(w / 2, h - 112, f"Certificate No: {cert.certificate_number}")
    rows = [
        ("Name of Deceased", d.name),
        ("Gender", d.gender or "-"),
        ("Age", d.age if d.age is not None else "-"),
        ("Date of Birth", d.date_of_birth.isoformat() if d.date_of_birth else "-"),
        ("Date of Death", d.date_of_death.isoformat()),
        ("Time of Death", d.time_of_death.strftime("%H:%M") if d.time_of_death else "-"),
        ("Place of Death", d.place_of_death),
        ("Cause of Death", reg.cause_of_death or "-"),
        ("Registration ID", reg.registration_id),
        ("Date of Issue", cert.issue_date.strftime("%Y-%m-%d")),
    ]
    y = h - 170
    for label, value in rows:
        c.setFont("Helvetica-Bold", 11)
        c.drawString(70, y, f"{label}:")
        c.setFont("Helvetica", 11)
        c.drawString(230, y, str(value))
        y -= 28
    c.setFont("Helvetica-Oblique", 9)
    c.drawString(70, 80, "Verify this certificate at /api/certificates/verify/" + cert.certificate_number)
    c.drawRightString(w - 70, 110, "Registrar")
    c.save()


@app.post("/api/applications/<int:app_id>/certificate")
@auth_required("REGISTRAR")
def generate_certificate(app_id):
    a = db.get_or_404(Application, app_id)
    if a.status != "APPROVED":
        return jsonify(error="Application must be APPROVED first"), 409
    reg = a.registration
    number = f"DC-{datetime.utcnow():%Y}-{reg.registration_id:06d}"
    cert = Certificate(registration_id=reg.registration_id, certificate_number=number,
                       issued_by=g.user.user_id)
    db.session.add(cert)
    db.session.flush()
    filename = f"{number}.pdf"
    build_certificate_pdf(os.path.join(CERT_DIR, filename), cert, reg)
    cert.certificate_path = filename
    a.status = reg.status = "CERTIFIED"
    db.session.commit()
    return jsonify(message="Certificate generated", certificate_number=number,
                   certificate_id=cert.certificate_id), 201


@app.get("/api/certificates/<int:cert_id>/download")
@auth_required()
def download_certificate(cert_id):
    cert = db.get_or_404(Certificate, cert_id)
    a = Application.query.filter_by(registration_id=cert.registration_id).first()
    if not can_view(a):
        return jsonify(error="Access denied"), 403
    return send_file(os.path.join(CERT_DIR, cert.certificate_path), as_attachment=True)


@app.get("/api/certificates/verify/<number>")
def verify_certificate(number):
    """Public endpoint: confirms authenticity without exposing sensitive data."""
    cert = Certificate.query.filter_by(certificate_number=number).first()
    if not cert or cert.certificate_status != "ISSUED":
        return jsonify(valid=False), 404
    d = db.session.get(DeathRegistration, cert.registration_id).deceased
    return jsonify(valid=True, certificate_number=number, deceased_name=d.name,
                   date_of_death=d.date_of_death.isoformat(),
                   issue_date=cert.issue_date.date().isoformat())


# --------------------------------------------------------------------------
# Bootstrap
# --------------------------------------------------------------------------
def init_db():
    db.create_all()
    if not User.query.filter_by(role="ADMIN").first():
        admin = User(name="System Admin", email="admin@dcrs.local", role="ADMIN",
                     password=generate_password_hash(os.getenv("ADMIN_PASSWORD", "Admin@123")))
        db.session.add(admin)
        db.session.commit()
        print("Default admin created: admin@dcrs.local (change the password!)")


if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(debug=True)
