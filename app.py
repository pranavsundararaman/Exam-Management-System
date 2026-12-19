from __future__ import annotations

import os
import secrets
import sqlite3
from datetime import date, datetime
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


ROOT = Path(__file__).resolve().parent
INSTANCE = ROOT / "instance"
DB_PATH = INSTANCE / "examinations.sqlite3"
app = Flask(__name__)
app.secret_key = os.environ.get("EXAMDESK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','examiner','student')),
  status TEXT NOT NULL DEFAULT 'active', contact TEXT, department TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS courses (
  id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Active',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS exams (
  id INTEGER PRIMARY KEY, course_id INTEGER NOT NULL REFERENCES courses(id),
  name TEXT NOT NULL, type TEXT NOT NULL, duration INTEGER NOT NULL,
  max_marks REAL NOT NULL, slot_start TEXT NOT NULL, slot_end TEXT NOT NULL,
  booking_start TEXT NOT NULL, booking_end TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Draft', examiner_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS rubrics (
  id INTEGER PRIMARY KEY, exam_id INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
  criterion TEXT NOT NULL, max_marks REAL NOT NULL, weightage REAL NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS slots (
  id INTEGER PRIMARY KEY, exam_id INTEGER NOT NULL REFERENCES exams(id),
  examiner_id INTEGER NOT NULL REFERENCES users(id), date TEXT NOT NULL,
  start_time TEXT NOT NULL, end_time TEXT NOT NULL, capacity INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'Available', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(capacity > 0), CHECK(end_time > start_time)
);
CREATE TABLE IF NOT EXISTS bookings (
  id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL REFERENCES users(id),
  slot_id INTEGER NOT NULL REFERENCES slots(id), booked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  status TEXT NOT NULL DEFAULT 'booked'
);
CREATE TABLE IF NOT EXISTS evaluations (
  id INTEGER PRIMARY KEY, booking_id INTEGER NOT NULL UNIQUE REFERENCES bookings(id) ON DELETE CASCADE,
  remarks TEXT NOT NULL DEFAULT '', published INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scores (
  id INTEGER PRIMARY KEY, evaluation_id INTEGER NOT NULL REFERENCES evaluations(id) ON DELETE CASCADE,
  rubric_id INTEGER NOT NULL REFERENCES rubrics(id), score REAL NOT NULL,
  UNIQUE(evaluation_id, rubric_id)
);
CREATE INDEX IF NOT EXISTS idx_exams_course ON exams(course_id);
CREATE INDEX IF NOT EXISTS idx_slots_exam_date ON slots(exam_id, date);
CREATE INDEX IF NOT EXISTS idx_bookings_student ON bookings(student_id, status);
"""


def connect_db():
    if "db" not in g:
        INSTANCE.mkdir(exist_ok=True)
        g.db = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
        g.db.execute("PRAGMA busy_timeout=10000")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    INSTANCE.mkdir(exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    row = db.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone()
    if row is None:
        db.execute(
            "INSERT INTO users(name,email,password_hash,role,status) VALUES(?,?,?,?,?)",
            ("System Admin", "admin@exam.local", generate_password_hash("Admin@123"), "admin", "active"),
        )
    db.commit()
    db.close()


def csrf_input():
    from markupsafe import Markup
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return Markup('<input type="hidden" name="csrf_token" value="{}">'.format(token))


app.jinja_env.globals["csrf_input"] = csrf_input


@app.before_request
def guard_post_requests():
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(supplied, expected):
            abort(400, "Invalid form token. Refresh the page and try again.")
    uid = session.get("user_id")
    g.current_user = connect_db().execute(
        "SELECT id,name,email,role,status,contact,department FROM users WHERE id=?", (uid,)
    ).fetchone() if uid else None


@app.context_processor
def context_user():
    return {"current_user": getattr(g, "current_user", None)}


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not g.current_user:
            return redirect(url_for("home"))
        return fn(*args, **kwargs)
    return wrapped


def roles(*allowed):
    def decorate(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if g.current_user["role"] not in allowed:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate


def one(sql, params=()):
    return connect_db().execute(sql, params).fetchone()


def all_rows(sql, params=()):
    return connect_db().execute(sql, params).fetchall()


def parse_positive(name, default=None, floating=False):
    try:
        value = float(request.form[name]) if floating else int(request.form[name])
        return value if value > 0 else default
    except (ValueError, TypeError, KeyError):
        return default


def within(start, end, today=None):
    today = today or date.today().isoformat()
    return start <= today <= end


@app.route("/", methods=["GET", "POST"])
def home():
    if g.current_user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        user = one("SELECT * FROM users WHERE email=? COLLATE NOCASE", (request.form.get("email", "").strip(),))
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            if user["status"] == "inactive":
                flash("This account is inactive. Contact the Admin.", "error")
            elif user["role"] == "examiner" and user["status"] != "approved":
                flash("Your examiner registration is awaiting Admin approval.", "info")
            else:
                session.clear()
                session["user_id"] = user["id"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("dashboard"))
        else:
            flash("Email or password is incorrect.", "error")
    return render_template("login.html", title="Sign in")


@app.route("/register/<role>", methods=["GET", "POST"])
def register(role):
    if role not in ("student", "examiner"):
        abort(404)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        department = request.form.get("department", "").strip() if role == "examiner" else None
        contact = request.form.get("contact", "").strip()
        if not name or len(name) > 120 or "@" not in email or len(password) < 8 or (role == "examiner" and not department):
            flash("Enter a valid name and email, an 8-character password, and the required profile details.", "error")
        else:
            try:
                connect_db().execute(
                    "INSERT INTO users(name,email,password_hash,role,status,contact,department) VALUES(?,?,?,?,?,?,?)",
                    (name, email, generate_password_hash(password), role,
                     "pending" if role == "examiner" else "active", contact, department),
                )
                flash("Registration submitted. An Admin must approve your examiner account." if role == "examiner" else "Registration complete. Sign in to continue.", "info")
                return redirect(url_for("home"))
            except sqlite3.IntegrityError:
                flash("That email address is already registered.", "error")
    return render_template("register.html", title="Register", role=role)


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.get("/dashboard")
@login_required
def dashboard():
    user = g.current_user
    if user["role"] == "admin":
        stats = [(label, one(sql)[0]) for label, sql in [
            ("Courses", "SELECT COUNT(*) FROM courses"), ("Examinations", "SELECT COUNT(*) FROM exams"),
            ("Examiners", "SELECT COUNT(*) FROM users WHERE role='examiner'"), ("Students", "SELECT COUNT(*) FROM users WHERE role='student'"),
            ("Slots", "SELECT COUNT(*) FROM slots"), ("Bookings", "SELECT COUNT(*) FROM bookings"),
        ]]
        actions = [("Courses", "Create and maintain course records", url_for("manage", kind="courses")),
                   ("Examinations", "Set windows, assignments and statuses", url_for("manage", kind="exams")),
                   ("Examiner approvals", "Review faculty registration requests", url_for("manage", kind="examiners")),
                   ("All slots", "Review schedules and reschedule bookings", url_for("manage", kind="slots")),
                   ("All bookings", "Search student bookings and history", url_for("manage", kind="bookings")),
                   ("Students", "Search student profiles", url_for("manage", kind="students"))]
        return render_template("dashboard.html", title="Admin dashboard", greeting="Admin dashboard", subtitle="Manage the examination lifecycle from one place.", stats=stats, actions=actions)
    if user["role"] == "examiner":
        if user["status"] != "approved":
            return render_template("dashboard.html", title="Examiner dashboard", greeting="Welcome, " + user["name"], subtitle="Your examiner profile is awaiting approval.", stats=[], exams=[])
        exams = all_rows("SELECT e.*,c.name course_name,c.code course_code FROM exams e JOIN courses c ON c.id=e.course_id WHERE e.examiner_id=? ORDER BY e.slot_start", (user["id"],))
        slots_count = one("SELECT COUNT(*) FROM slots WHERE examiner_id=?", (user["id"],))[0]
        booked_count = one("SELECT COUNT(*) FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE s.examiner_id=? AND b.status='booked'", (user["id"],))[0]
        pending = one("SELECT COUNT(*) FROM bookings b JOIN slots s ON s.id=b.slot_id LEFT JOIN evaluations v ON v.booking_id=b.id WHERE s.examiner_id=? AND b.status='booked' AND v.id IS NULL", (user["id"],))[0]
        stats = [("Assigned exams", len(exams)), ("Slots created", slots_count), ("Students booked", booked_count), ("Pending evaluations", pending)]
        return render_template("dashboard.html", title="Examiner dashboard", greeting="Welcome, " + user["name"], subtitle="Your assigned examinations and workload.", stats=stats, exams=exams)
    q = request.args.get("q", "").strip()
    exams = all_rows("""SELECT e.*,c.name course_name,c.code course_code FROM exams e JOIN courses c ON c.id=e.course_id
        WHERE e.status IN ('Booking Open','Slot Creation') AND c.status='Active' AND (?='' OR e.name LIKE ? OR c.name LIKE ? OR c.code LIKE ?)
        ORDER BY e.booking_start,e.name""", (q, f"%{q}%", f"%{q}%", f"%{q}%"))
    bookings = all_rows("""SELECT b.*,e.name exam_name,e.status exam_status,s.date slot_date,s.start_time,s.end_time,u.name examiner_name,
        COALESCE(v.published,0) published,e.max_marks FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN exams e ON e.id=s.exam_id
        JOIN users u ON u.id=s.examiner_id LEFT JOIN evaluations v ON v.booking_id=b.id WHERE b.student_id=?
        ORDER BY s.date DESC,s.start_time DESC""", (user["id"],))
    packed = []
    for b in bookings:
        d = dict(b)
        d["can_cancel"] = within(b["booking_start"], b["booking_end"]) if "booking_start" in b.keys() else False
        packed.append(d)
    # Include booking dates for cancellation decisions.
    for b in packed:
        if b["status"] == "booked":
            dates = one("SELECT e.booking_start,e.booking_end FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN exams e ON e.id=s.exam_id WHERE b.id=?", (b["id"],))
            b["can_cancel"] = bool(dates and within(dates["booking_start"], dates["booking_end"]))
    stats = [("Available exams", len(exams)), ("Active bookings", sum(1 for b in packed if b["status"] == "booked")), ("Published results", sum(1 for b in packed if b["published"]))]
    return render_template("dashboard.html", title="Student dashboard", greeting="Hello, " + user["name"], subtitle="Browse examinations and keep track of your schedule.", stats=stats, exams=exams, bookings=packed, q=q)


@app.route("/student/profile", methods=["GET", "POST"])
@roles("student")
def edit_profile():
    if request.method == "POST":
        name=request.form.get("name","").strip()
        email=request.form.get("email","").strip().lower()
        contact=request.form.get("contact","").strip()
        password=request.form.get("password","")
        if not name or len(name)>120 or "@" not in email or (password and len(password)<8):
            flash("Enter a valid name and email. A new password must have at least 8 characters.","error")
        else:
            try:
                if password:
                    connect_db().execute("UPDATE users SET name=?,email=?,contact=?,password_hash=? WHERE id=?",
                        (name,email,contact,generate_password_hash(password),g.current_user["id"]))
                else:
                    connect_db().execute("UPDATE users SET name=?,email=?,contact=? WHERE id=?",
                        (name,email,contact,g.current_user["id"]))
                flash("Profile updated.","info")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("That email address is already in use.","error")
    return render_template("profile.html",title="Edit profile",profile=g.current_user)


@app.get("/admin/<kind>")
@roles("admin")
def manage(kind):
    configs = {
        "courses": ("Courses", "Create and maintain the course catalogue."),
        "exams": ("Examinations", "Configure exam timelines, assignment, and booking access."),
        "examiners": ("Examiner approvals", "Approve new faculty accounts or deactivate access."),
        "slots": ("Examination slots", "View every slot and manage booking schedules."),
        "bookings": ("Bookings", "Search every student reservation and its history."),
        "students": ("Students", "Search student profiles and booking history."),
        "rubrics": ("Examination rubric", "Define the scoring criteria for an examination."),
    }
    if kind not in configs:
        abort(404)
    title, description = configs[kind]
    q = request.args.get("q", "").strip()
    data = {"title": title, "description": description, "kind": kind, "q": q}
    if kind == "courses":
        data["rows"] = all_rows("SELECT * FROM courses ORDER BY code")
        eid = request.args.get("edit", type=int)
        data["edit_row"] = one("SELECT * FROM courses WHERE id=?", (eid,)) if eid else None
    elif kind == "exams":
        data["courses"] = all_rows("SELECT * FROM courses WHERE status='Active' ORDER BY code")
        data["examiners"] = all_rows("SELECT * FROM users WHERE role='examiner' AND status='approved' ORDER BY name")
        data["rows"] = all_rows("""SELECT e.*,c.code course_code,c.name course_name FROM exams e JOIN courses c ON c.id=e.course_id
            WHERE ?='' OR e.name LIKE ? OR c.name LIKE ? OR c.code LIKE ? OR CAST(e.id AS TEXT)=? ORDER BY e.slot_start DESC""", (q, f"%{q}%", f"%{q}%", f"%{q}%", q))
        edit_id = request.args.get("edit", type=int)
        if edit_id:
            exam = one("SELECT * FROM exams WHERE id=?", (edit_id,))
            if not exam:
                abort(404)
            return render_template("edit_exam.html", title="Edit examination", exam=exam)
    elif kind == "examiners":
        data["rows"] = all_rows("SELECT * FROM users WHERE role='examiner' AND (?='' OR name LIKE ? OR email LIKE ? OR CAST(id AS TEXT)=?) ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END,name", (q,f"%{q}%",f"%{q}%",q))
    elif kind == "rubrics":
        exam_id = request.args.get("exam_id", type=int)
        data["exam"] = one("SELECT * FROM exams WHERE id=?", (exam_id,)) if exam_id else None
        if not data["exam"]:
            abort(404)
        data["rows"] = all_rows("SELECT * FROM rubrics WHERE exam_id=? ORDER BY id", (exam_id,))
    elif kind == "slots":
        data["slots"] = slot_rows(q)
        data["rows"] = data["slots"]
        data["examiners"] = all_rows("SELECT id,name FROM users WHERE role='examiner' AND status='approved' ORDER BY name")
    elif kind == "bookings":
        data["rows"] = booking_rows(q)
        data["slots"] = slot_rows("")
    elif kind == "students":
        data["rows"] = all_rows("""SELECT u.*, (SELECT COUNT(*) FROM bookings b WHERE b.student_id=u.id) booking_count
            FROM users u WHERE u.role='student' AND (?='' OR u.name LIKE ? OR u.email LIKE ? OR CAST(u.id AS TEXT)=?) ORDER BY u.name""", (q, f"%{q}%", f"%{q}%", q))
    return render_template("manage.html", **data)


def slot_rows(q):
    slots = all_rows("""SELECT s.*,e.name exam_name,e.course_id,e.status exam_status,c.code course_code,u.name examiner_name,
        (SELECT COUNT(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='booked') booked
        FROM slots s JOIN exams e ON e.id=s.exam_id JOIN courses c ON c.id=e.course_id JOIN users u ON u.id=s.examiner_id
        WHERE ?='' OR e.name LIKE ? OR u.name LIKE ? OR c.code LIKE ? OR EXISTS(
          SELECT 1 FROM bookings bx JOIN users bu ON bu.id=bx.student_id WHERE bx.slot_id=s.id AND
          (bu.name LIKE ? OR CAST(bu.id AS TEXT)=?)) ORDER BY s.date,s.start_time""",
        (q, f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%", q))
    result = []
    for slot in slots:
        d = dict(slot)
        d["bookings"] = all_rows("""SELECT b.id,b.status,b.slot_id,b.student_id,b.id booking_id,stu.name student_name,e.id exam_id
            FROM bookings b JOIN users stu ON stu.id=b.student_id JOIN slots ss ON ss.id=b.slot_id JOIN exams e ON e.id=ss.exam_id
            WHERE b.slot_id=? ORDER BY b.booked_at""", (slot["id"],))
        result.append(d)
    return result


def booking_rows(q):
    return all_rows("""SELECT b.*,stu.name student_name,stu.email student_email,e.id exam_id,e.name exam_name,c.code course_code,
        s.id slot_id,s.date,s.start_time,s.end_time,u.name examiner_name
        FROM bookings b JOIN users stu ON stu.id=b.student_id JOIN slots s ON s.id=b.slot_id
        JOIN exams e ON e.id=s.exam_id JOIN courses c ON c.id=e.course_id JOIN users u ON u.id=s.examiner_id
        WHERE ?='' OR stu.name LIKE ? OR stu.email LIKE ? OR e.name LIKE ? OR CAST(b.id AS TEXT)=? ORDER BY s.date DESC""", (q, f"%{q}%", f"%{q}%", f"%{q}%", q))


@app.post("/admin/courses")
@roles("admin")
def save_course():
    db = connect_db()
    course_id = request.form.get("id", type=int)
    code, name = request.form.get("code", "").strip().upper(), request.form.get("name", "").strip()
    description, status = request.form.get("description", "").strip(), request.form.get("status", "Active")
    if not code or not name or status not in ("Active", "Inactive"):
        flash("Course code, name, and a valid status are required.", "error")
    else:
        try:
            if course_id:
                db.execute("UPDATE courses SET code=?,name=?,description=?,status=? WHERE id=?", (code,name,description,status,course_id))
            else:
                db.execute("INSERT INTO courses(code,name,description,status) VALUES(?,?,?,?)", (code,name,description,status))
            flash("Course saved.", "info")
        except sqlite3.IntegrityError:
            flash("Course code must be unique.", "error")
    return redirect(url_for("manage", kind="courses"))


@app.post("/admin/courses/<int:course_id>/delete")
@roles("admin")
def delete_course(course_id):
    try:
        connect_db().execute("DELETE FROM courses WHERE id=?", (course_id,))
        flash("Course removed.", "info")
    except sqlite3.IntegrityError:
        flash("This course has examinations. Mark it inactive instead.", "error")
    return redirect(url_for("manage", kind="courses"))


@app.post("/admin/examiners/<int:user_id>/<status>")
@roles("admin")
def examiner_status(user_id, status):
    if status not in ("approved", "inactive"):
        abort(400)
    connect_db().execute("UPDATE users SET status=? WHERE id=? AND role='examiner'", (status,user_id))
    flash("Examiner status updated.", "info")
    return redirect(url_for("manage", kind="examiners"))


@app.post("/admin/exams")
@roles("admin")
def create_exam():
    f = request.form
    duration, max_marks = parse_positive("duration"), parse_positive("max_marks", floating=True)
    try:
        course_id = int(f.get("course_id", ""))
        dates = [date.fromisoformat(f.get(n, "")).isoformat() for n in ("slot_start", "slot_end", "booking_start", "booking_end")]
    except (ValueError, TypeError):
        dates, course_id = [], 0
    if not f.get("name", "").strip() or not duration or not max_marks or len(dates) != 4 or dates[0] > dates[1] or dates[2] > dates[3]:
        flash("Complete the examination details and use valid ordered date windows.", "error")
    else:
        examiner_id = request.form.get("examiner_id", type=int)
        if examiner_id and not one("SELECT id FROM users WHERE id=? AND role='examiner' AND status='approved'", (examiner_id,)):
            examiner_id = None
        try:
            connect_db().execute("""INSERT INTO exams(course_id,name,type,duration,max_marks,slot_start,slot_end,booking_start,booking_end,examiner_id)
                VALUES(?,?,?,?,?,?,?,?,?,?)""", (course_id,f["name"].strip(),f.get("type","Viva"),duration,max_marks,*dates,examiner_id))
            flash("Examination created in Draft status. Set its status when ready.", "info")
        except sqlite3.IntegrityError:
            flash("Choose a valid active course.", "error")
    return redirect(url_for("manage", kind="exams"))


@app.post("/admin/exams/<int:exam_id>/update")
@roles("admin")
def update_exam(exam_id):
    f=request.form
    duration=parse_positive("duration")
    max_marks=parse_positive("max_marks",floating=True)
    try:
        dates=[date.fromisoformat(f.get(n,"")).isoformat() for n in ("slot_start","slot_end","booking_start","booking_end")]
    except ValueError:
        dates=[]
    if not one("SELECT id FROM exams WHERE id=?",(exam_id,)):
        abort(404)
    if not f.get("name","").strip() or not duration or not max_marks or len(dates)!=4 or dates[0]>dates[1] or dates[2]>dates[3]:
        flash("Enter complete details and valid date windows.","error")
    else:
        connect_db().execute("UPDATE exams SET name=?,type=?,duration=?,max_marks=?,slot_start=?,slot_end=?,booking_start=?,booking_end=? WHERE id=?",
            (f["name"].strip(),f.get("type","Viva"),duration,max_marks,*dates,exam_id))
        flash("Examination details updated.","info")
    return redirect(url_for("manage",kind="exams"))


@app.post("/admin/exams/<int:exam_id>/delete")
@roles("admin")
def delete_exam(exam_id):
    try:
        connect_db().execute("DELETE FROM exams WHERE id=?",(exam_id,))
        flash("Examination removed.","info")
    except sqlite3.IntegrityError:
        flash("This examination has slots or booking history and cannot be removed. Set it to Closed or Completed instead.","error")
    return redirect(url_for("manage",kind="exams"))


@app.post("/admin/exams/<int:exam_id>/status")
@roles("admin")
def exam_status(exam_id):
    status = request.form.get("status")
    if status not in ("Draft", "Slot Creation", "Booking Open", "Closed", "Completed"):
        abort(400)
    connect_db().execute("UPDATE exams SET status=? WHERE id=?", (status,exam_id))
    flash("Examination status updated.", "info")
    return redirect(url_for("manage", kind="exams"))


@app.post("/admin/exams/<int:exam_id>/assign")
@roles("admin")
def assign_examiner(exam_id):
    examiner_id = request.form.get("examiner_id", type=int)
    if examiner_id and not one("SELECT id FROM users WHERE id=? AND role='examiner' AND status='approved'", (examiner_id,)):
        flash("Select an approved examiner.", "error")
    else:
        connect_db().execute("UPDATE exams SET examiner_id=? WHERE id=?", (examiner_id,exam_id))
        flash("Examiner assignment updated.", "info")
    return redirect(url_for("manage", kind="exams"))


@app.post("/admin/slots/<int:slot_id>/examiner")
@roles("admin")
def change_slot_examiner(slot_id):
    examiner_id=request.form.get("examiner_id",type=int)
    if not one("SELECT id FROM users WHERE id=? AND role='examiner' AND status='approved'",(examiner_id,)):
        flash("Choose an approved examiner.","error")
    else:
        connect_db().execute("UPDATE slots SET examiner_id=? WHERE id=?",(examiner_id,slot_id))
        flash("Slot examiner changed.","info")
    return redirect(url_for("manage",kind="slots"))


@app.post("/admin/exams/<int:exam_id>/rubrics")
@roles("admin")
def create_rubric(exam_id):
    criterion = request.form.get("criterion", "").strip()
    marks = parse_positive("max_marks", floating=True)
    weightage = parse_positive("weightage", floating=True)
    exam=one("SELECT max_marks FROM exams WHERE id=?", (exam_id,))
    existing=one("SELECT COALESCE(SUM(max_marks),0),COALESCE(SUM(weightage),0) FROM rubrics WHERE exam_id=?",(exam_id,))
    if not exam or not criterion or not marks or not weightage or weightage > 100:
        flash("Provide a criterion and positive marks/weightage (weightage up to 100%).", "error")
    elif existing[0]+marks>exam["max_marks"] or existing[1]+weightage>100:
        flash("Rubric totals cannot exceed the examination maximum marks or 100% weightage.","error")
    else:
        connect_db().execute("INSERT INTO rubrics(exam_id,criterion,max_marks,weightage,description) VALUES(?,?,?,?,?)", (exam_id,criterion,marks,weightage,request.form.get("description", "").strip()))
        flash("Rubric criterion added.", "info")
    return redirect(url_for("manage", kind="rubrics", exam_id=exam_id))


@app.post("/admin/rubrics/<int:rubric_id>/delete")
@roles("admin")
def delete_rubric(rubric_id):
    row = one("SELECT exam_id FROM rubrics WHERE id=?", (rubric_id,))
    if row:
        try:
            connect_db().execute("DELETE FROM rubrics WHERE id=?", (rubric_id,))
            flash("Rubric criterion removed.", "info")
        except sqlite3.IntegrityError:
            flash("This criterion is part of a saved evaluation and cannot be removed.","error")
        return redirect(url_for("manage", kind="rubrics", exam_id=row["exam_id"]))
    abort(404)


@app.get("/examiner/slots")
@roles("examiner")
def examiner_slots():
    if g.current_user["status"] != "approved":
        abort(403)
    exams = all_rows("SELECT e.*,c.code course_code FROM exams e JOIN courses c ON c.id=e.course_id WHERE e.examiner_id=? AND e.status='Slot Creation' AND c.status='Active' ORDER BY e.slot_start", (g.current_user["id"],))
    slots = all_rows("""SELECT s.*,e.name exam_name,e.status exam_status,
        (SELECT COUNT(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='booked') booked
        FROM slots s JOIN exams e ON e.id=s.exam_id WHERE s.examiner_id=? ORDER BY s.date DESC,s.start_time""", (g.current_user["id"],))
    result=[]
    for s in slots:
        d=dict(s)
        d["bookings"]=all_rows("SELECT b.*,u.name student_name,u.email student_email FROM bookings b JOIN users u ON u.id=b.student_id WHERE b.slot_id=? ORDER BY b.booked_at",(s["id"],))
        result.append(d)
    return render_template("examiner.html", title="My slots", exams=exams, slots=result)


@app.post("/examiner/slots")
@roles("examiner")
def create_slot():
    if g.current_user["status"] != "approved":
        abort(403)
    try:
        exam_id=int(request.form.get("exam_id","")); slot_date=date.fromisoformat(request.form.get("date", "")).isoformat()
        start=datetime.strptime(request.form.get("start_time", ""), "%H:%M").strftime("%H:%M")
        end=datetime.strptime(request.form.get("end_time", ""), "%H:%M").strftime("%H:%M")
        capacity=int(request.form.get("capacity", ""))
    except (ValueError, TypeError):
        flash("Enter a valid date, time, and capacity.", "error")
        return redirect(url_for("examiner_slots"))
    exam=one("SELECT * FROM exams WHERE id=? AND examiner_id=? AND status='Slot Creation'", (exam_id,g.current_user["id"]))
    today=date.today().isoformat()
    if not exam or not (exam["slot_start"] <= today <= exam["slot_end"]) or not (exam["slot_start"] <= slot_date <= exam["slot_end"]):
        flash("Slot creation is closed or the selected date is outside the configured period.", "error")
    elif end <= start or capacity < 1 or capacity > 100:
        flash("Set a valid time range and capacity from 1 to 100.", "error")
    elif one("SELECT id FROM slots WHERE examiner_id=? AND date=? AND start_time < ? AND end_time > ? AND status!='Cancelled'", (g.current_user["id"],slot_date,end,start)):
        flash("This time overlaps another slot in your schedule.", "error")
    else:
        connect_db().execute("INSERT INTO slots(exam_id,examiner_id,date,start_time,end_time,capacity) VALUES(?,?,?,?,?,?)", (exam_id,g.current_user["id"],slot_date,start,end,capacity))
        flash("Examination slot created.", "info")
    return redirect(url_for("examiner_slots"))


@app.post("/examiner/slots/<int:slot_id>")
@roles("examiner")
def update_slot(slot_id):
    slot=one("SELECT s.*,e.status exam_status,e.booking_start,e.booking_end,e.slot_start,e.slot_end FROM slots s JOIN exams e ON e.id=s.exam_id WHERE s.id=? AND s.examiner_id=?", (slot_id,g.current_user["id"]))
    if not slot:
        abort(404)
    action=request.form.get("action")
    if slot["exam_status"] != "Slot Creation" or not (slot["slot_start"] <= date.today().isoformat() <= slot["slot_end"]):
        flash("Slots can only be changed during the slot-creation period.", "error")
    elif action == "cancel":
        if one("SELECT id FROM bookings WHERE slot_id=? AND status='booked'", (slot_id,)):
            flash("A slot with bookings cannot be removed. Contact Admin to reschedule.", "error")
        else:
            connect_db().execute("UPDATE slots SET status='Cancelled' WHERE id=?", (slot_id,))
            flash("Slot removed.", "info")
    elif action == "update":
        try:
            start=datetime.strptime(request.form.get("start_time",""),"%H:%M").strftime("%H:%M")
            end=datetime.strptime(request.form.get("end_time",""),"%H:%M").strftime("%H:%M")
            capacity=int(request.form.get("capacity",""))
        except (ValueError,TypeError):
            start,end,capacity="","",0
        booked=one("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='booked'",(slot_id,))[0]
        overlap=one("SELECT id FROM slots WHERE examiner_id=? AND date=? AND id!=? AND status!='Cancelled' AND start_time < ? AND end_time > ?",
            (g.current_user["id"],slot["date"],slot_id,end,start)) if start and end else None
        if end<=start or capacity<1 or capacity>100 or capacity<booked or overlap:
            flash("Use a valid non-overlapping time range and a capacity that covers existing bookings.","error")
        else:
            connect_db().execute("UPDATE slots SET start_time=?,end_time=?,capacity=?,status=? WHERE id=?",
                (start,end,capacity,"Full" if capacity==booked else "Available",slot_id))
            flash("Slot updated.","info")
    else:
        abort(400)
    return redirect(url_for("examiner_slots"))


@app.get("/student/exams/<int:exam_id>")
@roles("student")
def student_exam(exam_id):
    exam=one("SELECT e.*,c.name course_name,c.code course_code FROM exams e JOIN courses c ON c.id=e.course_id WHERE e.id=? AND c.status='Active'", (exam_id,))
    if not exam:
        abort(404)
    slots=all_rows("""SELECT s.*,u.name examiner_name,(SELECT COUNT(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='booked') booked
        FROM slots s JOIN users u ON u.id=s.examiner_id WHERE s.exam_id=? AND s.status IN ('Available','Full') ORDER BY s.date,s.start_time""", (exam_id,))
    return render_template("student_exam.html", title=exam["name"], exam=exam, slots=slots)


@app.post("/student/slots/<int:slot_id>/book")
@roles("student")
def book_slot(slot_id):
    db=connect_db()
    target=one("SELECT exam_id FROM slots WHERE id=?",(slot_id,))
    if not target:
        abort(404)
    exam_id=target["exam_id"]
    try:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("""SELECT s.*,e.status exam_status,e.booking_start,e.booking_end,e.slot_start,e.slot_end,e.id exam_id
            FROM slots s JOIN exams e ON e.id=s.exam_id WHERE s.id=?""",(slot_id,)).fetchone()
        today=date.today().isoformat()
        if not row or row["status"] not in ("Available","Full") or row["exam_status"] != "Booking Open" or not within(row["booking_start"],row["booking_end"],today):
            raise ValueError("Booking for this examination or slot is currently closed.")
        if row["date"] < today or not (row["slot_start"] <= row["date"] <= row["slot_end"]):
            raise ValueError("This slot date is outside the allowed exam schedule.")
        if db.execute("SELECT id FROM bookings WHERE student_id=? AND status='booked' AND slot_id IN (SELECT id FROM slots WHERE exam_id=?)", (g.current_user["id"],row["exam_id"])).fetchone():
            raise ValueError("You already have an active booking for this examination.")
        count=db.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='booked'", (slot_id,)).fetchone()[0]
        if count >= row["capacity"]:
            db.execute("UPDATE slots SET status='Full' WHERE id=?", (slot_id,))
            raise ValueError("This slot has just filled up. Choose another slot.")
        db.execute("INSERT INTO bookings(student_id,slot_id) VALUES(?,?)", (g.current_user["id"],slot_id))
        count += 1
        db.execute("UPDATE slots SET status=? WHERE id=?", ("Full" if count >= row["capacity"] else "Available",slot_id))
        db.commit()
        flash("Your examination slot is booked.", "info")
    except ValueError as ex:
        db.rollback(); flash(str(ex), "error")
    except sqlite3.IntegrityError:
        db.rollback(); flash("This booking conflicts with an existing booking.", "error")
    return redirect(url_for("student_exam", exam_id=exam_id))


@app.post("/student/bookings/<int:booking_id>/cancel")
@roles("student")
def cancel_booking(booking_id):
    db=connect_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("""SELECT b.*,s.id slot_id,s.status slot_status,e.booking_start,e.booking_end,e.id exam_id FROM bookings b
            JOIN slots s ON s.id=b.slot_id JOIN exams e ON e.id=s.exam_id WHERE b.id=? AND b.student_id=?""", (booking_id,g.current_user["id"])).fetchone()
        if not row or row["status"] != "booked" or not within(row["booking_start"],row["booking_end"]):
            raise ValueError("This booking can no longer be cancelled.")
        db.execute("UPDATE bookings SET status='cancelled' WHERE id=?", (booking_id,))
        remaining=db.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='booked'", (row["slot_id"],)).fetchone()[0]
        if remaining < db.execute("SELECT capacity FROM slots WHERE id=?",(row["slot_id"],)).fetchone()[0] and row["slot_status"] != 'Cancelled':
            db.execute("UPDATE slots SET status='Available' WHERE id=?", (row["slot_id"],))
        db.commit(); flash("Booking cancelled. The history record is retained.", "info")
    except ValueError as ex:
        db.rollback(); flash(str(ex), "error")
    return redirect(url_for("dashboard"))


@app.post("/admin/bookings/<int:booking_id>/reschedule")
@roles("admin")
def admin_reschedule(booking_id):
    new_slot=request.form.get("slot_id",type=int)
    db=connect_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        booking=db.execute("SELECT b.*,s.exam_id,s.id old_slot FROM bookings b JOIN slots s ON s.id=b.slot_id WHERE b.id=?", (booking_id,)).fetchone()
        slot=db.execute("""SELECT s.*,e.id exam_id,e.status exam_status,e.booking_start,e.booking_end FROM slots s JOIN exams e ON e.id=s.exam_id WHERE s.id=?""", (new_slot,)).fetchone() if new_slot else None
        if not booking or booking["status"] != "booked" or not slot or slot["exam_id"] != booking["exam_id"] or slot["status"] != "Available" or not within(slot["booking_start"],slot["booking_end"]):
            raise ValueError("Choose an available slot for the same examination during its booking window.")
        count=db.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='booked'",(new_slot,)).fetchone()[0]
        if count >= slot["capacity"]:
            raise ValueError("The destination slot has no available seats.")
        db.execute("UPDATE bookings SET slot_id=? WHERE id=?", (new_slot,booking_id))
        db.execute("UPDATE slots SET status=? WHERE id=?",("Full" if count+1>=slot["capacity"] else "Available",new_slot))
        old_capacity=db.execute("SELECT capacity FROM slots WHERE id=?",(booking["old_slot"],)).fetchone()[0]
        old_count=db.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='booked'",(booking["old_slot"],)).fetchone()[0]
        if old_count < old_capacity: db.execute("UPDATE slots SET status='Available' WHERE id=? AND status!='Cancelled'",(booking["old_slot"],))
        db.commit(); flash("Booking rescheduled. The new slot's examiner is now assigned to the booking.","info")
    except ValueError as ex:
        db.rollback(); flash(str(ex),"error")
    return redirect(request.referrer or url_for("manage",kind="bookings"))


@app.get("/examiner/evaluate/<int:booking_id>")
@roles("examiner")
def evaluate(booking_id):
    booking=one("""SELECT b.*,stu.name student_name,e.name exam_name,e.id exam_id,s.date,s.start_time,s.end_time FROM bookings b
        JOIN users stu ON stu.id=b.student_id JOIN slots s ON s.id=b.slot_id JOIN exams e ON e.id=s.exam_id
        WHERE b.id=? AND s.examiner_id=? AND b.status='booked'""",(booking_id,g.current_user["id"]))
    if not booking or g.current_user["status"] != 'approved': abort(404)
    existing=one("SELECT * FROM evaluations WHERE booking_id=?",(booking_id,))
    rubric=all_rows("SELECT * FROM rubrics WHERE exam_id=? ORDER BY id",(booking["exam_id"],))
    saved=all_rows("SELECT sc.rubric_id,sc.score FROM scores sc JOIN evaluations v ON v.id=sc.evaluation_id WHERE v.booking_id=?",(booking_id,))
    scores={str(x["rubric_id"]):x["score"] for x in saved}
    if request.method == "POST":
        return save_evaluation(booking,rubric,existing)
    return render_template("evaluate.html",title="Evaluate student",booking=booking, rubric=rubric, existing=existing,scores=scores)


def save_evaluation(booking,rubric,existing):
    if not rubric:
        flash("Admin must create rubric criteria before evaluation.","error")
        return redirect(url_for("evaluate",booking_id=booking["id"]))
    parsed=[]
    try:
        for r in rubric:
            score=float(request.form.get("score_"+str(r["id"]),""))
            if score < 0 or score > r["max_marks"]: raise ValueError
            parsed.append((r["id"],score))
    except (ValueError,TypeError):
        flash("Enter a valid score for every criterion within its maximum marks.","error")
        return redirect(url_for("evaluate",booking_id=booking["id"]))
    db=connect_db()
    if existing:
        evaluation_id=existing["id"]
        db.execute("UPDATE evaluations SET remarks=?,published=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",(request.form.get("remarks","").strip(),1 if request.form.get("publish") else 0,evaluation_id))
        db.execute("DELETE FROM scores WHERE evaluation_id=?",(evaluation_id,))
    else:
        cur=db.execute("INSERT INTO evaluations(booking_id,remarks,published) VALUES(?,?,?)",(booking["id"],request.form.get("remarks","").strip(),1 if request.form.get("publish") else 0))
        evaluation_id=cur.lastrowid
    db.executemany("INSERT INTO scores(evaluation_id,rubric_id,score) VALUES(?,?,?)",[(evaluation_id,rid,score) for rid,score in parsed])
    db.execute("UPDATE bookings SET status='completed' WHERE id=?",(booking["id"],))
    flash("Evaluation saved and published." if request.form.get("publish") else "Evaluation saved as unpublished.","info")
    return redirect(url_for("examiner_slots"))


@app.post("/examiner/evaluate/<int:booking_id>")
@roles("examiner")
def submit_evaluation(booking_id):
    booking=one("""SELECT b.*,stu.name student_name,e.name exam_name,e.id exam_id,s.date,s.start_time,s.end_time FROM bookings b
        JOIN users stu ON stu.id=b.student_id JOIN slots s ON s.id=b.slot_id JOIN exams e ON e.id=s.exam_id
        WHERE b.id=? AND s.examiner_id=? AND b.status='booked'""",(booking_id,g.current_user["id"]))
    if not booking or g.current_user["status"] != 'approved': abort(404)
    return save_evaluation(booking,all_rows("SELECT * FROM rubrics WHERE exam_id=? ORDER BY id",(booking["exam_id"],)),one("SELECT * FROM evaluations WHERE booking_id=?",(booking_id,)))


@app.get("/student/results/<int:booking_id>")
@roles("student")
def student_result(booking_id):
    booking=one("""SELECT b.*,e.name exam_name,e.max_marks,s.date,s.start_time,u.name examiner_name,v.id evaluation_id,v.remarks
        FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN exams e ON e.id=s.exam_id JOIN users u ON u.id=s.examiner_id
        JOIN evaluations v ON v.booking_id=b.id WHERE b.id=? AND b.student_id=? AND v.published=1""", (booking_id,g.current_user["id"]))
    if not booking: abort(404)
    scores=all_rows("SELECT r.criterion,r.max_marks,sc.score FROM scores sc JOIN rubrics r ON r.id=sc.rubric_id WHERE sc.evaluation_id=? ORDER BY r.id",(booking["evaluation_id"],))
    total=sum(x["score"] for x in scores)
    return render_template("result.html",title="Published result",booking=booking,scores=scores,total=total,remarks=booking["remarks"])


@app.errorhandler(403)
def forbidden(_error):
    return render_template("base.html",title="Access denied"),403


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
