import hashlib, hmac, os, secrets, time
from datetime import datetime

import pandas as pd
import streamlit as st
from mysql.connector import Error

from streamlit_cookies_controller import CookieController

from database import get_connection

st.set_page_config(page_title="MediCare", page_icon="➕", layout="wide")
cookies = CookieController()
COOKIE, SESSION_DAYS = "medicare_session", 7
st.markdown("""<style>
[data-testid=stSidebar]{background:#0b3a5b}
[data-testid=stSidebar] *{color:#fff!important}
h1,h2,h3{color:#0b3a5b}
div.stButton>button[kind=primary]{background:#0e98a5;border:0}
[data-testid=stSidebar] .stButton>button{
  width:100%;border-radius:14px;padding:.75rem 1rem;margin-bottom:.35rem;
  background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.28);
  justify-content:flex-start;font-weight:600;transition:all .15s}
[data-testid=stSidebar] .stButton>button:hover{background:rgba(255,255,255,.2);border-color:#fff}
[data-testid=stSidebar] .stButton>button[kind=primary]{background:#0e98a5;border:1px solid #0e98a5}
.st-key-logout button{background:#b3261e!important;border:1px solid #b3261e!important}
</style>""", unsafe_allow_html=True)


# ---------------- DB helpers ----------------
def qry(sql, p=()):
    con = get_connection(); cur = con.cursor(dictionary=True)
    try:
        cur.execute(sql, p); return cur.fetchall()
    finally:
        cur.close(); con.close()


def exe(sql, p=()):
    con = get_connection(); cur = con.cursor()
    try:
        cur.execute(sql, p); con.commit(); return cur.lastrowid
    except Error:
        con.rollback(); raise
    finally:
        cur.close(); con.close()


# ---------------- auth (same logic as auth.py) ----------------
def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + "$" + h.hex()


def verify_password(password, stored):
    try:
        s, h = stored.split("$", 1)
        a = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(s), 310_000)
        return hmac.compare_digest(a, bytes.fromhex(h))
    except (ValueError, TypeError):
        return False


# ---------------- persistent login (survives page reload) ----------------
@st.cache_resource
def ensure_sessions_table():
    exe("""CREATE TABLE IF NOT EXISTS sessions (
           token_hash CHAR(64) PRIMARY KEY, user_id INT NOT NULL, expires_at DATETIME NOT NULL,
           FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE)""")
    return True


def _th(token):
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(user):
    ensure_sessions_table()
    token = secrets.token_urlsafe(32)
    exe("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s,%s,DATE_ADD(NOW(), INTERVAL %s DAY))",
        (_th(token), user["user_id"], SESSION_DAYS))
    cookies.set(COOKIE, token, max_age=SESSION_DAYS * 86400)
    time.sleep(0.6)  # cookie browser mein likhne ka waqt


def restore_session():
    token = cookies.get(COOKIE)
    if not token:
        return
    try:
        ensure_sessions_table()
        r = qry("""SELECT u.user_id, u.clinic_name, u.username, u.email FROM sessions s
                   JOIN users u ON u.user_id=s.user_id
                   WHERE s.token_hash=%s AND s.expires_at > NOW()""", (_th(token),))
    except Error:
        return
    if r:
        st.session_state.user = r[0]


def end_session():
    token = st.context.cookies.get(COOKIE)
    if token:
        try:
            exe("DELETE FROM sessions WHERE token_hash=%s", (_th(token),))
        except Error:
            pass
    if cookies.get(COOKIE):
        cookies.remove(COOKIE)
    time.sleep(0.6)


def do_signup(clinic, username, email, pw, pw2):
    email = email.strip().lower()
    if not all([clinic.strip(), username.strip(), email, pw]):
        return "All fields are required."
    if pw != pw2:
        return "Passwords do not match."
    if len(pw) < 8:
        return "Password must contain at least 8 characters."
    if qry("SELECT user_id FROM users WHERE username=%s OR email=%s", (username.strip(), email)):
        return "Username or email already registered."
    exe("INSERT INTO users (clinic_name, username, email, password_hash) VALUES (%s,%s,%s,%s)",
        (clinic.strip(), username.strip(), email, hash_password(pw)))
    return None


def do_login(username, pw):
    r = qry("SELECT user_id, clinic_name, username, email, password_hash FROM users WHERE username=%s",
            (username.strip(),))
    if not r or not verify_password(pw, r[0]["password_hash"]):
        return None
    return {k: r[0][k] for k in ("user_id", "clinic_name", "username", "email")}


def auth_page():
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        st.markdown("## ➕ MediCare")
        st.caption("Multi-clinic management system. Private data for every clinic.")
        t1, t2 = st.tabs(["Login", "Create account"])
        with t1, st.form("login"):
            u = st.text_input("Username"); p = st.text_input("Password", type="password")
            if st.form_submit_button("Sign In", type="primary", use_container_width=True):
                try:
                    user = do_login(u, p)
                except Error as e:
                    st.error(f"Database error: {e}"); return
                if user:
                    start_session(user); st.session_state.user = user; st.rerun()
                st.error("Invalid username or password.")
        with t2, st.form("signup"):
            c = st.text_input("Clinic Name"); u = st.text_input("Username")
            e = st.text_input("Email"); p = st.text_input("Password", type="password", placeholder="At least 8 characters")
            p2 = st.text_input("Confirm Password", type="password")
            if st.form_submit_button("Create Account", type="primary", use_container_width=True):
                try:
                    err = do_signup(c, u, e, p, p2)
                except Error as ex:
                    err = f"Database error: {ex}"
                st.error(err) if err else st.success("Account created. Ab Login tab se sign in karein.")


# ---------------- data ----------------
def get_doctors(uid):
    return qry("""SELECT d.doctor_id, d.name, d.phone, d.gender, d.specialization, d.fees,
                  COUNT(p.patient_id) AS patients
                  FROM doctors d LEFT JOIN patients p
                  ON p.doctor_id=d.doctor_id AND p.user_id=d.user_id
                  WHERE d.user_id=%s GROUP BY d.doctor_id ORDER BY d.doctor_id""", (uid,))


def get_patients(uid, term=""):
    like = f"%{term.strip()}%"
    return qry("""SELECT p.patient_id, p.name, p.phone, p.age, p.concern,
                  d.name AS doctor, p.fees, p.regtimestamp AS registered
                  FROM patients p JOIN doctors d ON p.doctor_id=d.doctor_id AND p.user_id=d.user_id
                  WHERE p.user_id=%s AND (%s='' OR p.patient_id LIKE %s OR p.name LIKE %s
                  OR p.phone LIKE %s OR d.name LIKE %s OR p.concern LIKE %s)
                  ORDER BY p.regtimestamp DESC, p.patient_id DESC""",
               (uid, term.strip(), like, like, like, like, like))


def table(rows, key):
    if not rows:
        st.info("No records found."); return None
    df = pd.DataFrame(rows)
    for c in ("fees",):
        if c in df: df[c] = df[c].astype(float)
    ev = st.dataframe(df, hide_index=True, use_container_width=True, key=key,
                      on_select="rerun", selection_mode="single-row")
    sel = ev.selection.rows
    return rows[sel[0]] if sel else None


# ---------------- dialogs ----------------
@st.dialog("Add Doctor")
def add_doctor_dlg(uid):
    with st.form("ad"):
        name = st.text_input("Doctor Name"); phone = st.text_input("Phone Number")
        gender = st.selectbox("Gender", ["Male", "Female", "Other"])
        spec = st.text_input("Specialization"); fees = st.number_input("Doctor Fees", min_value=0.0, step=100.0)
        if st.form_submit_button("Save", type="primary"):
            name, phone, spec = name.strip(), phone.strip(), spec.strip().upper()
            if not name or not spec:
                st.error("Name and specialization are required."); return
            try:
                if qry("SELECT doctor_id FROM doctors WHERE user_id=%s AND phone=%s AND name=%s", (uid, phone, name)):
                    st.error("This doctor already exists in your clinic."); return
                exe("INSERT INTO doctors (user_id,name,phone,gender,specialization,fees) VALUES (%s,%s,%s,%s,%s,%s)",
                    (uid, name, phone, gender, spec, fees))
                st.rerun()
            except Error as e:
                st.error(f"Database error: {e}")


@st.dialog("Edit Doctor")
def edit_doctor_dlg(uid, d):
    with st.form("ed"):
        name = st.text_input("Doctor Name", d["name"]); phone = st.text_input("Phone Number", d["phone"] or "")
        genders = ["Male", "Female", "Other"]
        gender = st.selectbox("Gender", genders, index=genders.index(d["gender"]) if d["gender"] in genders else 0)
        spec = st.text_input("Specialization", d["specialization"])
        fees = st.number_input("Doctor Fees", min_value=0.0, value=float(d["fees"]), step=100.0)
        if st.form_submit_button("Update", type="primary"):
            try:
                exe("UPDATE doctors SET name=%s,phone=%s,gender=%s,specialization=%s,fees=%s WHERE doctor_id=%s AND user_id=%s",
                    (name.strip(), phone.strip(), gender, spec.strip().upper(), fees, d["doctor_id"], uid))
                st.rerun()
            except Error as e:
                st.error(f"Database error: {e}")


@st.dialog("Delete Doctor")
def delete_doctor_dlg(uid, d):
    st.warning(f"Delete **{d['name']}**?")
    if st.button("Yes, delete", type="primary"):
        try:
            exe("DELETE FROM doctors WHERE doctor_id=%s AND user_id=%s", (d["doctor_id"], uid)); st.rerun()
        except Error:
            st.error("Is doctor ke patients maujood hain, pehle unhein delete karein.")


@st.dialog("Add Patient")
def add_patient_dlg(uid):
    docs = get_doctors(uid)
    if not docs:
        st.warning("Add the doctor first."); return
    with st.form("ap"):
        name = st.text_input("Patient Name"); phone = st.text_input("Phone Number")
        age = st.number_input("Patient Age", min_value=0, max_value=120, step=1)
        doc = st.selectbox("Doctor", docs, format_func=lambda d: f"{d['name']} ({d['specialization']})")
        concern = st.text_input("Patient Concern", help="Doctor ki specialization se match honi chahiye")
        if st.form_submit_button("Register", type="primary"):
            concern = concern.strip().upper()
            if not name.strip():
                st.error("Patient name is required."); return
            if concern != doc["specialization"].upper():
                st.error(f"Doctor specialization does not match patient concern. ({doc['specialization']})"); return
            try:
                exe("INSERT INTO patients (user_id,name,phone,age,concern,doctor_id,fees) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (uid, name.strip(), phone.strip(), int(age), concern, doc["doctor_id"], doc["fees"]))
                st.rerun()
            except Error as e:
                st.error(f"Database error: {e}")


@st.dialog("Edit Patient")
def edit_patient_dlg(uid, p):
    with st.form("ep"):
        name = st.text_input("Patient Name", p["name"]); phone = st.text_input("Phone Number", p["phone"] or "")
        age = st.number_input("Patient Age", min_value=0, max_value=120, value=int(p["age"] or 0))
        if st.form_submit_button("Update", type="primary"):
            try:
                exe("UPDATE patients SET name=%s,phone=%s,age=%s WHERE patient_id=%s AND user_id=%s",
                    (name.strip(), phone.strip(), int(age), p["patient_id"], uid))
                st.rerun()
            except Error as e:
                st.error(f"Database error: {e}")


@st.dialog("Delete Patient")
def delete_patient_dlg(uid, p):
    st.warning(f"Delete patient **{p['name']}** (ID {p['patient_id']})?")
    if st.button("Yes, delete", type="primary"):
        try:
            exe("DELETE FROM patients WHERE patient_id=%s AND user_id=%s", (p["patient_id"], uid)); st.rerun()
        except Error as e:
            st.error(f"Database error: {e}")


# ---------------- pages ----------------
def page_dashboard(uid):
    st.title("Dashboard")
    docs, pats = get_doctors(uid), get_patients(uid)
    c1, c2, c3 = st.columns(3)
    c1.metric("Doctors", len(docs)); c2.metric("Patients", len(pats))
    c3.metric("Total Fees", f"Rs {sum(float(p['fees']) for p in pats):,.0f}")
    st.subheader("Recent patients")
    if pats:
        st.dataframe(pd.DataFrame(pats[:8]), hide_index=True, use_container_width=True)
    else:
        st.info("No patient records yet.")


def page_patients(uid):
    st.title("Patient Records")
    term = st.text_input("Search", placeholder="Search by ID, name, phone, doctor or concern...", label_visibility="collapsed")
    rows = get_patients(uid, term)
    b = st.columns([1, 1, 1, 1, 4])
    sel = table(rows, "pt")
    if b[0].button("➕ Add Patient", type="primary"): add_patient_dlg(uid)
    if b[1].button("Edit", disabled=sel is None): edit_patient_dlg(uid, sel)
    if b[2].button("Delete", disabled=sel is None): delete_patient_dlg(uid, sel)
    if rows:
        b[3].download_button("Export CSV", pd.DataFrame(rows).to_csv(index=False).encode(),
                             f"patients_{datetime.now():%Y%m%d}.csv", "text/csv")
    st.caption(f"{len(rows)} patient record(s)  |  Edit/Delete ke liye table mein row select karein")


def page_doctors(uid):
    st.title("Doctors")
    st.caption("Doctors of your clinic")
    b = st.columns([1, 1, 1, 5])
    sel = table(get_doctors(uid), "dt")
    if b[0].button("➕ Add Doctor", type="primary"): add_doctor_dlg(uid)
    if b[1].button("Edit", disabled=sel is None): edit_doctor_dlg(uid, sel)
    if b[2].button("Delete", disabled=sel is None): delete_doctor_dlg(uid, sel)


def page_reports(uid):
    st.title("Reports")
    docs, pats = get_doctors(uid), get_patients(uid)
    if not pats:
        st.info("Reports ke liye patient records chahiye."); return
    df = pd.DataFrame(pats); df["fees"] = df["fees"].astype(float)
    a, b = st.columns(2)
    a.subheader("Patients per doctor"); a.bar_chart(df.groupby("doctor").size())
    b.subheader("Revenue per doctor (Rs)"); b.bar_chart(df.groupby("doctor")["fees"].sum())
    st.subheader("Patients by concern"); st.bar_chart(df.groupby("concern").size())


def page_account(user):
    st.title("My Account")
    st.write(f"**Clinic:** {user['clinic_name']}  \n**Username:** {user['username']}  \n**Email:** {user['email']}")
    st.subheader("Change password")
    with st.form("cp"):
        old = st.text_input("Current password", type="password")
        new = st.text_input("New password", type="password"); new2 = st.text_input("Confirm new password", type="password")
        if st.form_submit_button("Update", type="primary"):
            r = qry("SELECT password_hash FROM users WHERE user_id=%s", (user["user_id"],))
            if not r or not verify_password(old, r[0]["password_hash"]): st.error("Current password is incorrect.")
            elif new != new2 or len(new) < 8: st.error("Passwords must match and be at least 8 characters.")
            else:
                exe("UPDATE users SET password_hash=%s WHERE user_id=%s", (hash_password(new), user["user_id"]))
                st.success("Password updated.")


# ---------------- router ----------------
if "user" not in st.session_state:
    restore_session()
if "user" not in st.session_state and "cookie_checked" not in st.session_state:
    # reload ke baad pehli run mein browser ne cookie abhi nahi bheji hoti
    st.session_state.cookie_checked = True
    with st.spinner("Loading..."):
        time.sleep(1.5)
if "user" not in st.session_state:
    auth_page(); st.stop()

user = st.session_state.user
PAGES = {"Dashboard": "🏠", "Patients": "👥", "Doctors": "🩺", "Reports": "📈", "My Account": "👤"}
if "page" not in st.session_state:
    st.session_state.page = "Dashboard"

with st.sidebar:
    st.markdown("## ➕ MediCare"); st.caption(f"{user['clinic_name']} · {user['username']}")
    for name, icon in PAGES.items():
        active = st.session_state.page == name
        if st.button(f"{icon}  {name}", key=f"nav_{name}", use_container_width=True,
                     type="primary" if active else "secondary"):
            st.session_state.page = name; st.rerun()
    st.markdown("<br>", unsafe_allow_html=True)
    if st.button("Logout", key="logout", use_container_width=True):
        end_session(); del st.session_state["user"]; st.rerun()

page = st.session_state.page

try:
    {"Dashboard": lambda: page_dashboard(user["user_id"]), "Patients": lambda: page_patients(user["user_id"]),
     "Doctors": lambda: page_doctors(user["user_id"]), "Reports": lambda: page_reports(user["user_id"]),
     "My Account": lambda: page_account(user)}[page]()
except Error as e:
    st.error(f"Database connection error: {e}")
