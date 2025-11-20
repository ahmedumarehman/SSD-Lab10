from flask import Flask, render_template, request, redirect, url_for, session
from flask_bcrypt import Bcrypt
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length
from sqlalchemy import create_engine, text
import re

# ================================
# APP 
# ================================
app = Flask(__name__)

app.config['SECRET_KEY'] = 'very-strong-random-secret'
app.config['SESSION_COOKIE_SECURE'] = False   # set True in production (HTTPS)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)

# SQLite database (echo=True shows SQL in terminal for debugging)
engine = create_engine('sqlite:///users.db', echo=True)

# Create table at startup (so it's always available)
with engine.begin() as conn:
    conn.execute(
        text("""CREATE TABLE IF NOT EXISTS users (
                    email TEXT PRIMARY KEY,
                    password TEXT
                )""")
    )

# ================================
# SIMPLE INPUT SANITIZER
# ================================
def sanitize(text):
    """Remove HTML tags and suspicious SQL characters"""
    text = re.sub(r'<.*?>', '', text)
    for bad in [';', '--', '/*', '*/']:
        text = text.replace(bad, '')
    return text


# ================================
# FORMS
# ================================
class RegisterForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    submit = SubmitField('Register')


class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    submit = SubmitField('Login')


# ================================
# ROUTES
# ================================
@app.route('/')
def home():
    return render_template('home.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        email = sanitize(form.email.data)
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode('utf-8')

        # Parameterized INSERT using engine.begin() (auto commit)
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (email, password) VALUES (:email, :pw)"),
                {"email": email, "pw": hashed_pw}
            )

        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    message = None

    if request.method == 'POST':
        if form.validate_on_submit():
            email = sanitize(form.email.data)
            password = form.password.data

            # Parameterized SELECT (safe from SQL injection)
            with engine.connect() as conn:
                row = conn.execute(
                    text("SELECT password FROM users WHERE email = :email"),
                    {"email": email}
                ).fetchone()

            if row and bcrypt.check_password_hash(row[0], password):
                session['user'] = email
                return redirect(url_for('dashboard'))
            else:
                message = "Invalid credentials ❌"
        else:
            # Handles cases like bad email format or empty fields
            message = "Invalid input. Please enter a valid email and password."

    return render_template('login.html', form=form, message=message)



@app.route('/dashboard')
def dashboard():
    if 'user' in session:
        return render_template('dashboard.html')
    return redirect(url_for('login'))


@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('home'))


# ================================
# ERROR HANDLERS
# ================================
@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(e):
    return render_template('500.html'), 500


# ================================
# MAIN
# ================================
if __name__ == '__main__':
    app.run(debug=True)
