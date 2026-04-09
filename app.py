from flask import Flask, render_template, request, redirect, session, flash, url_for, abort
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_bcrypt import Bcrypt
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
from functools import wraps
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from forms import IdentityForm, LoginForm 
from flask_login import LoginManager, UserMixin, login_user, logout_user, current_user


app = Flask(__name__)

load_dotenv()

app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'your_super_secret_safe_key_123') 
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///cybervault.db')
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config.update(
    SESSION_COOKIE_HTTPONLY=True, 
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False    
)

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)  
csrf = CSRFProtect(app)

Talisman(app, content_security_policy=None, force_https=False)

limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

login_manager = LoginManager(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return FirstApp.query.get(int(user_id))

class FirstApp(db.Model, UserMixin):
    sno = db.Column(db.Integer, primary_key=True, autoincrement=True)
    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(200), nullable=False)
    password = db.Column(db.String(100), nullable=True) 
    is_admin = db.Column(db.Boolean, default=False) 

    def get_id(self):
        return str(self.sno)

    def __repr__(self):
        return f"{self.sno} - {self.fname}"

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403) 
        return f(*args, **kwargs)
    return decorated_function

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/upload', methods=['POST'])
def upload_file():
    file = request.files['file']
    if file and allowed_file(file.filename):

        filename = secure_filename(file.filename)
        if not os.path.exists(app.config.get('UPLOAD_FOLDER', 'uploads')):
            os.makedirs(app.config.get('UPLOAD_FOLDER', 'uploads'))
        file.save(os.path.join(app.config.get('UPLOAD_FOLDER', 'uploads'), filename))
        return "File uploaded successfully!"
    return "Invalid file!", 400

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute") 
def login():
    form = LoginForm()
    if form.validate_on_submit():

        user = FirstApp.query.filter_by(email=form.email.data).first()
        
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            login_user(user) 
            session['user_id'] = user.sno
            session['user_name'] = user.fname
            return redirect(url_for('hello_world'))
        else:

            flash('Login Unsuccessful. Please check email and password', 'danger')
            
    return render_template('login.html', form=form)

@app.route('/logout')
def logout():
    logout_user() 
    session.clear()
    return redirect(url_for('login'))

@app.route('/', methods=['GET', 'POST'])
def hello_world():

    form = IdentityForm()
    if form.validate_on_submit():
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        new_record = FirstApp(
            fname=form.fname.data, 
            lname=form.lname.data, 
            email=form.email.data,
            password=hashed_pw 
        )
        db.session.add(new_record)
        db.session.commit()
        return redirect('/')

    allpeople = FirstApp.query.all()
    return render_template('index.html', allpeople=allpeople, form=form)

@app.route('/update/<int:sno>', methods=['GET', 'POST'])
def update(sno):
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
        
    if current_user.sno != sno and not current_user.is_admin:
        abort(403)

    record = FirstApp.query.filter_by(sno=sno).first()
    if request.method == 'POST':
        record.fname = request.form.get('fname')
        record.lname = request.form.get('lname')
        record.email = request.form.get('email')
        
        new_password = request.form.get('password')
        if new_password and len(new_password) >= 8: 
            record.password = bcrypt.generate_password_hash(new_password).decode('utf-8')
        
        db.session.commit()
        return redirect('/')

    return render_template('update.html', allpeople=record)

@app.route('/admin/delete_user/<int:id>')
@admin_required
def delete_user(id):

    user_to_delete = FirstApp.query.get(id)
    if user_to_delete:
        db.session.delete(user_to_delete)
        db.session.commit()
    return redirect("/")

@app.route('/delete/<int:sno>')
@admin_required 
def delete(sno):
    record_to_delete = FirstApp.query.filter_by(sno=sno).first()
    if record_to_delete:
        db.session.delete(record_to_delete)
        db.session.commit()
    return redirect("/")

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html'), 500

if __name__ == "__main__":
    with app.app_context():
        db.create_all() 
    app.run(debug=False)