from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField # Added PasswordField
from wtforms.validators import DataRequired, Email, Length, Regexp

class IdentityForm(FlaskForm):
    fname = StringField('First Name', validators=[
        DataRequired(), 
        Length(min=2, max=20),
        Regexp('^[A-Za-z]+$', message="First name must contain only letters")
    ])
    
    lname = StringField('Last Name', validators=[
        DataRequired(), 
        Length(min=2, max=20),
        Regexp('^[A-Za-z]+$', message="Last name must contain only letters")
    ])
    
    email = StringField('Email', validators=[DataRequired(), Email()])
    
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    
    submit = SubmitField('Submit Record')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')