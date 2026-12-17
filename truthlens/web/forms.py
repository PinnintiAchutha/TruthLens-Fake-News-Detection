"""Flask-WTF forms with CSRF protection and input validation for TruthLens."""

from __future__ import annotations

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    FloatField,
    IntegerField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.validators import DataRequired, Email, EqualTo, Length, NumberRange, Optional


class LoginForm(FlaskForm):
    identifier = StringField(
        "Username or Email", validators=[DataRequired(), Length(min=2, max=160)]
    )
    password = PasswordField("Password", validators=[DataRequired()])
    remember_me = BooleanField("Keep me signed in")
    submit = SubmitField("Sign In")


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=32)])
    full_name = StringField("Full Name", validators=[Optional(), Length(max=120)])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=160)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=128)])
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[DataRequired(), EqualTo("password", message="Passwords must match.")],
    )
    submit = SubmitField("Create Account")


class VerifyTextForm(FlaskForm):
    title = StringField("Article Headline", validators=[DataRequired(), Length(min=5, max=400)])
    content = TextAreaField("Article Body Text", validators=[DataRequired(), Length(min=20)])
    source_url = StringField("Source URL (Optional)", validators=[Optional(), Length(max=2048)])
    author = StringField("Author (Optional)", validators=[Optional(), Length(max=160)])
    published_at = StringField(
        "Published Date (YYYY-MM-DD, Optional)", validators=[Optional(), Length(max=32)]
    )
    category_id = SelectField("Category", coerce=int, validators=[Optional()])
    submit = SubmitField("Run Rule-Based Verification")


class VerifyURLForm(FlaskForm):
    url = StringField("Article URL (http/https)", validators=[DataRequired(), Length(max=2048)])
    category_id = SelectField("Category", coerce=int, validators=[Optional()])
    submit = SubmitField("Fetch & Verify URL")


class FeedbackForm(FlaskForm):
    feedback_type = SelectField(
        "Feedback Type",
        choices=[
            ("accuracy_note", "Rule Signal Observation"),
            ("source_context", "Publisher Context"),
            ("false_positive", "Potential False Positive"),
            ("missed_indicator", "Missed Suspicious Indicator"),
        ],
    )
    rating = IntegerField(
        "Helpfulness Rating (1–5)", validators=[DataRequired(), NumberRange(1, 5)]
    )
    comment = TextAreaField("Notes", validators=[DataRequired(), Length(min=5, max=2000)])
    submit = SubmitField("Submit Feedback")


class TrustedDomainForm(FlaskForm):
    domain = StringField("Domain (e.g. reuters.com)", validators=[DataRequired(), Length(max=255)])
    organization_name = StringField("Organization", validators=[DataRequired(), Length(max=160)])
    trust_weight = FloatField(
        "Trust Weight (1–50)", default=25.0, validators=[DataRequired(), NumberRange(1, 50)]
    )
    category = StringField("Category", default="Mainstream News", validators=[Length(max=80)])
    submit = SubmitField("Add Trusted Domain")


class BlockedDomainForm(FlaskForm):
    domain = StringField("Domain", validators=[DataRequired(), Length(max=255)])
    reason = StringField("Reason", validators=[DataRequired(), Length(max=255)])
    severity = SelectField(
        "Severity",
        choices=[("low", "Low"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical")],
        default="high",
    )
    penalty_weight = FloatField(
        "Penalty Weight (5–60)", default=40.0, validators=[DataRequired(), NumberRange(5, 60)]
    )
    submit = SubmitField("Block Domain")


class PublisherSourceForm(FlaskForm):
    name = StringField("Publisher Name", validators=[DataRequired(), Length(max=140)])
    domain = StringField("Domain", validators=[DataRequired(), Length(max=255)])
    country = StringField("Country", default="Global", validators=[Length(max=64)])
    editorial_tier = SelectField(
        "Editorial Tier",
        choices=[
            ("established_wire", "Established Wire"),
            ("public_broadcaster", "Public Broadcaster"),
            ("peer_reviewed", "Peer-Reviewed"),
            ("official_agency", "Official Agency"),
            ("standard", "Standard Outlet"),
            ("unverified", "Unverified"),
        ],
    )
    reliability_score = FloatField(
        "Reliability Score (0–100)", default=70.0, validators=[DataRequired(), NumberRange(0, 100)]
    )
    has_editorial_policy = BooleanField("Published Editorial Policy")
    has_contact_info = BooleanField("Published Contact / Masthead Info")
    submit = SubmitField("Save Publisher")


class KeywordForm(FlaskForm):
    phrase = StringField("Keyword or Pattern", validators=[DataRequired(), Length(min=2, max=160)])
    category = SelectField(
        "Category",
        choices=[
            ("clickbait", "Clickbait"),
            ("urgency", "Artificial Urgency"),
            ("conspiracy", "Conspiracy Framing"),
            ("health_hoax", "Health Misinformation"),
            ("financial_scam", "Financial Scam"),
            ("sensationalism", "Sensationalism"),
        ],
    )
    weight = FloatField(
        "Weight (1–40)", default=12.0, validators=[DataRequired(), NumberRange(1, 40)]
    )
    is_regex = BooleanField("Treat as Regex")
    description = StringField("Description", validators=[Optional(), Length(max=255)])
    submit = SubmitField("Add Keyword")


class CategoryForm(FlaskForm):
    name = StringField("Category Name", validators=[DataRequired(), Length(min=2, max=80)])
    description = StringField("Description", validators=[Optional(), Length(max=255)])
    submit = SubmitField("Add Category")


class ProfileForm(FlaskForm):
    full_name = StringField("Full Name", validators=[DataRequired(), Length(min=2, max=120)])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=160)])
    submit = SubmitField("Update Profile")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current Password", validators=[DataRequired()])
    new_password = PasswordField(
        "New Password", validators=[DataRequired(), Length(min=8, max=128)]
    )
    confirm_password = PasswordField(
        "Confirm New Password",
        validators=[DataRequired(), EqualTo("new_password", message="Passwords must match.")],
    )
    submit = SubmitField("Change Password")
