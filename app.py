from flask import Flask, render_template

from config import Config

from database.database import initialize_database

from routes.scans import scans_bp
from routes.findings import findings_bp
from routes.dashboard import dashboard_bp
from routes.history import history_bp
from routes.reports import reports_bp
from routes.rules import rules_bp


app = Flask(__name__)
app.config.from_object(Config)


# DATABASE INITIALIZATION

initialize_database()


# BLUEPRINTS

app.register_blueprint(scans_bp)
app.register_blueprint(findings_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(history_bp)
app.register_blueprint(reports_bp)
app.register_blueprint(rules_bp)


# HOME PAGE

@app.route("/")
def home():
    return render_template("index.html")


# RUN APPLICATION

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )