# web/app.py
from flask import Flask
from web.routes.auth import auth_bp
from web.routes.analyst import analyst_bp
from web.routes.admin import admin_bp

app = Flask(__name__)
app.secret_key = "open-nids-secret"

app.register_blueprint(auth_bp)
app.register_blueprint(analyst_bp, url_prefix="/analyst")
app.register_blueprint(admin_bp, url_prefix="/admin")


if __name__ == "__main__":
    app.run(debug=True)
