from functools import wraps

import jwt
from flask import Flask, g, request, session
from flask_restful import Api, Resource
from werkzeug.security import check_password_hash

from models import Bill, Project, db

app = Flask(__name__)
api = Api(app)


def need_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        project = Project.query.get(request.authorization.username)
        kwargs.pop("project_id")
        return f(*args, project=project, **kwargs)

    return wrapper


class BillHandler(Resource):
    method_decorators = [need_auth]

    def delete(self, project, bill_id):
        Bill.query.delete(project, bill_id)
        return "OK"


class LooseBillHandler(Resource):
    method_decorators = [need_auth]

    def delete(self, project, bill_id):
        Bill.query.filter_by(id=bill_id).delete()
        return "OK"


api.add_resource(BillHandler, "/api/projects/<project_id>/bills/<int:bill_id>")
api.add_resource(LooseBillHandler, "/api/projects/<project_id>/loose/<int:bill_id>")


@app.route("/<project_id>/delete/<int:bill_id>", methods=["POST"])
def delete_bill(bill_id):
    bill = Bill.query.get(g.project, bill_id)
    db.session.delete(bill)
    return "OK"


@app.route("/admin", methods=["GET", "POST"])
def admin():
    if check_password_hash(app.config["ADMIN_PASSWORD"], request.form["password"]):
        session["is_admin"] = True
    return "OK"


def issuer(token):
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims.get("iss")


def subject(token):
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["sub"]
