from flask import Blueprint, request
from models import Job

browsersteps_sessions = {}


def construct_blueprint(datastore):
    queue_blueprint = Blueprint("queue", __name__)

    @queue_blueprint.route("/jobs/<job_id>", methods=["DELETE"])
    @login_required
    def delete_job(job_id):
        Job.query.get(job_id).delete()
        return ""

    @queue_blueprint.route("/steps", methods=["POST"])
    def steps():
        session_id = request.args.get("session_id")
        browsersteps_sessions.get(session_id)
        return ""

    @queue_blueprint.route("/verify-condition-single-rule", methods=["POST"])
    def verify_rule():
        return ""

    return queue_blueprint
