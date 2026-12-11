from functools import wraps
from flask import Flask, g, request, abort
from models import Note, load_member

app = Flask(__name__)


def need_membership(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization")
        if not token:
            abort(401)
        g.mbr = load_member(token)
        return f(*args, **kwargs)
    return wrapper


@app.route("/notes/<int:note_id>")
@need_membership
def get_note(note_id):
    return Note.query.filter_by(id=note_id, owner_id=g.mbr.id).first().to_dict()


@app.route("/loose/<int:note_id>")
@need_membership
def get_loose(note_id):
    return Note.query.get(note_id).to_dict()
