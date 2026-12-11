from flask import Flask
from blueprints import queue

app = Flask(__name__)
app.register_blueprint(queue.construct_blueprint(None), url_prefix="/queue")
