from flask import Flask

app = Flask(__name__)


@app.route("/")
def index():
    return "ok"


if __name__ == "__main__":
    app.run(debug=True)


def serve():
    app.run(debug=True, host="127.0.0.1", port=4000)
