from main import app
from app.config import FLASK_DEBUG


if __name__ == "__main__":
    app.run(debug=FLASK_DEBUG)
