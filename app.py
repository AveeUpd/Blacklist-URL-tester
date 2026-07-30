from flask import Flask, render_template, request, jsonify

from url_validator import validate_url
from blacklist_checker import check_url
from blacklist_checker.checker import _get_blacklist

app = Flask(__name__)


def check_url_safety(url):
    validation = validate_url(url)

    if not validation["valid_structure"]:
        return {
            "verdict": "Suspicious",
            "reasons": validation["flags"]
        }

    blacklist_result = check_url(url)

    if "error" in blacklist_result:
        return {
            "verdict": "Error",
            "reasons": [blacklist_result["error"]]
        }

    if blacklist_result["blacklisted"]:
        return {
            "verdict": "Dangerous",
            "reasons": [
                f"Matched blacklist entry '{blacklist_result['matched_domain']}'",
                f"Source: {blacklist_result['source']}"
            ]
        }

    return {
        "verdict": "Safe",
        "reasons": ["No structural red flags found", blacklist_result["reason"]]
    }


@app.route("/")
def home():
    """Serves the HTML form page."""
    return render_template("index.html")


@app.route("/api/status")
def status():
    """
    Reports how many blacklist domains are currently loaded, so the
    page can show that the module is wired up correctly even before
    the user checks a URL.
    """
    blacklist, load_error = _get_blacklist()
    if load_error is not None:
        return jsonify({"loaded": False, "error": load_error}), 200
    return jsonify({"loaded": True, "entry_count": len(blacklist or {})}), 200


@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(silent=True)

    if not data or "url" not in data or not data["url"].strip():
        return jsonify({
            "verdict": "Error",
            "reasons": ["No URL provided"]
        }), 400

    url = data["url"].strip()
    result = check_url_safety(url)
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)