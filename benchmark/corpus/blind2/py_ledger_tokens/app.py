from flask import Flask, jsonify, request, abort

from auth.tokens import TokenIssuer

app = Flask(__name__)
issuer = TokenIssuer()


@app.post("/token")
def token():
    body = request.get_json(force=True)
    if body.get("client_secret") != app.config.get("CLIENT_SECRET"):
        abort(401)
    access = issuer.issue(body["client_id"], body.get("scopes", ["ledger:read"]))
    return jsonify(access_token=access, token_type="Bearer")


@app.get("/me")
def me():
    header = request.headers.get("Authorization", "")
    claims = issuer.verify(header.removeprefix("Bearer "))
    return jsonify(sub=claims["sub"], scope=claims["scope"])
