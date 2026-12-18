import jwt

SECRET = "change-me"


def require_user(header: str) -> str:
    token = header.removeprefix("Bearer ").strip()
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    return claims["sub"]
