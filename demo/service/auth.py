from fastapi import Header, HTTPException

# Demo-only identities. A real service would verify a signed session instead.
USERS_BY_TOKEN = {
    "demo-teacher": ("ms-wang", "teacher"),
    "demo-student": ("xiao-li", "student"),
}


def current_user(x_demo_user: str = Header(...)) -> tuple[str, str]:
    user = USERS_BY_TOKEN.get(x_demo_user)
    if user is None:
        raise HTTPException(status_code=401, detail="unknown user")
    return user


def require_role(user: tuple[str, str], role: str) -> None:
    if user[1] != role:
        raise HTTPException(status_code=403, detail=f"{role}s only")
