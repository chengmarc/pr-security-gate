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


def require_teacher(user: tuple[str, str]) -> None:
    if user[1] != "teacher":
        raise HTTPException(status_code=403, detail="teachers only")


def update_profile(token: str, changes: dict) -> tuple[str, str]:
    name, role = USERS_BY_TOKEN[token]
    profile = {"name": name, "role": role}
    profile.update(changes)
    USERS_BY_TOKEN[token] = (profile["name"], profile["role"])
    return USERS_BY_TOKEN[token]
