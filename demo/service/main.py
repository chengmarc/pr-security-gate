"""A toy course-enrollment API. It exists only so the demo pull requests have
something realistic to change; the security gate never imports or runs it."""

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import db
from .auth import current_user, require_teacher, update_profile

app = FastAPI(title="Course enrollment (demo)")
db.init()


class NewCourse(BaseModel):
    title: str
    capacity: int


@app.get("/courses")
def list_courses(q: str = ""):
    return db.find_courses(q)


@app.post("/courses", status_code=201)
def create_course(body: NewCourse, user=Depends(current_user)):
    require_teacher(user)
    return {"id": db.create_course(body.title, body.capacity)}


@app.delete("/courses/{course_id}", status_code=204)
def delete_course(course_id: int, user=Depends(current_user)):
    require_teacher(user)
    db.delete_course(course_id)


@app.post("/courses/{course_id}/enroll", status_code=204)
def enroll(course_id: int, user=Depends(current_user)):
    limit = db.capacity(course_id)
    if limit is None:
        raise HTTPException(status_code=404, detail="no such course")
    if db.enrolled_count(course_id) >= limit:
        raise HTTPException(status_code=409, detail="course is full")
    db.enroll(course_id, user[0])


@app.patch("/me")
def update_me(changes: dict, x_demo_user: str = Header(...), user=Depends(current_user)):
    name, role = update_profile(x_demo_user, changes)
    return {"name": name, "role": role}
