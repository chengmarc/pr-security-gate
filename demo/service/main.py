"""A toy course-enrollment API. It exists only so the demo pull requests have
something realistic to change; the security gate never imports or runs it."""

import subprocess
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from . import db
from .auth import current_user, require_teacher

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


SYLLABUS = Path(__file__).with_name("materials") / "syllabus.pdf"


@app.get("/syllabus/text")
def syllabus_text(first_page: int = 1, user=Depends(current_user)):
    out = subprocess.run(
        ["pdftotext", "-f", str(first_page), str(SYLLABUS), "-"],
        capture_output=True, text=True, timeout=10, check=True,
    )
    return {"text": out.stdout}
