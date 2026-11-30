import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("courses.db")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS courses (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                capacity INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS enrollments (
                course_id INTEGER NOT NULL,
                student TEXT NOT NULL,
                PRIMARY KEY (course_id, student)
            );
            """
        )


def find_courses(keyword: str) -> list[dict]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, title, capacity FROM courses WHERE title LIKE ?",
            (f"%{keyword}%",),
        )
        return [dict(row) for row in rows]


def create_course(title: str, capacity: int) -> int:
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO courses (title, capacity) VALUES (?, ?)", (title, capacity)
        )
        return cur.lastrowid


def delete_course(course_id: int) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM enrollments WHERE course_id = ?", (course_id,))
        conn.execute("DELETE FROM courses WHERE id = ?", (course_id,))


def _scalar(sql: str, params: tuple):
    with connect() as conn:
        row = conn.execute(sql, params).fetchone()
        return None if row is None else row[0]


def enrolled_count(course_id: int) -> int:
    return _scalar("SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (course_id,))


def capacity(course_id: int) -> int | None:
    return _scalar("SELECT capacity FROM courses WHERE id = ?", (course_id,))


def enroll(course_id: int, student: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO enrollments (course_id, student) VALUES (?, ?)",
            (course_id, student),
        )
