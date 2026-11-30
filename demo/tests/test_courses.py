import pytest
from fastapi.testclient import TestClient

from demo.service import auth
from demo.service.main import app

# Only exists inside these tests: patched into the user table per test.
TEST_TEACHER_TOKEN = "test-teacher-7c1e"
TEST_STUDENT_TOKEN = "test-student-41b9"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(auth.USERS_BY_TOKEN, TEST_TEACHER_TOKEN, ("test-teacher", "teacher"))
    monkeypatch.setitem(auth.USERS_BY_TOKEN, TEST_STUDENT_TOKEN, ("test-student", "student"))
    return TestClient(app)


def test_teacher_can_create_a_course(client):
    r = client.post("/courses", json={"title": "Algebra", "capacity": 30},
                    headers={"X-Demo-User": TEST_TEACHER_TOKEN})
    assert r.status_code == 201


def test_student_cannot_create_a_course(client):
    r = client.post("/courses", json={"title": "Algebra", "capacity": 30},
                    headers={"X-Demo-User": TEST_STUDENT_TOKEN})
    assert r.status_code == 403
