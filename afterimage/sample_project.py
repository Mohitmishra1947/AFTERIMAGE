"""Builds a realistic multi-file Flask sample project ZIP (with Git history) for immediate exploration."""

from __future__ import annotations

import os
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from afterimage.analyzer import analyze_zip_paths


def _git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "Maya Lin")
    env.setdefault("GIT_AUTHOR_EMAIL", "maya@taskflow.local")
    env.setdefault("GIT_COMMITTER_NAME", "Maya Lin")
    env.setdefault("GIT_COMMITTER_EMAIL", "maya@taskflow.local")
    subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )


def build_sample_flask_zip(target_zip: Path) -> Path:
    """Create a realistic Flask project ZIP with 3 Git commits."""
    with tempfile.TemporaryDirectory(prefix="afterimage_sample_") as tmpdir:
        repo = Path(tmpdir) / "taskflow-flask"
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "routes").mkdir()
        (repo / "services").mkdir()
        (repo / "static").mkdir()

        # Commit 1: Base project structure
        (repo / "requirements.txt").write_text(
            "Flask==3.1.0\n"
            "SQLAlchemy==2.0.36\n"
            "Werkzeug==3.1.3\n"
            "python-dotenv>=1.0.0\n",
            encoding="utf-8",
        )
        (repo / ".env.example").write_text(
            "DATABASE_URL=sqlite:///taskflow.db\n"
            "APP_ENV=development\n",
            encoding="utf-8",
        )
        (repo / "database.py").write_text(
            '"""Database connection and query helpers."""\n\n'
            "import os\n"
            "import sqlite3\n\n"
            "DB_PATH = os.getenv('DATABASE_URL', 'taskflow.db')\n\n\n"
            "def get_connection():\n"
            "    return sqlite3.connect(DB_PATH)\n\n\n"
            "def fetch_rows(table_name, limit=50):\n"
            "    conn = get_connection()\n"
            "    cur = conn.execute(f'SELECT * FROM {table_name} LIMIT ?', (limit,))\n"
            "    return cur.fetchall()\n",
            encoding="utf-8",
        )
        (repo / "models.py").write_text(
            '"""Domain models for TaskFlow."""\n\n'
            "from database import fetch_rows\n\n\n"
            "class Task:\n"
            "    def __init__(self, task_id, title, status='open'):\n"
            "        self.task_id = task_id\n"
            "        self.title = title\n"
            "        self.status = status\n\n\n"
            "def list_tasks(limit=25):\n"
            "    return fetch_rows('tasks', limit)\n\n\n"
            "def list_projects(limit=20):\n"
            "    return fetch_rows('projects', limit)\n",
            encoding="utf-8",
        )
        (repo / "routes" / "__init__.py").write_text('"""Route blueprints."""\n', encoding="utf-8")
        (repo / "routes" / "tasks.py").write_text(
            '"""Task HTTP endpoints."""\n\n'
            "import os\n"
            "from flask import Blueprint, jsonify\n"
            "from models import Task, list_tasks\n\n"
            "tasks_bp = Blueprint('tasks', __name__)\n\n\n"
            "@tasks_bp.route('/api/tasks', methods=['GET'])\n"
            "def get_tasks():\n"
            "    rows = list_tasks(25)\n"
            "    return jsonify({'tasks': rows})\n\n\n"
            "@tasks_bp.route('/api/tasks/<int:task_id>', methods=['GET'])\n"
            "def get_task_detail(task_id):\n"
            "    secret = os.environ['WEBHOOK_SECRET']\n"
            "    task = Task(task_id, 'Review audit')\n"
            "    return jsonify({'id': task.task_id, 'configured': bool(secret)})\n",
            encoding="utf-8",
        )
        (repo / "routes" / "projects.py").write_text(
            '"""Project HTTP endpoints."""\n\n'
            "from flask import Blueprint, jsonify\n"
            "from models import list_projects\n\n"
            "projects_bp = Blueprint('projects', __name__)\n\n\n"
            "@projects_bp.route('/api/projects', methods=['GET'])\n"
            "def get_projects():\n"
            "    rows = list_projects(20)\n"
            "    return jsonify({'projects': rows})\n",
            encoding="utf-8",
        )
        (repo / "routes" / "health.py").write_text(
            '"""Healthcheck endpoint."""\n\n'
            "from flask import Blueprint, jsonify\n"
            "from database import get_connection\n\n"
            "health_bp = Blueprint('health', __name__)\n\n\n"
            "@health_bp.route('/health', methods=['GET'])\n"
            "def healthcheck():\n"
            "    conn = get_connection()\n"
            "    return jsonify({'status': 'ok', 'db': bool(conn)})\n",
            encoding="utf-8",
        )
        (repo / "services" / "webhook.py").write_text(
            '"""Outbound webhook dispatcher."""\n\n'
            "import os\n"
            "import requests\n\n\n"
            "def dispatch_event(event_name, payload):\n"
            "    target = os.getenv('WEBHOOK_URL', 'https://example.invalid/hook')\n"
            "    return {'event': event_name, 'target': target, 'client': requests.__name__}\n",
            encoding="utf-8",
        )
        (repo / "app.py").write_text(
            '"""Flask entrypoint."""\n\n'
            "from flask import Flask\n"
            "import database\n"
            "from routes.tasks import tasks_bp\n"
            "from routes.projects import projects_bp\n"
            "from routes.health import health_bp\n"
            "from services.webhook import dispatch_event\n\n"
            "app = Flask(__name__)\n"
            "app.register_blueprint(tasks_bp)\n"
            "app.register_blueprint(projects_bp)\n"
            "app.register_blueprint(health_bp)\n\n\n"
            "@app.route('/', methods=['GET'])\n"
            "def index():\n"
            "    conn = database.get_connection()\n"
            "    dispatch_event('boot', {'db': bool(conn)})\n"
            "    return {'service': 'taskflow-flask'}\n",
            encoding="utf-8",
        )
        (repo / "static" / "dashboard.js").write_text(
            "// Lightweight client polling dashboard\n"
            "export async function loadTasks() {\n"
            "  const res = await fetch('/api/tasks');\n"
            "  return res.json();\n"
            "}\n",
            encoding="utf-8",
        )

        _git(repo, "init")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "feat: bootstrap TaskFlow Flask service")

        # Commit 2: Add webhook call in tasks route (with subtle arity mismatch for Contract Lens)
        (repo / "routes" / "tasks.py").write_text(
            '"""Task HTTP endpoints."""\n\n'
            "import os\n"
            "from flask import Blueprint, jsonify\n"
            "from models import Task, list_tasks\n"
            "from services.webhook import dispatch_event\n\n"
            "tasks_bp = Blueprint('tasks', __name__)\n\n\n"
            "@tasks_bp.route('/api/tasks', methods=['GET'])\n"
            "def get_tasks():\n"
            "    rows = list_tasks(25)\n"
            "    dispatch_event('tasks.listed')\n"
            "    return jsonify({'tasks': rows})\n\n\n"
            "@tasks_bp.route('/api/tasks/<int:task_id>', methods=['GET'])\n"
            "def get_task_detail(task_id):\n"
            "    secret = os.environ['WEBHOOK_SECRET']\n"
            "    task = Task(task_id, 'Review audit')\n"
            "    return jsonify({'id': task.task_id, 'configured': bool(secret)})\n",
            encoding="utf-8",
        )
        _git(repo, "add", "routes/tasks.py")
        _git(repo, "commit", "-m", "feat(tasks): emit webhook notification on task listing")

        # Commit 3: Modify shared database.fetch_rows function
        (repo / "database.py").write_text(
            '"""Database connection and query helpers."""\n\n'
            "import os\n"
            "import sqlite3\n\n"
            "DB_PATH = os.getenv('DATABASE_URL', 'taskflow.db')\n\n\n"
            "def get_connection():\n"
            "    conn = sqlite3.connect(DB_PATH)\n"
            "    conn.row_factory = sqlite3.Row\n"
            "    return conn\n\n\n"
            "def fetch_rows(table_name, limit=50, order_by='id DESC'):\n"
            "    conn = get_connection()\n"
            "    cur = conn.execute(f'SELECT * FROM {table_name} ORDER BY {order_by} LIMIT ?', (limit,))\n"
            "    return [dict(r) for r in cur.fetchall()]\n",
            encoding="utf-8",
        )
        _git(repo, "add", "database.py")
        _git(repo, "commit", "-m", "refactor(db): switch fetch_rows to dict rows with ordering")

        target_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(repo.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(repo.parent)
                    zf.write(p, arcname=str(rel).replace("\\", "/"))

    return target_zip


def generate_sample_scan() -> dict[str, Any]:
    """Build and analyze the sample Flask project ZIP."""
    with tempfile.TemporaryDirectory(prefix="afterimage_sample_zip_") as tmpdir:
        zip_path = Path(tmpdir) / "taskflow-flask.zip"
        build_sample_flask_zip(zip_path)
        return analyze_zip_paths(zip_path, project_name_hint="taskflow-flask", source_mode="sample")
