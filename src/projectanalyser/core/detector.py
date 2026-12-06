"""Project type and framework detection."""

from pathlib import Path

PROJECT_SIGNATURES = {
    "Django": ["manage.py"],
    "Next.js": ["next.config.js", "next.config.ts", "next.config.mjs"],
    "React": ["vite.config.js", "vite.config.ts"],
    "Laravel": ["artisan"],
    "Flask": ["app.py"],
    "FastAPI": ["main.py"],
    "Spring Boot": ["pom.xml", "build.gradle"],
    "Node.js": ["package.json"],
}


def detect_project_type(project_path: Path) -> list[str]:
    """Detect project frameworks using known file signatures."""
    detected = []

    for framework, signatures in PROJECT_SIGNATURES.items():
        if any((project_path / name).is_file() for name in signatures):
            detected.append(framework)

    return detected or ["Unknown"]