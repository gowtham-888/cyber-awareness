"""Read content shipped with the project and replace JSON files atomically."""
import json
import os
import tempfile
from pathlib import Path

CONTENT_DIR = Path(__file__).resolve().parent.parent / "content"

def load_content(filename):
    with (CONTENT_DIR / filename).open(encoding="utf-8") as stream:
        return json.load(stream)

def save_content(filename, value):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=CONTENT_DIR, delete=False) as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        temp_path = stream.name
    os.replace(temp_path, CONTENT_DIR / filename)
