import csv
import io
import uuid6
from dotenv import load_dotenv
from datetime import datetime, timezone
from fastapi import UploadFile
import os
from supabase import create_client, Client

load_dotenv()

url: str = os.environ.get("SUPABASE_URL")
key: str = os.environ.get("SUPABASE_KEY")
supabase: Client = create_client(url, key)


VALID_GENDERS = ["male", "female"]
CHUNK_SIZE = 1000

# All columns from the schema except id and created_at (handled automatically)
ALLOWED_FIELDS = {
    "name",
    "gender",
    "gender_probability",
    "age",
    "age_group",
    "country_id",
    "country_name",
    "country_probability",
}

# Fields that must be a specific type — used for coercion + validation
FIELD_TYPES = {
    "age": int,
    "gender_probability": float,
    "country_probability": float,
}


def validate_row(row: dict) -> tuple:
    # name is the only required field
    name = row.get("name", "").strip()
    if not name:
        return None, "missing_fields"

    validated = {}

    for field in ALLOWED_FIELDS:
        raw = row.get(field)

        # Skip fields not present in the CSV or left empty
        if raw is None or str(raw).strip() == "":
            continue

        value = str(raw).strip()

        # Coerce typed fields, skip if invalid
        if field in FIELD_TYPES:
            try:
                value = FIELD_TYPES[field](value)
            except (ValueError, TypeError):
                # Invalid age or probability — skip the whole row only if it's a critical field
                if field == "age":
                    return None, "invalid_age"
                else:
                    # Non-critical — just omit the field
                    continue

        # Validate gender if provided
        if field == "gender" and value.lower() not in VALID_GENDERS:
            continue  # Omit invalid gender rather than rejecting the whole row

        if field == "gender":
            value = value.lower()

        validated[field] = value

    # name is guaranteed at this point
    if "name" not in validated:
        validated["name"] = name

    return validated, None


async def insert_chunk(chunk: list) -> tuple:
    try:
        names = [row["name"] for row in chunk]
        existing = supabase.table("tasktwoprofiles").select("name").in_("name", names).execute()
        existing_names = {r["name"] for r in existing.data}

        new_rows = [row for row in chunk if row["name"] not in existing_names]
        dupes = len(chunk) - len(new_rows)

        for row in new_rows:
            row["id"] = str(uuid6.uuid7())

        if new_rows:
            supabase.table("tasktwoprofiles").insert(new_rows).execute()

        return len(new_rows), dupes
    except Exception as e:
        print("INSERT ERROR:", str(e))
        return 0, len(chunk)


async def process_csv(file: UploadFile) -> dict:
    summary = {
        "status": "success",
        "total_rows": 0,
        "inserted": 0,
        "skipped": 0,
        "reasons": {
            "duplicate_name": 0,
            "invalid_age": 0,
            "missing_fields": 0,
            "malformed_row": 0,
        }
    }

    content = await file.read()

    try:
        stream = io.StringIO(content.decode("utf-8", errors="replace"))
    except Exception:
        return {"status": "error", "message": "Could not decode file"}

    reader = csv.DictReader(stream)

    if reader.fieldnames is None or "name" not in reader.fieldnames:
        return {"status": "error", "message": "CSV must contain a 'name' column"}

    chunk = []

    for row in reader:
        summary["total_rows"] += 1

        if len(row) != len(reader.fieldnames):
            summary["skipped"] += 1
            summary["reasons"]["malformed_row"] += 1
            continue

        validated, reason = validate_row(row)

        if not validated:
            summary["skipped"] += 1
            summary["reasons"][reason] += 1
            continue

        validated["created_at"] = datetime.now(timezone.utc).isoformat()
        chunk.append(validated)

        if len(chunk) >= CHUNK_SIZE:
            inserted, dupes = await insert_chunk(chunk)
            summary["inserted"] += inserted
            summary["skipped"] += dupes
            summary["reasons"]["duplicate_name"] += dupes
            chunk = []

    if chunk:
        inserted, dupes = await insert_chunk(chunk)
        summary["inserted"] += inserted
        summary["skipped"] += dupes
        summary["reasons"]["duplicate_name"] += dupes

    return summary