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


def validate_row(row: dict) -> tuple:
    required_fields = ["name"]
    
    # Check required fields
    for field in required_fields:
        if field not in row or not row[field] or not row[field].strip():
            return None, "missing_fields"
    
    # Name must not be empty
    name = row["name"].strip()
    if not name:
        return None, "missing_fields"

    return {"name": name}, None


import uuid6

async def insert_chunk(chunk: list) -> tuple:
    try:
        names = [row["name"] for row in chunk]
        existing = supabase.table("tasktwoprofiles").select("name").in_("name", names).execute()
        existing_names = {r["name"] for r in existing.data}
        
        new_rows = [row for row in chunk if row["name"] not in existing_names]
        dupes = len(chunk) - len(new_rows)
        
        # Add id to each row
        for row in new_rows:
            row["id"] = str(uuid6.uuid7())
        
        if new_rows:
            result = supabase.table("tasktwoprofiles").insert(new_rows).execute()
            print("INSERT RESULT:", result)
        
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

    # Read file as stream without loading everything into memory
    content = await file.read()
    
    try:
        stream = io.StringIO(content.decode("utf-8", errors="replace"))
    except Exception:
        return {"status": "error", "message": "Could not decode file"}

    reader = csv.DictReader(stream)

    # Check that file has at least a name column
    if reader.fieldnames is None or "name" not in reader.fieldnames:
        return {"status": "error", "message": "CSV must contain a 'name' column"}

    chunk = []

    for row in reader:
        summary["total_rows"] += 1

        # Skip malformed rows with wrong column count
        if len(row) != len(reader.fieldnames):
            summary["skipped"] += 1
            summary["reasons"]["malformed_row"] += 1
            continue

        validated, reason = validate_row(row)

        if not validated:
            summary["skipped"] += 1
            summary["reasons"][reason] += 1
            continue

        # Add created_at timestamp
        validated["created_at"] = datetime.now(timezone.utc).isoformat()
        chunk.append(validated)

        # When chunk is full, insert and reset
        if len(chunk) >= CHUNK_SIZE:
            inserted, dupes = await insert_chunk(chunk)
            summary["inserted"] += inserted
            summary["skipped"] += dupes
            summary["reasons"]["duplicate_name"] += dupes
            chunk = []

    # Flush any remaining rows
    if chunk:
        inserted, dupes = await insert_chunk(chunk)
        summary["inserted"] += inserted
        summary["skipped"] += dupes
        summary["reasons"]["duplicate_name"] += dupes

    return summary