import json

from pathlib import Path
from typing import Any


def reject_nonstandard_constant(value: str):
    raise ValueError(f"Nilai JSON tidak valid: {value}")


def read_eve_batch(
    file_path: str | Path,
    offset: int = 0,
    max_events: int = 100,
    allow_unterminated_final_line: bool = False,
) -> dict[str, Any]:

    if (
        isinstance(offset, bool)
        or not isinstance(offset, int)
        or offset < 0
    ):
        raise ValueError("offset harus berupa bilangan bulat nonnegatif")

    if (
        isinstance(max_events, bool)
        or not isinstance(max_events, int)
        or max_events < 1
    ):
        raise ValueError("max_events harus berupa bilangan bulat positif")

    path = Path(file_path)

    events = []
    invalid_records = []
    lines_read = 0

    with path.open("rb") as file:

        file.seek(0, 2)
        file_size = file.tell()

        if offset > file_size:
            raise ValueError("offset melebihi ukuran file")

        file.seek(offset)
        next_offset = offset

        while len(events) < max_events:

            line_start = file.tell()
            raw_line = file.readline()

            if not raw_line:
                break

            # Active files may still be receiving a partial JSON line. A
            # rotated file is closed, so its final unterminated line is safe
            # to parse or quarantine instead of leaving the checkpoint stuck.
            if not raw_line.endswith(b"\n") and not allow_unterminated_final_line:
                break

            next_offset = file.tell()
            lines_read += 1

            if not raw_line.strip():
                continue

            try:

                line = raw_line.decode("utf-8")

                event = json.loads(
                    line,
                    parse_constant=reject_nonstandard_constant
                )

                if not isinstance(event, dict):
                    raise ValueError(
                        "EVE event harus berupa JSON object"
                    )

                events.append(event)

            except (
                UnicodeDecodeError,
                json.JSONDecodeError,
                ValueError
            ) as exc:

                invalid_records.append({
                    "offset": line_start,
                    "next_offset": next_offset,
                    "raw_line": raw_line.decode(
                        "utf-8",
                        errors="replace"
                    ).rstrip("\r\n"),
                    "error": str(exc)
                })

        return {
            "events": events,
            "next_offset": next_offset,
            "invalid_records": invalid_records,
            "invalid_lines": len(invalid_records),
            "lines_read": lines_read
        }
