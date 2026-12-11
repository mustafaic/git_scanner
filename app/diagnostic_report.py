"""Export a narrow selection of health fields. Never serialize the ORM or raw health context."""
import csv
import io
import json

TYPES = {"json": "application/json", "txt": "text/plain", "csv": "text/csv"}


def health_summary(health):
    return {
        "database": "connected",
        "components": [{k: item[k] for k in ("name", "status", "age", "limit")} for item in health["components"]],
        "databases": health["databases"],
        "stale_mirrors": sum(bool(m["stale"]) for m in health["mirrors"]),
        "failed_mirrors": sum(bool(m["failing"]) for m in health["mirrors"]),
        "host_collection_failures": len(health["failed_hosts"]),
        "canary_failed": health["canary_failed"],
        "kill_switch": health["kill_switch"],
        "repo_jobs": health["repo_jobs"],
        "collect_jobs": health["collect_jobs"],
    }


def render(report, fmt):
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)
    out = io.StringIO()
    fields = ("at", "service", "level", "event", "location", "exception", "trace")
    metadata = {k: v for k, v in report.items() if k != "events"}
    if fmt == "csv":
        writer = csv.writer(out)
        writer.writerow(("section", *fields))
        for key, value in metadata.items():
            writer.writerow(("summary", report["generated_at"], "", "", key, json.dumps(value), "", ""))
        for event in report["events"]:
            writer.writerow(("event", *(event[k] for k in fields)))
        return "\ufeff" + out.getvalue()
    out.write("Stackguard | UTC\n")
    for key, value in metadata.items():
        if isinstance(value, dict):
            out.write(f"\n[{key}]\n")
            for item, detail in value.items():
                out.write(f"{item} = {json.dumps(detail, ensure_ascii=False)}\n")
        else:
            out.write(f"{key} = {value}\n")
    out.write("\n[events]\n")
    for event in report["events"]:
        out.write(" | ".join(event[k] for k in fields if event[k]) + "\n")
    return out.getvalue()
