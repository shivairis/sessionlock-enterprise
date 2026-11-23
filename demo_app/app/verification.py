"""Read-only, role-scoped view of reproducible project verification artifacts."""

import json
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from app.main import require_role, templates
from app.models import Role
from app.verification_artifacts import source_fingerprint

ROOT = Path(__file__).resolve().parents[2]
REPORT_PATH = ROOT / "work/verification/report.json"
router = APIRouter()
reviewer = require_role(Role.ADMIN, Role.ANALYST, Role.OPERATOR, Role.AUDITOR)




def read_report(scope="project"):
    try:
        path = REPORT_PATH.with_name("security-report.json") if scope == "security" else REPORT_PATH
        data = json.loads(path.read_text())
        if data.get("scope_id", "project") != scope:
            return None
        current = data["source_sha256"] == source_fingerprint(scope=scope)
        data["matches_current_source"] = current
        model_current = data.get("model_evaluation", {}).get("artifact_matches_report", True)
        data["status"] = "passed" if (current and model_current and data["stable_source"] and data["exit_code"] == 0
            and data["tests"] > 0 and data["failures"] == 0 and data["errors"] == 0) else "needs_review"
        return data
    except (OSError, ValueError, KeyError, TypeError):
        return None


@router.get("/verification")
def verification_page(request: Request, scope: Literal["project", "security"] = "project", user=Depends(reviewer)):
    return templates.TemplateResponse(request, "verification.html", {"user": user, "Role": Role,
                                                                   "report": read_report(scope), "scope": scope})


@router.get("/api/verification/report")
def verification_report(scope: Literal["project", "security"] = "project", user=Depends(reviewer)):
    report = read_report(scope)
    if not report:
        raise HTTPException(404, "Run scripts/verify_project.py to generate the verification report")
    return JSONResponse(report, headers={"Content-Disposition": f'attachment; filename="sessionlock-{scope}-verification.json"'})
