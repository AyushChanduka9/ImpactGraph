import json
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from impactgraph.sbom import (SBOMImportError, SBOMValidationError, delete_all, delete_record, get_record, import_sbom, list_records)

from .schemas import SBOMListItem, SBOMUploadRequest, SBOMUploadResponse
from .state import _bundle, base_dataset

router = APIRouter(prefix="/api/sboms", tags=["sbom"])
SAMPLE_DIR = Path(__file__).resolve().parents[1] / "data" / "sboms"
#: suggested college application for each bundled sample (the user may pick another)
SAMPLE_APPS = {"sample_nodejs_student_portal.cdx.json": "app-student-portal", "sample_python_exam_management.cdx.json": "app-exam-mgmt"}


class SampleImportRequest(BaseModel):
    name: str
    application_id: str | None = None


@router.get("/samples")
def samples():
    """Bundled sample SBOMs (hand-authored in Syft's CycloneDX layout)."""
    out = []
    for f in sorted(SAMPLE_DIR.glob("*.cdx.json")):
        doc = json.loads(f.read_text(encoding="utf-8"))
        out.append({"name": f.name, "suggested_application_id": SAMPLE_APPS.get(f.name), "spec_version": doc.get("specVersion"),
                    "components": len(doc.get("components", [])), "application": (doc.get("metadata", {}).get("component") or {}).get("name")})
    return out


@router.post("/import-sample", response_model=SBOMUploadResponse)
def import_sample(req: SampleImportRequest):
    f = SAMPLE_DIR / Path(req.name).name  # no path traversal: bare file name only
    if not f.is_file() or not f.name.endswith(".cdx.json"):
        raise HTTPException(404, "Unknown sample SBOM")
    return upload(SBOMUploadRequest(bom=json.loads(f.read_text(encoding="utf-8")), filename=f.name,
                                    application_id=req.application_id or SAMPLE_APPS.get(f.name)))


@router.post("/upload", response_model=SBOMUploadResponse)
def upload(req: SBOMUploadRequest):
    try:
        rec, dup = import_sbom(base_dataset(), req.bom, req.application_id, req.filename)
    except SBOMValidationError as e:
        raise HTTPException(422, {"message": "Invalid CycloneDX SBOM", "errors": e.errors})
    except SBOMImportError as e:
        raise HTTPException(422, str(e))
    g = _bundle().graph
    return SBOMUploadResponse(sbom_id=rec.sbom_id, already_imported=dup, summary=rec.summary,
                              graph={"nodes": g.number_of_nodes(), "edges": g.number_of_edges()})


@router.get("", response_model=list[SBOMListItem])
def list_sboms():
    return [SBOMListItem(sbom_id=r.sbom_id, filename=r.filename, application_id=r.application_id, imported_at=r.imported_at,
                         spec_version=r.normalized.spec_version, summary=r.summary) for r in list_records()]


@router.get("/{sbom_id}")
def get_sbom(sbom_id: str):
    rec = get_record(sbom_id)
    if rec is None:
        raise HTTPException(404, "SBOM not found")
    return rec.model_dump(mode="json")


@router.delete("")
def reset_imports(confirm: bool = False):
    """Explicit reset to the base (107-node) dataset: removes ALL persisted SBOM imports. Requires ?confirm=true."""
    if not confirm:
        raise HTTPException(400, "This removes every imported SBOM and restores the 107-node baseline. Repeat with ?confirm=true to proceed.")
    removed = delete_all()
    g = _bundle().graph
    return {"removed": removed, "graph": {"nodes": g.number_of_nodes(), "edges": g.number_of_edges()}}


@router.delete("/{sbom_id}")
def remove_sbom(sbom_id: str):
    if not delete_record(sbom_id):
        raise HTTPException(404, "SBOM not found")
    return {"deleted": sbom_id}
