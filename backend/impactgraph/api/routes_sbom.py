from fastapi import APIRouter, HTTPException

from impactgraph.sbom import (SBOMImportError, SBOMValidationError, delete_record, get_record, import_sbom, list_records)

from .schemas import SBOMListItem, SBOMUploadRequest, SBOMUploadResponse
from .state import _bundle, base_dataset

router = APIRouter(prefix="/api/sboms", tags=["sbom"])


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


@router.delete("/{sbom_id}")
def remove_sbom(sbom_id: str):
    if not delete_record(sbom_id):
        raise HTTPException(404, "SBOM not found")
    return {"deleted": sbom_id}
