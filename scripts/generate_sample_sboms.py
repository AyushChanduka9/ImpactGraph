"""Authoring helper: writes two SAMPLE CycloneDX 1.5 JSON SBOMs shaped like Syft output.

IMPORTANT HONESTY NOTE: Syft was not available when these were authored, so the files are HAND-AUTHORED in Syft's
CycloneDX layout (bom-ref with package-id qualifier, purl, cpe, licenses, properties).  Package names/versions are realistic
but the dependency edges are written from memory of the public package manifests, not scanned from a real checkout.
To produce a real SBOM:  syft dir:./your-app -o cyclonedx-json=app.cdx.json
The 'vulnerabilities' blocks use clearly synthetic ids (SYN-SBOM-*); no real CVE is asserted.

Usage: python scripts/generate_sample_sboms.py backend/impactgraph/data/sboms
"""
import hashlib
import json
import sys
from pathlib import Path

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)


def pid(purl):
    return hashlib.sha1(purl.encode()).hexdigest()[:16]


def build(app_name, app_version, eco, pkgs, deps, serial, licenses, vulns=(), extra=()):
    """pkgs: {name: version}; deps: {name: [dep names]} with '@root' for direct; names missing from pkgs are unresolved."""
    def purl(n):
        return f"pkg:{eco}/{n}@{pkgs[n]}"
    def ref(n):
        return f"{purl(n)}?package-id={pid(purl(n))}"
    root_ref = f"{app_name}-root"
    comps = []
    for n in sorted(pkgs):
        comps.append({"bom-ref": ref(n), "type": "library", "name": n, "version": pkgs[n], "purl": purl(n),
                      "cpe": f"cpe:2.3:a:*:{n}:{pkgs[n]}:*:*:*:*:*:*:*",
                      "licenses": [{"license": {"id": licenses.get(n, "MIT")}}],
                      "properties": [{"name": "syft:package:foundBy", "value": f"{eco}-lock-cataloger"},
                                     {"name": "syft:package:language", "value": "javascript" if eco == "npm" else "python"},
                                     {"name": "syft:package:type", "value": eco}]})
    comps += list(extra)
    dependencies = [{"ref": root_ref, "dependsOn": sorted(ref(n) if n in pkgs else f"pkg:{eco}/{n}" for n in deps["@root"])}]
    for n in sorted(pkgs):
        dependencies.append({"ref": ref(n), "dependsOn": sorted(ref(d) if d in pkgs else f"pkg:{eco}/{d}" for d in deps.get(n, []))})
    doc = {"$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.5",
           "serialNumber": serial, "version": 1,
           "metadata": {"timestamp": "2026-11-20T10:00:00Z",
                        "tools": {"components": [{"type": "application", "author": "anchore", "name": "syft", "version": "1.x (layout only; hand-authored sample)"}]},
                        "component": {"bom-ref": root_ref, "type": "application", "name": app_name, "version": app_version}},
           "components": comps, "dependencies": dependencies}
    if vulns:
        v_out = []
        for vid, name, score, sev, state, rec, desc in vulns:
            v_out.append({"id": vid, "source": {"name": "ImpactGraph-synthetic-demo"}, "description": desc,
                          "ratings": [{"score": score, "severity": sev, "method": "CVSSv31"}] if score is not None else [{"severity": sev}],
                          "analysis": {"state": state}, **({"recommendation": rec} if rec else {}),
                          "affects": [{"ref": ref(name)}]})
        doc["vulnerabilities"] = v_out
    return doc


# ---------------- Node.js: student portal (associate with app-student-portal)
node = {"express": "4.17.1", "lodash": "4.17.15", "axios": "0.21.1", "follow-redirects": "1.14.1",
        "accepts": "1.3.7", "array-flatten": "1.1.1", "body-parser": "1.19.0", "bytes": "3.1.0", "content-disposition": "0.5.3",
        "content-type": "1.0.4", "cookie": "0.4.0", "cookie-signature": "1.0.6", "debug": "2.6.9", "depd": "1.1.2",
        "destroy": "1.0.4", "ee-first": "1.1.1", "encodeurl": "1.0.2", "escape-html": "1.0.3", "etag": "1.8.1",
        "finalhandler": "1.1.2", "forwarded": "0.1.2", "fresh": "0.5.2", "http-errors": "1.7.2", "iconv-lite": "0.4.24",
        "inherits": "2.0.3", "ipaddr.js": "1.9.1", "media-typer": "0.3.0", "merge-descriptors": "1.0.1", "methods": "1.1.2",
        "mime": "1.6.0", "mime-db": "1.44.0", "mime-types": "2.1.27", "ms": "2.0.0", "negotiator": "0.6.2",
        "on-finished": "2.3.0", "parseurl": "1.3.3", "path-to-regexp": "0.1.7", "proxy-addr": "2.0.6", "qs": "6.7.0",
        "range-parser": "1.2.1", "raw-body": "2.4.0", "safe-buffer": "5.1.2", "safer-buffer": "2.1.2", "send": "0.17.1",
        "serve-static": "1.14.1", "setprototypeof": "1.1.1", "statuses": "1.5.0", "toidentifier": "1.0.0", "type-is": "1.6.18",
        "unpipe": "1.0.0", "utils-merge": "1.0.1", "vary": "1.1.2"}
nd = {"@root": ["express", "lodash", "axios", "optional-native-addon"],
      "axios": ["follow-redirects"],
      "express": ["accepts", "array-flatten", "body-parser", "content-disposition", "content-type", "cookie", "cookie-signature",
                  "debug", "depd", "encodeurl", "escape-html", "etag", "finalhandler", "fresh", "merge-descriptors", "methods",
                  "on-finished", "parseurl", "path-to-regexp", "proxy-addr", "qs", "range-parser", "safe-buffer", "send",
                  "serve-static", "setprototypeof", "statuses", "type-is", "utils-merge", "vary"],
      "accepts": ["mime-types", "negotiator"], "mime-types": ["mime-db"], "debug": ["ms"],
      "body-parser": ["bytes", "content-type", "debug", "depd", "http-errors", "iconv-lite", "on-finished", "qs", "raw-body", "type-is"],
      "http-errors": ["depd", "inherits", "setprototypeof", "statuses", "toidentifier"], "iconv-lite": ["safer-buffer"],
      "raw-body": ["bytes", "http-errors", "iconv-lite", "unpipe"],
      "finalhandler": ["debug", "encodeurl", "escape-html", "on-finished", "parseurl", "statuses", "unpipe"],
      "on-finished": ["ee-first"], "proxy-addr": ["forwarded", "ipaddr.js"],
      "send": ["debug", "depd", "destroy", "encodeurl", "escape-html", "etag", "fresh", "http-errors", "mime", "ms", "on-finished", "range-parser", "statuses"],
      "serve-static": ["encodeurl", "escape-html", "parseurl", "send"], "type-is": ["media-typer", "mime-types"]}
file_comp = {"bom-ref": "file-package-lock", "type": "file", "name": "/package-lock.json", "version": "",
             "hashes": [{"alg": "SHA-1", "content": "0" * 40}]}
doc = build("student-portal", "3.4.0", "npm", node, nd, "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", {"follow-redirects": "MIT", "mime-db": "MIT", "inherits": "ISC"},
            extra=[file_comp])
(OUT / "sample_nodejs_student_portal.cdx.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

# ---------------- Python: exam management (associate with app-exam-mgmt)
py = {"django": "3.2.4", "pillow": "8.2.0", "requests": "2.25.0", "urllib3": "1.26.4", "asgiref": "3.3.4", "pytz": "2021.1",
      "sqlparse": "0.4.1", "certifi": "2020.12.5", "chardet": "4.0.0", "idna": "2.10", "gunicorn": "20.1.0",
      "psycopg2-binary": "2.8.6", "openpyxl": "3.0.7", "et-xmlfile": "1.1.0", "jdcal": "1.4.1"}
pd = {"@root": ["django", "pillow", "requests", "gunicorn", "psycopg2-binary", "openpyxl"],
      "django": ["asgiref", "pytz", "sqlparse"], "requests": ["certifi", "chardet", "idna", "urllib3"],
      "openpyxl": ["et-xmlfile", "jdcal"]}
vulns = [("SYN-SBOM-0001", "pillow", 6.1, "medium", "exploitable", "Upgrade to a patched release", "Synthetic demo finding attached to supplied SBOM (not a real advisory)."),
         ("SYN-SBOM-0002", "sqlparse", None, "low", "in_triage", None, "Synthetic demo finding with severity only (not a real advisory).")]
doc = build("exam-management", "2.1.0", "pypi", py, pd, "urn:uuid:7c1d5a2e-9f40-4b8c-8f1a-1b0d6a7e3c11",
            {"django": "BSD-3-Clause", "pillow": "HPND", "requests": "Apache-2.0", "urllib3": "MIT", "gunicorn": "MIT",
             "psycopg2-binary": "LGPL-3.0-or-later", "certifi": "MPL-2.0", "chardet": "LGPL-2.1-or-later"}, vulns)
(OUT / "sample_python_exam_management.cdx.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print("wrote 2 sample SBOMs")
