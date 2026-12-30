import os
import time
import uuid
import asyncio
import hashlib
import json
import math
import csv
import io
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from typing import Optional, Literal
import smtplib
import secrets
from email.message import EmailMessage

import httpx
from fastapi import FastAPI, HTTPException, Header, File, Form, UploadFile, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
from pydantic import BaseModel, Field
from dotenv import load_dotenv
from google import genai
from google.genai import types
from google.genai.errors import APIError


load_dotenv()

app = FastAPI(
    title="MKRYPT IRNext SOC Platform",
    version="4.0.0",
    redirect_slashes=False,
)
# Restricting CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://ir-next-mu.vercel.app",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)

SLA_BY_SEVERITY = {
    "Critical": 10,
    "High": 10,
    "Medium": 20,
    "Low": 60,
    "Informational": 120,
}



# --- 1. Configuration ---
TENANT_ID = os.getenv("AZURE_TENANT_ID", "").strip()
CLIENT_ID = os.getenv("AZURE_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET", "").strip()
SUB_ID = os.getenv("AZURE_SUBSCRIPTION_ID", "f1dcd00a-9833-4213-aedb-0554242f1c7e").strip()
RG = os.getenv("AZURE_RESOURCE_GROUP", "SENTINEL-LAB").strip()
WS_NAME = os.getenv("AZURE_WORKSPACE_NAME", "").strip()
WS_ID = os.getenv("AZURE_WORKSPACE_ID", "").strip()
GEMINI_KEY = os.getenv("GEMINI_API_KEY", "").strip()
VM_ADMIN_SECRET = os.getenv("VM_ADMIN_SECRET", "MKRYPT-OPS-2026").strip()
HA_BASE_URL = "https://hybrid-analysis.com/api/v2"
HA_API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY", "").strip()

TURSO_URL = os.getenv("TURSO_DATABASE_URL", "").strip().replace("libsql://", "https://").rstrip("/")
TURSO_TOKEN = os.getenv("TURSO_AUTH_TOKEN", "").strip()

ARM_BASE = f"https://management.azure.com/subscriptions/{SUB_ID}/resourceGroups/{RG}"
SENTINEL_BASE = (
    f"{ARM_BASE}/providers/Microsoft.OperationalInsights/workspaces/{WS_NAME}"
    f"/providers/Microsoft.SecurityInsights"
)
SENTINEL_API_VER = "2025-09-01"
COMPUTE_API_VER = "2024-07-01"
SLA_BY_SEVERITY = {"Critical": 15, "High": 15, "Medium": 60, "Low": 240, "Informational": 480}

gemini_client = genai.Client(api_key=GEMINI_KEY) if GEMINI_KEY else None

COST_ADMIN_EMAIL = "mohankrishnareddy7@gmail.com"
_cost_sessions: dict[str, datetime] = {}  # token -> expiry (in-memory + Turso fallback)


class CostOtpVerify(BaseModel):
    code: str

# Built-in MITRE ATT&CK -> APT Mapping Dictionary
APT_SIGNATURES = [
    {
        "apt_group": "APT29 (Cozy Bear / Midnight Blizzard)",
        "origin": "Russia",
        "tactics": ["Credential Access", "Initial Access", "Persistence", "Stealth"],
        "techniques": ["T1110", "T1078", "T1566", "T1098"],
        "keywords": ["brute", "password spray", "4625", "oauth", "token", "failed logon", "credential"],
        "description": "Targets cloud identity, password spraying, and OAuth/token persistence.",
    },
    {
        "apt_group": "APT28 (Fancy Bear / Forest Blizzard)",
        "origin": "Russia",
        "tactics": ["Initial Access", "Credential Access", "Execution"],
        "techniques": ["T1110", "T1566.001", "T1059"],
        "keywords": ["rdp", "ssh", "brute-force", "4625", "4624", "spearphish"],
        "description": "Known for aggressive RDP/SSH brute-force campaigns and credential harvesting.",
    },
    {
        "apt_group": "Lazarus Group (Diamond Sleet)",
        "origin": "DPRK",
        "tactics": ["Execution", "Defense Evasion", "Command and Control"],
        "techniques": ["T1059.001", "T1027", "T1105", "T1204"],
        "keywords": ["powershell", "encoded", "certutil", "curl", "wget", "trojan", "malicious"],
        "description": "Deploys obfuscated PowerShell/script loaders and multi-stage malware.",
    },
    {
        "apt_group": "Scattered Spider (Octo Tempest)",
        "origin": "Global / eCrime",
        "tactics": ["Initial Access", "Privilege Escalation", "Persistence"],
        "techniques": ["T1078", "T1556", "T1136", "T1621"],
        "keywords": ["admin", "administrator", "mfa", "session", "priv", "escalation", "group"],
        "description": "Focuses on helpdesk social engineering, valid accounts, and MFA fatigue.",
    },
    {
        "apt_group": "Volt Typhoon (Bronze Silhouette)",
        "origin": "China",
        "tactics": ["Discovery", "Lateral Movement", "Defense Evasion"],
        "techniques": ["T1059", "T1047", "T1018", "T1003"],
        "keywords": ["wmic", "ntds", "net.exe", "lateral", "living off the land", "recon"],
        "description": "Relies heavily on living-off-the-land binaries (LOLBins) for stealthy persistence.",
    },
]



def _cosine_similarity(v1: list[float], v2: list[float]) -> float:
    dot = sum(a * b for a, b in zip(v1, v2))
    norm1 = math.sqrt(sum(a * a for a in v1))
    norm2 = math.sqrt(sum(b * b for b in v2))
    return dot / (norm1 * norm2) if norm1 and norm2 else 0.0

async def _get_embedding(text: str, task_type: str = "RETRIEVAL_DOCUMENT") -> Optional[list[float]]:
    if not gemini_client or not text.strip():
        return None
    try:
        res = await asyncio.to_thread(
            gemini_client.models.embed_content,
            model="gemini-embedding-001",
            contents=text[:4000],
            config=types.EmbedContentConfig(
                task_type=task_type,
                output_dimensionality=768,
            ),
        )
        return list(res.embeddings[0].values) if res.embeddings else None
    except Exception:
        return None

# --- 2. Turso HTTP Pipeline Client ---
_db_initialized = False

def _encode_args(params: Optional[list]) -> list[dict]:
    args = []
    for p in (params or []):
        if p is None:
            args.append({"type": "null"})
        elif isinstance(p, bool):
            args.append({"type": "integer", "value": "1" if p else "0"})
        elif isinstance(p, int):
            args.append({"type": "integer", "value": str(p)})
        elif isinstance(p, float):
            args.append({"type": "float", "value": p})
        else:
            args.append({"type": "text", "value": str(p)})
    return args

def _decode_rows(result_obj: dict) -> list[dict]:
    cols = [c["name"] for c in result_obj.get("cols", [])]
    decoded = []
    for row in result_obj.get("rows", []):
        item = {}
        for i, cell in enumerate(row):
            ctype, val = cell.get("type"), cell.get("value")
            if ctype == "null":
                item[cols[i]] = None
            elif ctype == "integer":
                item[cols[i]] = int(val)
            elif ctype == "float":
                item[cols[i]] = float(val)
            else:
                item[cols[i]] = val
        decoded.append(item)
    return decoded

async def turso_batch(statements: list[tuple[str, Optional[list]]]) -> list[list[dict]]:
    if not TURSO_URL or not TURSO_TOKEN:
        raise HTTPException(status_code=500, detail="Turso credentials missing")
    requests = [{"type": "execute", "stmt": {"sql": sql, "args": _encode_args(params)}} for sql, params in statements]
    requests.append({"type": "close"})
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(
            f"{TURSO_URL}/v2/pipeline",
            headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
            json={"requests": requests},
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Turso HTTP error: {resp.text}")
        outputs = []
        for r in resp.json().get("results", [])[:-1]:
            if r.get("type") == "error":
                raise HTTPException(status_code=502, detail=f"Turso SQL error: {r.get('error', {}).get('message')}")
            outputs.append(_decode_rows(r.get("response", {}).get("result", {})))
        return outputs

async def turso_exec(sql: str, params: Optional[list] = None) -> list[dict]:
    results = await turso_batch([(sql, params)])
    return results[0] if results else []

async def ensure_db():
    global _db_initialized
    if _db_initialized:
        return
    await turso_batch([
        ("CREATE TABLE IF NOT EXISTS analysts (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, email TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS ticket_state (incident_id TEXT PRIMARY KEY, incident_number INTEGER, assigned_to TEXT DEFAULT 'T1-Triage-Bin', snow_state TEXT DEFAULT 'New', ai_analysis TEXT, updated_at TEXT)", None),
        ("CREATE TABLE IF NOT EXISTS work_notes (id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, author TEXT NOT NULL, note TEXT NOT NULL, synced_to_sentinel INTEGER DEFAULT 0, sync_error TEXT, created_at TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS ir_lifecycle (incident_id TEXT PRIMARY KEY, ticket_number TEXT, title TEXT, severity TEXT DEFAULT 'Medium', assignee TEXT DEFAULT 'T1-Triage-Bin', current_stage TEXT DEFAULT 'Assignment', created_utc TEXT, assigned_utc TEXT, acknowledged_utc TEXT, contained_utc TEXT, eradicated_utc TEXT, resolved_utc TEXT, sla_minutes INTEGER DEFAULT 60, last_justification TEXT, ai_verdict TEXT, embedding_json TEXT)", None),
        ("CREATE TABLE IF NOT EXISTS incident_entities (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, UNIQUE(incident_id, kind, value))", None),
        ("CREATE TABLE IF NOT EXISTS sandbox_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, ticket_number TEXT NOT NULL, artifact_type TEXT NOT NULL, artifact_value TEXT NOT NULL, environment_id INTEGER NOT NULL, job_id TEXT, sha256 TEXT, state TEXT NOT NULL, verdict TEXT, threat_score INTEGER, vx_family TEXT, mitre_tags TEXT, report_url TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS saved_hunts (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT, dialect TEXT DEFAULT 'KQL', query_text TEXT NOT NULL, mitre_tags TEXT DEFAULT '[]', created_by TEXT DEFAULT 'Analyst', created_at TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS cmdb_assets (hostname TEXT PRIMARY KEY, private_ip TEXT, os_name TEXT, owner TEXT DEFAULT 'Unassigned', criticality TEXT DEFAULT 'Medium', last_seen_utc TEXT, source TEXT DEFAULT 'Sentinel-Heartbeat', updated_at TEXT NOT NULL)", None),
        ("CREATE INDEX IF NOT EXISTS idx_sandbox_ticket ON sandbox_jobs(ticket_number)", None),
        ("INSERT OR IGNORE INTO analysts (id, name, role, email) VALUES (?, ?, ?, ?)", ["bin", "T1-Triage-Bin", "Unassigned Queue", "soc-queue@mkrypt.local"]),
        ("INSERT OR IGNORE INTO analysts (id, name, role, email) VALUES (?, ?, ?, ?)", ["mohan", "Mohan Krishna", "Senior Threat Detection Engineer", "mohan@mkrypt.local"]),
        ("INSERT OR IGNORE INTO analysts (id, name, role, email) VALUES (?, ?, ?, ?)", ["analyst1", "Tier-1 SOC Analyst", "Incident Responder", "t1-soc@mkrypt.local"]),
        ("CREATE TABLE IF NOT EXISTS evidence_timeline (id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, event_time_utc TEXT, kql_query TEXT, pattern_label TEXT, severity TEXT, explanation TEXT, row_snapshot_json TEXT, ai_summary TEXT, created_by TEXT DEFAULT 'Mohan Krishna', created_at TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS ir_reports (incident_id TEXT PRIMARY KEY, ticket_number TEXT, title TEXT, human_verdict TEXT, conclusion_comment TEXT, metrics_json TEXT, report_html_json TEXT, generated_at_utc TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS access_otps (id TEXT PRIMARY KEY, email TEXT NOT NULL, portal TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at TEXT NOT NULL, used INTEGER DEFAULT 0, created_at TEXT NOT NULL)", None),
        ("CREATE TABLE IF NOT EXISTS ip_reputation_cache (ip TEXT PRIMARY KEY, is_private INTEGER DEFAULT 0, country TEXT, city TEXT, isp TEXT, as_info TEXT, is_vpn_proxy INTEGER DEFAULT 0, is_hosting INTEGER DEFAULT 0, abuse_score INTEGER, risk TEXT, updated_at TEXT NOT NULL)", None),
    ])
    for alter_sql in (
        "ALTER TABLE ticket_state ADD COLUMN snow_state TEXT DEFAULT 'New'",
        "ALTER TABLE ir_lifecycle ADD COLUMN ai_verdict TEXT",
        "ALTER TABLE ir_lifecycle ADD COLUMN embedding_json TEXT",
        "ALTER TABLE sandbox_jobs ADD COLUMN incident_id TEXT",
        "ALTER TABLE work_notes ADD COLUMN sync_error TEXT",
        "ALTER TABLE ir_lifecycle ADD COLUMN mitre_tactics TEXT",
        "ALTER TABLE ir_lifecycle ADD COLUMN human_verdict TEXT",
        "ALTER TABLE work_notes ADD COLUMN attachment_data TEXT",
        "ALTER TABLE ir_lifecycle ADD COLUMN triaged_utc TEXT",
        "ALTER TABLE ir_lifecycle ADD COLUMN recovered_utc TEXT",
        "ALTER TABLE ip_reputation_cache ADD COLUMN called_by TEXT DEFAULT 'Human'",
        "ALTER TABLE ip_reputation_cache ADD COLUMN call_count INTEGER DEFAULT 1",
    ):
        try:
            await turso_exec(alter_sql)
        except Exception:
            pass
    _db_initialized = True



class AccessOtpRequest(BaseModel):
    email: str
    portal: Literal["sentinel", "defender"]

class AccessOtpVerify(BaseModel):
    email: str
    portal: Literal["sentinel", "defender"]
    code: str

async def _send_otp_email(to_email: str, code: str, portal: str):
    resend_key = os.getenv("RESEND_API_KEY", "").strip()
    sender = os.getenv("RESEND_FROM", "MKRYPT IRNext <onboarding@resend.dev>").strip()
    if not resend_key:
        raise RuntimeError("RESEND_API_KEY missing in environment variables.")

    payload = {
        "from": sender,
        "to": [to_email],
        "subject": f"[MKRYPT IRNext] Verification Code for {portal.upper()} Access",
        "text": (
            f"Your 6-digit verification code to access {portal.upper()} credentials is:\n\n"
            f"    {code}\n\n"
            f"This code expires in 5 minutes. If you did not request this, ignore this email."
        ),
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {resend_key}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        if resp.status_code not in (200, 201):
            raise RuntimeError(f"Resend HTTP {resp.status_code}: {resp.text[:250]}")

@app.post("/api/access/request-code")
async def request_access_code(body: AccessOtpRequest):
    await ensure_db()
    email = body.email.strip().lower()
    rows = await turso_exec("SELECT id, name, email FROM analysts WHERE lower(email) = ?", [email])
    if not rows:
        raise HTTPException(status_code=404, detail="NOT_REGISTERED")

    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    now_dt = datetime.now(timezone.utc)
    expires_iso = (now_dt + timedelta(minutes=5)).isoformat()
    otp_id = f"otp-{str(uuid.uuid4())[:8]}"

    await turso_exec(
        "INSERT INTO access_otps (id, email, portal, code_hash, expires_at, used, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
        [otp_id, email, body.portal, code_hash, expires_iso, now_dt.isoformat()],
    )
    try:
        await _send_otp_email(email, code, body.portal)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to send verification email: {exc}")

    return {"status": "sent", "email": email, "analyst_name": rows[0]["name"], "expires_in_seconds": 300}

@app.post("/api/access/verify-code")
async def verify_access_code(body: AccessOtpVerify):
    await ensure_db()
    email = body.email.strip().lower()
    code_hash = hashlib.sha256(body.code.strip().encode("utf-8")).hexdigest()

    rows = await turso_exec(
        """SELECT id, code_hash, expires_at, used FROM access_otps
           WHERE lower(email) = ? AND portal = ? AND used = 0
           ORDER BY created_at DESC LIMIT 1""",
        [email, body.portal],
    )
    if not rows:
        raise HTTPException(status_code=400, detail="No active verification code found. Request a new code.")

    otp = rows[0]
    exp_dt = datetime.fromisoformat(otp["expires_at"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) > exp_dt:
        raise HTTPException(status_code=400, detail="Verification code expired. Request a new code.")
    if otp["code_hash"] != code_hash:
        raise HTTPException(status_code=400, detail="Invalid verification code.")

    await turso_exec("UPDATE access_otps SET used = 1 WHERE id = ?", [otp["id"]])

    if body.portal == "sentinel":
        portal_url = f"https://portal.azure.com"
        creds_email = os.getenv("SENTINEL_PORTAL_EMAIL", "").strip()
        creds_pass = os.getenv("SENTINEL_PORTAL_PASSWORD", "").strip()
    else:
        portal_url = f"https://security.microsoft.com/incidents?tid={TENANT_ID}" if TENANT_ID else "https://security.microsoft.com"
        creds_email = os.getenv("DEFENDER_PORTAL_EMAIL", "").strip()
        creds_pass = os.getenv("DEFENDER_PORTAL_PASSWORD", "").strip()

    return {
        "verified": True,
        "portal": body.portal,
        "portal_url": portal_url,
        "username": creds_email,
        "password": creds_pass,
    }


# --- 3. Azure OAuth2 & Fast KQL Runner ---
_token_cache = {}

async def get_azure_token(scope: str) -> str:
    now = time.time()
    cached = _token_cache.get(scope)
    if cached and cached["expires_at"] > now + 60:
        return cached["token"]
    url = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(url, data={"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "scope": scope, "grant_type": "client_credentials"})
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Azure OAuth2 failed: {resp.text}")
        payload = resp.json()
        _token_cache[scope] = {"token": payload["access_token"], "expires_at": now + int(payload.get("expires_in", 3599))}
        return payload["access_token"]

class KqlQueryRequest(BaseModel):
    query: str
    timespan: Optional[str] = None  # None = let Azure use the KQL's own ago(...) range

async def run_kql_full(query: str, timespan: Optional[str] = None) -> dict:
    token = await get_azure_token("https://api.loganalytics.io/.default")
    url = f"https://api.loganalytics.io/v1/workspaces/{WS_ID}/query"

    clean_query = (
        query.replace("≥", ">=")
             .replace("≤", "<=")
             .replace("≠", "!=")
             .replace("→", "->")
             .replace("```kql", "")
             .replace("```", "")
             .strip()
    )

    payload = {"query": clean_query}
    if timespan and "ago(" not in clean_query.lower():
        payload["timespan"] = timespan

    async with httpx.AsyncClient(timeout=25.0) as client:
        resp = await client.post(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json=payload,
        )
        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Azure Log Analytics error: {resp.text[:400]}",
            )
        tables = resp.json().get("tables", [])
        if not tables:
            return {"columns": [], "rows": [], "total": 0}
        cols = [c["name"] for c in tables[0]["columns"]]
        rows = [dict(zip(cols, row)) for row in tables[0]["rows"]]
        return {"columns": cols, "rows": rows, "total": len(rows)}

async def run_kql(query: str, timespan: str = "P7D") -> list[dict]:
    res = await run_kql_full(query, timespan)
    return res["rows"]

@app.post("/api/lab/kql-execute")
async def execute_kql_query(payload: KqlQueryRequest):
    return await run_kql_full(payload.query, payload.timespan)

# --- Non-Blocking Background Sentinel Comment Sync ---
# synced_to_sentinel: 0 = pending/syncing, 1 = synced, -1 = failed
async def _bg_sync_sentinel_comment(incident_id: str, comment_id: str, author: str, note: str):
    try:
        arm_token = await get_azure_token("https://management.azure.com/.default")
        headers = {"Authorization": f"Bearer {arm_token}", "Content-Type": "application/json"}
        async with httpx.AsyncClient(timeout=20) as client:
            c_resp = await client.put(
                f"{SENTINEL_BASE}/incidents/{incident_id}/comments/{comment_id}?api-version={SENTINEL_API_VER}",
                headers=headers,
                json={"properties": {"message": f"[MKRYPT SOC Portal - {author}] {note}"}},
            )
            if c_resp.status_code in (200, 201):
                await turso_exec(
                    "UPDATE work_notes SET synced_to_sentinel = 1, sync_error = NULL WHERE id = ?",
                    [comment_id],
                )
            else:
                await turso_exec(
                    "UPDATE work_notes SET synced_to_sentinel = -1, sync_error = ? WHERE id = ?",
                    [f"HTTP {c_resp.status_code}: {c_resp.text[:160]}", comment_id],
                )
    except Exception as exc:
        try:
            await turso_exec(
                "UPDATE work_notes SET synced_to_sentinel = -1, sync_error = ? WHERE id = ?",
                [str(exc)[:160], comment_id],
            )
        except Exception:
            pass

async def _bg_close_sentinel_incident(
    incident_id: str,
    classification: str,
    classification_reason: str,
    conclusion_comment: str,
):
    """Closes the incident in Microsoft Sentinel with final verdict + conclusion comment."""
    try:
        arm_token = await get_azure_token("https://management.azure.com/.default")
        headers = {"Authorization": f"Bearer {arm_token}", "Content-Type": "application/json"}
        url = f"{SENTINEL_BASE}/incidents/{incident_id}?api-version={SENTINEL_API_VER}"
        async with httpx.AsyncClient(timeout=20) as client:
            cur = await client.get(url, headers=headers)
            if cur.status_code != 200:
                return
            inc_obj = cur.json()
            props = inc_obj.get("properties", {})
            props["status"] = "Closed"
            props["classification"] = classification
            props["classificationReason"] = classification_reason
            props["classificationComment"] = f"[MKRYPT IRNext] {conclusion_comment}"
            await client.put(url, headers=headers, json={"etag": inc_obj.get("etag"), "properties": props})
    except Exception:
        pass

async def _bg_learn_from_case(incident_id: str):
    """Automatically embeds title + entities + work notes + AI/Human verdicts into Turso RAG memory."""
    try:
        ir_rows, ent_rows, note_rows = await turso_batch([
            (
                "SELECT title, severity, ai_verdict, human_verdict, last_justification FROM ir_lifecycle WHERE incident_id = ? LIMIT 1",
                [incident_id],
            ),
            (
                "SELECT kind, value FROM incident_entities WHERE incident_id = ?",
                [incident_id],
            ),
            (
                "SELECT author, note FROM work_notes WHERE incident_id = ? ORDER BY created_at DESC LIMIT 10",
                [incident_id],
            ),
        ])
        if not ir_rows:
            return
        ir = ir_rows[0]
        entities_txt = ", ".join(f"{e['kind']}: {e['value']}" for e in ent_rows if e.get("value"))
        notes_txt = " | ".join(f"{n['author']}: {n['note']}" for n in note_rows if n.get("note"))

        doc_text = (
            f"Title: {ir.get('title') or ''} | Severity: {ir.get('severity') or ''} | "
            f"Entities: {entities_txt} | AI Verdict: {ir.get('ai_verdict') or 'None'} | "
            f"Human Verdict: {ir.get('human_verdict') or 'Pending'} | "
            f"Justification: {ir.get('last_justification') or ''} | Notes: {notes_txt}"
        )
        vec = await _get_embedding(doc_text, task_type="RETRIEVAL_DOCUMENT")
        if vec:
            await turso_exec(
                "UPDATE ir_lifecycle SET embedding_json = ? WHERE incident_id = ?",
                [json.dumps(vec), incident_id],
            )
    except Exception:
        pass

# --- 4. Schemas ---
class AnalystRegisterRequest(BaseModel):
    name: str
    role: str = "L2 Incident Responder"
    email: str

class AssignRequest(BaseModel):
    assignee: str

class StageTransitionRequest(BaseModel):
    assignee: str
    target_stage: str
    justification: str
    classification: str = "TruePositive"
    classification_reason: str = "SuspiciousActivity"
    created_utc: Optional[str] = None
    severity: str = "Medium"
    title: Optional[str] = None
    ticket_number: Optional[str] = None

class WorkNoteRequest(BaseModel):
    author: str = "SOC Analyst"
    note: str
    attachment_data: Optional[str] = None

class SandboxSubmitRequest(BaseModel):
    incident_id: Optional[str] = None
    artifact_type: Literal["url", "hash"]
    artifact_value: str = Field(..., min_length=4, max_length=2048)
    environment_id: int = Field(default=160)
    force_retry: bool = Field(default=False)
    ticket_number: str = Field(default="MANUAL", min_length=1, max_length=64)

class AskRagRequest(BaseModel):
    question: str

class SavedHuntRequest(BaseModel):
    name: str
    description: str = ""
    dialect: str = "KQL"
    query_text: str
    mitre_tags: list[str] = []
    created_by: str = "Analyst"

class GenerateKqlRequest(BaseModel):
    prompt: str

class TranslateQueryRequest(BaseModel):
    source_dialect: Literal["KQL", "SPL", "AQL"] = "KQL"
    target_dialect: Literal["KQL", "SPL", "AQL"] = "SPL"
    query: str

class CmdbUpdateRequest(BaseModel):
    owner: str
    criticality: Literal["Critical", "High", "Medium", "Low"]

# --- 5. Health & Analysts ---
@app.get("/api/health")
async def health_check():
    return {
        "status": "online",
        "resource_group": RG,
        "workspace_configured": bool(WS_NAME and WS_ID),
        "gemini_configured": bool(GEMINI_KEY),
        "turso_configured": bool(TURSO_URL and TURSO_TOKEN),
        "sandbox_configured": bool(HA_API_KEY),
    }

@app.get("/api/analysts")
async def list_analysts():
    await ensure_db()
    return await turso_exec("SELECT * FROM analysts ORDER BY name")

@app.post("/api/analysts")
async def register_analyst(body: AnalystRegisterRequest):
    await ensure_db()
    name, email = body.name.strip(), body.email.strip()
    if not name or not email:
        raise HTTPException(status_code=400, detail="Name and email are required")
    if await turso_exec("SELECT id FROM analysts WHERE lower(email) = lower(?)", [email]):
        raise HTTPException(status_code=400, detail="Analyst email already registered")
    analyst_id = f"soc-{str(uuid.uuid4())[:6]}"
    await turso_exec("INSERT INTO analysts (id, name, role, email) VALUES (?, ?, ?, ?)", [analyst_id, name, body.role.strip(), email])
    return {"id": analyst_id, "name": name, "role": body.role.strip(), "email": email}

# --- 6. Overview Dashboard (Phase 1) ---
@app.get("/api/dashboard/overview")
async def get_dashboard_overview(
    range: str = "7d",
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
):
    await ensure_db()
    now = datetime.now(timezone.utc)
    if range == "all":
        start_dt, end_dt = datetime(2020, 1, 1, tzinfo=timezone.utc), now
    elif range == "24h":
        start_dt, end_dt = now - timedelta(hours=24), now
    elif range == "30d":
        start_dt, end_dt = now - timedelta(days=30), now
    elif range == "custom":
        if not from_date or not to_date:
            raise HTTPException(status_code=400, detail="Both from_date and to_date are required for custom range.")
        try:
            start_dt = datetime.fromisoformat(from_date if "T" in from_date else f"{from_date}T00:00:00+00:00")
            end_dt = datetime.fromisoformat(to_date if "T" in to_date else f"{to_date}T23:59:59+00:00")
            if start_dt.tzinfo is None: start_dt = start_dt.replace(tzinfo=timezone.utc)
            if end_dt.tzinfo is None: end_dt = end_dt.replace(tzinfo=timezone.utc)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD.")
        if start_dt > end_dt:
            raise HTTPException(status_code=400, detail="Start date must be before or equal to end date.")
        if start_dt > now:
            raise HTTPException(status_code=400, detail="Start date cannot be in the future.")
        end_dt = min(end_dt, now)
    else:
        start_dt, end_dt = now - timedelta(days=7), now

    start_iso, end_iso = start_dt.isoformat(), end_dt.isoformat()
    rows, sb_rows = await turso_batch([
        (
            """
            SELECT incident_id, ticket_number, title, severity, current_stage,
                   ai_verdict, mitre_tactics,created_utc, resolved_utc
            FROM ir_lifecycle
            WHERE (created_utc >= ? AND created_utc <= ?) OR created_utc IS NULL
            """,
            [start_iso, end_iso],
        ),
        (
            "SELECT mitre_tags FROM sandbox_jobs WHERE created_at >= ? AND created_at <= ?",
            [start_iso, end_iso],
        ),
    ])

    open_alerts = sum(1 for r in rows if (r.get("current_stage") or "Assignment") != "Resolution")
    open_critical = sum(
        1 for r in rows
        if (r.get("current_stage") or "Assignment") != "Resolution"
        and (r.get("severity") or "") in ("High", "Critical")
    )
    closed_rows = [r for r in rows if r.get("current_stage") == "Resolution"]

    top_alerts_map = {}
    for r in rows:
        t = r.get("title") or "Untitled Alert"
        top_alerts_map[t] = top_alerts_map.get(t, 0) + 1
    top_alerts = sorted(
        [{"title": k, "count": v} for k, v in top_alerts_map.items()],
        key=lambda x: x["count"],
        reverse=True,
    )[:8]

    closed_status = {"True Positive": 0, "Benign Positive": 0, "False Positive": 0, "Other": 0}
    for r in closed_rows:
        v = r.get("ai_verdict") or "Other"
        if v in closed_status:
            closed_status[v] += 1
        else:
            closed_status["Other"] += 1

    mitre_counts = {}
    for r in rows:
        try:
            for tag in json.loads(r.get("mitre_tactics") or "[]"):
                t = str(tag).strip()
                if t:
                    mitre_counts[t] = mitre_counts.get(t, 0) + 1
        except Exception:
            pass

    for r in sb_rows:
            try:
                for tag in json.loads(r.get("mitre_tags") or "[]"):
                    t = str(tag).strip()
                    if t:
                        mitre_counts[t] = mitre_counts.get(t, 0) + 1
            except Exception:
                pass

    top_mitre = sorted(
                [{"tactic": k, "count": v} for k, v in mitre_counts.items()],
                key=lambda x: x["count"],
                reverse=True,
            )[:8]

    return {
        "range": range,
        "from_utc": start_iso,
        "to_utc": end_iso,
        "total_incidents": len(rows),
        "open_alerts": open_alerts,
        "open_critical": open_critical,
        "closed_count": len(closed_rows),
        "top_alerts": top_alerts,
        "top_mitre": top_mitre,
        "closed_status": closed_status,
    }

# --- 7. Incidents, Non-Blocking Notes, Lifecycle & AI Triage ---
@app.get("/api/incidents")
async def list_incidents():
    await ensure_db()
    arm_token = await get_azure_token("https://management.azure.com/.default")
    url = f"{SENTINEL_BASE}/incidents?api-version={SENTINEL_API_VER}&$orderby=properties/createdTimeUtc desc&$top=30"
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(url, headers={"Authorization": f"Bearer {arm_token}"})
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)

    items = resp.json().get("value", [])
    now_iso = datetime.now(timezone.utc).isoformat()
    ticket_rows, ir_rows, note_rows = await turso_batch([
        ("SELECT * FROM ticket_state", None),
        ("SELECT * FROM ir_lifecycle", None),
        ("SELECT * FROM work_notes ORDER BY created_at DESC", None),
    ])
    ticket_map = {r["incident_id"]: r for r in ticket_rows}
    ir_map = {r["incident_id"]: r for r in ir_rows}
    notes_by_inc = {}
    for n in note_rows:
        notes_by_inc.setdefault(n["incident_id"], []).append(n)

    new_seeds = []
    for item in items:
        inc_id = item["name"]
        props = item["properties"]
        inc_num = props.get("incidentNumber", 0)
        sev = props.get("severity", "Medium")
        if inc_id not in ticket_map:
            new_seeds.append(("INSERT OR IGNORE INTO ticket_state (incident_id, incident_number, updated_at) VALUES (?, ?, ?)", [inc_id, inc_num, now_iso]))
            new_seeds.append(("INSERT OR IGNORE INTO ir_lifecycle (incident_id, ticket_number, title, severity, created_utc, sla_minutes) VALUES (?, ?, ?, ?, ?, ?)", [inc_id, f"INC-{inc_num:05d}", props.get("title"), sev, props.get("createdTimeUtc"), SLA_BY_SEVERITY.get(sev, 60)]))
            ticket_map[inc_id] = {"incident_id": inc_id, "incident_number": inc_num, "assigned_to": "T1-Triage-Bin", "snow_state": "New", "ai_analysis": None}
    if new_seeds:
        await turso_batch(new_seeds)

    results = []
    for item in items:
        inc_id, props = item["name"], item["properties"]
        inc_num, sev, created_utc = props.get("incidentNumber", 0), props.get("severity", "Medium"), props.get("createdTimeUtc")
        local, ir = ticket_map.get(inc_id, {}), ir_map.get(inc_id, {})
        default_stage = "Resolution" if props.get("status") == "Closed" else "Assignment"
        results.append({
            "incident_id": inc_id,
            "ticket_number": f"INC-{inc_num:05d}",
            "title": props.get("title"),
            "description": props.get("description", ""),
            "severity": sev,
            "sentinel_status": props.get("status"),
            "created_time": created_utc,
            "last_activity": props.get("lastActivityTimeUtc", created_utc),
            "incident_url": props.get("incidentUrl", "https://portal.azure.com"),
            "tactics": props.get("tactics", []),
            "assigned_to": ir.get("assignee") or local.get("assigned_to", "T1-Triage-Bin"),
            "snow_state": local.get("snow_state", "New"),
            "ir_stage": ir.get("current_stage") or default_stage,
            "sla_minutes": ir.get("sla_minutes") or SLA_BY_SEVERITY.get(sev, 60),
            "ir_timestamps": {
                    "Acknowledgement": ir.get("acknowledged_utc"),
                    "Triage": ir.get("triaged_utc"),
                    "Containment": ir.get("contained_utc"),
                    "Eradication": ir.get("eradicated_utc"),
                    "Recovery": ir.get("recovered_utc"),
                    "Resolution": ir.get("resolved_utc"),
                },
            "ai_analysis": local.get("ai_analysis"),
            "work_notes": notes_by_inc.get(inc_id, []),
            "raw_properties": props,
        })
    return results

@app.get("/api/incidents/{incident_id}/entities")
async def get_incident_entities(incident_id: str):
    arm_token = await get_azure_token("https://management.azure.com/.default")
    url = f"{SENTINEL_BASE}/incidents/{incident_id}/entities?api-version={SENTINEL_API_VER}"
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(url, headers={"Authorization": f"Bearer {arm_token}"})
        if resp.status_code != 200:
            return {"entities": []}
        parsed = []
        for e in resp.json().get("entities", []):
            p = e.get("properties", {})
            val = p.get("address") or p.get("accountName") or p.get("hostName") or p.get("url") or p.get("friendlyName") or e.get("name")
            parsed.append({"kind": e.get("kind", "Entity"), "value": val, "raw": p})

        if parsed:
            await ensure_db()
            await turso_batch([
                ("INSERT OR IGNORE INTO incident_entities (incident_id, kind, value) VALUES (?, ?, ?)", [incident_id, e["kind"], str(e["value"])])
                for e in parsed if e.get("value")
            ])
        return {"entities": parsed}

@app.post("/api/incidents/{incident_id}/assign")
async def assign_incident_once(incident_id: str, body: AssignRequest, background_tasks: BackgroundTasks):
    await ensure_db()
    rows = await turso_exec("SELECT assigned_to FROM ticket_state WHERE incident_id = ?", [incident_id])
    if rows and rows[0]["assigned_to"] and rows[0]["assigned_to"] != "T1-Triage-Bin":
        raise HTTPException(status_code=400, detail=f"Already assigned to {rows[0]['assigned_to']} (Assign-Once locked)")

    now_iso = datetime.now(timezone.utc).isoformat()
    comment_id = str(uuid.uuid4())
    note_msg = f"[Assigned] Incident picked up by {body.assignee}"

    await turso_batch([
        (
            "UPDATE ticket_state SET assigned_to = ?, snow_state = 'In Progress', updated_at = ? WHERE incident_id = ?",
            [body.assignee, now_iso, incident_id],
        ),
        (
            """INSERT INTO ir_lifecycle (incident_id, assignee, current_stage, assigned_utc, acknowledged_utc)
               VALUES (?, ?, 'Triage', ?, ?)
               ON CONFLICT(incident_id) DO UPDATE SET
               assignee = excluded.assignee,
               current_stage = 'Triage',
               assigned_utc = COALESCE(ir_lifecycle.assigned_utc, excluded.assigned_utc),
               acknowledged_utc = COALESCE(ir_lifecycle.acknowledged_utc, excluded.acknowledged_utc)""",
            [incident_id, body.assignee, now_iso, now_iso],
        ),
        (
            "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at) VALUES (?, ?, ?, ?, 0, NULL, ?)",
            [comment_id, incident_id, body.assignee, note_msg, now_iso],
        ),
    ])

    background_tasks.add_task(_bg_sync_sentinel_comment, incident_id, comment_id, body.assignee, note_msg)
    return {"incident_id": incident_id, "assigned_to": body.assignee, "comment_id": comment_id}

@app.post("/api/cost/request-otp")
async def request_cost_otp():
    await ensure_db()
    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    now_dt = datetime.now(timezone.utc)
    expires_iso = (now_dt + timedelta(minutes=5)).isoformat()
    otp_id = f"cost-otp-{str(uuid.uuid4())[:8]}"

    await turso_exec(
        "INSERT INTO access_otps (id, email, portal, code_hash, expires_at, used, created_at) VALUES (?, ?, 'cost', ?, ?, 0, ?)",
        [otp_id, COST_ADMIN_EMAIL, code_hash, expires_iso, now_dt.isoformat()],
    )
    try:
        await _send_otp_email(COST_ADMIN_EMAIL, code, "COST & QUOTA DASHBOARD")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to send OTP email: {exc}")

    return {"status": "sent", "sent_to": COST_ADMIN_EMAIL, "expires_in_seconds": 300}

@app.post("/api/cost/verify-otp")
async def verify_cost_otp(body: CostOtpVerify):
    await ensure_db()
    code_hash = hashlib.sha256(body.code.strip().encode("utf-8")).hexdigest()
    rows = await turso_exec(
        """SELECT id, code_hash, expires_at FROM access_otps
           WHERE lower(email) = ? AND portal = 'cost' AND used = 0
           ORDER BY created_at DESC LIMIT 1""",
        [COST_ADMIN_EMAIL.lower()],
    )
    if not rows:
        raise HTTPException(status_code=400, detail="No active OTP found. Request a new code.")

    otp = rows[0]
    exp_dt = datetime.fromisoformat(otp["expires_at"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) > exp_dt:
        raise HTTPException(status_code=400, detail="OTP expired. Request a new code.")
    if otp["code_hash"] != code_hash:
        raise HTTPException(status_code=400, detail="Invalid OTP code.")

    await turso_exec("UPDATE access_otps SET used = 1 WHERE id = ?", [otp["id"]])

    # Issue a 1-hour session token for the Cost tab
    token = secrets.token_urlsafe(32)
    _cost_sessions[token] = datetime.now(timezone.utc) + timedelta(hours=1)
    return {"verified": True, "cost_token": token, "expires_in_seconds": 3600}

@app.get("/api/intel/cost-analyzer")
async def get_cost_and_quota_analyzer(x_cost_token: str = Header(default="")):
    exp = _cost_sessions.get(x_cost_token)
    if not exp or datetime.now(timezone.utc) > exp:
        raise HTTPException(status_code=401, detail="Cost tab locked. OTP verification required.")

    kql = """
    Usage
    | where TimeGenerated >= startofmonth(now())
    | where IsBillable == true
    | summarize BillableMB = sum(Quantity) by DataType
    | extend BillableGB = round(BillableMB / 1000.0, 4)
    | sort by BillableGB desc
    """
    try:
        rows = await run_kql(kql, timespan="P31D")
    except Exception:
        rows = []

    total_gb_used = round(sum(float(r.get("BillableGB") or 0) for r in rows), 3)
    free_limit_gb = 5.0
    remaining_gb = round(max(0.0, free_limit_gb - total_gb_used), 3)
    used_pct = round(min(100.0, (total_gb_used / free_limit_gb) * 100), 1)

    now = datetime.now(timezone.utc)
    day_of_month = max(1, now.day)
    days_in_month = 31 if now.month in (1, 3, 5, 7, 8, 10, 12) else (28 if now.month == 2 else 30)
    days_left_in_month = max(0, days_in_month - now.day)

    avg_daily_gb = round(total_gb_used / day_of_month, 4)
    projected_gb = round(avg_daily_gb * days_in_month, 2)

    sub_expiry_str = os.getenv("AZURE_STUDENT_EXPIRY_DATE", "").strip()
    days_left_student = None
    if sub_expiry_str:
        try:
            exp_dt = datetime.fromisoformat(f"{sub_expiry_str}T00:00:00+00:00")
            days_left_student = max(0, (exp_dt - now).days)
        except Exception:
            pass

    credit_budget_usd = float(os.getenv("AZURE_STUDENT_CREDIT_USD", "100"))
    est_overage_gb = max(0.0, total_gb_used - free_limit_gb)
    est_overage_usd = round(est_overage_gb * 2.30, 2)

    actual_spend_usd = None
    try:
        arm_token = await get_azure_token("https://management.azure.com/.default")
        cm_url = (
            f"https://management.azure.com/subscriptions/{SUB_ID}"
            "/providers/Microsoft.CostManagement/query?api-version=2023-11-01"
        )
        cm_payload = {
            "type": "ActualCost",
            "timeframe": "MonthToDate",
            "dataset": {
                "granularity": "None",
                "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
            },
        }
        async with httpx.AsyncClient(timeout=12.0) as client:
            cm_resp = await client.post(
                cm_url,
                headers={"Authorization": f"Bearer {arm_token}", "Content-Type": "application/json"},
                json=cm_payload,
            )
            if cm_resp.status_code == 200:
                cm_rows = cm_resp.json().get("properties", {}).get("rows", [])
                if cm_rows:
                    actual_spend_usd = round(float(cm_rows[0][0]), 2)
    except Exception:
        pass

    recommendations = []
    if projected_gb > free_limit_gb:
        recommendations.append({
            "level": "warning",
            "title": "Projected to exceed 5 GB/month free tier",
            "action": f"At {avg_daily_gb} GB/day, you'll hit ~{projected_gb} GB this month. Filter noisy EventIDs in your Data Collection Rule (DCR).",
        })
    if rows and float(rows[0].get("BillableGB") or 0) > 1.0:
        top_tbl = rows[0].get("DataType")
        recommendations.append({
            "level": "info",
            "title": f"Top consumer: {top_tbl} ({rows[0].get('BillableGB')} GB)",
            "action": f"Consider setting a DCR transform or reducing collection frequency for {top_tbl} to preserve credits.",
        })
    recommendations.append({
        "level": "safe",
        "title": "Keep lab VMs deallocated when idle",
        "action": "Use your VM-1 / Win-Victim-01 power toggle when not actively simulating attacks to keep compute burn near $0.",
    })

    return {
        "month_to_date": {
            "billable_gb_used": total_gb_used,
            "free_limit_gb": free_limit_gb,
            "remaining_free_gb": remaining_gb,
            "used_pct": used_pct,
            "avg_daily_gb": avg_daily_gb,
            "projected_month_gb": projected_gb,
            "days_left_in_month": days_left_in_month,
        },
        "credits": {
            "student_credit_usd": credit_budget_usd,
            "actual_spend_mtd_usd": actual_spend_usd,
            "est_log_overage_usd": est_overage_usd,
            "days_left_student": days_left_student,
        },
        "top_tables": rows[:8],
        "recommendations": recommendations,
    }


@app.post("/api/incidents/{incident_id}/notes")
async def add_nonblocking_work_note(incident_id: str, body: WorkNoteRequest, background_tasks: BackgroundTasks):
    background_tasks.add_task(_bg_learn_from_case, incident_id)
    await ensure_db()
    comment_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    # Save instantly to Turso with synced_to_sentinel = 0 (pending)
    await turso_exec(
        "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at, attachment_data) VALUES (?, ?, ?, ?, 0, NULL, ?, ?)",
        [comment_id, incident_id, body.author, body.note, now_iso, body.attachment_data],
    )
    background_tasks.add_task(_bg_sync_sentinel_comment, incident_id, comment_id, body.author, body.note)
    background_tasks.add_task(_bg_learn_from_case, incident_id)
    return {
        "id": comment_id,
        "incident_id": incident_id,
        "author": body.author,
        "note": body.note,
        "synced_to_sentinel": 0,
        "created_at": now_iso,
        "attachment_data": body.attachment_data,
    }

@app.post("/api/incidents/{incident_id}/stage")
@app.post("/api/incidents/{incident_id}/stage")
async def transition_ir_stage(incident_id: str, body: StageTransitionRequest, background_tasks: BackgroundTasks):
    await ensure_db()
    if len(body.justification.strip()) < 5:
        raise HTTPException(status_code=400, detail="Proper justification (min 5 characters) is required")

    cols = {
        "Acknowledgement": "acknowledged_utc",
        "Triage": "triaged_utc",
        "Containment": "contained_utc",
        "Eradication": "eradicated_utc",
        "Recovery": "recovered_utc",
        "Resolution": "resolved_utc",
    }
    col = cols.get(body.target_stage)
    if not col:
        raise HTTPException(status_code=400, detail=f"Invalid IR stage: {body.target_stage}")

    now_iso = datetime.now(timezone.utc).isoformat()
    sla_mins = SLA_BY_SEVERITY.get(body.severity, 60)
    comment_id = str(uuid.uuid4())
    is_closing = body.target_stage == "Resolution"

    human_map = {
        "TruePositive": "True Positive",
        "BenignPositive": "Benign Positive",
        "FalsePositive": "False Positive",
    }
    h_verdict = human_map.get(body.classification, body.classification) if is_closing else None
    note_msg = (
        f"[CLOSED · Verdict: {h_verdict} ({body.classification_reason}) · Incident: {body.ticket_number or incident_id}] {body.justification.strip()}"
        if is_closing
        else f"[IR Phase: {body.target_stage}] Assignee: {body.assignee} | Justification: {body.justification.strip()}"
    )

    await turso_batch([
        (
            """INSERT INTO ir_lifecycle (incident_id, ticket_number, title, severity, assignee, current_stage, created_utc, sla_minutes, last_justification)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(incident_id) DO UPDATE SET
               ticket_number = COALESCE(NULLIF(ir_lifecycle.ticket_number, ''), excluded.ticket_number),
               title = COALESCE(NULLIF(ir_lifecycle.title, ''), excluded.title),
               severity = COALESCE(NULLIF(ir_lifecycle.severity, ''), excluded.severity),
               created_utc = COALESCE(ir_lifecycle.created_utc, excluded.created_utc),
               assignee = excluded.assignee,
               current_stage = excluded.current_stage,
               last_justification = excluded.last_justification""",
            [incident_id, body.ticket_number, body.title, body.severity, body.assignee, body.target_stage, body.created_utc or now_iso, sla_mins, body.justification.strip()],
        ),
        (
            f"UPDATE ir_lifecycle SET {col} = COALESCE({col}, ?), human_verdict = COALESCE(?, human_verdict) WHERE incident_id = ?",
            [now_iso, h_verdict, incident_id],
        ),
        (
            "UPDATE ticket_state SET assigned_to = ?, snow_state = ?, updated_at = ? WHERE incident_id = ?",
            [body.assignee, "Resolved" if is_closing else "In Progress", now_iso, incident_id],
        ),
        (
            "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at) VALUES (?, ?, ?, ?, 0, NULL, ?)",
            [comment_id, incident_id, body.assignee, note_msg, now_iso],
        ),
    ])

    background_tasks.add_task(_bg_sync_sentinel_comment, incident_id, comment_id, body.assignee, note_msg)
    if is_closing:
        background_tasks.add_task(
            _bg_close_sentinel_incident,
            incident_id,
            body.classification,
            body.classification_reason,
            body.justification.strip(),
        )
        report_payload = await get_incident_report_data(incident_id)
        await turso_exec(
            """INSERT INTO ir_reports (incident_id, ticket_number, title, human_verdict, conclusion_comment, metrics_json, report_html_json, generated_at_utc)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(incident_id) DO UPDATE SET
               human_verdict = excluded.human_verdict,
               conclusion_comment = excluded.conclusion_comment,
               metrics_json = excluded.metrics_json,
               report_html_json = excluded.report_html_json,
               generated_at_utc = excluded.generated_at_utc""",
            [
                incident_id,
                body.ticket_number or "",
                body.title or "",
                h_verdict or "",
                body.justification.strip(),
                json.dumps(report_payload.get("metrics", {})),
                json.dumps(report_payload),
                now_iso,
            ],
        )

    background_tasks.add_task(_bg_learn_from_case, incident_id)
    return {"status": "Saved (syncing to Sentinel)", "ir_stage": body.target_stage, "human_verdict": h_verdict, "comment_id": comment_id}

class ClosureBlockerAnswersRequest(BaseModel):
    author: str = "Mohan Krishna"
    qa_pairs: list[dict] = []  # [{"question": "...", "answer": "..."}]

@app.post("/api/incidents/{incident_id}/closure-blockers")
async def save_closure_blocker_answers(
    incident_id: str,
    body: ClosureBlockerAnswersRequest,
    background_tasks: BackgroundTasks,
):
    await ensure_db()
    valid = [p for p in body.qa_pairs if (p.get("answer") or "").strip()]
    if not valid:
        return {"saved": 0}

    now_iso = datetime.now(timezone.utc).isoformat()
    stmts = []
    for p in valid:
        cid = str(uuid.uuid4())
        txt = f"[HITL Pre-Closure Blocker] Q: {p.get('question', '').strip()} | A: {p.get('answer', '').strip()}"
        stmts.append((
            "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at) VALUES (?, ?, ?, ?, 0, NULL, ?)",
            [cid, incident_id, body.author, txt, now_iso],
        ))
        background_tasks.add_task(_bg_sync_sentinel_comment, incident_id, cid, body.author, txt)

    await turso_batch(stmts)
    background_tasks.add_task(_bg_learn_from_case, incident_id)
    return {"saved": len(valid)}

# --- 8. AI Triage & RAG History ---
async def _fetch_previous_occurrences(incident_id: str, title: str, severity: str = "Medium", description: str = "", entities: list[str] = None) -> dict:
    await ensure_db()
    entities = entities or []
    raw_vals = [e.split(": ", 1)[-1].strip() for e in entities if e]
    if not raw_vals:
        ent_rows = await turso_exec("SELECT kind, value FROM incident_entities WHERE incident_id = ?", [incident_id])
        raw_vals = [r["value"] for r in ent_rows if r.get("value")]
        entities = [f"{r['kind']}: {r['value']}" for r in ent_rows if r.get("value")]

    exact_history, exact_ids = [], {incident_id}
    if raw_vals:
        placeholders = ",".join("?" for _ in raw_vals[:10])
        raw_exact = await turso_exec(
            f"""
            SELECT ie.kind, ie.value, ir.incident_id, ir.ticket_number, ir.title, ir.severity,
                   ir.current_stage, ir.ai_verdict, ir.last_justification, ir.created_utc
            FROM incident_entities ie
            JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
            WHERE ie.value IN ({placeholders}) AND ie.incident_id != ?
            ORDER BY ir.created_utc DESC LIMIT 10
            """,
            raw_vals[:10] + [incident_id],
        )
        by_inc = {}
        for row in raw_exact:
            iid = row["incident_id"]
            exact_ids.add(iid)
            if iid not in by_inc: by_inc[iid] = dict(row)
        exact_history = list(by_inc.values())[:6]

    sandbox_history = await turso_exec(
        "SELECT ticket_number, artifact_type, artifact_value, verdict, threat_score, vx_family, report_url FROM sandbox_jobs WHERE incident_id = ? AND state = 'SUCCESS' ORDER BY id DESC LIMIT 10",
        [incident_id],
    )

    rag_matches = []
    query_vec = await _get_embedding(f"Title: {title} | Severity: {severity} | Entities: {', '.join(entities)} | Desc: {description}", "RETRIEVAL_QUERY")
    if query_vec:
        closed_rows = await turso_exec("SELECT incident_id, ticket_number, title, severity, ai_verdict, last_justification, embedding_json FROM ir_lifecycle WHERE embedding_json IS NOT NULL AND incident_id != ?", [incident_id])
        scored = []
        for r in closed_rows:
            if r["incident_id"] in exact_ids: continue
            try:
                sim = _cosine_similarity(query_vec, json.loads(r["embedding_json"]))
                if sim >= 0.55: scored.append((sim, r))
            except Exception: continue
        scored.sort(key=lambda x: x[0], reverse=True)
        rag_matches = [{"similarity": round(sim, 3), "incident_id": r["incident_id"], "ticket_number": r["ticket_number"], "title": r["title"], "ai_verdict": r["ai_verdict"], "resolution": r["last_justification"]} for sim, r in scored[:5]]

    return {"incident_id": incident_id, "exact_entity_matches": exact_history, "rag_similar_cases": rag_matches, "sandbox_detonations": sandbox_history}

class PreviousOccurrencesRequest(BaseModel):
    title: str = ""
    severity: str = "Medium"
    description: str = ""
    entities: list[str] = []

@app.post("/api/incidents/{incident_id}/previous-occurrences")
async def get_previous_occurrences(incident_id: str, body: PreviousOccurrencesRequest):
    return await _fetch_previous_occurrences(incident_id, body.title, body.severity, body.description, body.entities)

class StructuredTriage(BaseModel):
    verdict: Literal["True Positive", "Benign Positive", "False Positive", "Needs Investigation"]
    confidence: Literal["High", "Medium", "Low"]
    kill_chain_stage: str  # e.g., "Reconnaissance", "Delivery", "Exploitation", "Installation", "C2", "Actions on Objectives"
    investigation_narrative: str  # Full paragraph: what was checked & correlated, evidence found following Cyber Kill Chain
    missing_evidence_and_gaps: list[str]  # What is missing from logs, past trend, RAG, or LLM learning
    auto_close_blocked: bool = True
    auto_close_block_reasons: list[str]  # Why this case needs investigation / cannot be auto-closed
    closure_blocker_questions: list[str]  # Detailed HITL questions to ask the analyst before closure
    suggested_kql_trend_query: str  # KQL to check entity-pattern combinations over 14d
    previous_occurrences_trend: str
    summary: str
    mitre_tactics: list[str]
    containment_steps: list[str]
    kql_hunt_query: str

class AiInvestigateRequest(BaseModel):
    title: str
    severity: str = "Medium"
    description: str = ""
    entities: list[str] = []
    entity_logs: list[dict] = []
    related_alerts: list[dict] = []
    previous_occurrences: Optional[dict] = None

@app.post("/api/incidents/{incident_id}/ai-investigate")
async def ai_investigate_incident(incident_id: str, body: AiInvestigateRequest):
    await ensure_db()
    if not gemini_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY missing")

    prev = body.previous_occurrences or await _fetch_previous_occurrences(
        incident_id, body.title, body.severity, body.description, body.entities
    )

    ip_ents = []
    for e in (body.entities or []):
        if ":" in e and e.split(":", 1)[0].strip().lower() == "ip":
            ip_ents.append(e.split(":", 1)[1].strip())
    if not ip_ents:
        ent_rows = await turso_exec(
            "SELECT value FROM incident_entities WHERE incident_id = ? AND kind = 'Ip'",
            [incident_id],
        )
        ip_ents = [r["value"] for r in ent_rows if r.get("value")]

    unique_ips = list(dict.fromkeys(ip_ents))[:8]
    testing_map = await _get_testing_ips(unique_ips) if unique_ips else {}

    ti_verdicts = []
    for ip_val in unique_ips[:5]:
        try:
            rep = await get_ip_reputation(ip_val, force=False, caller="Gemini")
            ti_verdicts.append(
                f"{ip_val}: risk={rep.get('risk')}, abuse_score={rep.get('abuse_score')}%, "
                f"vpn_proxy={rep.get('is_vpn_proxy')}, country={rep.get('country')}, "
                f"likely_testing={ip_val in testing_map}"
            )
        except Exception:
            pass
    ti_ctx = "\n".join(f"- {v}" for v in ti_verdicts) or "None"

    ev_rows, note_rows = await turso_batch([
        ("SELECT pattern_label, severity, explanation FROM evidence_timeline WHERE incident_id = ? LIMIT 15", [incident_id]),
        ("SELECT author, note FROM work_notes WHERE incident_id = ? ORDER BY created_at DESC LIMIT 10", [incident_id]),
    ])

    prompt = (
        f"You are a Senior SOC Incident Responder applying the Cyber Kill Chain.\n"
        f"Triage Incident: '{body.title}' (Severity: {body.severity})\n"
        f"Entities: {', '.join(body.entities) or 'None'}\n"
        f"IP Reputation & Testing Flags:\n{ti_ctx}\n"
        f"Sandbox Hits: {prev.get('sandbox_detonations') or 'None'}\n"
        f"Smart Mode Evidence Timeline: {ev_rows or 'None'}\n"
        f"Work Notes: {note_rows or 'None'}\n"
        f"Exact Entity History (Turso): {prev.get('exact_entity_matches') or 'None'}\n"
        f"RAG Similar Closed Cases: {prev.get('rag_similar_cases') or 'None'}\n"
        f"Raw Logs Provided: {body.entity_logs[:8] or 'None'}\n\n"
        f"REQUIREMENTS:\n"
        f"1. `kill_chain_stage`: Map the activity to the closest Cyber Kill Chain phase.\n"
        f"2. `investigation_narrative`: Write one cohesive paragraph explaining exactly what was checked and correlated "
        f"(entities, TI, sandbox, RAG, past history, evidence timeline, logs) and what evidence was found along the Cyber Kill Chain.\n"
        f"3. `missing_evidence_and_gaps`: List concretely what is missing (e.g., no raw endpoint logs, no 4624/4625 correlation, "
        f"no sandbox detonation, no RAG closed cases, unverified IP ownership).\n"
        f"4. `auto_close_blocked`: Set true whenever any gap, conflicting signal, high severity, or unconfirmed testing IP exists.\n"
        f"5. `auto_close_block_reasons`: Bullet reasons why this needs human investigation and cannot be auto-closed.\n"
        f"6. `closure_blocker_questions`: Write 2–4 specific, detailed questions for the analyst to answer BEFORE closing "
        f"(e.g., asking which exact IPs belong to authorized testing, whether any process/auth events followed on the host, etc.).\n"
        f"7. `suggested_kql_trend_query`: Provide a Sentinel KQL query checking 14-day entity-pattern combinations for these IPs/hosts.\n"
    )

    structured_obj, err = None, ""
    for model_name in ("gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-helium"):
        try:
            ai_resp = await asyncio.wait_for(
                asyncio.to_thread(
                    gemini_client.models.generate_content,
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=StructuredTriage,
                        temperature=0.1,
                        max_output_tokens=1400,
                    ),
                ),
                timeout=22.0,
            )
            if ai_resp and ai_resp.text:
                structured_obj = StructuredTriage.model_validate_json(ai_resp.text)
                break
        except Exception as exc:
            err = str(exc)

    if not structured_obj:
        raise HTTPException(status_code=502, detail=f"Gemini triage failed: {err}")

    analysis_text = (
        f"**Verdict:** {structured_obj.verdict} ({structured_obj.confidence} Confidence)\n\n"
        f"**Cyber Kill Chain Phase:** {structured_obj.kill_chain_stage}\n\n"
        f"**Investigation Narrative (Checked, Correlated & Found):** {structured_obj.investigation_narrative}\n\n"
        f"**Missing Telemetry / Gaps (Why Auto-Closure Is {'Blocked' if structured_obj.auto_close_blocked else 'Clear'}):**\n"
        + "\n".join(f"- {g}" for g in structured_obj.missing_evidence_and_gaps)
        + "\n\n**Auto-Closure Blockers:**\n"
        + "\n".join(f"- {r}" for r in structured_obj.auto_close_block_reasons)
        + "\n\n**Pre-Closure Questions (HITL):**\n"
        + "\n".join(f"- {q}" for q in structured_obj.closure_blocker_questions)
        + f"\n\n**Previous Occurrences & Trend:** {structured_obj.previous_occurrences_trend}\n\n"
        f"**Summary:** {structured_obj.summary}\n\n"
        f"**MITRE ATT&CK:** {', '.join(structured_obj.mitre_tactics) or 'N/A'}\n\n"
        f"**Containment Steps:**\n" + "\n".join(f"- {s}" for s in structured_obj.containment_steps)
        + f"\n\n**KQL Hunt Query:**\n```kql\n{structured_obj.kql_hunt_query}\n```"
    )

    await turso_batch([
        (
            "UPDATE ticket_state SET ai_analysis = ?, updated_at = ? WHERE incident_id = ?",
            [analysis_text, datetime.now(timezone.utc).isoformat(), incident_id],
        ),
        (
            "UPDATE ir_lifecycle SET ai_verdict = ?, mitre_tactics = ? WHERE incident_id = ?",
            [structured_obj.verdict, json.dumps(structured_obj.mitre_tactics), incident_id],
        ),
    ])
    return {
        "incident_id": incident_id,
        "ai_analysis": analysis_text,
        "structured_triage": structured_obj.model_dump(),
    }
# --- 9. Phase 2: Hunt & Investigate (Ask RAG, Saved Hunts, KQL Gen, Query Builder) ---

class ClosureBlockerAnswersRequest(BaseModel):
    author: str = "Mohan Krishna"
    qa_pairs: list[dict] = []  # [{"question": "...", "answer": "..."}]

@app.post("/api/incidents/{incident_id}/closure-blockers")
async def save_closure_blocker_answers(
    incident_id: str,
    body: ClosureBlockerAnswersRequest,
    background_tasks: BackgroundTasks,
):
    await ensure_db()
    valid = [p for p in body.qa_pairs if (p.get("answer") or "").strip()]
    if not valid:
        return {"saved": 0}

    now_iso = datetime.now(timezone.utc).isoformat()
    stmts = []
    for p in valid:
        cid = str(uuid.uuid4())
        txt = f"[HITL Pre-Closure Blocker] Q: {p.get('question', '').strip()} | A: {p.get('answer', '').strip()}"
        stmts.append((
            "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at) VALUES (?, ?, ?, ?, 0, NULL, ?)",
            [cid, incident_id, body.author, txt, now_iso],
        ))
        background_tasks.add_task(_bg_sync_sentinel_comment, incident_id, cid, body.author, txt)

    await turso_batch(stmts)
    # Re-embed the incident so future RAG & Ask AI lookups learn from these answers
    background_tasks.add_task(_bg_learn_from_case, incident_id)
    return {"saved": len(valid)}


@app.post("/api/hunt/ask")
async def ask_ai_rag(body: AskRagRequest):
    await ensure_db()
    if not gemini_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY missing")

    q = body.question.strip()
    mentioned_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", q)

    total_rows, sev_rows, sample_rows = await turso_batch([
        ("SELECT COUNT(*) AS cnt FROM ir_lifecycle", None),
        ("SELECT severity, COUNT(*) AS cnt FROM ir_lifecycle GROUP BY severity", None),
        (
            """SELECT ticket_number, title, severity, current_stage, ai_verdict, human_verdict, last_justification
               FROM ir_lifecycle ORDER BY created_utc DESC LIMIT 25""",
            None,
        ),
    ])
    total = total_rows[0]["cnt"] if total_rows else 0

    entity_notes_ctx = []
    testing_flags = {}
    if mentioned_ips:
        testing_flags = await _get_testing_ips(mentioned_ips)
        placeholders = ",".join("?" for _ in mentioned_ips)
        matched_rows = await turso_exec(
            f"""
            SELECT DISTINCT ir.ticket_number, ir.title, ir.severity, ir.current_stage,
                            ir.ai_verdict, ir.human_verdict, ir.last_justification,
                            wn.note, wn.author, wn.created_at
            FROM incident_entities ie
            JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
            LEFT JOIN work_notes wn ON ie.incident_id = wn.incident_id
            WHERE ie.value IN ({placeholders})
               OR ir.title LIKE ?
            ORDER BY wn.created_at DESC
            LIMIT 40
            """,
            mentioned_ips + [f"%{mentioned_ips[0]}%"],
        )
        entity_notes_ctx = matched_rows

    prompt = (
        f"You are an IRNext SOC Analyst Assistant. Answer using ONLY these verified Turso DB records.\n"
        f"If an IP has a 'Likely Testing' tag or a work note/justification mentioning testing, highlight that FIRST and clearly.\n\n"
        f"Total Tracked Incidents: {total}\n"
        f"Counts by Severity: {sev_rows}\n"
        f"Testing Flags (Confirmed from past work notes/closures): {testing_flags or 'None'}\n"
        f"Matched Entity Incidents & Work Notes: {entity_notes_ctx[:25] or 'None'}\n"
        f"Recent Incidents (with Human Verdict & Justification): {sample_rows}\n\n"
        f"User Question: {q}"
    )
    resp = await asyncio.to_thread(
        gemini_client.models.generate_content,
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config=types.GenerateContentConfig(temperature=0.1, max_output_tokens=750),
    )
    return {
        "answer": resp.text or "No response generated.",
        "total_tracked": total,
        "by_severity": sev_rows,
        "testing_flags": testing_flags,
    }

@app.get("/api/hunts")
async def list_saved_hunts():
    await ensure_db()
    return await turso_exec("SELECT * FROM saved_hunts ORDER BY created_at DESC")

@app.post("/api/hunts")
async def create_saved_hunt(body: SavedHuntRequest):
    await ensure_db()
    name = body.name.strip()
    query_text = body.query_text.strip()
    if not name or not query_text:
        raise HTTPException(status_code=400, detail="Hunt name and KQL query are required.")

    existing = await turso_exec(
        """SELECT id, name FROM saved_hunts
           WHERE lower(name) = lower(?) OR trim(query_text) = trim(?)
           LIMIT 1""",
        [name, query_text],
    )
    if existing:
        dup_name = existing[0]["name"]
        raise HTTPException(
            status_code=409,
            detail=f"Duplicate hunt blocked: already saved as '{dup_name}'.",
        )

    hid = f"hunt-{str(uuid.uuid4())[:8]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    await turso_exec(
        """INSERT INTO saved_hunts
           (id, name, description, dialect, query_text, mitre_tags, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        [hid, name, body.description.strip(), body.dialect, query_text, json.dumps(body.mitre_tags), body.created_by, now_iso],
    )
    return {"id": hid, "name": name, "status": "saved"}

@app.delete("/api/hunts/{hunt_id}")
async def delete_saved_hunt(hunt_id: str):
    await ensure_db()
    await turso_exec("DELETE FROM saved_hunts WHERE id = ?", [hunt_id])
    return {"deleted": hunt_id}

@app.post("/api/hunt/generate-kql")
async def generate_kql(body: GenerateKqlRequest):
    if not gemini_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY missing")
    prompt = f"Write a clean Microsoft Sentinel KQL query for: {body.prompt}. Output ONLY the raw KQL query with no markdown backticks."
    resp = await asyncio.to_thread(
        gemini_client.models.generate_content,
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config=types.GenerateContentConfig(temperature=0.1, max_output_tokens=400),
    )
    clean_kql = (resp.text or "").replace("```kql", "").replace("```", "").strip()
    return {"kql": clean_kql}

@app.post("/api/hunt/translate-query")
async def translate_siem_query(body: TranslateQueryRequest):
    if not gemini_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY missing")
    prompt = (
        f"Translate this {body.source_dialect} query to {body.target_dialect} (Splunk SPL or QRadar AQL or Sentinel KQL).\n"
        f"Source:\n{body.query}\n\n"
        f"Output ONLY the translated {body.target_dialect} query with no markdown fences."
    )
    resp = await asyncio.to_thread(
        gemini_client.models.generate_content,
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config=types.GenerateContentConfig(temperature=0.1, max_output_tokens=500),
    )
    return {"target_dialect": body.target_dialect, "translated_query": (resp.text or "").replace("```", "").strip()}

# --- 10. Phase 3: Entity 360 Map, IOC Lookup & CMDB Auto-Update ---
@app.get("/api/entities/360")
async def get_entity_360(value: str):
    await ensure_db()
    q = value.strip()
    if not q:
        return {"nodes": [], "edges": []}
    rows = await turso_exec(
        """
        SELECT ie.kind, ie.value, ir.incident_id, ir.ticket_number, ir.title, ir.severity
        FROM incident_entities ie
        JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        WHERE ie.value LIKE ?
        LIMIT 30
        """,
        [f"%{q}%"],
    )
    nodes, edges, seen = [], [], set()
    def add_node(nid, label, ntype):
        if nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "label": label, "type": ntype})

    for r in rows:
        ent_id = f"ent:{r['value']}"
        tkt_id = f"tkt:{r['ticket_number'] or r['incident_id'][:8]}"
        add_node(ent_id, r["value"], r["kind"])
        add_node(tkt_id, r["ticket_number"] or r["incident_id"][:8], "Incident")
        edges.append({"source": ent_id, "target": tkt_id, "label": r["severity"] or "Medium"})

    sb_rows = await turso_exec("SELECT job_id, artifact_value, verdict FROM sandbox_jobs WHERE artifact_value LIKE ? LIMIT 10", [f"%{q}%"])
    for s in sb_rows:
        sid = f"sb:{s['job_id'] or s['artifact_value']}"
        add_node(sid, f"{s['verdict'] or 'pending'}", "Sandbox")
        edges.append({"source": f"ent:{q}", "target": sid, "label": "detonated"})

    return {"nodes": nodes, "edges": edges, "matches": len(rows)}

@app.get("/api/iocs")
async def lookup_iocs(kind: str = "ALL", q: str = "", min_hits: int = 1):
    await ensure_db()
    clauses, params = [], []
    if kind != "ALL":
        clauses.append("ie.kind = ?")
        params.append(kind)
    if q.strip():
        clauses.append("ie.value LIKE ?")
        params.append(f"%{q.strip()}%")
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min_hits))
    rows = await turso_exec(
        f"""
        SELECT ie.kind, ie.value, COUNT(DISTINCT ie.incident_id) AS hit_count,
               GROUP_CONCAT(DISTINCT ir.ticket_number) AS tickets
        FROM incident_entities ie
        LEFT JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        {where_sql}
        GROUP BY ie.kind, ie.value
        HAVING hit_count >= ?
        ORDER BY hit_count DESC LIMIT 60
        """,
        params,
    )
    return {"iocs": rows}

@app.get("/api/cmdb")
async def list_cmdb_assets():
    await ensure_db()
    return await turso_exec("SELECT * FROM cmdb_assets ORDER BY last_seen_utc DESC")

@app.post("/api/cmdb/sync")
async def sync_cmdb_from_sentinel():
    await ensure_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    hb = await run_kql("Heartbeat | summarize LastSeen=max(TimeGenerated), IP=any(ComputerIP), OS=any(OSType) by Computer", "P7D")
    stmts = []
    for row in hb:
        host = row.get("Computer")
        if host:
            stmts.append((
                "INSERT INTO cmdb_assets (hostname, private_ip, os_name, last_seen_utc, source, updated_at) VALUES (?, ?, ?, ?, 'Sentinel-Heartbeat', ?) ON CONFLICT(hostname) DO UPDATE SET private_ip = excluded.private_ip, os_name = excluded.os_name, last_seen_utc = excluded.last_seen_utc, updated_at = excluded.updated_at",
                [host, row.get("IP") or "", row.get("OS") or "", row.get("LastSeen") or now_iso, now_iso],
            ))
    if stmts:
        await turso_batch(stmts)
    return {"synced_count": len(stmts), "assets": await turso_exec("SELECT * FROM cmdb_assets ORDER BY last_seen_utc DESC")}

@app.patch("/api/cmdb/{hostname}")
async def update_cmdb_asset(hostname: str, body: CmdbUpdateRequest):
    await ensure_db()
    await turso_exec("UPDATE cmdb_assets SET owner = ?, criticality = ?, updated_at = ? WHERE hostname = ?", [body.owner.strip(), body.criticality, datetime.now(timezone.utc).isoformat(), hostname])
    return {"hostname": hostname, "owner": body.owner, "criticality": body.criticality}

# --- 11. Phase 4: Detections (APT Mapping Dictionary & Live Sentinel Rules) ---
@app.get("/api/detections/apt-matches")
async def get_apt_matches():
    await ensure_db()
    rows = await turso_exec("SELECT ticket_number, title, severity FROM ir_lifecycle ORDER BY created_utc DESC LIMIT 100")
    matches = []
    for sig in APT_SIGNATURES:
        matched_tickets = []
        for r in rows:
            txt = (r.get("title") or "").lower()
            if any(kw in txt for kw in sig["keywords"]):
                matched_tickets.append(r.get("ticket_number") or "N/A")
        matches.append({
            **sig,
            "hit_count": len(matched_tickets),
            "sample_tickets": list(dict.fromkeys(matched_tickets))[:6],
        })
    return {"signatures": matches}

@app.get("/api/detections/rules")
async def get_sentinel_alert_rules():
    try:
        arm_token = await get_azure_token("https://management.azure.com/.default")
        url = f"{SENTINEL_BASE}/alertRules?api-version={SENTINEL_API_VER}"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {arm_token}"})
            if resp.status_code != 200:
                return {"rules": [], "permission_warning": f"Sentinel API returned HTTP {resp.status_code}. Grant 'Microsoft Sentinel Reader' on the App Registration to list live rules."}
            items = resp.json().get("value", [])
            rules = []
            for item in items:
                p = item.get("properties", {})
                rules.append({
                    "id": item.get("name"),
                    "name": p.get("displayName") or item.get("name"),
                    "severity": p.get("severity") or "Medium",
                    "enabled": bool(p.get("enabled", True)),
                    "tactics": p.get("tactics") or [],
                    "query": p.get("query") or "(Built-in / non-KQL rule)",
                })
            return {"rules": rules, "permission_warning": None}
    except Exception as exc:
        return {"rules": [], "permission_warning": str(exc)}

# --- 12. Hybrid Analysis v2 Sandbox ---
# --- 12. Hybrid Analysis v2 Sandbox (6-Hour Turso Cache + RAG Intelligence) ---
def _ha_headers() -> dict:
    if not HA_API_KEY:
        raise HTTPException(status_code=500, detail="HYBRID_ANALYSIS_API_KEY missing")
    return {
        "api-key": HA_API_KEY,
        "user-agent": "Falcon Sandbox",
        "accept": "application/json",
    }

async def _resolve_incident_id(ticket_number: str, explicit_incident_id: Optional[str] = None) -> Optional[str]:
    if explicit_incident_id:
        return explicit_incident_id
    if not ticket_number or ticket_number == "MANUAL":
        return None
    rows = await turso_exec(
        "SELECT incident_id FROM ir_lifecycle WHERE ticket_number = ? LIMIT 1",
        [ticket_number],
    )
    return rows[0]["incident_id"] if rows else None

async def _generate_sandbox_rag_brief(artifact: str, job_row: dict, related_incidents: list[dict]) -> str:
    if not gemini_client:
        return (
            f"Cached Hybrid Analysis result for {artifact}: Verdict={job_row.get('verdict')}, "
            f"Score={job_row.get('threat_score')}/100, Family={job_row.get('vx_family') or 'N/A'}. "
            f"Seen in {len(related_incidents)} local incident(s)."
        )
    prompt = (
        f"You are a SOC Threat Intel Analyst. Provide a concise 3-bullet RAG intelligence summary "
        f"for artifact '{artifact}' using ONLY this verified Turso telemetry:\n"
        f"- Sandbox Verdict: {job_row.get('verdict')} (Threat Score: {job_row.get('threat_score')}/100)\n"
        f"- Malware/Scanner Family: {job_row.get('vx_family') or 'None'}\n"
        f"- MITRE ATT&CK Tags: {job_row.get('mitre_tags') or '[]'}\n"
        f"- Last Detonated (UTC): {job_row.get('updated_at')}\n"
        f"- Correlated Sentinel Incidents in DB: {related_incidents or 'None'}\n"
        f"Keep it crisp, actionable, and under 90 words."
    )
    try:
        resp = await asyncio.wait_for(
            asyncio.to_thread(
                gemini_client.models.generate_content,
                model="gemini-3.5-flash-lite",
                contents=prompt,
                config=types.GenerateContentConfig(temperature=0.1, max_output_tokens=220),
            ),
            timeout=10.0,
        )
        return (resp.text or "").strip()
    except Exception:
        return (
            f"Cached Sandbox Verdict: {str(job_row.get('verdict')).upper()} "
            f"(Score: {job_row.get('threat_score')}/100) • Correlated Incidents: {len(related_incidents)}."
        )

@app.get("/api/sandbox/jobs")
async def list_all_sandbox_jobs(limit: int = 25):
    await ensure_db()
    rows = await turso_exec(
        "SELECT * FROM sandbox_jobs ORDER BY updated_at DESC LIMIT ?",
        [max(1, min(limit, 100))],
    )
    return {"jobs": rows}

@app.get("/api/sandbox/ticket/{ticket_number}")
async def list_ticket_sandbox_jobs(ticket_number: str):
    await ensure_db()
    rows = await turso_exec(
        "SELECT * FROM sandbox_jobs WHERE ticket_number = ? ORDER BY id DESC",
        [ticket_number],
    )
    return {"jobs": rows}

@app.get("/api/sandbox/status/{job_id}")
async def check_sandbox_job_status(job_id: str):
    await ensure_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_id = job_id.replace("qs:", "").strip()
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
        resp = await client.get(f"{HA_BASE_URL}/quick-scan/{clean_id}", headers=_ha_headers())
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"HA Status ({resp.status_code}): {resp.text[:250]}")
        qs_data = resp.json()
        finished = bool(qs_data.get("finished", False))
        sha256 = str(qs_data.get("sha256") or "")
        scanners = qs_data.get("scanners") or []
        mal = sum(1 for s in scanners if isinstance(s, dict) and (s.get("status") or "").lower() == "malicious")
        susp = sum(1 for s in scanners if isinstance(s, dict) and (s.get("status") or "").lower() == "suspicious")
        score = min(100, mal * 35 + susp * 15)
        verdict = "malicious" if mal > 0 else ("suspicious" if susp > 0 else "no specific threat")
        report_url = f"https://hybrid-analysis.com/sample/{sha256}" if sha256 else ""
        state = "SUCCESS" if finished else "IN_PROGRESS"

        if finished:
            await turso_exec(
                """UPDATE sandbox_jobs
                   SET state = 'SUCCESS', sha256 = COALESCE(NULLIF(?, ''), sha256),
                       verdict = ?, threat_score = ?, report_url = COALESCE(NULLIF(?, ''), report_url),
                       updated_at = ?
                   WHERE job_id = ?""",
                [sha256, verdict, score, report_url, now_iso, job_id],
            )
        rows = await turso_exec("SELECT * FROM sandbox_jobs WHERE job_id = ? ORDER BY id DESC LIMIT 1", [job_id])
        job = rows[0] if rows else {}
        return {
            "state": state,
            "job": job,
            "scanners": scanners,
            "report_url": report_url or job.get("report_url", ""),
        }

@app.post("/api/sandbox/submit")
async def submit_artifact_sandbox(payload: SandboxSubmitRequest):
    try:
        await ensure_db()
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        raw_val = payload.artifact_value.strip()
        norm_val = raw_val
        if payload.artifact_type == "url" and not norm_val.lower().startswith(("http://", "https://")):
            norm_val = f"https://{norm_val}"

        # 1. Check Turso DB for an existing completed scan
        existing_rows = await turso_exec(
            """SELECT * FROM sandbox_jobs
               WHERE (artifact_value = ? OR artifact_value = ? OR sha256 = ?)
                 AND state = 'SUCCESS'
               ORDER BY updated_at DESC LIMIT 1""",
            [norm_val, raw_val, raw_val.lower()],
        )

        if existing_rows:
            cached = existing_rows[0]
            updated_str = cached.get("updated_at") or cached.get("created_at")
            age_hours = 999.0
            if updated_str:
                try:
                    prev_dt = datetime.fromisoformat(updated_str.replace("Z", "+00:00"))
                    if prev_dt.tzinfo is None:
                        prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                    age_hours = (now_dt - prev_dt).total_seconds() / 3600.0
                except Exception:
                    age_hours = 999.0

            # If < 6 hours old and force_retry is False -> return Turso Cache + RAG brief
            if age_hours < 6.0 and not payload.force_retry:
                rel_incidents = await turso_exec(
                    """SELECT DISTINCT ir.ticket_number, ir.title, ir.severity, ir.current_stage, ir.ai_verdict
                       FROM incident_entities ie
                       JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
                       WHERE ie.value LIKE ? LIMIT 10""",
                    [f"%{raw_val}%"],
                )
                rag_brief = await _generate_sandbox_rag_brief(norm_val, cached, rel_incidents)
                return {
                    "state": "CACHED_FRESH",
                    "cached": True,
                    "age_hours": round(age_hours, 2),
                    "next_auto_retry_mins": max(1, int((6.0 - age_hours) * 60)),
                    "job": cached,
                    "verdict": cached.get("verdict"),
                    "threat_score": cached.get("threat_score"),
                    "sha256": cached.get("sha256"),
                    "vx_family": cached.get("vx_family"),
                    "report_url": cached.get("report_url"),
                    "rag_summary": rag_brief,
                    "related_incidents": rel_incidents,
                }

        # 2. No cache, > 6 hours old, or force_retry=True -> Query Hybrid Analysis v2
        inc_id = await _resolve_incident_id(payload.ticket_number, payload.incident_id)
        ticket_num = payload.ticket_number.strip() or "MANUAL"

        async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
            if payload.artifact_type == "hash":
                resp = await client.post(f"{HA_BASE_URL}/search/hash", headers=_ha_headers(), data={"hash": raw_val})
                if resp.status_code != 200:
                    raise HTTPException(status_code=502, detail=f"HA Hash ({resp.status_code}): {resp.text[:250]}")
                results = resp.json()
                if not isinstance(results, list) or not results:
                    return {"state": "NOT_FOUND", "message": "Hash not indexed in Hybrid Analysis v2."}
                top = results[0]
                sha256 = str(top.get("sha256") or raw_val).lower()
                verdict = str(top.get("verdict") or "unknown")
                score = top.get("threat_score")
                vx_family = str(top.get("vx_family") or "")
                mitre_tags = json.dumps([m.get("attck_id") for m in (top.get("mitre_attcks") or []) if m.get("attck_id")])
                report_url = f"https://hybrid-analysis.com/sample/{sha256}"

                if existing_rows:
                    await turso_exec(
                        """UPDATE sandbox_jobs
                           SET verdict = ?, threat_score = ?, vx_family = ?, mitre_tags = ?,
                               report_url = ?, state = 'SUCCESS', updated_at = ?
                           WHERE id = ?""",
                        [verdict, score, vx_family, mitre_tags, report_url, now_iso, existing_rows[0]["id"]],
                    )
                else:
                    await turso_exec(
                        """INSERT INTO sandbox_jobs (incident_id, ticket_number, artifact_type, artifact_value, environment_id, job_id, sha256, state, verdict, threat_score, vx_family, mitre_tags, report_url, created_at, updated_at)
                           VALUES (?, ?, 'hash', ?, ?, ?, ?, 'SUCCESS', ?, ?, ?, ?, ?, ?, ?)""",
                        [inc_id, ticket_num, raw_val, payload.environment_id, str(top.get("job_id") or ""), sha256, verdict, score, vx_family, mitre_tags, report_url, now_iso, now_iso],
                    )
                saved = (await turso_exec("SELECT * FROM sandbox_jobs WHERE sha256 = ? ORDER BY updated_at DESC LIMIT 1", [sha256]))[0]
                return {
                    "state": "SUCCESS",
                    "cached": False,
                    "job": saved,
                    "verdict": verdict,
                    "threat_score": score,
                    "sha256": sha256,
                    "vx_family": vx_family,
                    "report_url": report_url,
                }

            # URL QuickScan via Hybrid Analysis v2 (/quick-scan/url)
            qs_resp = await client.post(
                f"{HA_BASE_URL}/quick-scan/url",
                headers=_ha_headers(),
                data={"scan_type": "all", "url": norm_val, "comment": f"IRNext Case {ticket_num}"},
            )
            if qs_resp.status_code not in (200, 201):
                raise HTTPException(status_code=502, detail=f"HA QuickScan ({qs_resp.status_code}): {qs_resp.text[:300]}")
            qs_data = qs_resp.json()
            scan_id = str(qs_data.get("id") or "")
            sha256 = str(qs_data.get("sha256") or "").lower()
            finished = bool(qs_data.get("finished", False))
            scanners = qs_data.get("scanners") or []
            mal = sum(1 for s in scanners if isinstance(s, dict) and (s.get("status") or "").lower() == "malicious")
            susp = sum(1 for s in scanners if isinstance(s, dict) and (s.get("status") or "").lower() == "suspicious")
            score = min(100, mal * 35 + susp * 15)
            verdict = "malicious" if mal > 0 else ("suspicious" if susp > 0 else "no specific threat")
            report_url = f"https://hybrid-analysis.com/sample/{sha256}" if sha256 else ""
            job_state = "SUCCESS" if finished else "IN_PROGRESS"
            job_id_str = f"qs:{scan_id}" if scan_id else ""

            if existing_rows:
                await turso_exec(
                    """UPDATE sandbox_jobs
                       SET job_id = ?, sha256 = COALESCE(NULLIF(?, ''), sha256),
                           state = ?, verdict = ?, threat_score = ?,
                           report_url = COALESCE(NULLIF(?, ''), report_url), updated_at = ?
                       WHERE id = ?""",
                    [job_id_str, sha256, job_state, verdict if finished else None, score if finished else None, report_url, now_iso, existing_rows[0]["id"]],
                )
            else:
                await turso_exec(
                    """INSERT INTO sandbox_jobs (incident_id, ticket_number, artifact_type, artifact_value, environment_id, job_id, sha256, state, verdict, threat_score, vx_family, mitre_tags, report_url, created_at, updated_at)
                       VALUES (?, ?, 'url', ?, ?, ?, ?, ?, ?, ?, 'QuickScan', '[]', ?, ?, ?)""",
                    [inc_id, ticket_num, norm_val, payload.environment_id, job_id_str, sha256, job_state, verdict if finished else None, score if finished else None, report_url, now_iso, now_iso],
                )

            saved_rows = await turso_exec("SELECT * FROM sandbox_jobs WHERE artifact_value = ? ORDER BY updated_at DESC LIMIT 1", [norm_val])
            return {
                "state": job_state,
                "cached": False,
                "job_id": job_id_str,
                "job": saved_rows[0] if saved_rows else {},
                "verdict": verdict if finished else None,
                "threat_score": score if finished else None,
                "sha256": sha256,
                "scanners": scanners,
                "report_url": report_url,
            }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Sandbox error: {type(exc).__name__}: {str(exc)}")


OSINT_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

_IOC_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IOC_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def _extract_iocs(text: str) -> list[str]:
    found = set()
    for cve in _IOC_CVE_RE.findall(text):
        found.add(cve.upper())
    for ip in _IOC_IP_RE.findall(text):
        if not ip.startswith(("127.", "10.", "192.168.")):
            found.add(ip)
    return sorted(found)[:6]

@app.get("/api/intel/feed")
async def get_osint_intel_feed():
    items = []
    async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
        for source_name, feed_url in OSINT_FEEDS:
            try:
                resp = await client.get(feed_url, headers={"User-Agent": "IRNext-SOC/4.0"})
                if resp.status_code != 200:
                    continue
                root = ET.fromstring(resp.content)
                for entry in root.findall(".//item")[:6]:
                    title = (entry.findtext("title") or "").strip()
                    link = (entry.findtext("link") or "").strip()
                    pub = (entry.findtext("pubDate") or "").strip()[:16]
                    desc = re.sub(r"<[^>]+>", "", (entry.findtext("description") or "")).strip()
                    items.append({
                        "source": source_name,
                        "title": title,
                        "link": link,
                        "published": pub,
                        "summary": desc[:280],
                        "iocs": _extract_iocs(f"{title} {desc}"),
                    })
            except Exception:
                continue
    return {"items": items[:18]}

import ipaddress

_geo_cache: dict[str, dict] = {}
# Default target destination for attack arcs (Hyderabad / India SOC Lab)
SOC_TARGET = {"lat": 17.3850, "lng": 78.4867, "label": "MKRYPT SOC Lab (Hyderabad)"}

def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return False

@app.get("/api/intel/ip-reputation/{ip}")
async def get_ip_reputation(ip: str, force: bool = False, caller: str = "Human"):
    await ensure_db()
    ip_clean = ip.strip()
    caller_clean = caller.strip() or "Human"
    if not _is_public_ip(ip_clean):
        return {
            "ip": ip_clean,
            "is_private": True,
            "risk": "Internal",
            "isp": "Private Network",
            "is_vpn_proxy": False,
            "abuse_score": 0,
            "called_by": caller_clean,
            "cached": True,
        }

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    # 1. Check 24-hour Turso cache
    if not force:
        cached_rows = await turso_exec(
            "SELECT * FROM ip_reputation_cache WHERE ip = ? LIMIT 1",
            [ip_clean],
        )
        if cached_rows:
            c = cached_rows[0]
            try:
                prev_dt = datetime.fromisoformat(str(c["updated_at"]).replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                age_hours = (now_dt - prev_dt).total_seconds() / 3600.0
                if age_hours < 24.0:
                    return {
                        "ip": ip_clean,
                        "is_private": bool(c.get("is_private")),
                        "country": c.get("country") or "Unknown",
                        "city": c.get("city") or "",
                        "isp": c.get("isp") or "",
                        "as": c.get("as_info") or "",
                        "is_vpn_proxy": bool(c.get("is_vpn_proxy")),
                        "is_hosting": bool(c.get("is_hosting")),
                        "abuse_score": c.get("abuse_score"),
                        "risk": c.get("risk") or "Unknown",
                        "called_by": c.get("called_by") or caller_clean,
                        "call_count": c.get("call_count") or 1,
                        "updated_at": c.get("updated_at"),
                        "cached": True,
                        "age_hours": round(age_hours, 1),
                    }
            except Exception:
                pass

    # 2. Cache miss, >24h old, or force=True -> fetch live
    data = {
        "ip": ip_clean,
        "is_private": False,
        "country": "Unknown",
        "city": "",
        "isp": "",
        "as": "",
        "is_vpn_proxy": False,
        "is_hosting": False,
        "abuse_score": None,
        "risk": "Unknown",
        "called_by": caller_clean,
        "updated_at": now_iso,
        "cached": False,
    }
    async with httpx.AsyncClient(timeout=8.0) as client:
        try:
            r = await client.get(f"http://ip-api.com/json/{ip_clean}?fields=status,country,city,isp,as,hosting,proxy")
            if r.status_code == 200 and r.json().get("status") == "success":
                j = r.json()
                is_vpn = bool(j.get("proxy"))
                is_host = bool(j.get("hosting"))
                data.update({
                    "country": j.get("country", "Unknown"),
                    "city": j.get("city", ""),
                    "isp": j.get("isp", ""),
                    "as": j.get("as", ""),
                    "is_vpn_proxy": is_vpn,
                    "is_hosting": is_host,
                    "risk": "Suspicious (VPN/Proxy)" if is_vpn else ("Hosting/DC" if is_host else "Low / Residential"),
                })
        except Exception:
            pass

        abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        if abuse_key:
            try:
                ar = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": abuse_key, "Accept": "application/json"},
                    params={"ipAddress": ip_clean, "maxAgeInDays": 90},
                )
                if ar.status_code == 200:
                    score = ar.json().get("data", {}).get("abuseConfidenceScore", 0)
                    data["abuse_score"] = score
                    data["risk"] = "High Risk" if score >= 50 else ("Medium Risk" if score >= 15 else data["risk"])
            except Exception:
                pass

    await turso_exec(
        """INSERT INTO ip_reputation_cache
           (ip, is_private, country, city, isp, as_info, is_vpn_proxy, is_hosting, abuse_score, risk, called_by, call_count, updated_at)
           VALUES (?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
           ON CONFLICT(ip) DO UPDATE SET
           country = excluded.country, city = excluded.city, isp = excluded.isp,
           as_info = excluded.as_info, is_vpn_proxy = excluded.is_vpn_proxy,
           is_hosting = excluded.is_hosting, abuse_score = excluded.abuse_score,
           risk = excluded.risk, called_by = excluded.called_by,
           call_count = COALESCE(ip_reputation_cache.call_count, 0) + 1,
           updated_at = excluded.updated_at""",
        [
            ip_clean, data["country"], data["city"], data["isp"], data["as"],
            1 if data["is_vpn_proxy"] else 0, 1 if data["is_hosting"] else 0,
            data["abuse_score"], data["risk"], caller_clean, now_iso,
        ],
    )
    return data


@app.get("/api/intel/ti-cache")
async def list_ti_cache():
    await ensure_db()
    rows = await turso_exec(
        "SELECT * FROM ip_reputation_cache ORDER BY updated_at DESC LIMIT 200"
    )
    return {"total": len(rows), "items": rows}

@app.get("/api/detections/threat-map")
async def get_threat_map_data():
    await ensure_db()
    rows = await turso_exec(
        """
        SELECT ie.value AS ip, COUNT(DISTINCT ie.incident_id) AS hit_count,
               MAX(ir.severity) AS severity,
               MAX(ir.ticket_number) AS sample_ticket,
               MAX(ir.title) AS sample_title
        FROM incident_entities ie
        LEFT JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        WHERE ie.kind = 'Ip'
        GROUP BY ie.value
        ORDER BY hit_count DESC
        LIMIT 30
        """
    )

    public_rows = [r for r in rows if _is_public_ip(r.get("ip") or "")]
    to_lookup = [r["ip"] for r in public_rows if r["ip"] not in _geo_cache]

    if to_lookup:
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                batch_payload = [{"query": ip, "fields": "query,status,country,city,lat,lon,isp,as"} for ip in to_lookup[:30]]
                resp = await client.post("http://ip-api.com/batch", json=batch_payload)
                if resp.status_code == 200:
                    for item in resp.json():
                        if item.get("status") == "success":
                            _geo_cache[item["query"]] = {
                                "lat": item.get("lat"),
                                "lng": item.get("lon"),
                                "country": item.get("country", "Unknown"),
                                "city": item.get("city", ""),
                                "isp": item.get("isp", ""),
                            }
            except Exception:
                pass

    arcs, points = [], []
    sev_colors = {
        "Critical": "#f43f5e",
        "High": "#fb7185",
        "Medium": "#f59e0b",
        "Low": "#22d3ee",
        "Informational": "#38bdf8",
    }

    for r in public_rows:
        geo = _geo_cache.get(r["ip"])
        if not geo or geo.get("lat") is None:
            continue
        sev = r.get("severity") or "Medium"
        color = sev_colors.get(sev, "#22d3ee")
        arcs.append({
            "ip": r["ip"],
            "country": geo["country"],
            "city": geo["city"],
            "isp": geo["isp"],
            "hits": r["hit_count"],
            "severity": sev,
            "ticket": r.get("sample_ticket") or "N/A",
            "title": r.get("sample_title") or "Security Alert",
            "startLat": geo["lat"],
            "startLng": geo["lng"],
            "endLat": SOC_TARGET["lat"],
            "endLng": SOC_TARGET["lng"],
            "color": color,
        })
        points.append({
            "lat": geo["lat"],
            "lng": geo["lng"],
            "size": min(0.8, 0.25 + (r["hit_count"] * 0.08)),
            "color": color,
            "label": f"{r['ip']} ({geo['city']}, {geo['country']}) • {r['hit_count']} hits",
        })

    return {
        "target": SOC_TARGET,
        "total_ips": len(arcs),
        "arcs": arcs,
        "points": points,
    }
ALLOWED_EXPLORER_TABLES = {
    "incidents_joined": {
        "label": "Incidents (Full Joined)",
        "sql": """
            SELECT
                ir.incident_id,
                COALESCE(ir.ticket_number, CASE WHEN ts.incident_number IS NOT NULL THEN printf('INC-%05d', ts.incident_number) END) AS ticket_number,
                ir.title,
                ir.severity,
                ir.assignee,
                ir.current_stage,
                ts.snow_state,
                ir.ai_verdict,
                ir.sla_minutes,
                ir.created_utc,
                ir.assigned_utc,
                ir.acknowledged_utc,
                ir.contained_utc,
                ir.eradicated_utc,
                ir.resolved_utc,
                ir.last_justification,
                (SELECT GROUP_CONCAT(kind || ': ' || value, ' | ')
                 FROM incident_entities ie WHERE ie.incident_id = ir.incident_id) AS entities,
                (SELECT COUNT(*) FROM work_notes wn WHERE wn.incident_id = ir.incident_id) AS note_count,
                (SELECT COUNT(*) FROM sandbox_jobs sj WHERE sj.ticket_number = ir.ticket_number) AS sandbox_count
            FROM ir_lifecycle ir
            LEFT JOIN ticket_state ts ON ir.incident_id = ts.incident_id
        """,
        "date_col": "ir.created_utc",
        "search_cols": ["ir.ticket_number", "ir.title", "ir.assignee", "ir.ai_verdict", "ir.last_justification", "ir.incident_id"],
        "has_severity": True, "has_stage": True, "has_assignee": True, "has_verdict": True,
    },
    "work_notes": {
        "label": "Work Notes",
        "sql": "SELECT id, incident_id, author, note, synced_to_sentinel, sync_error, created_at FROM work_notes",
        "date_col": "created_at",
        "search_cols": ["incident_id", "author", "note", "sync_error"],
        "has_severity": False, "has_stage": False, "has_assignee": False, "has_verdict": False,
    },
    "incident_entities": {
        "label": "Incident Entities",
        "sql": """
            SELECT ie.id, ie.incident_id, ir.ticket_number, ie.kind, ie.value, ir.severity, ir.created_utc
            FROM incident_entities ie
            LEFT JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        """,
        "date_col": "ir.created_utc",
        "search_cols": ["ie.kind", "ie.value", "ir.ticket_number", "ie.incident_id"],
        "has_severity": True, "has_stage": False, "has_assignee": False, "has_verdict": False,
    },
    "sandbox_jobs": {
        "label": "Sandbox Jobs",
        "sql": """
            SELECT id, incident_id, ticket_number, artifact_type, artifact_value, environment_id,
                   job_id, sha256, state, verdict, threat_score, vx_family, mitre_tags, report_url, created_at, updated_at
            FROM sandbox_jobs
        """,
        "date_col": "created_at",
        "search_cols": ["ticket_number", "artifact_value", "sha256", "verdict", "vx_family", "state"],
        "has_severity": False, "has_stage": False, "has_assignee": False, "has_verdict": False,
    },
    "cmdb_assets": {
        "label": "CMDB Assets",
        "sql": "SELECT hostname, private_ip, os_name, owner, criticality, last_seen_utc, source, updated_at FROM cmdb_assets",
        "date_col": "last_seen_utc",
        "search_cols": ["hostname", "private_ip", "os_name", "owner", "criticality"],
        "has_severity": False, "has_stage": False, "has_assignee": False, "has_verdict": False,
    },
    "saved_hunts": {
        "label": "Saved Hunts",
        "sql": "SELECT id, name, description, dialect, query_text, mitre_tags, created_by, created_at FROM saved_hunts",
        "date_col": "created_at",
        "search_cols": ["name", "description", "dialect", "query_text", "created_by"],
        "has_severity": False, "has_stage": False, "has_assignee": False, "has_verdict": False,
    },
    "analysts": {
        "label": "Analysts",
        "sql": "SELECT id, name, role, email FROM analysts",
        "date_col": None,
        "search_cols": ["id", "name", "role", "email"],
        "has_severity": False, "has_stage": False, "has_assignee": False, "has_verdict": False,
    },
}

def _build_explorer_query(
    table: str, q: str = "", severity: str = "ALL", stage: str = "ALL",
    assignee: str = "ALL", verdict: str = "ALL", from_date: str = "",
    to_date: str = "", sort_dir: str = "DESC", limit: int = 500,
):
    cfg = ALLOWED_EXPLORER_TABLES.get(table)
    if not cfg:
        raise HTTPException(status_code=400, detail=f"Unsupported table: {table}")

    clauses, params = [], []
    if q.strip():
        like = f"%{q.strip()}%"
        or_parts = [f"COALESCE({col}, '') LIKE ?" for col in cfg["search_cols"]]
        clauses.append(f"({' OR '.join(or_parts)})")
        params.extend([like] * len(cfg["search_cols"]))
    if cfg["has_severity"] and severity and severity != "ALL":
        clauses.append("ir.severity = ?"); params.append(severity)
    if cfg["has_stage"] and stage and stage != "ALL":
        clauses.append("ir.current_stage = ?"); params.append(stage)
    if cfg["has_assignee"] and assignee and assignee != "ALL":
        clauses.append("ir.assignee = ?"); params.append(assignee)
    if cfg["has_verdict"] and verdict and verdict != "ALL":
        clauses.append("ir.ai_verdict = ?"); params.append(verdict)

    date_col = cfg["date_col"]
    if date_col:
        if from_date:
            clauses.append(f"{date_col} >= ?")
            params.append(from_date if "T" in from_date else f"{from_date}T00:00:00Z")
        if to_date:
            clauses.append(f"{date_col} <= ?")
            params.append(to_date if "T" in to_date else f"{to_date}T23:59:59Z")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_dir = "ASC" if sort_dir.upper() == "ASC" else "DESC"
    order_sql = f"ORDER BY {date_col} {order_dir}" if date_col else ""
    safe_limit = max(1, min(int(limit or 500), 2000))
    return f"{cfg['sql']} {where_sql} {order_sql} LIMIT {safe_limit}", params

@app.get("/api/explorer/tables")
async def list_explorer_tables():
    await ensure_db()
    counts = await turso_batch([
        ("SELECT COUNT(*) AS cnt FROM ir_lifecycle", None),
        ("SELECT COUNT(*) AS cnt FROM work_notes", None),
        ("SELECT COUNT(*) AS cnt FROM incident_entities", None),
        ("SELECT COUNT(*) AS cnt FROM sandbox_jobs", None),
        ("SELECT COUNT(*) AS cnt FROM cmdb_assets", None),
        ("SELECT COUNT(*) AS cnt FROM saved_hunts", None),
        ("SELECT COUNT(*) AS cnt FROM analysts", None),
    ])
    keys = ["incidents_joined", "work_notes", "incident_entities", "sandbox_jobs", "cmdb_assets", "saved_hunts", "analysts"]
    return {
        "tables": [
            {"id": k, "label": ALLOWED_EXPLORER_TABLES[k]["label"], "row_count": counts[i][0]["cnt"] if counts[i] else 0}
            for i, k in enumerate(keys)
        ]
    }

@app.get("/api/explorer/query")
async def query_explorer_data(
    table: str = "incidents_joined", q: str = "", severity: str = "ALL",
    stage: str = "ALL", assignee: str = "ALL", verdict: str = "ALL",
    from_date: str = "", to_date: str = "", sort_dir: str = "DESC", limit: int = 500,
):
    await ensure_db()
    sql, params = _build_explorer_query(table, q, severity, stage, assignee, verdict, from_date, to_date, sort_dir, limit)
    rows = await turso_exec(sql, params)
    return {"table": table, "total": len(rows), "columns": list(rows[0].keys()) if rows else [], "rows": rows}

@app.get("/api/explorer/export")
async def export_explorer_data(
    table: str = "incidents_joined", format: str = "csv", q: str = "",
    severity: str = "ALL", stage: str = "ALL", assignee: str = "ALL",
    verdict: str = "ALL", from_date: str = "", to_date: str = "",
    sort_dir: str = "DESC", limit: int = 2000,
):
    await ensure_db()
    sql, params = _build_explorer_query(table, q, severity, stage, assignee, verdict, from_date, to_date, sort_dir, limit)
    rows = await turso_exec(sql, params)
    fmt = format.lower()
    fname = f"mkrypt_{table}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M')}"
    if fmt == "json":
        return StreamingResponse(
            iter([json.dumps({"table": table, "count": len(rows), "rows": rows}, indent=2)]),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename={fname}.json"},
        )
    delimiter = "\t" if fmt == "tsv" else ","
    ext = "tsv" if fmt == "tsv" else "csv"
    buf = io.StringIO()
    if rows:
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()), delimiter=delimiter)
        writer.writeheader()
        writer.writerows(rows)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/tab-separated-values" if ext == "tsv" else "text/csv",
        headers={"Content-Disposition": f"attachment; filename={fname}.{ext}"},
    )

@app.get("/api/intel/tuning-advisor")
async def get_tuning_and_action_advisor():
    await ensure_db()
    inc_rows, entity_rows, sb_rows = await turso_batch([
        ("SELECT incident_id, ticket_number, title, severity, current_stage, ai_verdict FROM ir_lifecycle", None),
        ("SELECT kind, value, COUNT(DISTINCT incident_id) AS hits FROM incident_entities GROUP BY kind, value HAVING hits >= 2 ORDER BY hits DESC LIMIT 10", None),
        ("SELECT artifact_value, verdict, threat_score FROM sandbox_jobs WHERE verdict IN ('malicious', 'suspicious') ORDER BY updated_at DESC LIMIT 10", None),
    ])

    # 1. Per-Rule Accuracy & Noise Analysis
    rule_stats = {}
    open_high = []
    for r in inc_rows:
        title = r.get("title") or "Untitled Alert"
        st = rule_stats.setdefault(title, {"title": title, "total": 0, "tp": 0, "fp": 0, "bp": 0, "open": 0})
        st["total"] += 1
        v = (r.get("ai_verdict") or "").lower()
        if "true" in v:
            st["tp"] += 1
        elif "false" in v:
            st["fp"] += 1
        elif "benign" in v:
            st["bp"] += 1
        if (r.get("current_stage") or "Assignment") != "Resolution":
            st["open"] += 1
            if (r.get("severity") or "") in ("High", "Critical"):
                open_high.append(r.get("ticket_number") or r["incident_id"][:8])

    tuning_suggestions = []
    total_tp = total_fp = 0
    for s in rule_stats.values():
        total_tp += s["tp"]
        total_fp += s["fp"]
        closed_eval = s["tp"] + s["fp"] + s["bp"]
        fp_rate = round((s["fp"] / closed_eval) * 100, 1) if closed_eval else 0.0
        s["precision_pct"] = round((s["tp"] / (s["tp"] + s["fp"])) * 100, 1) if (s["tp"] + s["fp"]) else None
        s["fp_rate_pct"] = fp_rate

        if s["fp"] >= 2 or (closed_eval >= 2 and fp_rate >= 50):
            tuning_suggestions.append({
                "rule": s["title"],
                "severity": "Tune Rule",
                "reason": f"{s['fp']}/{closed_eval} closed alerts were False Positives ({fp_rate}% FP rate).",
                "action": "Add allowlist exclusion (known scanner/admin account/IP) or raise aggregation threshold in Sentinel KQL.",
            })
        elif s["total"] >= 3 and s["tp"] == 0 and s["open"] >= 2:
            tuning_suggestions.append({
                "rule": s["title"],
                "severity": "Review Threshold",
                "reason": f"{s['total']} occurrences with {s['open']} still open and 0 confirmed True Positives.",
                "action": "Review alert grouping and KQL lookback window to reduce analyst fatigue.",
            })

    # 2. Recommended Actions Required
    actions_required = []
    if open_high:
        actions_required.append({
            "priority": "High",
            "category": "Backlog Containment",
            "detail": f"{len(open_high)} open High/Critical incident(s): {', '.join(open_high[:5])}.",
            "action": "Prioritize immediate triage, run AI Triage, and advance to Containment.",
        })
    for e in entity_rows[:5]:
        actions_required.append({
            "priority": "Medium",
            "category": "Repeat Offender",
            "detail": f"{e['kind']} '{e['value']}' appeared in {e['hits']} separate incidents.",
            "action": f"Investigate in Entity 360 Map; consider blocking/isolating {e['value']} if unauthorized.",
        })
    for s in sb_rows[:5]:
        actions_required.append({
            "priority": "High" if s.get("verdict") == "malicious" else "Medium",
            "category": "Malicious Sandbox Artifact",
            "detail": f"{s['artifact_value']} flagged as {s['verdict'].upper()} (score {s.get('threat_score')}/100).",
            "action": "Block indicator in Defender/Firewall and run a retroactive KQL hunt across 30d logs.",
        })

    overall_precision = round((total_tp / (total_tp + total_fp)) * 100, 1) if (total_tp + total_fp) else None

    return {
        "overall_precision_pct": overall_precision,
        "total_incidents": len(inc_rows),
        "total_tp": total_tp,
        "total_fp": total_fp,
        "rule_scorecard": sorted(rule_stats.values(), key=lambda x: x["total"], reverse=True)[:10],
        "actions_required": actions_required,
        "tuning_suggestions": tuning_suggestions,
    }

@app.get("/api/intel/verdict-correlation")
async def get_ai_human_correlation():
    await ensure_db()
    rows = await turso_exec(
        """
        SELECT incident_id, ticket_number, title, ai_verdict, human_verdict
        FROM ir_lifecycle
        WHERE ai_verdict IS NOT NULL AND human_verdict IS NOT NULL
        ORDER BY resolved_utc DESC, created_utc DESC
        LIMIT 200
        """
    )

    labels = ["True Positive", "Benign Positive", "False Positive", "Needs Investigation"]
    matrix = {ai: {hu: 0 for hu in labels[:3]} for ai in labels}
    agreed = 0
    compared = 0
    mismatches = []

    for r in rows:
        ai = (r.get("ai_verdict") or "").strip()
        hu = (r.get("human_verdict") or "").strip()
        if not ai or not hu:
            continue

        compared += 1
        if ai in matrix and hu in matrix[ai]:
            matrix[ai][hu] += 1
        if ai == hu:
            agreed += 1
        else:
            mismatches.append({
                "ticket_number": r.get("ticket_number") or r["incident_id"][:8],
                "title": r.get("title") or "Untitled",
                "ai_verdict": ai,
                "human_verdict": hu,
            })

    return {
        "total_compared": compared,
        "agreed_count": agreed,
        "disagreed_count": compared - agreed,
        "agreement_pct": round((agreed / compared) * 100, 1) if compared else None,
        "labels": labels[:3],
        "ai_labels": labels,
        "matrix": matrix,
        "mismatches": mismatches[:10],
    }

@app.get("/api/intel/learning-metrics")
async def get_learning_metrics():
    await ensure_db()
    rows = await turso_exec(
        """
        SELECT incident_id, ticket_number, title, severity, current_stage,
               ai_verdict, human_verdict, last_justification, embedding_json, created_utc
        FROM ir_lifecycle
        ORDER BY created_utc ASC
        """
    )

    total = len(rows)
    embedded_count = sum(1 for r in rows if r.get("embedding_json"))
    rag_coverage_pct = round((embedded_count / total) * 100, 1) if total else 0.0

    # Per-rule agreement & earned autonomy gate
    rule_map = {}
    compared_cases = []
    for r in rows:
        ai = r.get("ai_verdict")
        hu = r.get("human_verdict")
        title = r.get("title") or "Untitled Alert"
        st = rule_map.setdefault(title, {
            "rule": title,
            "total": 0,
            "verified": 0,
            "agreed": 0,
            "disagreed": 0,
            "fp": 0,
        })
        st["total"] += 1
        if hu and "false" in hu.lower():
            st["fp"] += 1
        if ai and hu:
            compared_cases.append(r)
            st["verified"] += 1
            if ai == hu:
                st["agreed"] += 1
            else:
                st["disagreed"] += 1

    rule_autonomy = []
    auto_eligible_count = 0
    for st in rule_map.values():
        v = st["verified"]
        acc = round((st["agreed"] / v) * 100, 1) if v else None
        if v >= 10 and acc is not None and acc >= 95.0:
            tier = "Auto-Triage Eligible"
            auto_eligible_count += 1
        elif v >= 3 and acc is not None and acc >= 80.0:
            tier = "Draft Mode"
        else:
            tier = "Human-in-the-Loop"
        rule_autonomy.append({
            **st,
            "agreement_pct": acc,
            "tier": tier,
        })

    # False Positive Reduction Trend (first half vs second half of closed/verified cases)
    closed_with_verdict = [r for r in rows if r.get("human_verdict") or r.get("ai_verdict")]
    half = len(closed_with_verdict) // 2
    fp_first_half = fp_second_half = None
    if half >= 2:
        early = closed_with_verdict[:half]
        recent = closed_with_verdict[-half:]
        fp_first_half = round(
            sum(1 for r in early if "false" in (r.get("human_verdict") or r.get("ai_verdict") or "").lower()) / len(early) * 100, 1
        )
        fp_second_half = round(
            sum(1 for r in recent if "false" in (r.get("human_verdict") or r.get("ai_verdict") or "").lower()) / len(recent) * 100, 1
        )

    overall_agreed = sum(1 for r in compared_cases if r.get("ai_verdict") == r.get("human_verdict"))
    overall_acc = round((overall_agreed / len(compared_cases)) * 100, 1) if compared_cases else None

    return {
        "total_incidents": total,
        "embedded_count": embedded_count,
        "rag_coverage_pct": rag_coverage_pct,
        "total_compared": len(compared_cases),
        "overall_agreement_pct": overall_acc,
        "auto_eligible_rules": auto_eligible_count,
        "fp_trend": {
            "early_pct": fp_first_half,
            "recent_pct": fp_second_half,
        },
        "rule_autonomy": sorted(
            rule_autonomy,
            key=lambda x: (x["verified"], x["total"]),
            reverse=True,
        )[:12],
    }

class AnnotateKqlRequest(BaseModel):
    incident_id: str
    query: str = ""
    rows: list[dict] = []
    human_question: str = ""
    human_reply: str = ""
    author: str = "Mohan Krishna"

class RowAnnotation(BaseModel):
    row_index: int
    severity: Literal["high", "medium"]
    reason: str

class AnnotateKqlResponse(BaseModel):
    summary: str
    recommended_verdict: Literal["True Positive", "Benign Positive", "False Positive", "Needs Investigation"]
    needs_human_review: bool = False
    human_question: str = ""
    flags: list[RowAnnotation]

@app.post("/api/hunt/annotate-kql")
async def annotate_kql_with_ai(body: AnnotateKqlRequest, background_tasks: BackgroundTasks):
    await ensure_db()
    if not gemini_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY missing")
    if not body.rows:
        return {"summary": "No rows to analyze.", "recommended_verdict": "Needs Investigation", "flags": []}

    # If the analyst answered a Human Input Needed question, save it to Turso RAG memory first
    if body.human_reply.strip():
        now_iso = datetime.now(timezone.utc).isoformat()
        comment_id = str(uuid.uuid4())
        qa_note = f"[HITL Feedback] Q: {body.human_question.strip()} | A: {body.human_reply.strip()}"
        await turso_batch([
            (
                "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at) VALUES (?, ?, ?, ?, 0, NULL, ?)",
                [comment_id, body.incident_id, body.author, qa_note, now_iso],
            ),
            (
                "UPDATE ir_lifecycle SET last_justification = ? WHERE incident_id = ?",
                [qa_note, body.incident_id],
            ),
        ])
        background_tasks.add_task(_bg_sync_sentinel_comment, body.incident_id, comment_id, body.author, qa_note)
        background_tasks.add_task(_bg_learn_from_case, body.incident_id)

    ir_rows, ent_rows, prior_susp = await turso_batch([
        ("SELECT ticket_number, title, severity, ai_verdict, last_justification FROM ir_lifecycle WHERE incident_id = ? LIMIT 1", [body.incident_id]),
        ("SELECT kind, value FROM incident_entities WHERE incident_id = ?", [body.incident_id]),
        ("SELECT pattern_label, severity, explanation FROM evidence_timeline ORDER BY created_at DESC LIMIT 15", None),
    ])
    if not ir_rows:
        raise HTTPException(status_code=404, detail="Selected incident not found in Turso DB.")

    ir = ir_rows[0]
    ents = ", ".join(f"{e['kind']}: {e['value']}" for e in ent_rows if e.get("value"))
    inc_context = (
        f"Incident: {ir.get('ticket_number')} - {ir.get('title')} (Severity: {ir.get('severity')}) | "
        f"Entities: {ents or 'None'} | Prior AI Verdict: {ir.get('ai_verdict') or 'Pending'} | "
        f"Prior Notes: {ir.get('last_justification') or 'None'}"
    )
    prior_susp_ctx = "\n".join(
        f"- [{r['pattern_label']}/{r['severity']}] {r['explanation']}" for r in prior_susp
    ) or "None yet."

    hitl_ctx = ""
    if body.human_reply.strip():
        hitl_ctx = (
            f"\nIMPORTANT — Human Analyst Clarification Provided:\n"
            f"Previous Question: {body.human_question}\n"
            f"Analyst Answer: {body.human_reply}\n"
            f"Incorporate this human answer directly into your updated verdict and summary. "
            f"Set needs_human_review to false unless a new critical ambiguity remains.\n"
        )

    indexed_sample = [{"idx": i, **r} for i, r in enumerate(body.rows[:80])]
    prompt = (
        f"You are a Senior SOC Analyst performing Smart Mode KQL correlation.\n"
        f"Alert & RAG Context: {inc_context}\n"
        f"Previously Learned SUSP Patterns (flag similar rows again):\n{prior_susp_ctx}\n"
        f"{hitl_ctx}"
        f"KQL: {body.query}\n"
        f"Rows (0-based idx): {json.dumps(indexed_sample)}\n\n"
        f"Identify genuinely suspicious rows (matching incident IP/host, brute-force spikes like high 4625 counts, "
        f"successful 4624 after failures, suspicious EventIDs, or patterns matching Previously Learned SUSP Patterns). "
        f"Return 0-based `row_index`, `severity` ('high' or 'medium'), a crisp <=8 word `reason`, a short `summary`, and `recommended_verdict`. "
        f"If anything is unclear or requires human context to reach a conscious verdict (e.g., whether an IP/user is authorized), set `needs_human_review: true` and write a crisp `human_question` asking the analyst directly."
    )
    try:
        resp = await asyncio.wait_for(
            asyncio.to_thread(
                gemini_client.models.generate_content,
                model="gemini-3.5-flash-lite",
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=AnnotateKqlResponse,
                    temperature=0.1,
                    max_output_tokens=900,
                ),
            ),
            timeout=18.0,
        )
        return json.loads(resp.text)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI Smart Mode failed: {exc}")

class TimelineEvidenceItem(BaseModel):
    event_time_utc: Optional[str] = None
    severity: Literal["high", "medium"] = "high"
    pattern_label: str = "SUSP"
    explanation: str
    row_data: dict = {}

class SaveTimelineEvidenceRequest(BaseModel):
    incident_id: str
    kql_query: str = ""
    ai_summary: str = ""
    author: str = "Mohan Krishna"
    note: str = ""
    attachment_data: Optional[str] = None
    items: list[TimelineEvidenceItem] = []

@app.post("/api/incidents/{incident_id}/evidence-timeline")
async def save_evidence_timeline(incident_id: str, body: SaveTimelineEvidenceRequest, background_tasks: BackgroundTasks):
    await ensure_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    stmts = []

    for it in body.items:
        eid = f"ev-{str(uuid.uuid4())[:8]}"
        stmts.append((
            """INSERT INTO evidence_timeline
               (id, incident_id, event_time_utc, kql_query, pattern_label, severity, explanation, row_snapshot_json, ai_summary, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [eid, incident_id, str(it.event_time_utc or now_iso), body.kql_query, it.pattern_label, it.severity, it.explanation, json.dumps(it.row_data), body.ai_summary, body.author, now_iso],
        ))

    comment_id = str(uuid.uuid4())
    note_text = f"[Smart Mode Evidence · {len(body.items)} SUSP pattern(s)] {body.note or body.ai_summary}"
    stmts.append((
        "INSERT INTO work_notes (id, incident_id, author, note, synced_to_sentinel, sync_error, created_at, attachment_data) VALUES (?, ?, ?, ?, 0, NULL, ?, ?)",
        [comment_id, incident_id, body.author, note_text, now_iso, body.attachment_data],
    ))

    await turso_batch(stmts)
    background_tasks.add_task(_bg_sync_sentinel_comment, incident_id, comment_id, body.author, note_text)
    background_tasks.add_task(_bg_learn_from_case, incident_id)
    return {"saved_events": len(body.items), "comment_id": comment_id}


def _mins_between(start_iso: Optional[str], end_iso: Optional[str]) -> Optional[float]:
    if not start_iso or not end_iso:
        return None
    try:
        t1 = datetime.fromisoformat(str(start_iso).replace("Z", "+00:00"))
        t2 = datetime.fromisoformat(str(end_iso).replace("Z", "+00:00"))
        if t1.tzinfo is None:
            t1 = t1.replace(tzinfo=timezone.utc)
        if t2.tzinfo is None:
            t2 = t2.replace(tzinfo=timezone.utc)
        return round(max(0.0, (t2 - t1).total_seconds() / 60.0), 1)
    except Exception:
        return None

@app.get("/api/incidents/{incident_id}/report-data")
async def get_incident_report_data(incident_id: str):
    await ensure_db()
    ir_rows, ts_rows, ent_rows, note_rows, sb_rows, ev_rows = await turso_batch([
        ("SELECT * FROM ir_lifecycle WHERE incident_id = ? LIMIT 1", [incident_id]),
        ("SELECT * FROM ticket_state WHERE incident_id = ? LIMIT 1", [incident_id]),
        ("SELECT kind, value FROM incident_entities WHERE incident_id = ?", [incident_id]),
        ("SELECT author, note, synced_to_sentinel, created_at, attachment_data FROM work_notes WHERE incident_id = ? ORDER BY created_at ASC", [incident_id]),
        ("SELECT artifact_type, artifact_value, verdict, threat_score, vx_family, sha256, report_url, updated_at FROM sandbox_jobs WHERE incident_id = ? ORDER BY updated_at DESC", [incident_id]),
        ("SELECT event_time_utc, pattern_label, severity, explanation, row_snapshot_json, created_by FROM evidence_timeline WHERE incident_id = ? ORDER BY event_time_utc ASC", [incident_id]),
    ])
    if not ir_rows:
        raise HTTPException(status_code=404, detail="Incident not found in Turso DB")

    ir = ir_rows[0]
    ts = ts_rows[0] if ts_rows else {}
    mitre = []
    try:
        mitre = json.loads(ir.get("mitre_tactics") or "[]")
    except Exception:
        pass

    metrics = {
        "mtta_mins": _mins_between(ir.get("created_utc"), ir.get("acknowledged_utc") or ir.get("assigned_utc")),
        "mtt_triage_mins": _mins_between(ir.get("acknowledged_utc") or ir.get("created_utc"), ir.get("triaged_utc")),
        "mttc_mins": _mins_between(ir.get("created_utc"), ir.get("contained_utc")),
        "mtte_mins": _mins_between(ir.get("created_utc"), ir.get("eradicated_utc")),
        "mttr_mins": _mins_between(ir.get("created_utc"), ir.get("resolved_utc")),
        "sla_target_mins": ir.get("sla_minutes") or 60,
    }

    return {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "incident": {
            **ir,
            "mitre_tactics_list": mitre,
            "snow_state": ts.get("snow_state") or "Resolved",
            "ai_analysis": ts.get("ai_analysis") or "",
        },
        "metrics": metrics,
        "entities": ent_rows,
        "work_notes": note_rows,
        "sandbox_jobs": sb_rows,
        "evidence_timeline": ev_rows,
    }

_TEST_KEYWORDS = (
    "testing", "test alert", "part of test", "authorized test",
    "lab test", "pentest", "red team", "simulation",
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

async def _get_testing_ips(ip_list: Optional[list[str]] = None) -> dict[str, dict]:
    """Tags an IP as 'Likely Testing' ONLY if that exact IP is explicitly named in a testing note/closure."""
    await ensure_db()
    rows = await turso_exec(
        """
        SELECT ie.incident_id, ie.value AS ip, ir.ticket_number, ir.human_verdict,
               ir.last_justification, wn.note
        FROM incident_entities ie
        JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        LEFT JOIN work_notes wn ON ie.incident_id = wn.incident_id
        WHERE ie.kind = 'Ip'
          AND (
            lower(COALESCE(ir.last_justification, '')) LIKE '%test%'
            OR lower(COALESCE(wn.note, '')) LIKE '%test%'
          )
        ORDER BY ir.created_utc DESC
        LIMIT 200
        """
    )

    testing_map: dict[str, dict] = {}
    filter_set = {ip.strip() for ip in ip_list} if ip_list else None

    for r in rows:
        ip = str(r.get("ip") or "").strip()
        if not ip or (filter_set is not None and ip not in filter_set):
            continue
        blob = f"{r.get('last_justification') or ''} {r.get('note') or ''}"
        if not any(kw in blob.lower() for kw in _TEST_KEYWORDS):
            continue

        # Only tag exact IP(s) named in the note
        mentioned_ips = set(_IP_RE.findall(blob))
        if mentioned_ips and ip not in mentioned_ips:
            continue

        if ip not in testing_map:
            testing_map[ip] = {
                "label": "Likely Testing",
                "ticket": r.get("ticket_number") or "N/A",
                "reason": (r.get("last_justification") or r.get("note") or "Marked as testing")[:120],
            }
    return testing_map

@app.get("/api/incidents/{incident_id}/relation-graph")
async def get_incident_relation_graph(incident_id: str):
    await ensure_db()
    ir_rows, ent_rows, ev_rows, sb_rows, note_rows = await turso_batch([
        (
            "SELECT incident_id, ticket_number, title, severity, ai_verdict, human_verdict, last_justification FROM ir_lifecycle WHERE incident_id = ? LIMIT 1",
            [incident_id],
        ),
        ("SELECT kind, value FROM incident_entities WHERE incident_id = ?", [incident_id]),
        ("SELECT id, pattern_label, severity, explanation FROM evidence_timeline WHERE incident_id = ? ORDER BY event_time_utc ASC LIMIT 30", [incident_id]),
        ("SELECT id, artifact_value, verdict, threat_score FROM sandbox_jobs WHERE incident_id = ? ORDER BY updated_at DESC LIMIT 6", [incident_id]),
        ("SELECT id, author, note FROM work_notes WHERE incident_id = ? ORDER BY created_at DESC LIMIT 12", [incident_id]),
    ])
    if not ir_rows:
        raise HTTPException(status_code=404, detail="Incident not found")

    ir = ir_rows[0]
    tkt = ir.get("ticket_number") or incident_id[:8]
    ip_vals = [str(e["value"]) for e in ent_rows if e.get("kind") == "Ip" and e.get("value")]
    testing_map = await _get_testing_ips(ip_vals) if ip_vals else {}

    nodes, edges = [], []

    # Col 0: Start (Alert Trigger)
    start_id = f"start:{incident_id}"
    nodes.append({
        "id": start_id,
        "col": 0,
        "type": "Start",
        "title": f"{tkt} · {ir.get('severity') or 'Medium'}",
        "body": ir.get("title") or "Security Incident",
        "badge": "Trigger",
        "likely_testing": False,
    })

    # Col 1: Intent (Entities & Pivots, with Likely Testing tag)
    for e in ent_rows:
        val = str(e.get("value") or "").strip()
        if not val:
            continue
        is_test = e.get("kind") == "Ip" and val in testing_map
        nid = f"ent:{e['kind']}:{val}"
        nodes.append({
            "id": nid,
            "col": 1,
            "type": "Intent",
            "title": e["kind"],
            "body": val,
            "badge": "Likely Testing" if is_test else "Pivot",
            "likely_testing": is_test,
        })
        edges.append({"source": start_id, "target": nid, "label": "spawns", "color": "#10b981"})

    # Col 2: Deduplicated Evidence Timeline (SUSP)
    ev_grouped: dict[tuple, dict] = {}
    for ev in ev_rows:
        key = (ev.get("pattern_label") or "SUSP", (ev.get("severity") or "medium").lower(), (ev.get("explanation") or "").strip())
        if key not in ev_grouped:
            ev_grouped[key] = {"id": ev["id"], "count": 0, "key": key}
        ev_grouped[key]["count"] += 1

    for g in ev_grouped.values():
        label, sev, expl = g["key"]
        is_high = sev == "high"
        nid = f"ev:{g['id']}"
        nodes.append({
            "id": nid,
            "col": 2,
            "type": "Vulnerability" if is_high else "Fact",
            "title": f"{label} ({g['count']}x)" if g["count"] > 1 else label,
            "body": expl or "Flagged KQL pattern",
            "badge": f"High · {g['count']}x" if (is_high and g["count"] > 1) else ("High" if is_high else "Fact"),
            "likely_testing": False,
        })
        edges.append({"source": start_id, "target": nid, "label": "yields", "color": "#f59e0b"})

    # Col 2: Sandbox Hits
    for sb in sb_rows:
        nid = f"sb:{sb['id']}"
        is_mal = (sb.get("verdict") or "").lower() == "malicious"
        nodes.append({
            "id": nid,
            "col": 2,
            "type": "Vulnerability" if is_mal else "Fact",
            "title": f"Sandbox · {sb.get('verdict') or 'pending'}",
            "body": f"{sb.get('artifact_value')} (Score: {sb.get('threat_score') if sb.get('threat_score') is not None else '-'})",
            "badge": "Malicious" if is_mal else "Scanned",
            "likely_testing": False,
        })
        edges.append({"source": start_id, "target": nid, "label": "yields", "color": "#f59e0b"})

    # Col 2: HITL / Testing Work Notes (deduplicated)
    seen_notes = set()
    for n in note_rows:
        txt = (n.get("note") or "").strip()
        if not txt or txt in seen_notes:
            continue
        if "[HITL" in txt or any(kw in txt.lower() for kw in _TEST_KEYWORDS):
            seen_notes.add(txt)
            nid = f"hitl:{n['id']}"
            nodes.append({
                "id": nid,
                "col": 2,
                "type": "Hint",
                "title": f"HITL / Note · {n.get('author') or 'Analyst'}",
                "body": txt[:140],
                "badge": "Testing Note" if any(kw in txt.lower() for kw in _TEST_KEYWORDS) else "Human Input",
                "likely_testing": any(kw in txt.lower() for kw in _TEST_KEYWORDS),
            })
            edges.append({"source": start_id, "target": nid, "label": "proves", "color": "#a855f7"})

    # Col 3: Digest (Final Verdict)
    verdict = ir.get("human_verdict") or ir.get("ai_verdict") or "Pending"
    digest_id = f"digest:{incident_id}"
    nodes.append({
        "id": digest_id,
        "col": 3,
        "type": "Digest",
        "title": "Verdict",
        "body": verdict + (f" — {(ir.get('last_justification') or '')[:95]}" if ir.get("last_justification") else ""),
        "badge": "Human" if ir.get("human_verdict") else "AI",
        "likely_testing": False,
    })

    col2_nodes = [x for x in nodes if x["col"] == 2]
    if col2_nodes:
        for n in col2_nodes:
            edges.append({"source": n["id"], "target": digest_id, "label": "proves", "color": "#ef4444"})
    else:
        edges.append({"source": start_id, "target": digest_id, "label": "resolves", "color": "#38bdf8"})

    return {"nodes": nodes, "edges": edges, "testing_ips": testing_map}

from itertools import combinations

async def query_turso_combo(
    hosts: Optional[list[str]] = None,
    ips: Optional[list[str]] = None,
    users: Optional[list[str]] = None,
    match_all: bool = False,
    days: int = 14,
) -> dict:
    await ensure_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    values = list(dict.fromkeys((hosts or []) + (ips or []) + (users or [])))
    if not values:
        return {"count": 0, "tickets": [], "incident_ids": []}

    placeholders = ",".join("?" for _ in values)
    having_sql = f"HAVING COUNT(DISTINCT ie.value) >= {len(values)}" if match_all else ""

    rows = await turso_exec(
        f"""
        SELECT ir.incident_id, ir.ticket_number, ir.title, ir.severity,
               COUNT(DISTINCT ie.value) AS matched_entities
        FROM incident_entities ie
        JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        WHERE ie.value IN ({placeholders})
          AND (ir.created_utc >= ? OR ir.created_utc IS NULL)
        GROUP BY ir.incident_id
        {having_sql}
        ORDER BY ir.created_utc DESC
        LIMIT 25
        """,
        values + [cutoff],
    )
    tickets = list(dict.fromkeys([r.get("ticket_number") or r["incident_id"][:8] for r in rows]))
    return {
        "count": len(rows),
        "tickets": tickets,
        "incident_ids": [r["incident_id"] for r in rows],
    }


async def query_turso_subnet_prefix(prefix: str, days: int = 14) -> dict:
    await ensure_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = await turso_exec(
        """
        SELECT DISTINCT ir.incident_id, ir.ticket_number, ie.value AS ip
        FROM incident_entities ie
        JOIN ir_lifecycle ir ON ie.incident_id = ir.incident_id
        WHERE ie.kind = 'Ip'
          AND ie.value LIKE ?
          AND (ir.created_utc >= ? OR ir.created_utc IS NULL)
        ORDER BY ir.created_utc DESC
        LIMIT 50
        """,
        [f"{prefix}%", cutoff],
    )
    tickets = list(dict.fromkeys([r.get("ticket_number") or r["incident_id"][:8] for r in rows]))
    unique_ips = list(dict.fromkeys([r["ip"] for r in rows if r.get("ip")]))
    return {
        "count": len(tickets),
        "tickets": tickets,
        "ips": unique_ips,
    }

@app.post("/api/incidents/{incident_id}/trend-combinations")
async def get_trend_combinations(incident_id: str, payload: dict):
    entities = payload.get("entities", [])
    lookback_days = int(payload.get("lookback_days", 14))

    ips = [e["value"] for e in entities if e.get("kind") == "Ip"]
    hosts = [e["value"] for e in entities if e.get("kind") == "Host"]
    users = [e["value"] for e in entities if e.get("kind") == "Account"]

    # Build /24 subnets for IP rotation checks
    subnets = sorted({f"{'.'.join(ip.split('.')[:3])}.0/24" for ip in ips if ip.count(".") == 3})

    combo_results = []
    evidence_proofs = []

    # 1. Check Host + IP Cluster
    if hosts and ips:
        res = await query_turso_combo(hosts=hosts, ips=ips, days=lookback_days)
        combo_results.append({
            "combination": f"Host ({hosts[0]}) + {len(ips)} IPs",
            "match_count": res["count"],
            "ticket_numbers": res["tickets"],
            "ai_red_flag": res["count"] >= 3,
            "flag_reason": "Repeated multi-IP targeting on same host" if res["count"] >= 3 else None,
            "kql_proof": f'SecurityEvent | where TimeGenerated > ago({lookback_days}d) | where Computer has "{hosts[0]}" and IpAddress in ({", ".join(repr(i) for i in ips)}) | summarize count() by IpAddress, EventID'
        })
        evidence_proofs.append({
            "type": "COMBO_TREND",
            "title": f"Host + IP Cluster ({res['count']} hits)",
            "source": "Turso DB + Sentinel KQL",
            "summary": f"Matched tickets: {', '.join(res['tickets']) or 'None'}",
            "raw": res
        })

    # 2. Check /24 Subnet Rotation
    for subnet in subnets:
        prefix = subnet.replace(".0/24", ".")
        matching_ips = [ip for ip in ips if ip.startswith(prefix)]
        if len(matching_ips) >= 1:
            sub_res = await query_turso_subnet_prefix(prefix=prefix, days=lookback_days)
            combo_results.append({
                "combination": f"Subnet {subnet}",
                "match_count": sub_res["count"],
                "ticket_numbers": sub_res["tickets"],
                "ai_red_flag": len(matching_ips) >= 2 or sub_res["count"] >= 3,
                "flag_reason": "Multiple IPs from same /24 subnet" if len(matching_ips) >= 2 else None,
                "kql_proof": f'SecurityEvent | where TimeGenerated > ago({lookback_days}d) | where IpAddress startswith "{prefix}" | summarize Attempts=count() by IpAddress, Computer'
            })
            if sub_res["count"] > 0:
                evidence_proofs.append({
                    "type": "SUBNET_PROOF",
                    "title": f"Subnet {subnet} Recurrence ({sub_res['count']} incidents)",
                    "source": "Turso DB (incident_entities)",
                    "summary": f"IPs seen: {', '.join(matching_ips)} | Tickets: {', '.join(sub_res['tickets'])}",
                    "raw": sub_res
                })

    # 3. Check Pairwise IP Co-Occurrence (related IPs appearing together in past incidents)
    for ip_a, ip_b in combinations(ips, 2):
        pair_res = await query_turso_combo(ips=[ip_a, ip_b], match_all=True, days=lookback_days)
        if pair_res["count"] > 0:
            combo_results.append({
                "combination": f"Co-occurring IPs: {ip_a} + {ip_b}",
                "match_count": pair_res["count"],
                "ticket_numbers": pair_res["tickets"],
                "ai_red_flag": True,
                "flag_reason": "Repeated paired source IPs across incidents",
                "kql_proof": f'SecurityEvent | where TimeGenerated > ago({lookback_days}d) | where IpAddress in ("{ip_a}", "{ip_b}") | summarize count() by Computer, IpAddress'
            })
            evidence_proofs.append({
                "type": "IP_PAIR_PROOF",
                "title": f"Co-occurrence: {ip_a} & {ip_b}",
                "source": "Turso DB",
                "summary": f"Co-occurred in {pair_res['count']} ticket(s): {', '.join(pair_res['tickets'])}",
                "raw": pair_res
            })

    # 4. Check User/Account + IP (if Account entities exist)
    if users and ips:
        usr_res = await query_turso_combo(users=users, ips=ips, days=lookback_days)
        combo_results.append({
            "combination": f"Account ({users[0]}) + {len(ips)} IPs",
            "match_count": usr_res["count"],
            "ticket_numbers": usr_res["tickets"],
            "ai_red_flag": usr_res["count"] >= 2,
            "flag_reason": "Account targeted by multiple suspicious IPs" if usr_res["count"] >= 2 else None,
            "kql_proof": f'SecurityEvent | where TimeGenerated > ago({lookback_days}d) | where Account has "{users[0]}" and IpAddress in ({", ".join(repr(i) for i in ips)})'
        })

    return {
        "incident_id": incident_id,
        "combinations": combo_results,
        "evidence_proofs": evidence_proofs
    }

@app.get("/api/intel/ip-reputation/{ip}")
async def get_ip_reputation(ip: str):
    ip_clean = ip.strip()
    if not _is_public_ip(ip_clean):
        return {"ip": ip_clean, "is_private": True, "risk": "Internal", "isp": "Private Network"}

    data = {"ip": ip_clean, "is_private": False, "country": "Unknown", "city": "", "isp": "", "as": "", "abuse_score": None, "risk": "Unknown"}
    async with httpx.AsyncClient(timeout=8.0) as client:
        try:
            r = await client.get(f"http://ip-api.com/json/{ip_clean}?fields=status,country,city,isp,as,hosting,proxy")
            if r.status_code == 200 and r.json().get("status") == "success":
                j = r.json()
                data.update({
                    "country": j.get("country", ""),
                    "city": j.get("city", ""),
                    "isp": j.get("isp", ""),
                    "as": j.get("as", ""),
                    "is_proxy": bool(j.get("proxy")),
                    "is_hosting": bool(j.get("hosting")),
                })
                if j.get("proxy") or j.get("hosting"):
                    data["risk"] = "Suspicious (Proxy/Hosting)"
                else:
                    data["risk"] = "Low / Residential"
        except Exception:
            pass

        abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        if abuse_key:
            try:
                ar = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": abuse_key, "Accept": "application/json"},
                    params={"ipAddress": ip_clean, "maxAgeInDays": 90},
                )
                if ar.status_code == 200:
                    score = ar.json().get("data", {}).get("abuseConfidenceScore", 0)
                    data["abuse_score"] = score
                    data["risk"] = "High Risk" if score >= 50 else ("Medium Risk" if score >= 15 else "Low Risk")
            except Exception:
                pass
    return data

# --- Localhost Frontend Serving ---
@app.get("/", include_in_schema=False)
async def serve_local_index():
    return FileResponse("public/index.html")