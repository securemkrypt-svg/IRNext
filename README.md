# MKRYPT - IRNext SOC Command Center

[![Live Demo](https://img.shields.io/badge/Live%20Demo-ir--next--mu.vercel.app-06b6d4?style=for-the-badge)](https://ir-next-mu.vercel.app/)
[![Portfolio](https://img.shields.io/badge/Portfolio-MKRYPT-0f172a?style=for-the-badge)](https://securemkrypt-svg.github.io/trailtwo/)
[![Stack](https://img.shields.io/badge/Stack-FastAPI%20%7C%20Turso%20%7C%20Sentinel%20%7C%20Gemini-10b981?style=for-the-badge)](#architecture)

**IRNext** is a full-stack Security Operations Center (SOC) workbench and Threat Detection portfolio platform built to unify **Microsoft Sentinel** incident response, **KQL threat hunting**, **Gemini AI RAG triage**, **Hybrid Analysis v2 sandboxing**, and **OSINT intelligence** into a single dark-mode command center.

Designed for both **hiring managers** (demonstrating end-to-end detection engineering and SOAR automation) and **cybersecurity learners** (offering an interactive workspace without requiring Entra ID admin privileges).

---

## Key Features

### 01 · Overview & Analytics
* **SOC Operations Dashboard:** Real-time KPIs (`Open Alerts`, `Critical/High`, `Closed Incidents`, `Total In Range`), Chart.js breakdowns by Top Alerts, MITRE ATT&CK Tactics, and AI Verdicts, plus custom date-range filtering.
* **Data Explorer:** Query across joined Turso tables (`incidents_joined`, `work_notes`, `incident_entities`, `sandbox_jobs`, `cmdb_assets`, `saved_hunts`, `analysts`) with **per-column live search**, **filtered CSV/TSV/JSON exports**, and **clickable `INC-xxxxx ↗` deep-links** that jump straight to the ticket in Investigate Alerts.

### 02 · Work (Incident Response)
* **Bidirectional Sentinel Sync:** Pulls live incidents from Microsoft Sentinel REST APIs, tracks local **Assign-Once** ownership and 5-stage IR lifecycles (`Assignment → Acknowledgement → Containment → Eradication → Resolution`), and pushes work notes back asynchronously without blocking the UI.
* **RAG History & AI Triage:** Scans prior incidents for exact entity matches and semantic embedding similarity (`gemini-embedding-001`) before running structured **Gemini AI Triage** (`Verdict`, `Confidence`, `Executive Summary`, `MITRE ATT&CK`, `Containment Playbook`, and `KQL Hunt Query`).

### 03 · Hunt & Investigate
* **Hunt (KQL) & Saved Hunts:** Generate KQL from natural language, execute directly against Azure Log Analytics without artificial 24-hour clamping, view results in an **ordered sticky-header table** (or toggle to Raw JSON), and save deduplicated hunts to Turso with one-click **Copy** and **▶ Run KQL**.
* **Ask AI (RAG):** Natural-language assistant grounded strictly in live Turso incident counts and severity distributions.
* **Query Builder:** Translate detection logic across **KQL ↔ SPL ↔ AQL**.
* **Entity 360 Map & IOC Lookup:** Cytoscape.js correlation graphs linking IPs, hosts, accounts, tickets, and sandbox detonations.
* **CMDB Auto-Update:** Syncs live endpoint telemetry from Sentinel `Heartbeat` logs.

### 04 · Detections
* **Live 3D Threat Map (Landing Page):** Interactive `Globe.gl` HUD plotting GeoIP attack arcs from Sentinel incident entities to the SOC Lab (`Hyderabad`).
* **APT Signatures & Alert Rules:** Maps local incident titles against built-in APT group dictionaries (APT29, APT28, Lazarus, Scattered Spider, Volt Typhoon) and inspects live Sentinel Analytics Rules.

### 05 · Hybrid Sandbox
* **Hybrid Analysis v2 Integration:** Submit URLs or SHA-256/MD5 hashes with a **6-hour Turso DB cache**, RAG intelligence briefing, correlated ticket lookups, multi-AV engine streaming, and a **Force Retry** bypass.

### 06 · Threat Intel
* **OSINT & Attack News Feed:** Pulls live advisories from CISA, The Hacker News, and BleepingComputer with regex-extracted IOCs (CVEs & public IPs), **safe copy-only URL handling** (no direct clicking), and one-click KQL detection generation.

---

## Architecture

```text
  [ Analyst / Recruiter Browser ]
        │  (Tailwind CSS + Chart.js + Globe.gl + Cytoscape.js + Ctrl+K Palette)
        ▼
  [ FastAPI Serverless Backend (Vercel) ]
     ├──► Microsoft Sentinel & Log Analytics API (OAuth2 Client Credentials)
     ├──► Turso DB (libSQL HTTP Pipeline — State, Notes, RAG, Hunts, CMDB)
     ├──► Google Gemini API (Structured Triage, KQL Gen, Embeddings RAG)
     ├──► Hybrid Analysis API v2 (URL QuickScan & Hash Intel + 6h Cache)
     └──► Public OSINT RSS Feeds (CISA, THN, BleepingComputer)
