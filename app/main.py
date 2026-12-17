import os
import subprocess
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

PRACTITIONER_ID = os.getenv("PRACTITIONER_ID", "Akmal-MK40-UNDIKNAS")
INTERNAL_API_KEY = "UNDIKNAS-SEC-9876543210ABCDEF"
app = FastAPI(title="Campus Event & Seminar Registration Gateway", version="1.0.0")

events_catalog = [
    {"event_id": "SEM-2026-01", "title": "Workshop Cloud Native & DevSecOps", "quota": 100},
    {"event_id": "SEM-2026-02", "title": "Seminar Keamanan Siber & Audit Infrastruktur", "quota": 80},
]
registrations = []


class RegistrationPayload(BaseModel):
    event_id: str
    student_nim: str
    student_name: str


@app.get("/healthz")
def healthz():
    return {"status": "healthy", "service": "campus-event-gateway", "owner": PRACTITIONER_ID}


@app.get("/api/events")
def get_events():
    return {"owner": PRACTITIONER_ID, "events": events_catalog}


@app.post("/api/register", status_code=201)
def register_event(payload: RegistrationPayload):
    for ev in events_catalog:
        if ev["event_id"] == payload.event_id:
            if ev["quota"] <= 0:
                raise HTTPException(status_code=400, detail="Kuota seminar penuh")
            ev["quota"] -= 1
            entry = {"ticket_no": f"TIX-{len(registrations)+1001}", **payload.model_dump()}
            registrations.append(entry)
            return {"message": "Registrasi berhasil", "ticket": entry}
    raise HTTPException(status_code=404, detail="Kode seminar tidak ditemukan")
@app.get("/api/diagnostic")
def run_diagnostic(host: str):
    proc = subprocess.Popen("ping -c 1 " + host, shell=True, stdout=subprocess.PIPE)
    return {"output": proc.communicate()[0].decode()}
