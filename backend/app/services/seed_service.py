"""Deterministic synthetic DemoHealth API seeding for local demonstration and security testing."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.demohealth import Appointment, PatientRecord
from app.models.enums import UserRole
from app.models.user import User
from app.security.crypto import hash_secret

DEMO_USERS: list[dict[str, str]] = [
    {
        "email": "admin@sentinelapi.example.com",
        "username": "admin",
        "full_name": "Elena Vance (Platform Admin)",
        "password": "Admin#Sentinel2026!",
        "role": UserRole.ADMINISTRATOR.value,
    },
    {
        "email": "analyst@sentinelapi.example.com",
        "username": "analyst",
        "full_name": "Marcus Chen (Security Analyst)",
        "password": "Analyst#Sentinel2026!",
        "role": UserRole.SECURITY_ANALYST.value,
    },
    {
        "email": "developer@sentinelapi.example.com",
        "username": "developer",
        "full_name": "Sofia Patel (API Developer)",
        "password": "Dev#Sentinel2026!",
        "role": UserRole.DEVELOPER.value,
    },
    {
        "email": "viewer@sentinelapi.example.com",
        "username": "viewer",
        "full_name": "Liam O'Connor (Audit Viewer)",
        "password": "Viewer#Sentinel2026!",
        "role": UserRole.VIEWER.value,
    },
]


def seed_demo_environment(db: Session) -> dict[str, User]:
    """Idempotently seed synthetic RBAC users, DemoHealth patients, and appointments."""
    users_by_username: dict[str, User] = {}

    for spec in DEMO_USERS:
        existing = db.scalar(select(User).where(User.username == spec["username"]))
        if existing is None:
            existing = User(
                email=spec["email"],
                username=spec["username"],
                full_name=spec["full_name"],
                password_hash=hash_secret(spec["password"]),
                role=spec["role"],
                is_active=True,
                mfa_enabled=False,
            )
            db.add(existing)
            db.flush()
        users_by_username[spec["username"]] = existing

    db.commit()

    dev_user = users_by_username["developer"]
    viewer_user = users_by_username["viewer"]
    analyst_user = users_by_username["analyst"]

    synthetic_patients: list[dict[str, str | None]] = [
        {
            "mrn": "SYNTH-MRN-1001",
            "owner": dev_user.id,
            "clinician": analyst_user.id,
            "full_name": "Arthur Pendelton (Synthetic)",
            "dob": "1978-04-19",
            "blood_type": "A+",
            "allergies": "Penicillin (synthetic fixture)",
            "notes": "Synthetic cardiology follow-up record owned by developer account.",
        },
        {
            "mrn": "SYNTH-MRN-1002",
            "owner": viewer_user.id,
            "clinician": None,
            "full_name": "Clara Oswald-Synth (Synthetic)",
            "dob": "1986-11-23",
            "blood_type": "O-",
            "allergies": "None reported",
            "notes": "Synthetic annual wellness record owned by viewer account.",
        },
        {
            "mrn": "SYNTH-MRN-1003",
            "owner": dev_user.id,
            "clinician": None,
            "full_name": "Julian Mercer-Synth (Synthetic)",
            "dob": "1992-07-08",
            "blood_type": "B+",
            "allergies": "Latex sensitivity (synthetic fixture)",
            "notes": "Synthetic orthopedic evaluation record for BOLA isolation testing.",
        },
    ]

    now = datetime.now(timezone.utc)
    for idx, p_spec in enumerate(synthetic_patients):
        pat = db.scalar(
            select(PatientRecord).where(PatientRecord.medical_record_number == p_spec["mrn"])
        )
        if pat is None:
            pat = PatientRecord(
                medical_record_number=str(p_spec["mrn"]),
                owner_user_id=str(p_spec["owner"]),
                assigned_clinician_id=p_spec["clinician"],
                full_name=str(p_spec["full_name"]),
                date_of_birth=str(p_spec["dob"]),
                blood_type=str(p_spec["blood_type"]),
                allergies_summary=str(p_spec["allergies"]),
                clinical_notes=str(p_spec["notes"]),
                is_synthetic=True,
            )
            db.add(pat)
            db.flush()

            appt = Appointment(
                patient_id=pat.id,
                owner_user_id=pat.owner_user_id,
                department="Synthetic Diagnostics Clinic",
                scheduled_for=now + timedelta(days=idx + 2),
                status="SCHEDULED",
                reason="Routine synthetic security benchmark consultation",
            )
            db.add(appt)

    db.commit()
    return users_by_username
