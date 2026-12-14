"""DemoHealth API — Synthetic Healthcare Endpoints & Isolated Training Fixtures (Section 6)."""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.demohealth import Appointment, PatientRecord
from app.models.enums import SecurityEventType, SeverityLevel, UserRole
from app.models.user import User
from app.schemas.api_schemas import (
    AppointmentCreateRequest,
    AppointmentResponse,
    AppointmentStatusUpdateRequest,
    PatientCreateRequest,
    PatientResponse,
    PatientUpdateRequest,
)
from app.security.rbac import enforce_resource_ownership, get_client_ip, get_current_user
from app.services.config_service import get_runtime_security_settings
from app.services.event_service import record_security_event

router = APIRouter(tags=["DemoHealth API"])

# Valid clinical appointment state machine transitions (Business Logic security control)
ALLOWED_APPOINTMENT_TRANSITIONS: dict[str, set[str]] = {
    "SCHEDULED": {"CONFIRMED", "CANCELLED"},
    "CONFIRMED": {"COMPLETED", "CANCELLED"},
    "COMPLETED": set(),  # Terminal state — cannot transition backwards or cancel after completion
    "CANCELLED": set(),  # Terminal state — cannot be marked COMPLETED once cancelled
}


@router.get("/patients", response_model=list[PatientResponse])
def list_patients(
    search: str | None = Query(default=None, max_length=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[PatientResponse]:
    """List synthetic patient records scoped strictly to caller ownership (or all for Administrator).

    Uses SQLAlchemy parameterized bindings exclusively (SQL injection resistant).
    """
    stmt = select(PatientRecord)
    if current_user.role != UserRole.ADMINISTRATOR.value:
        stmt = stmt.where(
            or_(
                PatientRecord.owner_user_id == current_user.id,
                PatientRecord.assigned_clinician_id == current_user.id,
            )
        )
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                PatientRecord.full_name.ilike(pattern),
                PatientRecord.medical_record_number.ilike(pattern),
            )
        )
    rows = db.scalars(stmt.order_by(PatientRecord.created_at.asc())).all()
    return [PatientResponse.model_validate(r) for r in rows]


@router.post("/patients", response_model=PatientResponse, status_code=status.HTTP_201_CREATED)
def create_patient(
    payload: PatientCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PatientResponse:
    mrn = f"SYNTH-MRN-{uuid.uuid4().hex[:6].upper()}"
    record = PatientRecord(
        medical_record_number=mrn,
        owner_user_id=current_user.id,
        full_name=payload.full_name.strip(),
        date_of_birth=payload.date_of_birth,
        blood_type=payload.blood_type,
        allergies_summary=payload.allergies_summary.strip(),
        clinical_notes=payload.clinical_notes.strip(),
        is_synthetic=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return PatientResponse.model_validate(record)


@router.get("/patients/{patient_id}", response_model=PatientResponse)
def get_patient(
    patient_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PatientResponse:
    record = db.get(PatientRecord, patient_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient record not found.")

    extra_authorized = {record.assigned_clinician_id} if record.assigned_clinician_id else set()
    enforce_resource_ownership(
        db,
        request=request,
        current_user=current_user,
        resource_owner_id=record.owner_user_id,
        resource_type="PatientRecord",
        resource_id=record.id,
        allow_admin=True,
        extra_authorized_user_ids=extra_authorized,
    )
    return PatientResponse.model_validate(record)


@router.patch("/patients/{patient_id}", response_model=PatientResponse)
def update_patient(
    patient_id: str,
    payload: PatientUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PatientResponse:
    record = db.get(PatientRecord, patient_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient record not found.")

    extra_authorized = {record.assigned_clinician_id} if record.assigned_clinician_id else set()
    enforce_resource_ownership(
        db,
        request=request,
        current_user=current_user,
        resource_owner_id=record.owner_user_id,
        resource_type="PatientRecord",
        resource_id=record.id,
        allow_admin=True,
        extra_authorized_user_ids=extra_authorized,
    )
    if payload.allergies_summary is not None:
        record.allergies_summary = payload.allergies_summary.strip()
    if payload.clinical_notes is not None:
        record.clinical_notes = payload.clinical_notes.strip()
    db.commit()
    db.refresh(record)
    return PatientResponse.model_validate(record)


@router.get("/appointments", response_model=list[AppointmentResponse])
def list_appointments(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AppointmentResponse]:
    stmt = select(Appointment)
    if current_user.role != UserRole.ADMINISTRATOR.value:
        stmt = stmt.where(Appointment.owner_user_id == current_user.id)
    rows = db.scalars(stmt.order_by(Appointment.scheduled_for.asc())).all()
    return [AppointmentResponse.model_validate(r) for r in rows]


@router.post("/appointments", response_model=AppointmentResponse, status_code=status.HTTP_201_CREATED)
def create_appointment(
    payload: AppointmentCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AppointmentResponse:
    patient = db.get(PatientRecord, payload.patient_id)
    if patient is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient record not found.")

    # Business logic ownership enforcement: cannot schedule appointments for another user's patient
    enforce_resource_ownership(
        db,
        request=request,
        current_user=current_user,
        resource_owner_id=patient.owner_user_id,
        resource_type="PatientRecord",
        resource_id=patient.id,
        allow_admin=True,
    )

    appt = Appointment(
        patient_id=patient.id,
        owner_user_id=patient.owner_user_id,
        department=payload.department.strip(),
        scheduled_for=payload.scheduled_for,
        status="SCHEDULED",
        reason=payload.reason.strip(),
    )
    db.add(appt)
    db.commit()
    db.refresh(appt)
    return AppointmentResponse.model_validate(appt)


@router.patch("/appointments/{appointment_id}/status", response_model=AppointmentResponse)
def transition_appointment_status(
    appointment_id: str,
    payload: AppointmentStatusUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AppointmentResponse:
    """Enforce ownership AND strict workflow state machine transitions."""
    appt = db.get(Appointment, appointment_id)
    if appt is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Appointment not found.")

    enforce_resource_ownership(
        db,
        request=request,
        current_user=current_user,
        resource_owner_id=appt.owner_user_id,
        resource_type="Appointment",
        resource_id=appt.id,
        allow_admin=True,
    )

    allowed_next = ALLOWED_APPOINTMENT_TRANSITIONS.get(appt.status, set())
    if payload.status not in allowed_next:
        record_security_event(
            db,
            event_type=SecurityEventType.SUSPICIOUS_REQUEST,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=get_client_ip(request),
            user_id=current_user.id,
            description=(
                f"Blocked invalid appointment workflow transition from '{appt.status}' to '{payload.status}'."
            ),
            metadata={"current_status": appt.status, "attempted_status": payload.status},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Workflow transition from '{appt.status}' to '{payload.status}' is not permitted.",
        )

    appt.status = payload.status
    db.commit()
    db.refresh(appt)
    return AppointmentResponse.model_validate(appt)


# ---------------------------------------------------------------------------
# ISOLATED TRAINING FIXTURE (Disabled by default; hard-blocked in production)
# Demonstrates Vulnerability Detection -> Remediation -> Automated Verification
# ---------------------------------------------------------------------------


@router.get("/training/bola-fixture/patients/{patient_id}")
def training_bola_fixture_get_patient(
    patient_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Isolated local training fixture containing synthetic-only data.

    - Disabled by default (`404` when `enable_training_fixtures=False`).
    - Unavailable in `APP_ENV=production`.
    - When enabled AND `training_bola_patched=False`, intentionally omits object ownership verification
      so SentinelAPI's Testing Engine can detect a real BOLA vulnerability, open a finding, and verify
      remediation once `training_bola_patched=True` is enabled.
    """
    settings = get_settings()
    rt_cfg = get_runtime_security_settings(db)
    if settings.is_production or not rt_cfg.enable_training_fixtures:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Training fixture is disabled.",
        )

    record = db.get(PatientRecord, patient_id)
    if record is None or not record.is_synthetic:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Synthetic record not found.")

    if rt_cfg.training_bola_patched:
        enforce_resource_ownership(
            db,
            request=request,
            current_user=current_user,
            resource_owner_id=record.owner_user_id,
            resource_type="TrainingPatientFixture",
            resource_id=record.id,
            allow_admin=True,
        )

    return {
        "training_fixture": True,
        "warning": "INTENTIONALLY VULNERABLE LOCAL TRAINING FIXTURE (SYNTHETIC DATA ONLY)",
        "patched": rt_cfg.training_bola_patched,
        "id": record.id,
        "medical_record_number": record.medical_record_number,
        "owner_user_id": record.owner_user_id,
        "full_name": record.full_name,
        "blood_type": record.blood_type,
    }
