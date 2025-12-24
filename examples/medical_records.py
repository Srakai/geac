"""
GEAC Example: Medical Records Access Control

Demonstrates field-level access control for sensitive medical data.
Run: python -m examples.medical_records
"""

from dataclasses import dataclass, field
from typing import List

from geac import (
    AccessContext,
    AccessAction,
    DataclassModel,
    DumpQuery,
    Mutator,
    build_schema,
)


@dataclass
class MedicalRecord(DataclassModel):
    """Patient medical record with field-level access control."""

    id: str
    patient_id: str
    ssn: str
    diagnosis: str
    prescription: str
    notes: str
    physician_id: str
    caregiver_ids: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls):
        return (
            build_schema("MedicalRecord")
            .field("id")
            .public()
            .field("patient_id")
            .public()
            .field("ssn")
            .readable_by("@patient_id", "@physician_id")
            .field("diagnosis")
            .readable_by("@patient_id", "@physician_id", "@caregiver_ids")
            .field("prescription")
            .readable_by("@physician_id")
            .writable_by("@physician_id")
            .field("notes")
            .public()
            .field("physician_id")
            .public()
            .field("caregiver_ids")
            .public()
            .build()
        )


def main():
    record = MedicalRecord(
        id="mr-001",
        patient_id="patient-123",
        ssn="123-45-6789",
        diagnosis="Hypertension",
        prescription="Lisinopril 10mg",
        notes="Regular checkup",
        physician_id="doc-456",
        caregiver_ids=["nurse-789"],
    )

    node = record.to_graph_node()

    # Patient view - sees SSN, diagnosis, but not prescription
    print("=== Patient View ===")
    patient_data = DumpQuery(node).with_principal("patient-123").execute()
    print(f"SSN visible: {'ssn' in patient_data}")
    print(f"Diagnosis: {patient_data.get('diagnosis', 'HIDDEN')}")
    print(f"Prescription: {patient_data.get('prescription', 'HIDDEN')}")

    # Physician view - sees everything
    print("\n=== Physician View ===")
    doc_data = DumpQuery(node).with_principal("doc-456").execute()
    print(f"SSN: {doc_data.get('ssn', 'HIDDEN')}")
    print(f"Prescription: {doc_data.get('prescription', 'HIDDEN')}")

    # Caregiver view - sees diagnosis only
    print("\n=== Caregiver View ===")
    nurse_data = DumpQuery(node).with_principal("nurse-789").execute()
    print(f"SSN visible: {'ssn' in nurse_data}")
    print(f"Diagnosis: {nurse_data.get('diagnosis', 'HIDDEN')}")

    # Stranger view - public fields only
    print("\n=== Stranger View ===")
    stranger_data = DumpQuery(node).with_principal("stranger").execute()
    print(f"Visible fields: {list(stranger_data.keys())}")

    # Physician updates prescription
    print("\n=== Physician Updates Prescription ===")
    mutator = Mutator()
    mutator.update(
        node,
        {"prescription": "Lisinopril 20mg"},
        AccessContext(principal="doc-456", action=AccessAction.WRITE),
    )
    print(f"New prescription: {record.prescription}")

    # Patient tries to update prescription (denied)
    mutator.update(
        node,
        {"prescription": "HACKED"},
        AccessContext(principal="patient-123", action=AccessAction.WRITE),
    )
    print(f"After patient attempt: {record.prescription}")  # Still 20mg


if __name__ == "__main__":
    main()
