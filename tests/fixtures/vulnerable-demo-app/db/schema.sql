-- Tidewater Clinic Portal: database schema (PostgreSQL)

CREATE TABLE patients (
    id            UUID PRIMARY KEY,
    display_name  VARCHAR(255) NOT NULL,
    email         VARCHAR(320) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Clinical records are kept for 10 years after the last visit.
CREATE TABLE clinical_records (
    id           UUID PRIMARY KEY,
    patient_id   UUID NOT NULL REFERENCES patients (id),
    wrapped_key  BYTEA NOT NULL,
    nonce        BYTEA NOT NULL,
    ciphertext   BYTEA NOT NULL,
    retain_until DATE NOT NULL
);

-- One row per registered clinician device. Prescriptions are signed on the device.
CREATE TABLE clinician_devices (
    id                 UUID PRIMARY KEY,
    clinician_id       UUID NOT NULL,
    device_public_key  VARCHAR(255) NOT NULL,
    registered_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE prescriptions (
    id            UUID PRIMARY KEY,
    record_id     UUID NOT NULL REFERENCES clinical_records (id),
    device_id     UUID NOT NULL REFERENCES clinician_devices (id),
    body          TEXT NOT NULL,
    signature     VARCHAR(128) NOT NULL,
    signed_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
