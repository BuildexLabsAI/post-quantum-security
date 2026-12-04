# Tidewater Clinic Portal

An invented patient portal, used as a test fixture. Nothing here is a real system, and the code
is not meant to run in production.

Patients sign in, read lab results and message their clinic. Clinicians sign in with a passkey.
A desktop companion app, Tidewater Desk, downloads signed updates.

## Data

| Data | Kept for |
| --- | --- |
| Clinical records and lab results | 10 years after the last visit (see `db/schema.sql`) |
| Patient messages | 10 years |
| Record archives exported to the regional registry | 10 years |
| Access tokens | 15 minutes |
| Web sessions | 12 hours |

## Layout

- `app/`: the API (Python)
- `client/`: the mobile client's network layer (JavaScript)
- `updater/`: update verification for Tidewater Desk
- `deploy/`: the reverse proxy in front of the API
- `db/`: the database schema
