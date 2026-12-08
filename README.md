# DCRS - Death Certificate Registration System (Flask API)

## Run
    pip install -r requirements.txt
    python app.py
Then open http://127.0.0.1:5000 in the browser (web interface is in static/index.html).
Default admin: admin@dcrs.local / Admin@123 (change it). Use DATABASE_URL for MySQL/PostgreSQL
(e.g. postgresql://user:pass@host/dcrs) and SECRET_KEY in production.

## Workflow
Applicant registers -> login -> POST /api/applications -> upload documents ->
Verifier: POST /api/applications/<id>/verify -> Registrar: POST /api/applications/<id>/decision ->
Registrar: POST /api/applications/<id>/certificate -> download PDF.

## Endpoints
POST /api/auth/register | /api/auth/login
POST/GET /api/admin/users, PATCH /api/admin/users/<id>, POST /api/admin/hospitals, GET /api/admin/reports
POST/GET /api/applications (?status=&deceased_name=), GET/PUT /api/applications/<id>
POST /api/applications/<id>/documents, GET /api/documents/<id>, PATCH /api/documents/<id>/verify
POST /api/applications/<id>/verify | /decision | /certificate
GET /api/certificates/<id>/download, GET /api/certificates/verify/<number> (public)
