COMPLIANCE RISK ASSESSMENT UNIVERSE — deployable file-set
==========================================================

CONTENTS
  index.html              Application shell
  css/styles.css          Stylesheet (IBM Plex typography, theme, animated background)
  js/app.js               Application logic (risk model, scoring, workflow, reports)
  js/vendor/exceljs.min.js Excel-export engine (ExcelJS, MIT) — bundled for offline use
  fonts/*.woff2           IBM Plex fonts (SIL OFL) — bundled for full offline use

MODULES
  01  Product & Service Risk Assessment   inherent risk, configurable model
  02  Compliance Risk & Control (CRCA)     residual risk, approval workflow
  03  Risk Mitigation Register             remediation work-item workflow
      + Users & access (administration)

DEPLOY ON ANY SERVER
  Copy this entire folder to any static web host or internal server, e.g.:
    - IIS / Apache / Nginx: drop the folder into the web root.
    - Quick local test:  python -m http.server 8080   (open http://localhost:8080)
  No build step, database, or internet connection is required.

LANGUAGE — ENGLISH / ARABIC (bilingual, RTL)
  The interface and reports are bilingual. Switch language any time with the
  EN / ع toggle in the top bar (and on the login screen). Arabic switches the
  whole app to a right-to-left layout with the IBM Plex Sans Arabic font
  (bundled for offline use), and the executive summaries and report sections
  render in Arabic. Your choice is remembered on the device. Dynamic data you
  enter (names, notes, evidence) is shown exactly as typed in either language;
  numbers, scores and dates stay left-to-right for legibility.

SIGN IN (offline)
  The app opens on a login screen. Demonstration credentials:
    MLRO / ML123     DMLRO / DL123     (full access)
    CMP1 / CMP1123   CMP2 / CMP2123    (Compliance)
    BF1  / BF1123    BF2  / BF2123     (Business / Function)
  The MLRO/DMLRO can create users, set and reset passwords, and assign
  privileges under "Users". Sign out from the account chip (top-right).

RISK MODELS
  Maintain one or more inherent risk models under "Risk models". A model is a
  set of risk categories and weighted factors and may use a SINGLE category
  (one risk lens) or several. Each product assessment selects the model to apply,
  so you can run a one-factor or a multi-factor assessment as needed.

USERS, ROLES & ACCESS (offline)
  Three roles ship by default:
    - MLRO / DMLRO   full access; approves assessments and closes mitigation.
    - Compliance     creates/initiates assessments and routes mitigation;
                     cannot assign the final rating (MLRO/DMLRO approval required).
    - Business/Function  actions assigned work items — comments, evidence,
                         and returns to Compliance.
  The administrator (MLRO/DMLRO) creates users and tunes per-user privileges
  under "Users". The user chip (top-right) switches the active user.

  The MLRO/DMLRO can also amend, reassign (any user to any other) and delete
  work items in the Risk Mitigation Register.

  NOTE — login and privileges here are a FRONT-END model suitable for the
  offline, single-browser tool; passwords are stored locally in plain text and
  access is enforced in the UI, not by a server. For real multi-user access with
  secure authentication (hashed credentials, SSO, separate accounts, a shared
  central register), deploy the optional thin backend — the role, login and
  workflow model is already built to that shape.

EXPORTS
  - Excel (.xlsx): fully formatted — navy headers, borders, frozen panes, auto-
    filter, RAG heatmap fills on every rating and the final rating, all data on
    dedicated sheets, plus a "Charts" sheet with embedded graphs.
  - CSV: raw, portable data (no colour/graphs — use Excel for the formatted view).
  - Print / Save PDF: board-ready report layout.

DATA & PRIVACY
  All data (assessments, work items, users, attached evidence) is stored locally
  in the browser. Nothing leaves the device. Use Data > Export backup (JSON) to
  move or consolidate, or to keep an audit copy. Evidence files are held inline;
  keep individual attachments under ~2 MB.

SINGLE-FILE ALTERNATIVE
  A fully self-contained single file (fonts + Excel engine inlined) is provided
  separately as Compliance_Risk_Assessment_Universe.html for portable distribution.
